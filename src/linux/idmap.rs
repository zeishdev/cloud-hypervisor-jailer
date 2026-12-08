//! Idmapped bind mounts: show a shared file as owned by the VMM identity
//! without changing the inode that other users of the file see.

use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use anyhow::{Context, Result, bail};

use super::util::syscall_ok;

const OPEN_TREE_CLONE: u32 = 1;
const MOVE_MOUNT_F_EMPTY_PATH: u32 = 0x04;
const MOVE_MOUNT_T_EMPTY_PATH: u32 = 0x40;
const MOUNT_ATTR_RDONLY: u64 = 0x01;
const MOUNT_ATTR_NOSUID: u64 = 0x02;
const MOUNT_ATTR_NODEV: u64 = 0x04;
const MOUNT_ATTR_NOEXEC: u64 = 0x08;
const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

/// An `(on_disk, seen_through_mount)` identity pair.
pub(super) type Mapping = (u32, u32);

/// Bind `source` read-only onto `target`, translating one uid and one gid.
pub(super) fn bind(source: RawFd, target: RawFd, uid: Mapping, gid: Mapping) -> Result<()> {
    let namespace = user_namespace(uid, gid)?;
    // SAFETY: the empty path with AT_EMPTY_PATH names `source` itself.
    let tree = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            source,
            c"".as_ptr(),
            OPEN_TREE_CLONE | libc::O_CLOEXEC as u32 | libc::AT_EMPTY_PATH as u32,
        )
    };
    if tree < 0 {
        bail!("open_tree: {}", std::io::Error::last_os_error());
    }
    // SAFETY: open_tree returned a new descriptor.
    let tree = unsafe { OwnedFd::from_raw_fd(tree as RawFd) };
    let attr = MountAttr {
        attr_set: MOUNT_ATTR_RDONLY
            | MOUNT_ATTR_NOSUID
            | MOUNT_ATTR_NODEV
            | MOUNT_ATTR_NOEXEC
            | MOUNT_ATTR_IDMAP,
        attr_clr: 0,
        propagation: 0,
        userns_fd: namespace.as_raw_fd() as u64,
    };
    syscall_ok(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            &attr as *const MountAttr,
            std::mem::size_of::<MountAttr>(),
        ) as i32
    })
    .context("idmap mount (the source filesystem must support idmapped mounts)")?;
    syscall_ok(unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree.as_raw_fd(),
            c"".as_ptr(),
            target,
            c"".as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
        ) as i32
    })
    .context("attach idmapped mount")
}

/// A user namespace holding the requested mapping. A short-lived child creates
/// it; the returned descriptor keeps it alive after the child is gone.
fn user_namespace(uid: Mapping, gid: Mapping) -> Result<File> {
    let mut ready = [0_i32; 2];
    syscall_ok(unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) }).context("pipe")?;
    let parent_pid = unsafe { libc::getpid() };
    // SAFETY: the launcher is single threaded; the child only makes syscalls.
    let child = unsafe { libc::fork() };
    if child < 0 {
        bail!(
            "fork user namespace holder: {}",
            std::io::Error::last_os_error()
        );
    }
    if child == 0 {
        unsafe {
            libc::close(ready[0]);
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                || libc::getppid() != parent_pid
            {
                libc::_exit(1);
            }
            let status = u8::from(libc::unshare(libc::CLONE_NEWUSER) != 0);
            libc::write(ready[1], (&status as *const u8).cast(), 1);
            libc::pause();
            libc::_exit(0);
        }
    }
    let result = (|| {
        unsafe { libc::close(ready[1]) };
        let mut status = 1_u8;
        let read = unsafe { libc::read(ready[0], (&mut status as *mut u8).cast(), 1) };
        if read != 1 || status != 0 {
            bail!("create user namespace for idmapped mount");
        }
        fs::write(
            format!("/proc/{child}/uid_map"),
            format!("{} {} 1\n", uid.0, uid.1),
        )
        .context("write uid_map")?;
        fs::write(
            format!("/proc/{child}/gid_map"),
            format!("{} {} 1\n", gid.0, gid.1),
        )
        .context("write gid_map")?;
        File::open(format!("/proc/{child}/ns/user")).context("open user namespace")
    })();
    unsafe {
        libc::close(ready[0]);
        libc::kill(child, libc::SIGKILL);
        libc::waitpid(child, std::ptr::null_mut(), 0);
    }
    result
}
