//! Descriptor-based path handling. Every root-side filesystem operation acts
//! on an object that was opened without following symlinks, so a path that
//! changes after the check cannot redirect it.

use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::util::{c_path, syscall_ok};

const RESOLVE_NO_SYMLINKS: u64 = 0x04;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn owned(fd: i64) -> std::io::Result<OwnedFd> {
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a non-negative return of an open call is a new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Open an `O_PATH` handle for a canonical host path, refusing any symlink.
pub(super) fn open_no_symlinks(path: &Path) -> Result<OwnedFd> {
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS,
    };
    let c = c_path(path)?;
    // SAFETY: both pointers are valid for the duration of the call.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            c.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    owned(fd).with_context(|| format!("open {}", path.display()))
}

pub(super) fn open_at(dir: RawFd, name: &CStr, flags: i32, mode: u32) -> std::io::Result<OwnedFd> {
    // SAFETY: name is NUL terminated and dir is an open descriptor.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC, mode) };
    owned(fd.into())
}

/// The handle of an existing directory entry, never following a symlink.
pub(super) fn open_entry(dir: RawFd, name: &CStr) -> Result<OwnedFd> {
    open_at(dir, name, libc::O_PATH | libc::O_NOFOLLOW, 0)
        .with_context(|| format!("open {}", name.to_string_lossy()))
}

/// The `/proc` magic link naming exactly the object behind `fd`.
pub(super) fn proc_path(fd: &impl AsRawFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

pub(super) fn stat(fd: &impl AsRawFd) -> Result<libc::stat> {
    // SAFETY: zeroed stat is a valid out-parameter for fstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    syscall_ok(unsafe { libc::fstat(fd.as_raw_fd(), &mut st) }).context("fstat")?;
    Ok(st)
}

pub(super) fn kind(st: &libc::stat) -> u32 {
    st.st_mode & libc::S_IFMT
}

pub(super) fn chown(fd: &impl AsRawFd, uid: u32, gid: u32) -> Result<()> {
    syscall_ok(unsafe {
        libc::fchownat(fd.as_raw_fd(), c"".as_ptr(), uid, gid, libc::AT_EMPTY_PATH)
    })
    .context("chown")
}

/// chmod through the magic link, which also works for `O_PATH` handles.
pub(super) fn chmod(fd: &impl AsRawFd, mode: u32) -> Result<()> {
    let path = c_path(&proc_path(fd))?;
    syscall_ok(unsafe { libc::chmod(path.as_ptr(), mode) }).context("chmod")
}

pub(super) fn c_name(name: &OsStr) -> Result<CString> {
    CString::new(name.as_bytes()).context("path contains NUL")
}

/// Create (if needed) and open every directory of `relative` below `root`,
/// without following symlinks. New directories are traversable by the VMM.
pub(super) fn mkdirs_beneath(root: &OwnedFd, relative: &Path) -> Result<OwnedFd> {
    let mut current = root.try_clone().context("duplicate directory handle")?;
    for component in relative.components() {
        let Component::Normal(name) = component else {
            bail!("unsafe path component in {}", relative.display());
        };
        let name = c_name(name)?;
        let made = unsafe { libc::mkdirat(current.as_raw_fd(), name.as_ptr(), 0o711) };
        if made != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
            bail!(
                "create directory {}: {}",
                relative.display(),
                std::io::Error::last_os_error()
            );
        }
        let next = open_at(
            current.as_raw_fd(),
            &name,
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY,
            0,
        )
        .with_context(|| format!("open directory {}", relative.display()))?;
        if made == 0 {
            // The launcher runs with umask 0077; set the intended mode.
            chmod(&next, 0o711)?;
        }
        current = next;
    }
    Ok(current)
}

/// Create a new regular file that must not already exist.
pub(super) fn create_new(dir: &OwnedFd, name: &CStr, mode: u32) -> Result<File> {
    let fd = open_at(
        dir.as_raw_fd(),
        name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
        mode,
    )
    .with_context(|| format!("create {}", name.to_string_lossy()))?;
    Ok(File::from(fd))
}
