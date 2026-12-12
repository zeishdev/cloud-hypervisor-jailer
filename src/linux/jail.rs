//! Filesystem, mount, pivot-root, and device setup.

use std::env;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::manifest::{Access, DEVICE_NODE_DIR, Device, Manifest, Mount};

use super::util::{c_path, syscall_ok};
use super::{fsfd, idmap};

/// Create a brand new jail root. An existing root is refused: a previous VMM
/// may have written into it.
pub(super) fn prepare_root(manifest: &Manifest) -> Result<()> {
    let parent = manifest.root.parent().context("jail root has no parent")?;
    fs::create_dir_all(parent).context("create jail root parent")?;
    let metadata = fs::metadata(parent).context("stat jail root parent")?;
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        bail!(
            "jail root parent must be root-owned and not group or world writable: {}",
            parent.display()
        );
    }
    fs::create_dir(&manifest.root)
        .with_context(|| format!("create new jail root {}", manifest.root.display()))?;
    let root = fsfd::open_no_symlinks(&fs::canonicalize(&manifest.root)?)?;
    fsfd::chmod(&root, 0o711).context("restrict jail root")?;

    let executable =
        fs::canonicalize(&manifest.exec_file).context("canonicalize cloud-hypervisor")?;
    if !executable.is_file() {
        bail!("cloud-hypervisor executable is not a regular file");
    }
    let mut source = File::open(executable).context("open cloud-hypervisor")?;
    let mut target = fsfd::create_new(&root, c"cloud-hypervisor", 0o500)?;
    io::copy(&mut source, &mut target).context("copy cloud-hypervisor into jail")?;
    fsfd::chmod(&target, 0o500).context("restrict cloud-hypervisor binary")?;
    fsfd::chown(&target, manifest.uid, manifest.gid)?;

    // The only directory of the root the VMM may write.
    let parent = manifest
        .api_socket
        .0
        .parent()
        .context("API socket has no parent")?;
    let run = fsfd::mkdirs_beneath(&root, parent).context("create API socket parent")?;
    fsfd::chmod(&run, 0o700)?;
    fsfd::chown(&run, manifest.uid, manifest.gid)
}

pub(super) fn enter_namespaces() -> Result<()> {
    syscall_ok(unsafe {
        libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS)
    })
    .context("create mount, IPC and UTS namespaces")?;
    mount_call(None, Path::new("/"), libc::MS_PRIVATE | libc::MS_REC)
}

pub(super) fn mount_resources(manifest: &Manifest) -> Result<()> {
    let root = fsfd::open_no_symlinks(&fs::canonicalize(&manifest.root)?)?;
    for (index, mount) in manifest.mounts.iter().enumerate() {
        bind_mount(&root, index, mount, manifest.uid, manifest.gid).with_context(|| {
            format!(
                "mount {} at {}",
                mount.source.display(),
                mount.destination.0.display()
            )
        })?;
    }
    Ok(())
}

#[derive(Debug)]
pub(super) struct ResolvedDevice {
    destination: std::path::PathBuf,
    major: u32,
    minor: u32,
}

impl ResolvedDevice {
    pub(super) fn destination(&self) -> &Path {
        &self.destination
    }
}

/// Resolve the device identity while the host `/dev` tree is still visible.
/// Manifest validation has already constrained every path to canonical VFIO
/// names; this second check proves each selected entry is a real character
/// device rather than trusting a regular file at an allowed-looking path.
pub(super) fn resolve_devices(manifest: &Manifest) -> Result<Vec<ResolvedDevice>> {
    manifest
        .devices
        .iter()
        .map(resolve_device)
        .collect::<Result<Vec<_>>>()
}

/// The devices every Cloud Hypervisor needs, by their stable ABI numbers.
/// `/dev/urandom` feeds its default virtio-rng device; guest workloads never
/// receive the host `/dev` tree.
pub(super) fn base_devices() -> Vec<ResolvedDevice> {
    [
        ("dev/kvm", 10, 232),
        ("dev/net/tun", 10, 200),
        ("dev/urandom", 1, 9),
    ]
    .into_iter()
    .map(|(path, major, minor)| ResolvedDevice {
        destination: PathBuf::from(path),
        major,
        minor,
    })
    .collect()
}

/// Resolve the host `/dev/userfaultfd` identity before pivot, if the node
/// has one. Cloud Hypervisor OnDemand restore tries this device first, then
/// the `userfaultfd(2)` syscall. Recreating the character device inside the
/// jail (owned by the unprivileged VMM) is the narrow grant upstream
/// recommends, instead of `vm.unprivileged_userfaultfd=1` for every process.
pub(super) fn resolve_userfaultfd() -> Result<Option<ResolvedDevice>> {
    host_character_device("dev/userfaultfd")
}

fn host_character_device(path: &str) -> Result<Option<ResolvedDevice>> {
    let host = Path::new("/").join(path);
    match fs::symlink_metadata(&host) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("stat {}", host.display())),
        Ok(metadata) => {
            if !metadata.file_type().is_char_device() {
                bail!("{} is not a character device", host.display());
            }
            let device_id = metadata.rdev();
            Ok(Some(ResolvedDevice {
                destination: PathBuf::from(path),
                major: libc::major(device_id) as u32,
                minor: libc::minor(device_id) as u32,
            }))
        }
    }
}

fn resolve_device(device: &Device) -> Result<ResolvedDevice> {
    let metadata = fs::symlink_metadata(&device.source)
        .with_context(|| format!("stat device source {}", device.source.display()))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_char_device() {
        bail!(
            "device source is not a character device: {}",
            device.source.display()
        );
    }
    let canonical = fs::canonicalize(&device.source)
        .with_context(|| format!("canonicalize device source {}", device.source.display()))?;
    if canonical != device.source {
        bail!(
            "device source changed during resolution: {}",
            device.source.display()
        );
    }
    let device_id = metadata.rdev();
    Ok(ResolvedDevice {
        destination: device.destination.0.clone(),
        major: libc::major(device_id) as u32,
        minor: libc::minor(device_id) as u32,
    })
}

pub(super) fn pivot_into_jail(root: &Path) -> Result<()> {
    mount_call(Some(root), root, libc::MS_BIND | libc::MS_REC)?;
    mount_call(
        None,
        root,
        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOSUID,
    )?;
    env::set_current_dir(root).context("enter jail root")?;
    fs::create_dir("old_root").context("create old root")?;
    let dot = CString::new(".")?;
    let old_root = CString::new("old_root")?;
    syscall_ok(unsafe {
        libc::syscall(libc::SYS_pivot_root, dot.as_ptr(), old_root.as_ptr()) as i32
    })
    .context("pivot root")?;
    let slash = CString::new("/")?;
    syscall_ok(unsafe { libc::chdir(slash.as_ptr()) }).context("chdir jail root")?;
    syscall_ok(unsafe { libc::umount2(old_root.as_ptr(), libc::MNT_DETACH) })
        .context("unmount old root")?;
    syscall_ok(unsafe { libc::rmdir(old_root.as_ptr()) }).context("remove old root")
}

/// Create each resolved device inside the jail, owned by the VMM.
pub(super) fn create_device_nodes<'a>(
    uid: u32,
    gid: u32,
    devices: impl Iterator<Item = &'a ResolvedDevice>,
) -> Result<()> {
    for device in devices {
        let destination = Path::new("/").join(&device.destination);
        let parent = destination.parent().context("device has no parent")?;
        for directory in [Path::new("/dev"), parent] {
            if !directory.exists() {
                fs::create_dir(directory)
                    .with_context(|| format!("create {}", directory.display()))?;
                fs::set_permissions(directory, fs::Permissions::from_mode(0o755))
                    .with_context(|| format!("chmod {}", directory.display()))?;
            }
        }
        create_character_device(&destination, device.major, device.minor)
            .with_context(|| format!("create jailed device {}", destination.display()))?;
        chown_path(&destination, uid, gid)
            .with_context(|| format!("chown jailed device {}", destination.display()))?;
    }
    // "/" stays root-owned, so the VMM cannot replace the PID file or the
    // directories the host orchestrator reaches into.
    Ok(())
}

/// A procfs listing only the caller's PID namespace and no kernel tunables.
pub(super) fn mount_procfs() -> Result<()> {
    fs::create_dir("/proc").context("create /proc")?;
    fs::set_permissions("/proc", fs::Permissions::from_mode(0o555)).context("chmod /proc")?;
    syscall_ok(unsafe {
        libc::mount(
            c"proc".as_ptr(),
            c"/proc".as_ptr(),
            c"proc".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            c"subset=pid".as_ptr().cast(),
        )
    })
    .context("mount procfs")
}

fn bind_mount(root: &OwnedFd, index: usize, mount: &Mount, uid: u32, gid: u32) -> Result<()> {
    let metadata = fs::symlink_metadata(&mount.source).context("stat mount source")?;
    // /sys/bus/pci/devices/<address> is a kernel-maintained symlink.
    if metadata.file_type().is_symlink() && mount.access != Access::Host {
        bail!("mount source must not be a symlink");
    }
    let source_path = fs::canonicalize(&mount.source).context("canonicalize mount source")?;
    let source = fsfd::open_no_symlinks(&source_path)?;
    let source_stat = fsfd::stat(&source)?;
    let is_directory = fsfd::kind(&source_stat) == libc::S_IFDIR;

    let destination = &mount.destination.0;
    let name = fsfd::c_name(destination.file_name().context("destination has no name")?)?;
    let parent = fsfd::mkdirs_beneath(root, destination.parent().unwrap_or(Path::new("")))?;
    if is_directory {
        fsfd::mkdirs_beneath(&parent, Path::new(OsStr::from_bytes(name.as_bytes())))?;
    } else if let Err(err) = fsfd::open_at(parent.as_raw_fd(), &name, libc::O_PATH, 0) {
        if err.kind() != io::ErrorKind::NotFound {
            return Err(err).context("inspect mount destination");
        }
        fsfd::create_new(&parent, &name, 0o600)?;
    }
    let target = fsfd::open_entry(parent.as_raw_fd(), &name)?;
    let target_kind = fsfd::kind(&fsfd::stat(&target)?);
    if target_kind
        != if is_directory {
            libc::S_IFDIR
        } else {
            libc::S_IFREG
        }
    {
        bail!("mount destination has the wrong type");
    }

    let mut flags = libc::MS_NOSUID | libc::MS_NOEXEC;
    if mount.read_only {
        flags |= libc::MS_RDONLY;
    }
    match (mount.access, fsfd::kind(&source_stat)) {
        (Access::Owned, libc::S_IFREG | libc::S_IFDIR) => {
            grant_ownership(&source, mount.read_only, uid, gid)?;
            // Directories may receive block device nodes at runtime (volume
            // attach), so only single files are mounted nodev.
            if !is_directory {
                flags |= libc::MS_NODEV;
            }
            bind(
                &fsfd::proc_path(&source),
                &parent,
                &name,
                is_directory,
                flags,
            )
        }
        (Access::Shared, libc::S_IFREG | libc::S_IFDIR) => idmap::bind(
            source.as_raw_fd(),
            target.as_raw_fd(),
            (source_stat.st_uid, uid),
            (source_stat.st_gid, gid),
        ),
        (Access::Shared, libc::S_IFBLK) => {
            let node = private_block_node(root, index, source_stat.st_rdev, mount, uid, gid)?;
            bind(&fsfd::proc_path(&node), &parent, &name, false, flags)
        }
        (Access::PublicRead, libc::S_IFREG) => {
            // The file is mounted untouched, so it must already be safe for
            // an unprivileged reader and impossible for the VMM to change.
            if !public_read_source_ok(
                source_stat.st_uid,
                source_stat.st_gid,
                source_stat.st_mode,
                gid,
            ) {
                bail!(
                    "public_read source must be root-owned, readable by the VMM identity (other-read, and group-read when its group is the VMM gid) and not group or world writable"
                );
            }
            bind(
                &fsfd::proc_path(&source),
                &parent,
                &name,
                false,
                flags | libc::MS_NODEV,
            )
        }
        (Access::Host, libc::S_IFREG | libc::S_IFDIR) => bind(
            &fsfd::proc_path(&source),
            &parent,
            &name,
            is_directory,
            flags | libc::MS_NODEV,
        ),
        _ => bail!("source file type is not allowed for this access mode"),
    }
}

/// Whether an unprivileged VMM running as `vmm_gid` can read a root-owned file
/// through plain mode bits. Linux applies the group bits, not other-read, when
/// the file's group is the caller's group.
fn public_read_source_ok(st_uid: u32, st_gid: u32, st_mode: u32, vmm_gid: u32) -> bool {
    if st_uid != 0 || st_mode & 0o022 != 0 || st_mode & 0o004 == 0 {
        return false;
    }
    st_gid != vmm_gid || st_mode & 0o040 != 0
}

fn bind(
    source: &Path,
    parent: &OwnedFd,
    name: &CStr,
    recursive: bool,
    flags: libc::c_ulong,
) -> Result<()> {
    let recursive = if recursive { libc::MS_REC } else { 0 };
    let target = fsfd::open_entry(parent.as_raw_fd(), name)?;
    mount_call(
        Some(source),
        &fsfd::proc_path(&target),
        libc::MS_BIND | recursive,
    )?;
    // Reopen: the handle above still names the object under the new mount.
    let mounted = fsfd::open_entry(parent.as_raw_fd(), name)?;
    mount_call(
        None,
        &fsfd::proc_path(&mounted),
        libc::MS_BIND | libc::MS_REMOUNT | flags,
    )
}

fn private_block_node_owner_mode(uid: u32, gid: u32, read_only: bool) -> (u32, u32, u32) {
    if read_only {
        // Keep read-only device nodes root-owned so a VMM with a seccomp
        // bypass cannot chmod /.devices/<n> writable (a ro bind mount does
        // not block writes to a device node).
        (0, gid, 0o440)
    } else {
        (uid, gid, 0o600)
    }
}

/// A node of the jail's own for a host block device, so the host node's owner
/// and mode never change.
fn private_block_node(
    root: &OwnedFd,
    index: usize,
    device: libc::dev_t,
    mount: &Mount,
    uid: u32,
    gid: u32,
) -> Result<OwnedFd> {
    let directory = fsfd::mkdirs_beneath(root, Path::new(DEVICE_NODE_DIR))?;
    let name = CString::new(index.to_string())?;
    syscall_ok(unsafe {
        libc::mknodat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::S_IFBLK | 0o600,
            device,
        )
    })
    .context("create private block device node")?;
    let node = fsfd::open_entry(directory.as_raw_fd(), &name)?;
    let (owner_uid, owner_gid, mode) = private_block_node_owner_mode(uid, gid, mount.read_only);
    fsfd::chown(&node, owner_uid, owner_gid)?;
    fsfd::chmod(&node, mode)?;
    Ok(node)
}

// Artifacts private to this machine arrive from machined as root-owned 0600
// files. A bind mount shares inode metadata with its source, so ownership is
// granted only to sources the manifest declares private, and every entry is
// checked before the first one is changed.
fn grant_ownership(source: &OwnedFd, read_only: bool, uid: u32, gid: u32) -> Result<()> {
    let mut entries = Vec::new();
    collect_private_entries(
        source.try_clone().context("duplicate source handle")?,
        true,
        uid,
        &mut entries,
    )?;
    for (entry, is_directory) in entries {
        fsfd::chown(&entry, uid, gid)?;
        fsfd::chmod(&entry, artifact_mode(is_directory, read_only))?;
    }
    Ok(())
}

fn collect_private_entries(
    handle: OwnedFd,
    top: bool,
    uid: u32,
    entries: &mut Vec<(OwnedFd, bool)>,
) -> Result<()> {
    let path = fsfd::proc_path(&handle);
    let described = fs::read_link(&path).unwrap_or_else(|_| path.clone());
    let st = fsfd::stat(&handle)?;
    let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
    syscall_ok(unsafe { libc::fstatfs(handle.as_raw_fd(), &mut filesystem) }).context("fstatfs")?;
    // f_type and the magic constants differ in signedness between libcs.
    #[allow(clippy::unnecessary_cast)]
    let kernel_filesystem = [
        libc::SYSFS_MAGIC as u64,
        libc::PROC_SUPER_MAGIC as u64,
        libc::CGROUP2_SUPER_MAGIC as u64,
    ]
    .contains(&(filesystem.f_type as u64));
    if kernel_filesystem {
        bail!(
            "owned source is on a kernel filesystem: {}",
            described.display()
        );
    }
    if st.st_uid != 0 && st.st_uid != uid {
        bail!(
            "owned source belongs to another user: {}",
            described.display()
        );
    }
    let is_directory = match fsfd::kind(&st) {
        libc::S_IFDIR => true,
        libc::S_IFREG => false,
        // Volume nodes machined created inside the machine's own directory.
        libc::S_IFBLK if !top => false,
        _ => bail!(
            "owned source has a disallowed type: {}",
            described.display()
        ),
    };
    if !is_directory && st.st_nlink != 1 {
        bail!(
            "owned source is hard linked elsewhere: {}",
            described.display()
        );
    }
    if is_directory {
        for entry in fs::read_dir(&path).context("read owned directory")? {
            let name = fsfd::c_name(&entry.context("read owned directory")?.file_name())?;
            let child = fsfd::open_entry(handle.as_raw_fd(), &name)?;
            collect_private_entries(child, false, uid, entries)?;
        }
    }
    entries.push((handle, is_directory));
    Ok(())
}

const fn artifact_mode(is_directory: bool, read_only: bool) -> u32 {
    match (is_directory, read_only) {
        (true, true) => 0o500,
        (true, false) => 0o700,
        (false, true) => 0o400,
        (false, false) => 0o600,
    }
}

fn create_character_device(path: &Path, major: u32, minor: u32) -> Result<()> {
    let path = c_path(path)?;
    let result = unsafe {
        libc::mknod(
            path.as_ptr(),
            libc::S_IFCHR | 0o600,
            libc::makedev(major, minor),
        )
    };
    if result != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
        bail!("create device: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

fn chown_path(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let path = c_path(path)?;
    syscall_ok(unsafe { libc::chown(path.as_ptr(), uid, gid) })
}

fn mount_call(source: Option<&Path>, destination: &Path, flags: libc::c_ulong) -> Result<()> {
    let source = source.map(c_path).transpose()?;
    let destination = c_path(destination)?;
    syscall_ok(unsafe {
        libc::mount(
            source
                .as_ref()
                .map_or(std::ptr::null(), |path| path.as_ptr()),
            destination.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        )
    })
    .with_context(|| format!("mount {}", destination.to_string_lossy()))
}

#[cfg(test)]
mod tests {
    use super::artifact_mode;
    use super::private_block_node_owner_mode;
    use super::resolve_userfaultfd;

    #[test]
    fn mounted_artifact_modes_are_minimally_permissive() {
        assert_eq!(artifact_mode(false, true), 0o400);
        assert_eq!(artifact_mode(false, false), 0o600);
        assert_eq!(artifact_mode(true, true), 0o500);
        assert_eq!(artifact_mode(true, false), 0o700);
    }

    #[test]
    fn read_only_private_block_node_stays_root_owned() {
        assert_eq!(
            private_block_node_owner_mode(2000, 3000, true),
            (0, 3000, 0o440)
        );
        assert_eq!(
            private_block_node_owner_mode(2000, 3000, false),
            (2000, 3000, 0o600)
        );
    }

    #[test]
    fn resolve_userfaultfd_is_optional_when_the_host_has_no_device() {
        if let Some(device) = resolve_userfaultfd().unwrap() {
            assert_eq!(
                device.destination,
                std::path::PathBuf::from("dev/userfaultfd")
            );
        }
    }
}

#[cfg(test)]
mod public_read_tests {
    use super::public_read_source_ok;

    #[test]
    fn requires_the_bit_that_applies_to_the_vmm_group() {
        assert!(public_read_source_ok(0, 0, 0o644, 300_001));
        assert!(public_read_source_ok(0, 300_001, 0o644, 300_001));
        assert!(!public_read_source_ok(0, 300_001, 0o604, 300_001));
        assert!(public_read_source_ok(0, 0, 0o604, 300_001));
        assert!(!public_read_source_ok(0, 0, 0o640, 300_001));
        assert!(!public_read_source_ok(1000, 0, 0o644, 300_001));
        assert!(!public_read_source_ok(0, 0, 0o664, 300_001));
    }
}
