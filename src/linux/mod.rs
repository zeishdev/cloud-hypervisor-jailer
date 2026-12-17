//! Linux launch workflow: stage resources, enter the boundary, then exec CH.

mod cgroup;
mod fsfd;
mod idmap;
mod jail;
mod landlock;
mod process;
mod util;

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::io::AsRawFd;

use anyhow::{Context, Result};

use crate::manifest::Manifest;

pub(crate) fn launch(manifest: &Manifest) -> Result<()> {
    process::require_root()?;
    // Nothing the launcher or the VMM creates is readable by other users.
    unsafe { libc::umask(0o077) };
    let netns = manifest
        .netns
        .as_ref()
        .map(File::open)
        .transpose()
        .context("open network namespace")?;
    let devices = jail::resolve_devices(manifest)?;
    let base_devices = jail::base_devices();
    let userfaultfd = match manifest.userfaultfd {
        true => jail::resolve_userfaultfd()?,
        false => None,
    };

    jail::prepare_root(manifest)?;
    jail::enter_namespaces()?;
    jail::mount_resources(manifest)?;
    process::apply_limits(&manifest.resource_limits)?;
    let mut cgroup_lease = cgroup::setup(&manifest.cgroup, &manifest.machine_id)?;
    // The jail deliberately has no /proc mount. Drop the bounding set while
    // the host procfs is still available; this does not remove the current
    // effective capabilities needed for pivot_root and device setup.
    process::drop_capability_bounding_set()?;
    jail::pivot_into_jail(&manifest.root)?;
    jail::create_device_nodes(
        manifest.uid,
        manifest.gid,
        base_devices
            .iter()
            .chain(&devices)
            .chain(userfaultfd.as_ref()),
    )?;
    match netns {
        Some(netns) => process::join_network_namespace(netns.as_raw_fd())?,
        // Never leave the VMM in the host network namespace.
        None => process::create_network_namespace()?,
    }

    if manifest.new_pid_namespace {
        let pid = process::enter_pid_namespace()?;
        if pid > 0 {
            cgroup_lease.retain();
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open("/cloud-hypervisor.pid")
                .and_then(|mut file| writeln!(file, "{pid}"))
                .context("write CH pid")?;
            return Ok(());
        }
    }

    // After the fork, so the mount belongs to the jail's PID namespace.
    if manifest.procfs {
        jail::mount_procfs()?;
    }

    process::drop_privileges(manifest.uid, manifest.gid)?;
    process::verify_privileges_dropped(manifest.uid, manifest.gid)?;
    process::sanitize_process()?;
    if manifest.landlock {
        let device_paths = base_devices
            .iter()
            .chain(&devices)
            .chain(userfaultfd.as_ref())
            .map(jail::ResolvedDevice::destination);
        landlock::restrict(manifest, device_paths)?;
    }
    process::exec_cloud_hypervisor(&manifest.arguments)
}
