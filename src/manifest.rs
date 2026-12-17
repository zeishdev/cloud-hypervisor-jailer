//! The unprivileged, versioned sandbox contract.
//!
//! A manifest is data supplied by the host orchestrator. Validation here is
//! pure: it performs no filesystem, namespace, cgroup, or process mutation.

use std::collections::{BTreeMap, HashSet};
use std::path::{Component, PathBuf};

use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    version: u32,
    pub(crate) machine_id: String,
    pub(crate) root: PathBuf,
    pub(crate) exec_file: PathBuf,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    #[serde(default)]
    pub(crate) netns: Option<PathBuf>,
    #[serde(default)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) new_pid_namespace: bool,
    #[serde(default)]
    daemonize: bool,
    #[serde(default)]
    pub(crate) arguments: Vec<String>,
    pub(crate) cgroup: Cgroup,
    #[serde(default)]
    pub(crate) resource_limits: ResourceLimits,
    pub(crate) api_socket: SandboxPath,
    pub(crate) mounts: Vec<Mount>,
    #[serde(default)]
    pub(crate) devices: Vec<Device>,
    /// Recreate `/dev/userfaultfd` in the jail. Only demand-paged restores
    /// need it.
    #[serde(default)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) userfaultfd: bool,
    /// Mount a procfs showing only the jail's own processes. Cloud Hypervisor
    /// reads `/proc/self/pagemap` after a CopyOnWrite restore.
    #[serde(default)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) procfs: bool,
    /// Require a filesystem allowlist before executing the VMM.
    #[serde(default)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) landlock: bool,
}

/// Jail-root directory holding the launcher's private block device nodes.
pub(crate) const DEVICE_NODE_DIR: &str = ".devices";

const RESERVED_DESTINATIONS: [&str; 6] = [
    "dev",
    "proc",
    DEVICE_NODE_DIR,
    "cloud-hypervisor",
    "cloud-hypervisor.pid",
    "old_root",
];

/// How the VMM identity is given access to a mount source.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Access {
    /// Private to this machine: the source is chowned to the VMM identity.
    Owned,
    /// Used elsewhere too: the source is never modified. Files are idmapped
    /// and block devices get a private node. Read-only.
    Shared,
    /// PCI sysfs directories: mounted with whatever access the host grants.
    Host,
    /// A regular file that is already root-owned and world-readable (for
    /// example a read-only root image shared by many VMs). It is bind-mounted
    /// read-only exactly as it is: no chown, no idmap, so it needs neither a
    /// user namespace nor a private copy, and every VM maps the same inode.
    PublicRead,
}

/// Every jail runs in its own cgroup with bounded memory and tasks.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Cgroup {
    pub(crate) parent: SandboxPath,
    pub(crate) values: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResourceLimits {
    #[serde(default = "default_nofile_limit")]
    pub(crate) no_file: u64,
    #[serde(default)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) file_size: Option<u64>,
    /// VFIO pins guest memory, which an unprivileged VMM may do only up to
    /// this limit.
    #[serde(default)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) mem_lock: Option<u64>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            no_file: default_nofile_limit(),
            file_size: None,
            mem_lock: None,
        }
    }
}

const fn default_nofile_limit() -> u64 {
    2048
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Mount {
    pub(crate) source: PathBuf,
    pub(crate) destination: SandboxPath,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) read_only: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) access: Access,
}

/// A host device that may be recreated inside the jail.
///
/// The v1 contract deliberately limits this to VFIO. The launcher resolves
/// the character-device identity from the trusted host path before pivoting;
/// it never bind-mounts the host `/dev` tree or changes host device ownership.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Device {
    pub(crate) source: PathBuf,
    pub(crate) destination: SandboxPath,
}

#[derive(Debug, Deserialize)]
#[serde(transparent)]
pub(crate) struct SandboxPath(pub(crate) PathBuf);

#[derive(Debug, Error)]
pub(crate) enum ManifestError {
    #[error("unsupported manifest version {0}")]
    UnsupportedVersion(u32),
    #[error("machine_id must be non-empty and contain only ascii letters, digits, or '-'")]
    InvalidMachineID,
    #[error("machine_id must not exceed 64 characters")]
    MachineIDTooLong,
    #[error("root must be an absolute path")]
    RootNotAbsolute,
    #[error("exec_file must be an absolute cloud-hypervisor binary path")]
    InvalidExecFile,
    #[error("uid and gid must identify an unprivileged account")]
    PrivilegedIdentity,
    #[error("network namespace path must be absolute")]
    NetNSNotAbsolute,
    #[error("sandbox path {0} must be relative, clean, and non-empty")]
    UnsafeSandboxPath(String),
    #[error("mount source {0} must be absolute")]
    SourceNotAbsolute(String),
    #[error("duplicate sandbox destination {0}")]
    DuplicateDestination(String),
    #[error("mount destination {0} overlaps a path reserved by the jailer")]
    ReservedMountDestination(String),
    #[error("mount {0} must be read-only unless the machine owns its source")]
    WritableUnownedMount(String),
    #[error("host access is only for PCI sysfs directories, not {0}")]
    InvalidHostMount(String),
    #[error("device source {0} is not an allow-listed VFIO path")]
    InvalidDeviceSource(String),
    #[error("VFIO device destination must match its source: {0}")]
    InvalidDeviceDestination(String),
    #[error("duplicate VFIO device {0}")]
    DuplicateDevice(String),
    #[error("VFIO group devices require the /dev/vfio/vfio control device")]
    MissingVFIOControlDevice,
    #[error("a jail may contain at most 65 VFIO devices")]
    TooManyDevices,
    #[error("resource limit no_file must be between 3 and 1048576")]
    InvalidNoFileLimit,
    #[error("cgroup property {0} is not an allow-listed cgroup v2 file")]
    InvalidCgroupProperty(String),
    #[error("cgroup value {0} must be a finite limit")]
    MissingCgroupLimit(&'static str),
    #[error("procfs requires new_pid_namespace")]
    ProcfsNeedsPIDNamespace,
    #[error("daemonize is unsupported: machined must supervise the CH process")]
    DaemonizeUnsupported,
    #[error("manifest arguments must not override CH seccomp")]
    SeccompOverride,
}

impl Manifest {
    pub(crate) fn validate(&self) -> Result<(), ManifestError> {
        if self.version != 2 {
            return Err(ManifestError::UnsupportedVersion(self.version));
        }
        if self.machine_id.is_empty()
            || !self
                .machine_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(ManifestError::InvalidMachineID);
        }
        if self.machine_id.len() > 64 {
            return Err(ManifestError::MachineIDTooLong);
        }
        if !is_clean_absolute_host_path(&self.root) {
            return Err(ManifestError::RootNotAbsolute);
        }
        if !is_clean_absolute_host_path(&self.exec_file)
            || !self
                .exec_file
                .file_name()
                .is_some_and(|name| name.to_string_lossy().contains("cloud-hypervisor"))
        {
            return Err(ManifestError::InvalidExecFile);
        }
        if self.uid == 0 || self.gid == 0 {
            return Err(ManifestError::PrivilegedIdentity);
        }
        if self
            .netns
            .as_ref()
            .is_some_and(|path| !is_clean_absolute_host_path(path))
        {
            return Err(ManifestError::NetNSNotAbsolute);
        }
        if !(3..=1_048_576).contains(&self.resource_limits.no_file) {
            return Err(ManifestError::InvalidNoFileLimit);
        }
        if self.daemonize {
            return Err(ManifestError::DaemonizeUnsupported);
        }
        if self
            .arguments
            .iter()
            .any(|argument| argument == "--seccomp" || argument.starts_with("--seccomp="))
        {
            return Err(ManifestError::SeccompOverride);
        }
        validate_sandbox_path(&self.cgroup.parent)?;
        for required in ["memory.max", "pids.max"] {
            if self
                .cgroup
                .values
                .get(required)
                .is_none_or(|value| value.parse::<u64>().is_err())
            {
                return Err(ManifestError::MissingCgroupLimit(required));
            }
        }
        if self.procfs && !self.new_pid_namespace {
            return Err(ManifestError::ProcfsNeedsPIDNamespace);
        }
        for key in self.cgroup.values.keys() {
            if !matches!(
                key.as_str(),
                "cpu.max"
                    | "cpu.weight"
                    | "memory.max"
                    | "memory.high"
                    | "pids.max"
                    | "io.max"
                    | "cpuset.cpus"
                    | "cpuset.mems"
            ) {
                return Err(ManifestError::InvalidCgroupProperty(key.clone()));
            }
        }
        validate_sandbox_path(&self.api_socket)?;
        // The socket directory is handed to the VMM; it cannot be the root.
        if self
            .api_socket
            .0
            .parent()
            .is_none_or(|parent| parent.as_os_str().is_empty())
            || is_reserved(&self.api_socket)
        {
            return Err(ManifestError::UnsafeSandboxPath(
                self.api_socket.0.display().to_string(),
            ));
        }

        let mut destinations = HashSet::new();
        for mount in &self.mounts {
            if !is_clean_absolute_host_path(&mount.source) {
                return Err(ManifestError::SourceNotAbsolute(
                    mount.source.display().to_string(),
                ));
            }
            validate_sandbox_path(&mount.destination)?;
            let destination = mount.destination.0.display().to_string();
            if is_reserved(&mount.destination) {
                return Err(ManifestError::ReservedMountDestination(destination));
            }
            if !destinations.insert(destination.clone()) {
                return Err(ManifestError::DuplicateDestination(destination));
            }
            if mount.access != Access::Owned && !mount.read_only {
                return Err(ManifestError::WritableUnownedMount(destination));
            }
            if mount.access == Access::Host && !mount.source.starts_with("/sys/bus/pci/devices") {
                return Err(ManifestError::InvalidHostMount(
                    mount.source.display().to_string(),
                ));
            }
        }
        if self.devices.len() > 65 {
            return Err(ManifestError::TooManyDevices);
        }
        let mut devices = HashSet::new();
        let mut has_control = false;
        let mut has_group = false;
        for device in &self.devices {
            let source = validate_vfio_source(&device.source)?;
            let expected_destination = source
                .strip_prefix("/")
                .expect("validated VFIO source is absolute");
            validate_sandbox_path(&device.destination)?;
            if device.destination.0 != expected_destination {
                return Err(ManifestError::InvalidDeviceDestination(
                    device.destination.0.display().to_string(),
                ));
            }
            if !devices.insert(source.to_owned()) {
                return Err(ManifestError::DuplicateDevice(source.display().to_string()));
            }
            if !destinations.insert(device.destination.0.display().to_string()) {
                return Err(ManifestError::DuplicateDestination(
                    device.destination.0.display().to_string(),
                ));
            }
            if source == std::path::Path::new("/dev/vfio/vfio") {
                has_control = true;
            } else {
                has_group = true;
            }
        }
        if has_group && !has_control {
            return Err(ManifestError::MissingVFIOControlDevice);
        }
        Ok(())
    }
}

fn is_reserved(path: &SandboxPath) -> bool {
    RESERVED_DESTINATIONS
        .iter()
        .any(|reserved| path.0.starts_with(reserved))
}

fn validate_vfio_source(path: &std::path::Path) -> Result<&std::path::Path, ManifestError> {
    if !is_clean_absolute_host_path(path) {
        return Err(ManifestError::InvalidDeviceSource(
            path.display().to_string(),
        ));
    }
    if path == std::path::Path::new("/dev/vfio/vfio") {
        return Ok(path);
    }
    let Some(group) = path
        .strip_prefix("/dev/vfio")
        .ok()
        .and_then(|relative| relative.to_str())
    else {
        return Err(ManifestError::InvalidDeviceSource(
            path.display().to_string(),
        ));
    };
    if group.is_empty()
        || !group.bytes().all(|byte| byte.is_ascii_digit())
        || (group.len() > 1 && group.starts_with('0'))
    {
        return Err(ManifestError::InvalidDeviceSource(
            path.display().to_string(),
        ));
    }
    Ok(path)
}

fn is_clean_absolute_host_path(path: &std::path::Path) -> bool {
    path.is_absolute()
        && !path.components().any(|component| {
            matches!(
                component,
                Component::CurDir | Component::ParentDir | Component::Prefix(_)
            )
        })
}

fn validate_sandbox_path(path: &SandboxPath) -> Result<(), ManifestError> {
    let raw = path.0.display().to_string();
    if raw.is_empty()
        || path.0.is_absolute()
        || path.0.components().any(|component| {
            matches!(
                component,
                Component::CurDir
                    | Component::ParentDir
                    | Component::RootDir
                    | Component::Prefix(_)
            )
        })
    {
        return Err(ManifestError::UnsafeSandboxPath(raw));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn valid_manifest() -> Manifest {
        Manifest {
            version: 2,
            machine_id: "machine-1".into(),
            root: "/var/lib/machined/ch/cloud-hypervisor/machine_1/root".into(),
            exec_file: "/usr/bin/cloud-hypervisor".into(),
            uid: 123,
            gid: 100,
            netns: Some("/var/run/netns/machine-1".into()),
            new_pid_namespace: true,
            daemonize: false,
            arguments: vec!["--api-socket".into(), "/run/ch.sock".into()],
            cgroup: Cgroup {
                parent: SandboxPath("depot/ch".into()),
                values: BTreeMap::from([
                    ("memory.max".into(), "1073741824".into()),
                    ("pids.max".into(), "64".into()),
                ]),
            },
            resource_limits: ResourceLimits::default(),
            api_socket: SandboxPath("run/ch.sock".into()),
            mounts: vec![],
            devices: vec![],
            userfaultfd: false,
            procfs: false,
            landlock: false,
        }
    }

    #[test]
    fn accepts_a_minimal_safe_manifest() {
        valid_manifest().validate().unwrap();
    }

    #[test]
    fn rejects_path_escape() {
        let mut manifest = valid_manifest();
        manifest.api_socket = SandboxPath("../run/ch.sock".into());
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::UnsafeSandboxPath(_))
        ));
    }

    #[test]
    fn rejects_host_path_traversal() {
        let mut manifest = valid_manifest();
        manifest.exec_file = "/usr/bin/../bin/cloud-hypervisor".into();
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::InvalidExecFile)
        ));
    }

    #[test]
    fn accepts_api_socket_created_inside_the_jail() {
        let mut manifest = valid_manifest();
        manifest.api_socket = SandboxPath("run/cloud-hypervisor.sock".into());
        manifest.validate().unwrap();
    }

    #[test]
    fn rejects_non_ch_executable_and_unexpected_cgroup_property() {
        let mut manifest = valid_manifest();
        manifest.exec_file = "/usr/bin/bash".into();
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::InvalidExecFile)
        ));

        let mut manifest = valid_manifest();
        manifest
            .cgroup
            .values
            .insert("cgroup.procs".into(), "1".into());
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::InvalidCgroupProperty(_))
        ));
    }

    #[test]
    fn rejects_a_privileged_target_identity() {
        let mut manifest = valid_manifest();
        manifest.uid = 0;
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::PrivilegedIdentity)
        ));
    }

    #[test]
    fn accepts_exact_vfio_control_and_group_devices() {
        let mut manifest = valid_manifest();
        manifest.devices = vec![
            Device {
                source: "/dev/vfio/vfio".into(),
                destination: SandboxPath("dev/vfio/vfio".into()),
            },
            Device {
                source: "/dev/vfio/42".into(),
                destination: SandboxPath("dev/vfio/42".into()),
            },
        ];
        manifest.validate().unwrap();
    }

    #[test]
    fn rejects_arbitrary_devices_and_vfio_path_aliases() {
        for source in [
            "/dev/null",
            "/dev/vfio/../../mem",
            "/dev/vfio/01",
            "/dev/vfio/1/2",
        ] {
            let mut manifest = valid_manifest();
            manifest.devices = vec![Device {
                source: source.into(),
                destination: SandboxPath("dev/vfio/1".into()),
            }];
            assert!(matches!(
                manifest.validate(),
                Err(ManifestError::InvalidDeviceSource(_))
            ));
        }
    }

    #[test]
    fn rejects_destination_remapping_and_missing_control_device() {
        let mut manifest = valid_manifest();
        manifest.devices = vec![Device {
            source: "/dev/vfio/42".into(),
            destination: SandboxPath("dev/vfio/41".into()),
        }];
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::InvalidDeviceDestination(_))
        ));

        let mut manifest = valid_manifest();
        manifest.devices = vec![Device {
            source: "/dev/vfio/42".into(),
            destination: SandboxPath("dev/vfio/42".into()),
        }];
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::MissingVFIOControlDevice)
        ));
    }

    #[test]
    fn rejects_mounts_over_the_reserved_device_tree() {
        let mut manifest = valid_manifest();
        manifest.mounts = vec![Mount {
            source: "/var/lib/machined/device-shadow".into(),
            destination: SandboxPath("dev/vfio".into()),
            read_only: false,
            access: Access::Owned,
        }];
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::ReservedMountDestination(_))
        ));
    }

    fn mount(source: &str, destination: &str, read_only: bool, access: Access) -> Mount {
        Mount {
            source: source.into(),
            destination: SandboxPath(destination.into()),
            read_only,
            access,
        }
    }

    #[test]
    fn rejects_writable_access_to_sources_the_machine_does_not_own() {
        for access in [Access::Shared, Access::Host, Access::PublicRead] {
            let mut manifest = valid_manifest();
            manifest.mounts = vec![mount("/srv/memory", "restore/memory", false, access)];
            assert!(matches!(
                manifest.validate(),
                Err(ManifestError::WritableUnownedMount(_))
            ));
        }
    }

    #[test]
    fn parses_public_read_access() {
        let json = r#"{"source":"/a","destination":"a","read_only":true,"access":"public_read"}"#;
        let mount: Mount = serde_json::from_str(json).unwrap();
        assert_eq!(mount.access, Access::PublicRead);
    }

    #[test]
    fn restricts_host_access_to_pci_sysfs() {
        let mut manifest = valid_manifest();
        manifest.mounts = vec![mount("/etc/shadow", "shadow", true, Access::Host)];
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::InvalidHostMount(_))
        ));
    }

    #[test]
    fn requires_an_access_mode_and_the_current_version() {
        let json = r#"{"source":"/a","destination":"a","read_only":true}"#;
        assert!(serde_json::from_str::<Mount>(json).is_err());

        let mut manifest = valid_manifest();
        manifest.version = 1;
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::UnsupportedVersion(1))
        ));
    }

    #[test]
    fn rejects_reserved_destinations_and_a_socket_in_the_root() {
        for destination in ["cloud-hypervisor", "cloud-hypervisor.pid", ".devices/0"] {
            let mut manifest = valid_manifest();
            manifest.mounts = vec![mount("/srv/a", destination, true, Access::Owned)];
            assert!(matches!(
                manifest.validate(),
                Err(ManifestError::ReservedMountDestination(_))
            ));
        }
        let mut manifest = valid_manifest();
        manifest.api_socket = SandboxPath("ch.sock".into());
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::UnsafeSandboxPath(_))
        ));
    }

    #[test]
    fn requires_finite_memory_and_task_limits() {
        for key in ["memory.max", "pids.max"] {
            let mut manifest = valid_manifest();
            manifest.cgroup.values.insert(key.into(), "max".into());
            assert!(matches!(
                manifest.validate(),
                Err(ManifestError::MissingCgroupLimit(_))
            ));
            manifest.cgroup.values.remove(key);
            assert!(matches!(
                manifest.validate(),
                Err(ManifestError::MissingCgroupLimit(_))
            ));
        }
    }

    #[test]
    fn keeps_procfs_inside_a_pid_namespace() {
        let mut manifest = valid_manifest();
        manifest.procfs = true;
        manifest.new_pid_namespace = false;
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::ProcfsNeedsPIDNamespace)
        ));
    }
}
