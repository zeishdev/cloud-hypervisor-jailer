//! Launches real jails. Needs root and Linux >= 5.19:
//!
//! ```sh
//! cargo build --example probe --target <arch>-unknown-linux-musl
//! JAILER_PROBE=$PWD/target/<arch>-unknown-linux-musl/debug/examples/probe \
//!   cargo test --test privileged -- --ignored --test-threads=1
//! ```
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const UID: u32 = 61_000;

struct Jail {
    dir: tempfile::TempDir,
}

impl Jail {
    fn new() -> Self {
        // JAILER_TEST_DIR selects a filesystem with idmapped mount support.
        let base = std::env::var("JAILER_TEST_DIR").unwrap_or_else(|_| "/var/tmp".into());
        let dir = tempfile::tempdir_in(base).unwrap();
        let probe = std::env::var("JAILER_PROBE").expect("JAILER_PROBE");
        fs::copy(probe, dir.path().join("cloud-hypervisor")).unwrap();
        Self { dir }
    }

    /// Unique per jail, so each gets its own cgroup.
    fn id(&self) -> String {
        let name = self.dir.path().file_name().unwrap().to_string_lossy();
        name.replace(|c: char| !c.is_ascii_alphanumeric(), "-")
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn file(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, name).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn root(&self) -> PathBuf {
        self.path("sandbox/root")
    }

    fn launch(&self, mounts: Value, userfaultfd: bool) -> Output {
        self.launch_with(mounts, json!({"userfaultfd": userfaultfd}))
    }

    fn launch_with(&self, mounts: Value, extra: Value) -> Output {
        let mut manifest = json!({
            "version": 2,
            "machine_id": self.id(),
            "root": self.root(),
            "exec_file": self.path("cloud-hypervisor"),
            "uid": UID,
            "gid": UID,
            "new_pid_namespace": true,
            "api_socket": "run/ch.sock",
            "mounts": mounts,
            "cgroup": {
                "parent": "jailer-test",
                "values": {"memory.max": "268435456", "pids.max": "64"},
            },
        });
        for (key, value) in extra.as_object().unwrap() {
            manifest[key] = value.clone();
        }
        let path = self.path("manifest.json");
        fs::write(&path, manifest.to_string()).unwrap();
        // The VMM inherits the launcher's output, so capture it in a file: a
        // pipe would stay open for as long as the VMM runs.
        let log = fs::File::create(self.path("jailer.log")).unwrap();
        let status = Command::new(env!("CARGO_BIN_EXE_cloud-hypervisor-jailer"))
            .args(["launch", "--manifest"])
            .arg(path)
            .stdout(Stdio::null())
            .stderr(log)
            .status()
            .unwrap();
        Output {
            status,
            stdout: Vec::new(),
            stderr: fs::read(self.path("jailer.log")).unwrap(),
        }
    }

    fn report(&self) -> HashMap<String, String> {
        let path = self.root().join("run/report");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !path.exists() {
            assert!(Instant::now() < deadline, "probe produced no report");
            std::thread::sleep(Duration::from_millis(20));
        }
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect()
    }
}

fn mount(source: &Path, destination: &str, read_only: bool, access: &str) -> Value {
    json!({"source": source, "destination": destination, "read_only": read_only, "access": access})
}

fn identity(path: &Path) -> (u32, u32, u32) {
    let metadata = fs::symlink_metadata(path).unwrap();
    (metadata.uid(), metadata.gid(), metadata.mode())
}

fn assert_refused(output: Output, message: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "launch succeeded");
    assert!(stderr.contains(message), "{stderr}");
}

#[test]
#[ignore = "needs root"]
fn confines_the_vmm_and_leaves_shared_sources_untouched() {
    let jail = Jail::new();
    let owned = jail.file("owned");
    let shared = jail.file("shared");
    let directory = jail.path("dir");
    fs::create_dir(&directory).unwrap();
    fs::write(directory.join("inner"), "inner").unwrap();
    let before = identity(&shared);

    let mut mounts = vec![
        mount(&owned, "disks/owned", false, "owned"),
        mount(&shared, "shared", true, "shared"),
        mount(&directory, "dir", false, "owned"),
    ];
    // A loop device stands in for the lazy memory ublk device.
    let block = Path::new("/dev/loop0");
    let block_before = block.exists().then(|| identity(block));
    if block_before.is_some() {
        mounts.push(mount(block, "block", true, "shared"));
    }
    let output = jail.launch(Value::Array(mounts), false);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = jail.report();

    // No netns was given, so the VMM must still be outside the host's.
    let pid = fs::read_to_string(jail.root().join("cloud-hypervisor.pid")).unwrap();
    for namespace in ["net", "ipc", "uts", "mnt", "pid"] {
        assert_ne!(
            fs::read_link(format!("/proc/{}/ns/{namespace}", pid.trim())).unwrap(),
            fs::read_link(format!("/proc/self/ns/{namespace}")).unwrap(),
            "{namespace} namespace is shared with the host"
        );
    }
    assert_eq!(identity(&shared), before, "shared source was modified");
    if let Some(block_before) = block_before {
        assert_eq!(
            identity(block),
            block_before,
            "host device node was modified"
        );
        assert!(
            !report["read:/block"].starts_with("error Permission"),
            "{report:?}"
        );
    }
    assert_eq!(identity(&owned).0, UID);
    let uid = UID.to_string();
    for (key, want) in [
        ("uid", uid.as_str()),
        ("env", "0"),
        ("setuid0", "false"),
        ("core", "0"),
        ("read:/disks/owned", &uid),
        ("read:/shared", &uid),
        ("read:/dir/inner", &uid),
        ("write:/disks/owned", "true"),
        ("write:/shared", "false"),
        ("/dev/kvm", "true"),
        ("/dev/userfaultfd", "false"),
        ("/proc/self", "false"),
        ("/sys/kernel", "false"),
        ("/old_root", "false"),
        ("replace-pidfile", "false"),
        ("create-in-root", "false"),
        ("rename-run", "false"),
    ] {
        assert_eq!(report[key], want, "{key}: {report:?}");
    }
}

#[test]
#[ignore = "needs root"]
fn creates_userfaultfd_only_on_request() {
    if !Path::new("/dev/userfaultfd").exists() {
        return;
    }
    let jail = Jail::new();
    let output = jail.launch(json!([]), true);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(jail.report()["/dev/userfaultfd"], "true");
}

#[test]
#[ignore = "needs root"]
fn refuses_a_reused_root_without_following_planted_links() {
    let jail = Jail::new();
    let canary = jail.file("canary");
    let before = identity(&canary);
    fs::create_dir_all(jail.root()).unwrap();
    symlink(&canary, jail.root().join("cloud-hypervisor")).unwrap();

    assert_refused(jail.launch(json!([]), false), "create new jail root");
    assert_eq!(identity(&canary), before);
    assert_eq!(fs::read_to_string(&canary).unwrap(), "canary");
}

#[test]
#[ignore = "needs root"]
fn refuses_to_take_ownership_of_sources_that_are_not_private() {
    for case in ["hardlink", "symlink-entry", "other-user", "block"] {
        let jail = Jail::new();
        let canary = jail.file("canary");
        let directory = jail.path("dir");
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("first"), "first").unwrap();
        let (source, message) = match case {
            "hardlink" => {
                fs::hard_link(&canary, directory.join("link")).unwrap();
                (directory.clone(), "hard linked")
            }
            "symlink-entry" => {
                symlink(&canary, directory.join("link")).unwrap();
                (directory.clone(), "disallowed type")
            }
            "other-user" => {
                chown(&canary, Some(UID + 1), None).unwrap();
                (canary.clone(), "another user")
            }
            _ => {
                if !Path::new("/dev/loop0").exists() {
                    continue;
                }
                (
                    PathBuf::from("/dev/loop0"),
                    "not allowed for this access mode",
                )
            }
        };
        let before = (identity(&canary), identity(&source));
        let output = jail.launch(json!([mount(&source, "in", false, "owned")]), false);
        assert_refused(output, message);
        assert_eq!((identity(&canary), identity(&source)), before, "{case}");
        assert_eq!(
            identity(&directory.join("first")).0,
            0,
            "{case}: partial grant"
        );
    }
}

#[test]
#[ignore = "needs root"]
fn refuses_a_symlink_source() {
    let jail = Jail::new();
    let canary = jail.file("canary");
    let link = jail.path("link");
    symlink(&canary, &link).unwrap();
    let output = jail.launch(json!([mount(&link, "in", true, "owned")]), false);
    assert_refused(output, "must not be a symlink");
    assert_eq!(identity(&canary).0, 0);
}

#[test]
#[ignore = "needs root"]
fn mounts_a_procfs_of_its_own_only_on_request() {
    let jail = Jail::new();
    let output = jail.launch_with(json!([]), json!({"procfs": true}));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = jail.report();
    assert_eq!(report["/proc/self"], "true", "{report:?}");
    assert_eq!(
        report["read:/proc/self/pagemap"],
        UID.to_string(),
        "{report:?}"
    );
    assert_eq!(report["/proc/sys"], "false", "{report:?}");
    assert_eq!(report["processes"], "1", "{report:?}");
}

#[test]
#[ignore = "needs root and Landlock ABI 3"]
fn landlock_is_inherited_by_the_execed_vmm() {
    let jail = Jail::new();
    let owned = jail.file("owned");
    let shared = jail.file("shared");
    let output = jail.launch_with(
        json!([
            mount(&owned, "disks/owned", false, "owned"),
            mount(&shared, "shared", true, "shared"),
        ]),
        json!({"landlock": true, "procfs": true}),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = jail.report();
    let uid = UID.to_string();
    assert_eq!(report["read:/disks/owned"], uid);
    assert_eq!(report["read:/shared"], uid);
    assert_eq!(report["write:/disks/owned"], "true");
    assert_eq!(report["write:/shared"], "false");
    assert_eq!(report["read:/proc/self/pagemap"], uid);
    assert_eq!(report["proc-directory-error"], libc::EACCES.to_string());
}
