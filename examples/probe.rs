//! Stand-in VMM for the privileged tests: it is exec'd as `cloud-hypervisor`
//! inside a jail and reports what it can see and do from there.

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn main() {
    use std::fmt::Write;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, symlink};

    let mut report = String::new();
    let mut line = |key: &str, value: String| writeln!(report, "{key}={value}").unwrap();

    line("uid", unsafe { libc::getuid() }.to_string());
    line("env", std::env::vars().count().to_string());
    line("setuid0", (unsafe { libc::setuid(0) } == 0).to_string());
    for path in [
        "/dev/userfaultfd",
        "/dev/kvm",
        "/proc/self",
        "/proc/sys",
        "/sys/kernel",
        "/old_root",
    ] {
        line(path, fs::symlink_metadata(path).is_ok().to_string());
    }
    line(
        "processes",
        fs::read_dir("/proc")
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|entry| entry.file_name().to_string_lossy().parse::<u32>().is_ok())
                    .count()
            })
            .unwrap_or(0)
            .to_string(),
    );
    line(
        "proc-directory-error",
        fs::read_dir("/proc")
            .err()
            .and_then(|error| error.raw_os_error())
            .unwrap_or_default()
            .to_string(),
    );
    for path in [
        "/disks/owned",
        "/shared",
        "/dir/inner",
        "/block",
        "/proc/self/pagemap",
    ] {
        match fs::File::open(path) {
            Ok(file) => line(
                &format!("read:{path}"),
                file.metadata().map(|m| m.uid()).unwrap_or(0).to_string(),
            ),
            Err(err) => line(&format!("read:{path}"), format!("error {err}")),
        }
    }
    for path in ["/disks/owned", "/shared"] {
        line(
            &format!("write:{path}"),
            fs::OpenOptions::new()
                .write(true)
                .open(path)
                .is_ok()
                .to_string(),
        );
    }
    line(
        "replace-pidfile",
        fs::remove_file("/cloud-hypervisor.pid").is_ok().to_string(),
    );
    line(
        "create-in-root",
        symlink("/x", "/planted").is_ok().to_string(),
    );
    line(
        "rename-run",
        fs::rename("/run", "/run2").is_ok().to_string(),
    );
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) };
    line("core", limit.rlim_max.to_string());
    fs::write("/run/report.tmp", report).unwrap();
    fs::rename("/run/report.tmp", "/run/report").unwrap();
    std::thread::sleep(std::time::Duration::from_secs(2));
}
