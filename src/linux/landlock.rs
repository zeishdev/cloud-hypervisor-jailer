//! The VMM inherits an allowlist built from the resources staged inside its jail.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use landlock::{
    ABI, Access, AccessFs, BitFlags, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetCreated,
    RulesetCreatedAttr, RulesetStatus, path_beneath_rules,
};

use crate::manifest::Manifest;

const ABI: ABI = ABI::V3;

pub(super) fn restrict<'a>(
    manifest: &Manifest,
    devices: impl Iterator<Item = &'a Path>,
) -> Result<()> {
    let mut rules = new_ruleset()?;
    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    let read_write = read | AccessFs::from_write(ABI);

    allow(
        &mut rules,
        Path::new("/cloud-hypervisor"),
        read | AccessFs::Execute,
    )?;
    let api_directory = manifest
        .api_socket
        .0
        .parent()
        .context("missing API socket directory")?;
    ensure!(
        !api_directory.as_os_str().is_empty(),
        "Landlock requires a dedicated API socket directory"
    );
    allow(&mut rules, &Path::new("/").join(api_directory), read_write)?;
    for mount in &manifest.mounts {
        let rights = if mount.read_only { read } else { read_write };
        allow(
            &mut rules,
            &Path::new("/").join(&mount.destination.0),
            rights,
        )?;
    }
    for device in devices {
        allow(&mut rules, &Path::new("/").join(device), read_write)?;
    }
    if manifest.procfs {
        allow(&mut rules, Path::new("/proc/self"), read)?;
    }

    enforce(rules)
}

fn new_ruleset() -> Result<RulesetCreated> {
    Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI))
        .context("declare Landlock filesystem rights")?
        .create()
        .context("create Landlock ABI 3 ruleset")
}

fn allow(rules: &mut RulesetCreated, path: &Path, rights: BitFlags<AccessFs>) -> Result<()> {
    rules
        .add_rules(path_beneath_rules([path], rights))
        .with_context(|| format!("add Landlock rule for {}", path.display()))?;
    Ok(())
}

fn enforce(rules: RulesetCreated) -> Result<()> {
    let status = rules
        .restrict_self()
        .context("enforce VMM Landlock ruleset")?;
    ensure!(
        status.ruleset == RulesetStatus::FullyEnforced,
        "VMM Landlock ruleset was not fully enforced"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io, ptr, thread};

    #[test]
    fn filesystem_rules_block_unlisted_reads_and_read_only_writes() -> Result<()> {
        const QUERY_VERSION: libc::c_uint = 1;
        // SAFETY: The version query requires a null attribute pointer and a
        // zero size. It only reads the supported Landlock ABI number.
        let abi = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                ptr::null::<libc::c_void>(),
                0_usize,
                QUERY_VERSION,
            )
        };
        if abi < 0 {
            let error = io::Error::last_os_error();
            if !matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) {
                return Err(error).context("query Landlock ABI");
            }
        }
        if abi < 3 {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let read_only = dir.path().join("read-only");
        let writable = dir.path().join("writable");
        let forbidden = dir.path().join("forbidden");
        fs::write(&read_only, b"input")?;
        fs::create_dir(&writable)?;
        fs::write(&forbidden, b"private")?;

        // Only the spawned thread is restricted. The parent can remove fixtures.
        thread::spawn(move || -> Result<()> {
            let mut rules = new_ruleset()?;
            allow(&mut rules, &read_only, AccessFs::ReadFile.into())?;
            allow(
                &mut rules,
                &writable,
                AccessFs::WriteFile | AccessFs::MakeReg,
            )?;
            enforce(rules)?;
            assert_eq!(fs::read(&read_only)?, b"input");
            fs::write(writable.join("output"), b"output")?;
            assert_eq!(
                fs::read(forbidden).unwrap_err().raw_os_error(),
                Some(libc::EACCES)
            );
            assert_eq!(
                fs::write(read_only, b"changed").unwrap_err().raw_os_error(),
                Some(libc::EACCES)
            );
            Ok(())
        })
        .join()
        .expect("Landlock test thread panicked")
    }
}
