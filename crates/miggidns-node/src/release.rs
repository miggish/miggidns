use crate::handover;
use ring::digest::{SHA256, digest};
use semver::Version;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    process::Command,
};

fn fetch(name: &str, path: &Path) -> Result<(), String> {
    let url = format!("https://github.com/miggish/miggidns/releases/latest/download/{name}");
    let status = Command::new("curl")
        .args([
            "-q",
            "-fsSL",
            "--proto",
            "=https",
            "--max-time",
            "180",
            "--max-filesize",
            "134217728",
            "--output",
        ])
        .arg(path)
        .arg(url)
        .status()
        .map_err(|e| format!("run curl: {e}"))?;
    if !status.success() {
        return Err(format!("download {name}: curl exited with {status}"));
    }
    Ok(())
}

fn verify(name: &str, bytes: &[u8], sums: &str) -> Result<(), String> {
    use std::fmt::Write;
    let mut hash = String::new();
    for byte in digest(&SHA256, bytes).as_ref() {
        write!(hash, "{byte:02x}").unwrap();
    }
    let entry = format!("{hash}  {name}");
    if !sums.lines().any(|line| line == entry) {
        return Err(format!("no matching SHA256SUMS entry for {name}"));
    }
    Ok(())
}

fn should_install(current: &str, candidate: &str, force: bool) -> Result<bool, String> {
    let parse = |text: &str| {
        text.strip_prefix("node ")
            .and_then(|s| s.split_whitespace().next())
            .and_then(|v| Version::parse(v).ok())
            .ok_or_else(|| format!("invalid node version: {text}"))
    };
    let installed = parse(current)?;
    let release = parse(candidate)?;
    if force {
        return Ok(true);
    }
    match release.cmp_precedence(&installed) {
        std::cmp::Ordering::Less => Err(format!(
            "release {release} is older than {installed}; use --force to downgrade"
        )),
        std::cmp::Ordering::Equal => Ok(false),
        std::cmp::Ordering::Greater => Ok(true),
    }
}

// The running executable may have been replaced by a manual deployment.
// Only use the CLI's version when it is the same file as the serving node.
fn same_executable(pid: u32) -> Result<bool, String> {
    let identity = |path: &str| {
        fs::metadata(path)
            .map(|m| (m.dev(), m.ino()))
            .map_err(|e| format!("{path}: {e}"))
    };
    Ok(identity("/proc/self/exe")? == identity(&format!("/proc/{pid}/exe"))?)
}

pub fn upgrade(config: &Path, dir: &Path, force: bool) -> Result<String, String> {
    let arch = std::env::consts::ARCH;
    if !cfg!(target_os = "linux") || !matches!(arch, "x86_64" | "aarch64") {
        return Err("GitHub releases support x86_64 and aarch64 Linux".into());
    }
    let binary = std::env::current_exe().map_err(|e| e.to_string())?;
    let parent = binary.parent().ok_or("missing executable directory")?;
    let _lock = handover::lock_upgrade(&binary, dir)?;
    let old = handover::running_node(&binary, dir)?;
    if !force && !same_executable(old)? {
        return Err("running node differs from the installed executable; cannot compare versions, use --force to proceed".into());
    }
    let stage = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .map_err(|e| handover::denied(&format!("stage in {}", parent.display()), &e))?;
    let name = format!("miggidns-{arch}-linux-musl");
    let candidate = stage.path().join(&name);
    let sums = stage.path().join("SHA256SUMS");
    fetch("SHA256SUMS", &sums)?;
    fetch(&name, &candidate)?;
    verify(
        &name,
        &fs::read(&candidate).map_err(|e| e.to_string())?,
        &fs::read_to_string(sums).map_err(|e| e.to_string())?,
    )?;
    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let version = handover::binary_version(&candidate)?;
    let install = should_install(crate::sync::version_static(), &version, force)?;
    if install {
        handover::check_config(&candidate, config)?;
    }
    if handover::running_node(&binary, dir)? != old {
        return Err("serving node changed during download; retry upgrade".into());
    }
    if !install {
        return Ok(format!("already up to date: {version}"));
    }
    let backup = stage.path().join("previous");
    fs::hard_link(&binary, &backup).map_err(|e| format!("back up {}: {e}", binary.display()))?;
    fs::rename(&candidate, &binary).map_err(|e| format!("install {}: {e}", binary.display()))?;
    let result = handover::request_switch(old, dir)
        .map_err(|e| (e, true))
        .and_then(|()| wait(old, &version, dir, handover::UPGRADE_TIMEOUT));
    finish(result, stage, &binary, old, dir)
}

fn wait(
    old: u32,
    version: &str,
    dir: &Path,
    timeout: std::time::Duration,
) -> Result<String, (String, bool)> {
    handover::wait_for_switch(old, version, dir, timeout).map_err(|error| {
        let failed = fs::read_to_string(dir.join(handover::STATUS_FILE))
            .is_ok_and(|text| text.starts_with("failed: "));
        (error, failed)
    })
}

fn finish(
    result: Result<String, (String, bool)>,
    stage: tempfile::TempDir,
    binary: &Path,
    old: u32,
    dir: &Path,
) -> Result<String, String> {
    let (error, failed) = match result {
        Ok(result) => return Ok(result),
        Err(failure) => failure,
    };
    let restore = failed && handover::running_node(binary, dir) == Ok(old);
    let backup = stage.path().join("previous");
    let reason = if restore {
        match fs::rename(&backup, binary) {
            Ok(()) => return Err(format!("{error}; restored previous binary on disk")),
            Err(e) => format!("restore failed: {e}"),
        }
    } else {
        "handover outcome uncertain; kept installed binary, check the serving PID".into()
    };
    let _ = stage.keep();
    Err(format!("{error}; {reason}; backup at {}", backup.display()))
}

#[test]
fn release_versions() {
    let current = "node 1.9.0 (abc)";
    assert_eq!(should_install(current, "node 1.10.0", false), Ok(true));
    assert_eq!(
        should_install(current, "node 1.9.0 (def)", false),
        Ok(false)
    );
    assert!(should_install(current, "node 1.9.0-rc.1", false).is_err());
    assert_eq!(should_install(current, "node 1.8.0", true), Ok(true));
    assert!(should_install(current, "invalid", true).is_err());
}

#[test]
fn checksum_matches_only_the_requested_asset() {
    let sums = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  node\n";
    assert!(verify("node", b"abc", sums).is_ok());
    assert!(verify("node", b"abcd", sums).is_err());
    assert!(verify("other", b"abc", sums).is_err());
}

#[test]
fn timeout_while_old_process_drains_keeps_both_files() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let binary = dir.join("miggidns");
    let stage = tempfile::tempdir_in(dir).unwrap();
    let backup = stage.path().join("previous");
    fs::write(&binary, "new").unwrap();
    fs::write(&backup, "old").unwrap();
    let old = std::process::id();
    fs::write(dir.join(handover::PID_FILE), "1").unwrap();
    let result = wait(old, "node 1.0.0", dir, std::time::Duration::ZERO);
    let error = finish(result, stage, &binary, old, dir).unwrap_err();
    assert!(error.contains("has not exited"), "{error}");
    assert!(error.contains(&backup.display().to_string()));
    assert_eq!(fs::read_to_string(binary).unwrap(), "new");
    assert_eq!(fs::read_to_string(backup).unwrap(), "old");
}
