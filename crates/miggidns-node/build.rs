fn main() -> Result<(), Box<dyn std::error::Error>> {
    tonic_prost_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(&["../../proto/dns.proto"], &["../../proto"])?;
    println!("cargo:rerun-if-changed=../../proto/dns.proto");

    // The revision the binary was built from, reported to the control
    // plane. `just node` passes it (with a -dirty suffix for
    // uncommitted changes); a plain cargo build takes HEAD.
    println!("cargo:rerun-if-env-changed=MIGGIDNS_REVISION");
    let rev = std::env::var("MIGGIDNS_REVISION")
        .ok()
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| {
            std::process::Command::new("git")
                .args(["rev-parse", "--short", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default()
        });
    println!("cargo:rustc-env=MIGGIDNS_REVISION={rev}");
    // Built again when HEAD moves: a checkout changes HEAD, a commit or pull
    // the branch it names (both found as git sees them, worktrees included).
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    let branch = git(&["symbolic-ref", "-q", "HEAD"]);
    for name in ["HEAD"].into_iter().chain(branch.as_deref()) {
        if let Some(path) = git(&["rev-parse", "--path-format=absolute", "--git-path", name]) {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    Ok(())
}
