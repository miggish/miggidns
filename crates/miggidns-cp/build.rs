fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The service the nodes call; change log entries are its SyncUpdates.
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(false)
        .compile_protos(&["../../proto/dns.proto"], &["../../proto"])?;
    println!("cargo:rerun-if-changed=../../proto/dns.proto");
    Ok(())
}
