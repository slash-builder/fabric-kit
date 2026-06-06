//! Build-time protobuf code generation for Fabric Kit.
//!
//! Generates Rust types for the Quickring fabric messages
//! (`proto/quickring/v1/quickring.proto`) using `prost-build`. Compilation of
//! the `.proto` is done in pure Rust via `protox`, so no system `protoc` is
//! required — `make build` stays self-contained.
//!
//! Output lands in `OUT_DIR` and is pulled in by `src/proto.rs`.

use std::io::Result;

fn main() -> Result<()> {
    let protos = [
        "proto/messagekit/v1/envelope.proto",
        "proto/quickring/v1/quickring.proto",
    ];
    let includes = ["proto"];

    for proto in &protos {
        println!("cargo:rerun-if-changed={proto}");
    }

    // Pure-Rust .proto compilation → FileDescriptorSet.
    let file_descriptors =
        protox::compile(protos, includes).expect("failed to compile quickring protos");

    // prost-build turns the descriptor set into Rust types.
    prost_build::Config::new()
        .compile_fds(file_descriptors)
        .expect("failed to generate prost types");

    Ok(())
}
