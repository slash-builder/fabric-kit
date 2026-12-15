# fabric-kit

[![ci](https://github.com/slash-builder/fabric-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/slash-builder/fabric-kit/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Fabric Kit is a Rust SDK for **Quickring**, a household / small-group messaging fabric. It is the client library an
application uses to talk to a Quickring hub over WebSocket: connect and complete the handshake, publish and subscribe
to topics, pair devices, verify the household roster, and seal and open end-to-end encrypted payloads.

It is published on crates.io as **`slashbuilder-fabric-kit`**. The library name is `fabric_kit`, so the code says
`use fabric_kit::...`.

**Status: pre-1.0, alpha.** Expect breaking changes between 0.x minor versions, each called out in
[CHANGELOG.md](CHANGELOG.md). The crate has had several rounds of security review (see the changelog), but it has not
been audited by a third party. Do not rely on it to protect anything you cannot afford to lose.

## What it is, and what it is not

**In scope.** The client side of the Quickring fabric protocol: a tag-correlated publish / subscribe client over
WebSocket (`wss://` with the public web roots or with a pinned household CA); device pairing and the roster verifier;
sender authentication for sealed frames; HPKE-based key wrapping and XChaCha20-Poly1305 payload sealing; a pin store for
device keys.

**Out of scope.** The fabric protocol itself, which is specified separately
([`slash-builder/hearth`](https://github.com/slash-builder/hearth)); the hub; anything specific to one product family.
The wire types are not defined here: they come from
[`slashbuilder-message-kit`](https://github.com/slash-builder/message-kit), which vendors the canonical schema. The
protocol package is still named `quickring.v1`; renaming it later is a coordinated, breaking wire change.

## Quick start

```toml
[dependencies]
slashbuilder-fabric-kit = "0.1"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

```rust
use fabric_kit::FabricClient;

#[tokio::main]
async fn main() -> Result<(), fabric_kit::FabricError> {
    let client = FabricClient::connect("ws://127.0.0.1:8080/v1", "<bearer token>", "my-device").await?;

    let mut sub = client.subscribe("account/<account-id>/broadcast").await?;
    client
        .publish("account/<account-id>/broadcast", b"hello".to_vec(), None)
        .await?;
    if let Some(delivery) = sub.next().await {
        println!("{} bytes from {}", delivery.payload.len(), delivery.sender_device_id);
    }
    Ok(())
}
```

Running it needs a Quickring hub to connect to. The integration tests in `tests/live_*.rs` run against a real hub and
Redis, and skip themselves with a notice when none is reachable.

## Transport security

Use `wss://`. `ws://` is for loopback and development only. With no CA pins configured, the SDK will connect over `ws://` to any host and send the token in clear; with pins configured, `ws://` is refused. See [SECURITY.md](SECURITY.md#transport-security).

## Platforms and Rust version

- **Minimum supported Rust version: see `rust-version` in `Cargo.toml`**, tested in CI with a dependency set resolved for
  that version.
- TLS is pure Rust (`rustls` with bundled web roots): no system OpenSSL.

## Building from source

```sh
git clone https://github.com/slash-builder/fabric-kit.git
cd fabric-kit
cargo test
```

## Contributing

Contributions are welcome under Apache-2.0, signed off with `git commit -s` (Developer Certificate of Origin). Read
[CONTRIBUTING.md](CONTRIBUTING.md) first. Report a vulnerability privately: [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).

## About

Part of the SlashBuilder Kit ecosystem, at [slash-builder](https://github.com/slash-builder). It implements the
[Quickring](https://github.com/quickring) fabric protocol but is not itself Quickring-org-hosted.
