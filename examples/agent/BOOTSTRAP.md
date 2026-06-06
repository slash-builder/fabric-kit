# Bootstrapping the v0 agent (QR-8)

The Dart sources, the FRB bridge crate (`rust/`), `pubspec.yaml`, and
`flutter_rust_bridge.yaml` are hand-written. The **platform scaffolding and the
generated bindings come from your local toolchain** — run these once, from
`examples/agent/`:

```sh
# 1. Flutter platform scaffolding (macos/ etc.). Keeps existing lib/ + pubspec.
flutter create . --platforms=macos --project-name agent

# 2. The bridge codegen tool.
cargo install flutter_rust_bridge_codegen

# 3. Wire the Rust build into the Flutter build (adds rust_builder/ + cargokit
#    glue and a rust_builder path dependency to pubspec). Our rust/ crate and
#    flutter_rust_bridge.yaml already exist — let integrate adopt them; if it
#    offers to create a template rust/ crate, keep OURS (it wraps fabric-kit).
flutter_rust_bridge_codegen integrate

# 4. Generate the bindings (creates lib/src/rust/** and rust/src/frb_generated.rs).
flutter_rust_bridge_codegen generate

flutter pub get
flutter analyze
```

## Run the v0 demo (QR-1 acceptance)

```sh
# hub + redis (from quickring/hub):
make up

# two agent instances, same account, distinct device ids:
flutter run -d macos --dart-define=QR_DEVICE_ID=dev-a
flutter run -d macos --dart-define=QR_DEVICE_ID=dev-b
```

Connect both (defaults: `ws://127.0.0.1:8080/v1`, token `dev-token`), type in
one debug pane → the message appears in both received lists.

## Gotchas already handled (don't lose these)

- **Network entitlement:** `macos/Runner/DebugProfile.entitlements` and
  `Release.entitlements` must contain `com.apple.security.network.client`
  (outgoing connections). `flutter create` does NOT add it — without it every
  connect fails with `Operation not permitted (os error 1)`. Re-add if the
  platform scaffolding is ever regenerated.
- **iCloud-synced checkout:** if the repo lives under `~/Documents` (iCloud
  Drive sync), codesign fails with "resource fork / detritus" because
  fileproviderd tags everything in `build/`. Workaround in place: symlink
  `build` → a non-synced dir (e.g. `~/qr-build/agent`). Durable fix: keep
  checkouts outside `~/Documents`.

## Reconciliation notes

- `lib/src/rust/**` and `rust/src/frb_generated.rs` are **generated** — never
  hand-edit; re-run `generate` after changing `rust/src/api/`.
- The hand-written Dart references the names codegen derives from
  `rust/src/api/agent.rs` (`agentConnect`, `Agent`, `SessionSummary`,
  `DeliveryEvent`, `publishText`, `subscribe` returning a `Stream`). If
  codegen's output differs in the details (named vs positional params, the
  `StreamSink` import path in `agent.rs`), reconcile in `lib/state.dart` /
  `rust/src/api/agent.rs` — those two files are the intended seam.
- `rust/` is excluded from the fabric-kit crate build (`autoexamples = false`,
  standalone `[workspace]`); `make all` at the repo root is unaffected.
