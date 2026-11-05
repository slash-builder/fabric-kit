# fabric_kit_dart

The Dart surface of [Fabric Kit](../../README.md). Pure Dart (no Flutter, no
`dart:io`, no `provider`, no `go_router`), so it analyzes and tests with
`dart analyze` and `dart test` alone.

**Status:** spike, local only, not published (`publish_to: none`). The package
name and the `Fabric*` type names are provisional.

## What it owns

| Piece | Library file | What it is |
|---|---|---|
| `FabricSession` | `src/fabric_session.dart` | One device's connection: credentials, pairing seeds, E1 household content key, deliveries, connect / publish / pairing / stream-ticket / remote-view calls. A `FabricNotifier`. |
| `FabricBridge`, `FabricLink` | `src/bridge.dart` | The contract the host implements over its own flutter_rust_bridge bindings, plus the `Fabric*` value types that cross it. |
| `FabricKeyValueStore` | `src/key_value_store.dart` | The slice of `SharedPreferences` the session persists through. `FabricPrefKeys` names every key. |
| `LogSink` | `src/log_sink.dart` | The one logging seam. Silent by default. |
| `E1Crypto` | `src/e1_crypto.dart` | Thin adapter to the bridge's sealed publish and sealed decrypt. No cipher here. |
| `E1DeviceSchema`, `HeldKey` | `src/e1_device_schema.dart` | The device's held-key table (per session). |
| `E1PublishGate`, `E1DeliveryGate`, `E1MockEncryption` | `src/e1_encryption_mock.dart` | The P11 gate values and a test-only mock cipher. |
| `MountFrameStore` | `src/mount_frame_store.dart` | Folds `qr.view/patch` deliveries into per-mount, per-path state. |
| `GatewayHostRegistry` | `src/gateway_host_registry.dart` | Folds `qr.cluster/advertise` into which gateway hosts which mount. |
| `withoutAbsentLastBuild` and friends | `src/absent_child_filter.dart` | Hides view entries that would only lead to an error. |
| `ViewEntryAddress` | `src/view_entry_address.dart` | `address` = `pathSegment ?? name`, never `name`. |
| `isCorrespondence` | `src/correspondence.dart` | Allow-list that separates human text from machine frames (messaging-architect ruling, 2026-09-06). |

`package:fabric_kit_dart/testing.dart` adds `FakeFabricBridge`, `FakeFabricLink`,
`E1TestSession`, `E1TestScenario` and `E1Assertions` for tests of code that uses
the session. The main library never imports it.

## What it refuses

- **No generated bindings.** `RustLib`, `Courier`, `DeliveryEvent` and the rest
  live in the host app, because the generated file depends on the host's own
  Rust crate. This package never imports them. The host writes a small adapter
  (see below).
- **No crypto.** Sealing, opening and key generation are on the Rust side.
  Everything here either calls the bridge or handles hex and bytes.
- **No widgets, no state-management package.** The publish-gate widgets Courier
  had (`E1PublishGate` the `StatelessWidget`, `E1PublishButton`, ...) are Flutter
  and `provider`; they stay with the host.
- **No storage choice.** Credentials and the household content key go through
  `FabricKeyValueStore`. Where they should live (plain preferences, a keychain)
  is the host's decision with security-engineer.
- **No gateway hosting, no memberships, no installs.** Those are other Kits.
  The session exposes two hooks (`onSessionEstablished`, `onConnected`) for the
  host to attach them.

## What the host implements

```dart
class CourierBridge implements FabricBridge {
  // connect -> courierConnect(...), wrapped in a FabricLink
  // identityFromSeed / sealingKeypairFromSeed -> PairingIdentity.fromSeedHex, ...
  // decryptDeliveryIfSealed -> the generated free function
}
class CourierLink implements FabricLink { /* wraps the opaque generated Courier */ }
```

Each method of `FabricBridge` and `FabricLink` names the generated call it
forwards to in its doc comment. The adapter converts at the edge (generated
`DeliveryEvent` to `FabricDelivery`, `ViewEntry` to `FabricViewEntry`, and so
on) and does nothing else. `FabricConnectedStream.native` hands the host its own
generated `ConnectedStream` back for host-only extensions such as the local media
proxy.

Wiring a Flutter app: build the session once, forward its changes into the
app's own `ChangeNotifier`, and attach the Kit-external work in the hooks.

```dart
final session = FabricSession.fromStore(bridge: CourierBridge(), store: PrefsStore(prefs),
    onSessionEstablished: (info) => gateway.expectedAccountId = info.accountId,
    onConnected: () => unawaited(fetchMemberships()));
session.addListener(notifyListeners);
```

## Develop

```sh
cd dart/fabric_kit_dart
dart pub get
dart analyze
dart test
dart test test/performance/e1_encryption_benchmark.dart   # not named *_test, so run explicitly
```

Licence: Apache-2.0 (the repository's `LICENSE`).
