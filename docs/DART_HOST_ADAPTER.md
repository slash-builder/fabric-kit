# Host adapter for `fabric_kit_dart` (reference: Courier)

A host app implements `FabricBridge` and `FabricLink` (`dart/fabric_kit_dart/lib/src/bridge.dart`) over its own
flutter_rust_bridge bindings. This is the adapter for Courier's bindings at commit `b9af9d6` (FRB 2.12.0). It is a
translation layer: one generated call per method, value types converted at the edge.

**Verified** (2026-11-05): the code below passes `flutter analyze` with no issues in a scratch package that holds
Courier's generated `lib/src/rust/` tree (copied from the `spike/app-context` worktree) and depends on
`fabric_kit_dart` by path. It was **not run** against a live hub or a loaded native library.

Notes for the host:

- `PlatformInt64` fields (`serverTimeMs`, `expiresAtMs`) are `int` on native and `BigInt` on web; `.toInt()` covers both.
  The Kit is native-only today (the parts map's platform matrix).
- `FabricPairingSession.approve` accepts only identities this bridge produced; any other implementation throws.
- `FabricConnectedStream.native` returns the generated `ConnectedStream`, so Courier's local media proxy
  (`stream_tunnel.rs`, `startLocalMediaProxy`) keeps working without a second bridge surface.
- `subscribe` is one hub subscription per call. Courier's `hub.rs` / fabric-kit's `subscribe_shared` is the shared form;
  point `CourierLink.subscribe` at it once the host's Rust exposes it over the bridge (not done here).
- The matching `FabricKeyValueStore` is a few lines over `SharedPreferences` (`getString`, `getInt`, `setString`,
  `remove`).

```dart
// Reference host adapter: Courier's generated flutter_rust_bridge bindings
// behind fabric_kit_dart's FabricBridge / FabricLink.
//
// Translation only. Each method forwards to one generated call and converts the
// value types at the edge.

import 'dart:typed_data';

import 'package:fabric_kit_dart/fabric_kit_dart.dart';

import '../src/rust/api/courier.dart' as frb;
import '../src/rust/api/crypto.dart' as frb_crypto;
import '../src/rust/api/pairing.dart' as frb_pair;
import '../src/rust/api/stream.dart' as frb_stream;
import '../src/rust/api/view.dart' as frb_view;

FabricDelivery _delivery(frb.DeliveryEvent e) => FabricDelivery(
      topic: e.topic,
      messageId: e.messageId,
      senderDeviceId: e.senderDeviceId,
      serverTimeMs: e.serverTimeMs.toInt(),
      payloadType: e.payloadType,
      bytes: Uint8List.fromList(e.bytes),
    );

class CourierBridge implements FabricBridge {
  const CourierBridge();

  @override
  Future<FabricLink> connect({
    required String url,
    required String bearerToken,
    required String deviceId,
  }) async =>
      CourierLink(await frb.courierConnect(
        url: url,
        bearerToken: bearerToken,
        deviceId: deviceId,
      ));

  @override
  FabricIdentity identityFromSeed(String seedHex) =>
      _Identity(frb_pair.PairingIdentity.fromSeedHex(seedHex: seedHex));

  @override
  FabricSealingKeypair sealingKeypairFromSeed(String seedHex) => _Sealing(
      frb_crypto.DeviceSealingKeypair.fromSeedHex(seedHex: seedHex));

  @override
  Future<FabricOpenResult> decryptDeliveryIfSealed({
    required String topic,
    required String senderDeviceId,
    required String? payloadType,
    required Uint8List payload,
    required Uint8List contentKey,
  }) async {
    final r = await frb_crypto.decryptDeliveryIfSealed(
      topic: topic,
      senderDeviceId: senderDeviceId,
      payloadType: payloadType,
      payload: payload,
      contentKey: contentKey,
    );
    return FabricOpenResult(wasSealed: r.wasSealed, payload: r.payload);
  }
}

class CourierLink implements FabricLink {
  CourierLink(this._courier);
  final frb.Courier _courier;

  @override
  FabricSessionInfo get session {
    final s = _courier.session();
    return FabricSessionInfo(
      sessionId: s.sessionId,
      accountId: s.accountId,
      serverTimeMs: s.serverTimeMs.toInt(),
      onlineDevices: s.onlineDevices,
      negotiatedProtocolVersion: s.negotiatedProtocolVersion,
      maxEnvelopeSize: s.maxEnvelopeSize,
      serverVersion: s.serverVersion,
    );
  }

  @override
  Stream<FabricDelivery> subscribe(String topic) =>
      _courier.subscribe(topic: topic).map(_delivery);

  @override
  Future<void> publishEncrypted({
    required String topic,
    required Uint8List contentKey,
    required Uint8List keyId,
    required Uint8List plaintext,
  }) async {
    await _courier.publishEncrypted(
      topic: topic,
      contentKey: contentKey,
      keyId: keyId,
      plaintext: plaintext,
    );
  }

  @override
  Future<void> publishTyped({
    required String topic,
    required String payloadType,
    required Uint8List body,
  }) async {
    await _courier.publishTyped(
        topic: topic, payloadType: payloadType, body: body);
  }

  @override
  Future<(FabricPairInvite, FabricPairingSession)> pairInitiate(
      String label) async {
    final (r, session) = await _courier.pairInitiate(label: label);
    return (
      FabricPairInvite(
        pairSessionId: r.pairSessionId,
        qrPayload: r.qrPayload,
        expiresAtMs: r.expiresAtMs.toInt(),
      ),
      _PairingSession(session),
    );
  }

  @override
  Future<FabricStreamOpen> streamOpen({
    required String toDeviceId,
    required String resource,
  }) async =>
      _StreamOpen(await _courier.streamOpen(
          toDeviceId: toDeviceId, resource: resource));

  @override
  Future<FabricStreamTicket> streamMintTicket({
    required String toDeviceId,
    required String resource,
    required String deviceId,
  }) async {
    final t = await _courier.streamMintTicketRemote(
        toDeviceId: toDeviceId, resource: resource, deviceId: deviceId);
    return FabricStreamTicket(t.ticket);
  }

  @override
  Future<List<FabricViewEntry>> viewWalk({
    required String toDeviceId,
    required String path,
  }) async {
    final entries =
        await _courier.viewWalkRemote(toDeviceId: toDeviceId, path: path);
    return [for (final e in entries) _entry(e)];
  }

  @override
  Future<String> viewRead({
    required String toDeviceId,
    required String path,
  }) =>
      _courier.viewReadRemote(toDeviceId: toDeviceId, path: path);
}

FabricViewEntry _entry(frb_view.ViewEntry e) => FabricViewEntry(
    name: e.name,
    pathSegment: e.pathSegment,
    ops: e.ops,
    watchable: e.watchable);

class _Identity implements FabricIdentity {
  _Identity(this.native);
  final frb_pair.PairingIdentity native;
  @override
  String get seedHex => native.seedHex();
  @override
  String get fingerprint => native.fingerprint();
  @override
  Uint8List get publicKeyBytes => native.publicKeyBytes();
}

class _Sealing implements FabricSealingKeypair {
  _Sealing(this.native);
  final frb_crypto.DeviceSealingKeypair native;
  @override
  String get seedHex => native.seedHex();
  @override
  Uint8List get publicKeyBytes => native.publicKeyBytes();
}

class _PairingSession implements FabricPairingSession {
  _PairingSession(this._native);
  final frb_pair.PairingSession _native;

  @override
  Future<FabricPairClaim> waitForClaim(int timeoutSecs) async {
    final n = await _native.waitForClaim(timeoutSecs: BigInt.from(timeoutSecs));
    return FabricPairClaim(
      newDevicePubkey: n.newDevicePubkey,
      proposedDeviceName: n.proposedDeviceName,
      fingerprint: n.fingerprint,
    );
  }

  @override
  Future<FabricPairApproval> approve(FabricIdentity identity) async {
    if (identity is! _Identity) {
      throw ArgumentError('identity was not produced by CourierBridge');
    }
    final r = await _native.approve(identity: identity.native);
    return FabricPairApproval(
        newDeviceId: r.newDeviceId, newDeviceName: r.newDeviceName);
  }
}

class _StreamOpen implements FabricStreamOpen {
  _StreamOpen(this._native);
  final frb_stream.StreamOpenHandle _native;

  @override
  Stream<FabricStreamPhase> phaseEvents() =>
      _native.phaseEvents().map((p) => switch (p) {
            frb_stream.StreamConnectPhase_MintingTicket() =>
              const FabricStreamMintingTicket(),
            frb_stream.StreamConnectPhase_Negotiating() =>
              const FabricStreamNegotiating(),
            frb_stream.StreamConnectPhase_Ready() => const FabricStreamReady(),
            frb_stream.StreamConnectPhase_Failed(:final reason) =>
              FabricStreamFailed(reason),
          });

  @override
  Future<FabricConnectedStream> waitReady() async =>
      _Connected(await _native.waitReady());
}

class _Connected implements FabricConnectedStream {
  _Connected(this._native);
  final frb_stream.ConnectedStream _native;
  @override
  String get sessionId => _native.sessionId();
  @override
  Future<void> close() => _native.close();
  @override
  Object get native => _native;
}
```
