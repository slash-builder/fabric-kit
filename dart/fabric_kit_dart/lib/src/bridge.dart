// The contract between this package and a host app's flutter_rust_bridge
// bindings.
//
// The generated bindings (`RustLib`, `Courier`, `DeliveryEvent`, ...) live in
// each host app, because the generated file depends on the host's own Rust
// crate. This package never imports them. It defines the value types it needs
// (the `Fabric*` records below) and the interfaces ([FabricBridge],
// [FabricLink] and the handle interfaces) the host implements by forwarding to
// its generated code and converting at the edge.
//
// Everything in this file is data or an interface. No logic lives here, so the
// host adapter is a translation layer and nothing more.

import 'dart:typed_data';

// ---------------------------------------------------------------------------
// Value types (mirror the Rust FRB structs of Courier's `rust/src/api/*.rs`).
// ---------------------------------------------------------------------------

/// One delivery from a subscription. Mirrors the bridge `DeliveryEvent`.
class FabricDelivery {
  const FabricDelivery({
    required this.topic,
    required this.messageId,
    required this.senderDeviceId,
    required this.serverTimeMs,
    required this.payloadType,
    required this.bytes,
  });

  final String topic;
  final String messageId;
  final String senderDeviceId;
  final int serverTimeMs;

  /// The sender-supplied payload kind (`qr.view/patch`, `qr.seal/box`, ...),
  /// or null when the sender set none.
  final String? payloadType;

  /// The raw payload. Binary safe.
  final Uint8List bytes;

  FabricDelivery copyWith({Uint8List? bytes}) => FabricDelivery(
        topic: topic,
        messageId: messageId,
        senderDeviceId: senderDeviceId,
        serverTimeMs: serverTimeMs,
        payloadType: payloadType,
        bytes: bytes ?? this.bytes,
      );
}

/// Facts the hub gave at the Hello handshake. Mirrors `SessionSummary`.
class FabricSessionInfo {
  const FabricSessionInfo({
    required this.sessionId,
    required this.accountId,
    required this.serverTimeMs,
    this.onlineDevices = const [],
    this.negotiatedProtocolVersion = '',
    this.maxEnvelopeSize = 0,
    this.serverVersion = '',
  });

  final String sessionId;
  final String accountId;
  final int serverTimeMs;
  final List<String> onlineDevices;
  final String negotiatedProtocolVersion;
  final int maxEnvelopeSize;
  final String serverVersion;
}

/// One child of a remote gateway node. Mirrors `ViewEntry`. Resolve its
/// address with the `address` extension, never with [name].
class FabricViewEntry {
  const FabricViewEntry({
    required this.name,
    this.pathSegment,
    this.ops = const [],
    this.watchable = false,
  });

  final String name;
  final String? pathSegment;
  final List<String> ops;
  final bool watchable;
}

/// Result of starting a pairing session. Mirrors `PairInitiateResult`.
class FabricPairInvite {
  const FabricPairInvite({
    required this.pairSessionId,
    required this.qrPayload,
    required this.expiresAtMs,
  });

  final String pairSessionId;

  /// The `quickring://pair?...` URI to render as a QR code.
  final String qrPayload;
  final int expiresAtMs;
}

/// Someone scanned the code. Mirrors `PairClaimNotice`.
class FabricPairClaim {
  const FabricPairClaim({
    required this.newDevicePubkey,
    required this.proposedDeviceName,
    required this.fingerprint,
  });

  final Uint8List newDevicePubkey;
  final String proposedDeviceName;
  final String fingerprint;
}

/// Mirrors `PairApproveResult`.
class FabricPairApproval {
  const FabricPairApproval({
    required this.newDeviceId,
    required this.newDeviceName,
  });

  final String newDeviceId;
  final String newDeviceName;
}

/// What the new device persists after a successful pairing. Mirrors
/// `PairApprovedCredentials`.
class FabricPairedCredentials {
  const FabricPairedCredentials({
    required this.deviceId,
    required this.accountId,
    required this.bearerToken,
    required this.sealingKeypairSeedHex,
  });

  final String deviceId;
  final String accountId;
  final String bearerToken;
  final String sealingKeypairSeedHex;
}

/// Mirrors `StreamTicket`.
class FabricStreamTicket {
  const FabricStreamTicket(this.ticket);
  final String ticket;
}

/// Progress of a stream open. Mirrors `StreamConnectPhase`.
sealed class FabricStreamPhase {
  const FabricStreamPhase();
}

class FabricStreamMintingTicket extends FabricStreamPhase {
  const FabricStreamMintingTicket();
}

class FabricStreamNegotiating extends FabricStreamPhase {
  const FabricStreamNegotiating();
}

class FabricStreamReady extends FabricStreamPhase {
  const FabricStreamReady();
}

class FabricStreamFailed extends FabricStreamPhase {
  const FabricStreamFailed(this.reason);
  final String reason;
}

/// Result of the free function `decryptDeliveryIfSealed`. Mirrors
/// `SealedDecryptResult` (the payload is the plaintext when [wasSealed]).
class FabricOpenResult {
  const FabricOpenResult({required this.wasSealed, required this.payload});

  final bool wasSealed;
  final Uint8List payload;
}

// ---------------------------------------------------------------------------
// Handles and keypairs.
// ---------------------------------------------------------------------------

/// This device's pairing identity (Ed25519). Mirrors `PairingIdentity`.
abstract interface class FabricIdentity {
  String get seedHex;
  String get fingerprint;
  Uint8List get publicKeyBytes;
}

/// This device's X25519 sealing keypair. Mirrors `DeviceSealingKeypair`.
abstract interface class FabricSealingKeypair {
  String get seedHex;
  Uint8List get publicKeyBytes;
}

/// The existing-device side of a pairing session. Mirrors `PairingSession`.
abstract interface class FabricPairingSession {
  /// Waits for someone to scan the code. One shot: a second call errors.
  Future<FabricPairClaim> waitForClaim(int timeoutSecs);

  /// Approves the claim [waitForClaim] returned. [identity] is one this
  /// bridge produced (see [FabricBridge.identityFromSeed]); an adapter may
  /// reject any other implementation.
  Future<FabricPairApproval> approve(FabricIdentity identity);
}

/// A stream session that is open and connected.
abstract interface class FabricConnectedStream {
  String get sessionId;
  Future<void> close();

  /// The host's own generated object (`ConnectedStream`). The Kit never reads
  /// it. It exists so host-only extensions (Courier's local media proxy,
  /// `stream_tunnel.rs`) can reach the native handle through the facade.
  Object get native;
}

/// An in-progress stream open. Mirrors `StreamOpenHandle`.
abstract interface class FabricStreamOpen {
  /// Phase changes, ending with [FabricStreamReady] or [FabricStreamFailed].
  Stream<FabricStreamPhase> phaseEvents();

  /// Completes when the data channel is open. One shot.
  Future<FabricConnectedStream> waitReady();
}

// ---------------------------------------------------------------------------
// The two interfaces a host implements.
// ---------------------------------------------------------------------------

/// A connected fabric client. Mirrors the opaque bridge `Courier`.
abstract interface class FabricLink {
  /// The handshake facts. Synchronous in the bridge.
  FabricSessionInfo get session;

  /// Subscribes to [topic]. The stream ends when the connection ends and
  /// errors on a hub error. Each call is a separate hub subscription; share
  /// them in the host (fabric-kit's `subscribe_shared`) if more than one
  /// listener needs the topic.
  Stream<FabricDelivery> subscribe(String topic);

  /// Seals [plaintext] with [contentKey] and publishes it to [topic]
  /// (`FabricClient::publish_encrypted`). The outer payload type is the
  /// `qr.seal/box` sentinel, set on the Rust side.
  Future<void> publishEncrypted({
    required String topic,
    required Uint8List contentKey,
    required Uint8List keyId,
    required Uint8List plaintext,
  });

  /// Publishes [body] to [topic] with an explicit [payloadType].
  Future<void> publishTyped({
    required String topic,
    required String payloadType,
    required Uint8List body,
  });

  /// Existing-device side of pairing.
  Future<(FabricPairInvite, FabricPairingSession)> pairInitiate(String label);

  /// Mints a ticket over the fabric and opens a WebRTC session to the
  /// gateway. Returns at once with a handle.
  Future<FabricStreamOpen> streamOpen({
    required String toDeviceId,
    required String resource,
  });

  /// Mints a stream ticket over the fabric without opening a session.
  Future<FabricStreamTicket> streamMintTicket({
    required String toDeviceId,
    required String resource,
    required String deviceId,
  });

  /// Lists the children of [path] on the remote gateway [toDeviceId].
  Future<List<FabricViewEntry>> viewWalk({
    required String toDeviceId,
    required String path,
  });

  /// Reads one node on the remote gateway, as JSON text.
  Future<String> viewRead({
    required String toDeviceId,
    required String path,
  });
}

/// Everything that is not tied to a live connection. Implemented by the host
/// over its generated bindings.
abstract interface class FabricBridge {
  /// Opens a connection (`courierConnect`). Throws on failure.
  Future<FabricLink> connect({
    required String url,
    required String bearerToken,
    required String deviceId,
  });

  /// Rebuilds the pairing identity from its seed. Synchronous in the bridge.
  /// Throws on a malformed seed.
  FabricIdentity identityFromSeed(String seedHex);

  /// Rebuilds the sealing keypair from its seed. Synchronous in the bridge.
  FabricSealingKeypair sealingKeypairFromSeed(String seedHex);

  /// The free function `decrypt_delivery_if_sealed`: decrypts when
  /// [payloadType] is the `qr.seal/box` sentinel, otherwise reports
  /// `wasSealed: false`. Throws when a sealed frame fails to open.
  Future<FabricOpenResult> decryptDeliveryIfSealed({
    required String topic,
    required String senderDeviceId,
    required String? payloadType,
    required Uint8List payload,
    required Uint8List contentKey,
  });
}
