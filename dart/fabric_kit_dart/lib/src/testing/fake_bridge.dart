// An in-memory [FabricBridge] and [FabricLink] for tests. No native library,
// no network. Records calls, lets a test push deliveries, and lets a test make
// any operation fail.

import 'dart:async';
import 'dart:typed_data';

import '../bridge.dart';

class FakeIdentity implements FabricIdentity {
  FakeIdentity(this.seedHex);
  @override
  final String seedHex;
  @override
  String get fingerprint => 'fp-$seedHex';
  @override
  Uint8List get publicKeyBytes => Uint8List.fromList(seedHex.codeUnits);
}

class FakeSealingKeypair implements FabricSealingKeypair {
  FakeSealingKeypair(this.seedHex);
  @override
  final String seedHex;
  @override
  Uint8List get publicKeyBytes => Uint8List.fromList(seedHex.codeUnits);
}

class FakePairingSession implements FabricPairingSession {
  @override
  Future<FabricPairClaim> waitForClaim(int timeoutSecs) async =>
      FabricPairClaim(
        newDevicePubkey: Uint8List(32),
        proposedDeviceName: 'new device',
        fingerprint: 'fp',
      );

  @override
  Future<FabricPairApproval> approve(FabricIdentity identity) async =>
      const FabricPairApproval(newDeviceId: 'd2', newDeviceName: 'new device');
}

class FakeStreamOpen implements FabricStreamOpen {
  @override
  Stream<FabricStreamPhase> phaseEvents() => Stream.fromIterable(const [
        FabricStreamMintingTicket(),
        FabricStreamNegotiating(),
        FabricStreamReady(),
      ]);

  @override
  Future<FabricConnectedStream> waitReady() async => _FakeConnected();
}

class _FakeConnected implements FabricConnectedStream {
  @override
  String get sessionId => 'stream-1';
  @override
  Future<void> close() async {}
  @override
  Object get native => this;
}

/// One call a test can assert on.
class FakeCall {
  const FakeCall(this.name, this.args);
  final String name;
  final Map<String, Object?> args;
  @override
  String toString() => '$name($args)';
}

class FakeFabricLink implements FabricLink {
  FakeFabricLink({FabricSessionInfo? session})
      : session = session ??
            const FabricSessionInfo(
              sessionId: 's1',
              accountId: 'acct',
              serverTimeMs: 0,
            );

  @override
  final FabricSessionInfo session;

  final List<FakeCall> calls = [];
  final _incoming = StreamController<FabricDelivery>.broadcast();

  /// Set to make the next publish/view/stream call throw this.
  Object? failWith;

  /// What `viewWalk` returns.
  List<FabricViewEntry> walkResult = const [];

  /// What `viewRead` returns.
  String readResult = '{}';

  /// Pushes a delivery into the subscription.
  void push(FabricDelivery d) => _incoming.add(d);

  /// Ends the subscription (the connection dropped).
  Future<void> end() => _incoming.close();

  /// Fails the subscription with an error.
  void fail(Object e) => _incoming.addError(e);

  void _maybeFail() {
    final f = failWith;
    if (f != null) throw f;
  }

  @override
  Stream<FabricDelivery> subscribe(String topic) {
    calls.add(FakeCall('subscribe', {'topic': topic}));
    return _incoming.stream;
  }

  @override
  Future<void> publishEncrypted({
    required String topic,
    required Uint8List contentKey,
    required Uint8List keyId,
    required Uint8List plaintext,
  }) async {
    _maybeFail();
    calls.add(FakeCall('publishEncrypted', {
      'topic': topic,
      'contentKey': contentKey,
      'keyId': keyId,
      'plaintext': plaintext,
    }));
  }

  @override
  Future<void> publishTyped({
    required String topic,
    required String payloadType,
    required Uint8List body,
  }) async {
    _maybeFail();
    calls.add(FakeCall('publishTyped',
        {'topic': topic, 'payloadType': payloadType, 'body': body}));
  }

  @override
  Future<(FabricPairInvite, FabricPairingSession)> pairInitiate(
      String label) async {
    _maybeFail();
    calls.add(FakeCall('pairInitiate', {'label': label}));
    return (
      const FabricPairInvite(
        pairSessionId: 'p1',
        qrPayload: 'quickring://pair?session=p1',
        expiresAtMs: 1,
      ),
      FakePairingSession(),
    );
  }

  @override
  Future<FabricStreamOpen> streamOpen({
    required String toDeviceId,
    required String resource,
  }) async {
    _maybeFail();
    calls.add(FakeCall(
        'streamOpen', {'toDeviceId': toDeviceId, 'resource': resource}));
    return FakeStreamOpen();
  }

  @override
  Future<FabricStreamTicket> streamMintTicket({
    required String toDeviceId,
    required String resource,
    required String deviceId,
  }) async {
    _maybeFail();
    calls.add(FakeCall('streamMintTicket', {
      'toDeviceId': toDeviceId,
      'resource': resource,
      'deviceId': deviceId,
    }));
    return const FabricStreamTicket('ticket-1');
  }

  @override
  Future<List<FabricViewEntry>> viewWalk({
    required String toDeviceId,
    required String path,
  }) async {
    _maybeFail();
    calls.add(FakeCall('viewWalk', {'toDeviceId': toDeviceId, 'path': path}));
    return walkResult;
  }

  @override
  Future<String> viewRead({
    required String toDeviceId,
    required String path,
  }) async {
    _maybeFail();
    calls.add(FakeCall('viewRead', {'toDeviceId': toDeviceId, 'path': path}));
    return readResult;
  }
}

class FakeFabricBridge implements FabricBridge {
  FakeFabricBridge({FakeFabricLink? link}) : link = link ?? FakeFabricLink();

  final FakeFabricLink link;

  /// Every `connect` call, in order.
  final List<FakeCall> connects = [];

  /// Set to make `connect` throw.
  Object? connectFailure;

  /// What `decryptDeliveryIfSealed` does. Default: reports `wasSealed: true`
  /// and returns the payload reversed when the type is `qr.seal/box`, so a
  /// test can tell the difference without a real cipher.
  Future<FabricOpenResult> Function(
      String topic,
      String senderDeviceId,
      String? payloadType,
      Uint8List payload,
      Uint8List contentKey)? decryptHandler;

  @override
  Future<FabricLink> connect({
    required String url,
    required String bearerToken,
    required String deviceId,
  }) async {
    connects.add(FakeCall('connect',
        {'url': url, 'bearerToken': bearerToken, 'deviceId': deviceId}));
    final f = connectFailure;
    if (f != null) throw f;
    return link;
  }

  @override
  FabricIdentity identityFromSeed(String seedHex) {
    if (seedHex.isEmpty) throw ArgumentError('empty seed');
    return FakeIdentity(seedHex);
  }

  @override
  FabricSealingKeypair sealingKeypairFromSeed(String seedHex) {
    if (seedHex.isEmpty) throw ArgumentError('empty seed');
    return FakeSealingKeypair(seedHex);
  }

  @override
  Future<FabricOpenResult> decryptDeliveryIfSealed({
    required String topic,
    required String senderDeviceId,
    required String? payloadType,
    required Uint8List payload,
    required Uint8List contentKey,
  }) async {
    final h = decryptHandler;
    if (h != null) {
      return h(topic, senderDeviceId, payloadType, payload, contentKey);
    }
    if (payloadType != 'qr.seal/box') {
      return FabricOpenResult(wasSealed: false, payload: payload);
    }
    return FabricOpenResult(
      wasSealed: true,
      payload: Uint8List.fromList(payload.reversed.toList()),
    );
  }
}
