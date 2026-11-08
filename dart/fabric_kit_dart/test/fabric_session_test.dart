// FabricSession against a fake bridge: connect, ingest, publish, pairing,
// sign-out, restore. These are new tests (Courier had no test that drove
// `AppState.connect` at all: it needed a live hub through flutter_rust_bridge).

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:fabric_kit_dart/fabric_kit_dart.dart';
import 'package:fabric_kit_dart/testing.dart';
import 'package:test/test.dart';

FabricDelivery delivery(String type, String body,
        {String id = 'm', String sender = 'gw'}) =>
    FabricDelivery(
      topic: 'account/acct/broadcast',
      messageId: id,
      senderDeviceId: sender,
      serverTimeMs: 1,
      payloadType: type,
      bytes: Uint8List.fromList(utf8.encode(body)),
    );

Future<void> settle() => Future<void>.delayed(Duration.zero);

void main() {
  late FakeFabricBridge bridge;
  late InMemoryKeyValueStore store;
  late List<FabricSessionInfo> established;
  var connected = 0;
  late FabricSession s;

  setUp(() {
    bridge = FakeFabricBridge();
    store = InMemoryKeyValueStore();
    established = [];
    connected = 0;
    s = FabricSession(
      bridge: bridge,
      store: store,
      hubUrl: 'wss://hub/v1',
      bearerToken: 'tok',
      deviceId: 'dev',
      onSessionEstablished: established.add,
      onConnected: () => connected++,
    );
  });

  group('connect', () {
    test('goes ready, records the session, runs both hooks in order', () async {
      final states = <ConnState>[];
      s.addListener(() => states.add(s.state));

      expect(await s.connect(), isTrue);

      expect(s.state, ConnState.ready);
      expect(s.session!.accountId, 'acct');
      expect(s.broadcastTopic, 'account/acct/broadcast');
      expect(established.single.accountId, 'acct');
      expect(connected, 1);
      expect(states.first, ConnState.connecting);
      expect(bridge.connects.single.args,
          {'url': 'wss://hub/v1', 'bearerToken': 'tok', 'deviceId': 'dev'});
      expect(bridge.link.calls.single.name, 'subscribe');
      expect(bridge.link.calls.single.args['topic'], 'account/acct/broadcast');
    });

    test('the hooks can be bound after construction (a ChangeNotifier host)',
        () async {
      final late = FabricSession(
        bridge: bridge,
        store: store,
        hubUrl: 'wss://hub/v1',
        bearerToken: 'tok',
        deviceId: 'dev',
      );
      final seen = <String>[];
      late.onSessionEstablished =
          (info) => seen.add('established ${info.accountId}');
      late.onConnected = () => seen.add('connected');

      expect(await late.connect(), isTrue);
      expect(seen, ['established acct', 'connected']);
    });

    test('a failing connect reports the error and does not run hooks',
        () async {
      bridge.connectFailure = StateError('refused');
      expect(await s.connect(), isFalse);
      expect(s.state, ConnState.error);
      expect(s.lastError, contains('refused'));
      expect(established, isEmpty);
      expect(connected, 0);
      expect(s.hasLink, isFalse);
    });

    test('a throwing onConnected hook never fails the connection', () async {
      final log = MemoryLogSink();
      final t = FabricSession(
        bridge: bridge,
        store: store,
        hubUrl: 'u',
        bearerToken: 't',
        deviceId: 'd',
        onConnected: () => throw StateError('boom'),
        log: log,
      );
      expect(await t.connect(), isTrue);
      expect(t.state, ConnState.ready);
      expect(log.lines.single.level, LogLevel.warning);
    });

    test(
        'deliveries land newest first and feed the frame store and host '
        'registry off the one subscription', () async {
      await s.connect();
      bridge.link.push(delivery(
          'qr.view/patch', '{"path":"/jellyfin/x","value":1}',
          id: 'p1'));
      bridge.link.push(delivery(
          'qr.cluster/advertise', '{"device_id":"gw1","hosted":["/jellyfin"]}',
          id: 'a1'));
      bridge.link.push(delivery('text', 'hi', id: 't1'));
      await settle();
      await settle();

      expect(s.deliveries.map((d) => d.messageId), ['t1', 'a1', 'p1']);
      expect(s.correspondence.map((d) => d.messageId), ['t1']);
      expect(s.frameStore.everAnswered('jellyfin'), isTrue);
      expect(s.gatewayHosts.deviceHosting('jellyfin'), 'gw1');
      expect(
          bridge.link.calls.where((c) => c.name == 'subscribe'), hasLength(1));
    });

    test('the end of the subscription disconnects; an error sets error state',
        () async {
      await s.connect();
      await bridge.link.end();
      await settle();
      expect(s.state, ConnState.disconnected);

      final b2 = FakeFabricBridge();
      final s2 = FabricSession(
          bridge: b2,
          store: InMemoryKeyValueStore(),
          hubUrl: 'u',
          bearerToken: 't',
          deviceId: 'd');
      await s2.connect();
      b2.link.fail('hub said no');
      await settle();
      expect(s2.state, ConnState.error);
      expect(s2.lastError, contains('hub said no'));
    });

    test(
        'a sealed delivery is opened when a key is held, left alone when '
        'it is not or when opening fails', () async {
      await s.connect();
      // No key: passes through untouched.
      bridge.link.push(delivery('qr.seal/box', 'abc', id: 's0'));
      await settle();
      await settle();
      expect(utf8.decode(s.deliveries.first.bytes), 'abc');

      await s.setKeyResolved(List<int>.filled(32, 7));
      bridge.link.push(delivery('qr.seal/box', 'abc', id: 's1'));
      await settle();
      await settle();
      // The fake "decrypts" by reversing the bytes.
      expect(utf8.decode(s.deliveries.first.bytes), 'cba');
      expect(s.deliveries.first.payloadType, 'qr.seal/box');

      bridge.decryptHandler = (a, b, c, d, e) async => throw StateError('bad');
      bridge.link.push(delivery('qr.seal/box', 'xyz', id: 's2'));
      await settle();
      await settle();
      expect(utf8.decode(s.deliveries.first.bytes), 'xyz');
    });
  });

  group('publish', () {
    test('publishText: not connected, then key gate, then a sealed publish',
        () async {
      expect(await s.publishText('hi'), 'not connected');
      await s.connect();
      expect(await s.publishText('hi'), 'key not resolved');
      await s.setKeyResolved(List<int>.filled(32, 1),
          keyId: List<int>.filled(16, 2));
      expect(await s.publishText('hi'), isNull);

      final call = bridge.link.calls.last;
      expect(call.name, 'publishEncrypted');
      expect(call.args['topic'], 'account/acct/broadcast');
      expect(utf8.decode(call.args['plaintext']! as Uint8List), 'hi');
      expect(call.args['keyId'], List<int>.filled(16, 2));
    });

    test('publishText returns the error text when the bridge throws', () async {
      await s.connect();
      await s.setKeyResolved(List<int>.filled(32, 1));
      bridge.link.failWith = StateError('hub rejected');
      expect(await s.publishText('hi'), contains('hub rejected'));
    });

    test('publishTyped uses the override when given, else the link', () async {
      expect(await s.publishTyped('qr.view/invoke', '{}'), 'not connected');
      await s.connect();
      expect(await s.publishTyped('qr.view/invoke', '{"a":1}'), isNull);
      final call = bridge.link.calls.last;
      expect(call.name, 'publishTyped');
      expect(call.args['payloadType'], 'qr.view/invoke');

      final seen = <String>[];
      final t = FabricSession(
        bridge: bridge,
        store: store,
        hubUrl: 'u',
        bearerToken: 't',
        deviceId: 'd',
        publishOverride: (type, body) async {
          seen.add('$type $body');
          return 'overridden';
        },
      );
      expect(await t.publishTyped('x', 'y'), 'overridden');
      expect(seen, ['x y']);
    });

    test('the publish gate follows the key state', () async {
      expect(s.publishGate.canEncrypt, isFalse);
      await s.setKeyResolved(List<int>.filled(32, 1));
      expect(s.publishGate.canEncrypt, isTrue);
      await s.setKeyExpired();
      expect(s.publishGate.canEncrypt, isFalse);
      expect(s.publishGate.keyState, 'keyExpired');
    });
  });

  group('requests need a ready link', () {
    test('every request throws StateError before connect', () {
      expect(() => s.startPairing('x'), throwsStateError);
      expect(() => s.openJellyfinStream(toDeviceId: 'g', resource: '/r'),
          throwsStateError);
      expect(() => s.mintStreamTicket(toDeviceId: 'g', resource: '/r'),
          throwsStateError);
      expect(() => s.viewWalk(toDeviceId: 'g', path: '/'), throwsStateError);
      expect(() => s.viewRead(toDeviceId: 'g', path: '/'), throwsStateError);
    });

    test('after connect they forward, and the ticket carries this device id',
        () async {
      await s.connect();
      bridge.link.walkResult = const [FabricViewEntry(name: 'jobs')];
      bridge.link.readResult = '{"k":1}';

      final (invite, pairing) = await s.startPairing('phone');
      expect(invite.pairSessionId, 'p1');
      expect((await pairing.waitForClaim(5)).proposedDeviceName, 'new device');

      final open = await s.openJellyfinStream(toDeviceId: 'g', resource: '/v');
      expect(await open.phaseEvents().last, isA<FabricStreamReady>());
      expect((await open.waitReady()).sessionId, 'stream-1');

      final ticket = await s.mintStreamTicket(toDeviceId: 'g', resource: '/v');
      expect(ticket.ticket, 'ticket-1');
      expect(bridge.link.calls.last.args['deviceId'], 'dev');

      final walked = await s.viewWalk(toDeviceId: 'g', path: '/jenkins');
      expect(walked.single.name, 'jobs');
      expect(walked.single.address, 'jobs');
      expect(await s.viewRead(toDeviceId: 'g', path: '/jenkins'), '{"k":1}');
    });
  });

  group('identity, pairing result, sign-out', () {
    test('identity and sealing keypair rebuild from persisted seeds', () async {
      expect(s.identity, isNull);
      expect(s.sealingKeypair, isNull);
      await s.saveIdentity('aa');
      await s.saveSealingKeypair('bb');
      expect(store.getString('identity_seed_hex'), 'aa');
      expect(store.getString('sealing_keypair_seed_hex'), 'bb');
      expect(s.identity!.seedHex, 'aa');
      expect(s.sealingKeypair!.seedHex, 'bb');
    });

    test(
        'applyPairingResult persists config, identity and sealing seed, '
        'then connects with the new credentials', () async {
      final ok = await s.applyPairingResult(
        hubWsUrl: 'wss://new/v1',
        credentials: const FabricPairedCredentials(
          deviceId: 'd9',
          accountId: 'acct',
          bearerToken: 'newtok',
          sealingKeypairSeedHex: 'cc',
        ),
        pairedIdentitySeedHex: 'dd',
      );
      expect(ok, isTrue);
      expect(store.getString('hub_url'), 'wss://new/v1');
      expect(store.getString('bearer_token'), 'newtok');
      expect(store.getString('device_id'), 'd9');
      expect(store.getString('identity_seed_hex'), 'dd');
      expect(store.getString('sealing_keypair_seed_hex'), 'cc');
      expect(bridge.connects.single.args['bearerToken'], 'newtok');
      expect(bridge.connects.single.args['deviceId'], 'd9');
    });

    test('signOut clears credentials, seeds and the key, but keeps device_id',
        () async {
      await s.saveConfig(url: 'u', token: 't', device: 'd1');
      await s.saveIdentity('aa');
      await s.saveSealingKeypair('bb');
      await s.setKeyResolved(List<int>.filled(32, 3));
      await s.connect();

      await s.signOut();

      expect(s.bearerToken, '');
      expect(s.identitySeedHex, isNull);
      expect(s.sealingKeypairSeedHex, isNull);
      expect(s.session, isNull);
      expect(s.hasLink, isFalse);
      expect(s.state, ConnState.disconnected);
      expect(s.keyState, KeyState.keyPending);
      expect(s.householdContentKey, isNull);
      expect(store.getString('bearer_token'), isNull);
      expect(store.getString('identity_seed_hex'), isNull);
      expect(store.getString('sealing_keypair_seed_hex'), isNull);
      expect(store.getString('household_content_key_hex'), isNull);
      expect(store.getString('household_content_key_id_hex'), isNull);
      expect(store.getString('device_id'), 'd1');
    });
  });

  group('fromStore', () {
    test('reads what a previous run stored', () {
      final st = InMemoryKeyValueStore({
        'hub_url': 'wss://x/v1',
        'bearer_token': 'b',
        'device_id': 'dd',
        'identity_seed_hex': 'ii',
        'sealing_keypair_seed_hex': 'ss',
      });
      final t = FabricSession.fromStore(bridge: bridge, store: st);
      expect(t.hubUrl, 'wss://x/v1');
      expect(t.bearerToken, 'b');
      expect(t.deviceId, 'dd');
      expect(t.identitySeedHex, 'ii');
      expect(t.sealingKeypairSeedHex, 'ss');
    });

    test(
        'mints and stores a device id once; an override wins and is not '
        'stored', () async {
      final fixed = DateTime.fromMillisecondsSinceEpoch(1000);
      final st = InMemoryKeyValueStore();
      final t = FabricSession.fromStore(
          bridge: bridge, store: st, clock: () => fixed);
      expect(t.deviceId, 'dev-${1000.toRadixString(36)}');
      expect(t.hubUrl, kDefaultHubUrl);
      expect(t.bearerToken, '');
      await settle();
      expect(st.getString('device_id'), t.deviceId);

      final st2 = InMemoryKeyValueStore();
      final u = FabricSession.fromStore(
          bridge: bridge, store: st2, deviceIdOverride: 'dev-a');
      expect(u.deviceId, 'dev-a');
      await settle();
      expect(st2.getString('device_id'), isNull);
    });
  });

  test('restoreKeyFromStorage logs a corrupt key without printing it',
      () async {
    final log = MemoryLogSink();
    final st = InMemoryKeyValueStore({'household_content_key_hex': 'zz' * 32});
    final t = FabricSession(
        bridge: bridge,
        store: st,
        hubUrl: 'u',
        bearerToken: 't',
        deviceId: 'd',
        log: log);
    await t.restoreKeyFromStorage();
    expect(t.keyState, KeyState.keyPending);
    expect(log.lines.single.level, LogLevel.error);
    expect(log.lines.single.message, isNot(contains('zz')));
    expect(st.getString('household_content_key_hex'), isNull);
  });

  test('dispose closes the delivery stream and silences listeners', () async {
    var n = 0;
    s.addListener(() => n++);
    s.dispose();
    s.ingestDeliveryForTest(delivery('text', 'late'));
    s.notifyListeners();
    expect(n, 0);
    expect(s.isDisposed, isTrue);
  });
}
