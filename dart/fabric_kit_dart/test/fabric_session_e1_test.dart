// Integration tests for FabricSession + E1 device schema.
//
// Moved from Courier `test/state_e1_integration_test.dart`. `FabricSession` became
// `FabricSession`; `SharedPreferences` became `InMemoryKeyValueStore`; the
// module-level `e1DeviceSchema` singleton became the session's own
// `e1DeviceSchema`, so the cross-test reset it needed is gone.

import 'package:fabric_kit_dart/fabric_kit_dart.dart';
import 'package:fabric_kit_dart/testing.dart';
import 'package:test/test.dart';

FabricSession _newSession(InMemoryKeyValueStore store) => FabricSession(
      bridge: FakeFabricBridge(),
      store: store,
      hubUrl: 'wss://localhost:8080',
      bearerToken: 'test-token',
      deviceId: 'test-device',
    );

void main() {
  group('FabricSession + E1DeviceSchema Integration', () {
    late InMemoryKeyValueStore prefs;
    late FabricSession appState;

    setUp(() {
      prefs = InMemoryKeyValueStore();
      appState = _newSession(prefs);
    });

    test(
        'FabricSession.setKeyResolved stores key in both FabricSession and device schema',
        () async {
      final testKey = List<int>.generate(32, (i) => i % 256);

      await appState.setKeyResolved(testKey, epoch: 0);

      // Verify in FabricSession
      expect(appState.keyState, equals(KeyState.keyResolved));
      expect(appState.householdContentKey, equals(testKey));
      // QR-147 cycle 2: a key_id is minted alongside the content key —
      // required by the real Courier.publishEncrypted, no longer the
      // hardcoded 'current' placeholder.
      expect(appState.householdContentKeyId, isNotNull);
      expect(appState.householdContentKeyId!.length, equals(16));

      // Verify in device schema
      final schemaKey = appState.e1DeviceSchema.getCurrentKey();
      expect(schemaKey, isNotNull);
      expect(schemaKey!.keyBytes, equals(testKey));
      expect(schemaKey.epoch, equals(0));
      expect(schemaKey.keyId, isNot(equals('current')));
    });

    test('FabricSession.setKeyResolved mints a fresh key_id on every call',
        () async {
      final key1 = List<int>.generate(32, (i) => i % 256);
      final key2 = List<int>.generate(32, (i) => (i + 1) % 256);

      await appState.setKeyResolved(key1);
      final id1 = appState.householdContentKeyId;

      await appState.setKeyResolved(key2);
      final id2 = appState.householdContentKeyId;

      expect(id1, isNotNull);
      expect(id2, isNotNull);
      expect(id1, isNot(equals(id2)));
    });

    test('FabricSession.setKeyResolved honors an explicitly-supplied key_id',
        () async {
      final testKey = List<int>.generate(32, (i) => i % 256);
      final explicitKeyId = List<int>.generate(16, (i) => 0xAA);

      await appState.setKeyResolved(testKey, keyId: explicitKeyId);

      expect(appState.householdContentKeyId, equals(explicitKeyId));
    });

    test('FabricSession.setKeyResolved rejects a key_id of the wrong length',
        () async {
      final testKey = List<int>.generate(32, (i) => i % 256);

      await expectLater(
        appState.setKeyResolved(testKey, keyId: [1, 2, 3]),
        throwsA(isA<ArgumentError>()),
      );
    });

    test('FabricSession.setKeyPending marks key expired in device schema',
        () async {
      final testKey = List<int>.generate(32, (i) => i % 256);

      // First resolve a key
      await appState.setKeyResolved(testKey, epoch: 0);
      final resolvedKey = appState.e1DeviceSchema.getCurrentKey();
      expect(resolvedKey, isNotNull);

      // Then mark pending (simulates key rotation)
      await appState.setKeyPending();

      // Verify in FabricSession
      expect(appState.keyState, equals(KeyState.keyPending));
      expect(appState.householdContentKey, isNull);

      // Verify in device schema (key should be marked expired)
      expect(appState.e1DeviceSchema.getCurrentKey(), isNull);
    });

    test('FabricSession.setKeyExpired clears device schema', () async {
      final testKey = List<int>.generate(32, (i) => i % 256);

      // First resolve a key
      await appState.setKeyResolved(testKey, epoch: 0);
      expect(appState.e1DeviceSchema.getAllKeys().length, equals(1));

      // Then expire it
      await appState.setKeyExpired();

      // Verify cleared from device schema
      expect(appState.e1DeviceSchema.getAllKeys().length, equals(0));
      expect(appState.keyState, equals(KeyState.keyExpired));
    });

    test(
        'FabricSession.restoreKeyFromStorage restores to both FabricSession and device schema',
        () async {
      final testKey = List<int>.generate(32, (i) => i % 256);

      // First store a key
      await appState.setKeyResolved(testKey, epoch: 0);
      expect(appState.keyState, equals(KeyState.keyResolved));

      // Create a new FabricSession instance (simulates app restart)
      final restarted = _newSession(prefs);

      // Initially pending
      expect(restarted.keyState, equals(KeyState.keyPending));

      // Restore from storage
      await restarted.restoreKeyFromStorage();

      // Verify restored in FabricSession
      expect(restarted.keyState, equals(KeyState.keyResolved));
      expect(restarted.householdContentKey, equals(testKey));
      // QR-147 cycle 2: the key_id minted by the original setKeyResolved
      // call must survive a restart, not just the content key — it's a
      // required argument to Courier.publishEncrypted.
      expect(restarted.householdContentKeyId,
          equals(appState.householdContentKeyId));

      // Verify restored in the restarted session's own device schema
      final schemaKey = restarted.e1DeviceSchema.getCurrentKey();
      expect(schemaKey, isNotNull);
      expect(schemaKey!.keyBytes, equals(testKey));
    });

    test(
        'FabricSession.restoreKeyFromStorage self-heals a missing key_id rather '
        'than reverting the whole restore to keyPending', () async {
      final testKey = List<int>.generate(32, (i) => i % 256);
      await appState.setKeyResolved(testKey, epoch: 0);

      // Simulate a pre-QR-147-cycle-2 persisted key: content key present,
      // no key_id ever written.
      await prefs.remove('household_content_key_id_hex');

      final restarted = _newSession(prefs);
      await restarted.restoreKeyFromStorage();

      expect(restarted.keyState, equals(KeyState.keyResolved));
      expect(restarted.householdContentKey, equals(testKey));
      expect(restarted.householdContentKeyId, isNotNull);
      expect(restarted.householdContentKeyId!.length, equals(16));
    });

    test('FabricSession corruption in the store reverts to keyPending',
        () async {
      // Manually corrupt the stored key (too short)
      const hexKey = 'abcd'; // Only 4 chars, not 64
      await prefs.setString('household_content_key_hex', hexKey);

      final restarted = _newSession(prefs);

      await restarted.restoreKeyFromStorage();

      // Should revert to keyPending on corruption
      expect(restarted.keyState, equals(KeyState.keyPending));
      expect(restarted.householdContentKey, isNull);
    });

    test('Multi-epoch scenario: device holds multiple keys', () async {
      // Epoch 0: Resolve key
      final key0 = List<int>.generate(32, (i) => 0);
      await appState.setKeyResolved(key0, epoch: 0);
      expect(appState.e1DeviceSchema.holdsKeyForEpoch(0), isTrue);

      // Epoch 0->1 rotation: Mark pending
      await appState.setKeyPending();

      // Epoch 1: Resolve new key
      final key1 = List<int>.generate(32, (i) => 1);
      await appState.setKeyResolved(key1, epoch: 1);

      // Device should now hold both epochs (during grace period)
      // In real scenario, old key would be marked 'retiring' not 'expired'
      expect(appState.householdContentKey, equals(key1));
      expect(appState.keyState, equals(KeyState.keyResolved));
    });

    test('Offline recovery: Device syncs key after network partition',
        () async {
      final testKey = List<int>.generate(32, (i) => i % 256);

      // Device has key stored locally
      await appState.setKeyResolved(testKey, epoch: 0);

      // Simulate app backgrounding and foregrounding
      // (in real app, this might be platform-initiated)
      expect(appState.householdContentKey, equals(testKey));

      // Restore still works
      await appState.restoreKeyFromStorage();
      expect(appState.householdContentKey, equals(testKey));
      expect(appState.keyState, equals(KeyState.keyResolved));
    });

    test('Key rotation during app lifecycle', () async {
      final key0 = List<int>.generate(32, (i) => 0);
      final key1 = List<int>.generate(32, (i) => 1);
      final key2 = List<int>.generate(32, (i) => 2);

      // Initial state
      expect(appState.keyState, equals(KeyState.keyPending));

      // Epoch 0: Resolve
      await appState.setKeyResolved(key0, epoch: 0);
      expect(appState.keyState, equals(KeyState.keyResolved));
      expect(appState.e1DeviceSchema.getCurrentKey()!.epoch, equals(0));

      // Rotation 0→1: Pending
      await appState.setKeyPending();
      expect(appState.keyState, equals(KeyState.keyPending));

      // Epoch 1: Resolve
      await appState.setKeyResolved(key1, epoch: 1);
      expect(appState.keyState, equals(KeyState.keyResolved));
      expect(appState.e1DeviceSchema.getCurrentKey()!.epoch, equals(1));

      // Rotation 1→2: Pending
      await appState.setKeyPending();
      expect(appState.keyState, equals(KeyState.keyPending));

      // Epoch 2: Resolve
      await appState.setKeyResolved(key2, epoch: 2);
      expect(appState.keyState, equals(KeyState.keyResolved));
      expect(appState.e1DeviceSchema.getCurrentKey()!.epoch, equals(2));

      // Verify final state persists
      await appState.restoreKeyFromStorage();
      expect(appState.householdContentKey, equals(key2));
    });
  });

  // QR-147 cycle 2: FabricSession.publishText now calls the real
  // Courier.publishEncrypted (via E1Crypto) instead of the mock XOR
  // provider. Its P11 gate is still checked entirely in Dart before any
  // native call — `courier == null` short-circuits first — so this much
  // is exercisable in a pure widget/unit test with no live hub and no FRB
  // native library loaded (this test suite never initializes RustLib; see
  // `AGENT.md`/`BOOTSTRAP.md`). The "key not resolved" branch, one line
  // further down, requires a real connected `Courier` to reach at all
  // (the connectedness check runs first) — that requires a live hub, so
  // it's exercised by the Rust-side integration tests instead
  // (`rust/tests/live_pairing.rs`,
  // `rust/tests/qr135_binary_payload_roundtrip.rs`) and, live, by
  // `rust/src/api/crypto.rs`'s own `publish_encrypted_then_decrypt_delivery_round_trips`
  // unit test.
  group('FabricSession.publishText gate (P11)', () {
    late InMemoryKeyValueStore prefs;

    setUp(() {
      prefs = InMemoryKeyValueStore();
    });

    test(
        'blocks with "not connected" before ever reaching the real crypto '
        'call, on a device that never connected', () async {
      final appState = _newSession(prefs);

      final result = await appState.publishText('hello household');

      expect(result, equals('not connected'));
    });
  });
}
