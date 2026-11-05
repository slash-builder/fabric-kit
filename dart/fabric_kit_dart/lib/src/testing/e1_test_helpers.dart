//! E1 testing helpers and mock utilities (QR-141).
//!
//! Provides utilities for testing E1 encryption functionality without
//! requiring a live hub, FRB bindings, or external dependencies.
//!
//! Moved from Courier `lib/src/testing/e1_test_helpers.dart`. `E1TestAppState`
//! (a subclass of `AppState` over a no-op `SharedPreferences`) is replaced by
//! [E1TestSession], a [FabricSession] over a [FakeFabricBridge] and an
//! [InMemoryKeyValueStore]; the helpers no longer reach the host app.

import 'dart:typed_data';

import '../connection.dart';
import '../fabric_session.dart';
import '../bridge.dart';
import '../key_value_store.dart';
import 'fake_bridge.dart';

/// Generate a test-only household content key (32 bytes of zeros or a fixed
/// pattern). **WARNING**: Only for testing! Never use in production.
Uint8List generateTestContentKey({bool zeros = true}) {
  return zeros
      ? Uint8List(32)
      : Uint8List.fromList(
          List<int>.generate(32, (i) => (i * 17) % 256),
        );
}

/// Generate a test-only key ID (16 bytes).
/// **WARNING**: Only for testing! Uses predictable values.
Uint8List generateTestKeyId({int seed = 0}) {
  return Uint8List.fromList(
    List<int>.generate(16, (i) => (seed + i) % 256),
  );
}

/// A [FabricSession] for testing E1 key state transitions. Writes straight to
/// the key fields, bypassing persistence, so a test can set up a state in one
/// call.
class E1TestSession extends FabricSession {
  E1TestSession({
    super.hubUrl = 'ws://localhost:8080/v1',
    super.bearerToken = 'test-token',
    super.deviceId = 'test-device',
    FabricBridge? bridge,
    FabricKeyValueStore? store,
  }) : super(
          bridge: bridge ?? FakeFabricBridge(),
          store: store ?? InMemoryKeyValueStore(),
        );

  /// Quickly set key state to keyResolved with test key.
  void setKeyResolvedForTesting() {
    keyState = KeyState.keyResolved;
    householdContentKey = generateTestContentKey();
    notifyListeners();
  }

  /// Quickly set key state to keyPending (key not ready).
  void setKeyPendingForTesting() {
    keyState = KeyState.keyPending;
    householdContentKey = null;
    notifyListeners();
  }

  /// Quickly set key state to keyExpired (key rotated).
  void setKeyExpiredForTesting() {
    keyState = KeyState.keyExpired;
    householdContentKey = null;
    notifyListeners();
  }

  /// Get the test key for inspection (only for testing).
  List<int>? getTestKey() => householdContentKey;
}

/// Test scenario builder for E1 workflows.
class E1TestScenario {
  final E1TestSession session;
  final List<String> events = [];

  E1TestScenario({String? deviceId})
      : session = E1TestSession(deviceId: deviceId ?? 'test-device');

  /// Simulate device startup with no prior key.
  E1TestScenario withNoPriorKey() {
    session.setKeyPendingForTesting();
    events.add('Device started with no prior key');
    return this;
  }

  /// Simulate device startup with previously unwrapped key.
  E1TestScenario withRestoredKey() {
    session.setKeyResolvedForTesting();
    events.add('Device restored key from persistent storage');
    return this;
  }

  /// Simulate key unwrapping.
  E1TestScenario unwrapKey() {
    if (session.keyState == KeyState.keyPending) {
      session.setKeyResolvedForTesting();
      events.add('Device unwrapped household content key');
    }
    return this;
  }

  /// Simulate key rotation (old key expired).
  E1TestScenario rotateKey() {
    session.setKeyExpiredForTesting();
    events.add('Household rotated content key; device key now expired');
    return this;
  }

  /// Simulate obtaining new key after rotation.
  E1TestScenario obtainNewKey() {
    session.setKeyResolvedForTesting();
    events.add('Device obtained and unwrapped new content key');
    return this;
  }

  /// The scenario timeline as text, for debugging. (The original printed it;
  /// a library must not print, so the caller decides where it goes.)
  String timeline() {
    final b = StringBuffer('=== E1 Test Scenario ===\n');
    for (final event in events) {
      b.writeln('  - $event');
    }
    b.writeln('Final state: keyState=${session.keyState}');
    b.write(
        'Final key: ${session.householdContentKey != null ? 'present' : 'null'}');
    return b.toString();
  }
}

/// Assertion helpers for E1 state.
class E1Assertions {
  /// Assert that key is resolved and ready for encryption.
  static void assertKeyReady(FabricSession state) {
    assert(
      state.keyState == KeyState.keyResolved,
      'Expected keyState == keyResolved, got ${state.keyState}',
    );
    assert(
      state.householdContentKey != null &&
          state.householdContentKey!.length == 32,
      'Expected 32-byte content key, got ${state.householdContentKey?.length ?? 0} bytes',
    );
  }

  /// Assert that key is pending (not ready for encryption).
  static void assertKeyPending(FabricSession state) {
    assert(
      state.keyState == KeyState.keyPending,
      'Expected keyState == keyPending, got ${state.keyState}',
    );
  }

  /// Assert that key is expired (requires rotation).
  static void assertKeyExpired(FabricSession state) {
    assert(
      state.keyState == KeyState.keyExpired,
      'Expected keyState == keyExpired, got ${state.keyState}',
    );
  }

  /// Assert that publish is blocked (key not ready — P11).
  static void assertPublishBlocked(FabricSession state) {
    assert(
      state.keyState != KeyState.keyResolved,
      'Expected publish to be blocked (key not resolved), but keyState == keyResolved',
    );
  }

  /// Assert that publish is allowed (key ready — P11 satisfied).
  static void assertPublishAllowed(FabricSession state) {
    assertKeyReady(state);
  }
}

/// Manual testing guide (printed to help developers).
const String e1ManualTestGuide = '''
# E1 Manual Testing Guide (QR-141)

## Prerequisites
- Two Courier instances (two devices on same household)
- Shared hub access (staging or local)
- Household authority root already set up

## Test Scenario 1: Basic Encrypt/Decrypt

1. **Device A (sender):**
   - Open send screen
   - Verify "Key ready" indicator shows green lock
   - Type a message
   - Verify send button is enabled
   - Tap send

2. **Device B (receiver):**
   - Watch delivery feed
   - Verify received message shows "(encrypted)" label
   - Tap to decrypt
   - Verify plaintext matches what Device A sent

## Test Scenario 2: P11 Enforcement (KEY_PENDING blocks publish)

1. **Device A:**
   - Force keyState = keyPending (via dev tools)
   - Open send screen
   - Verify send button is disabled/grayed out
   - Verify "Key loading..." indicator shows orange clock
   - Attempt to tap send (should do nothing or show tooltip)

2. **Device A:**
   - Restore keyState = keyResolved
   - Verify send button becomes enabled again
   - Verify "Key ready" indicator shows green lock

## Test Scenario 3: Key Rotation (E3/QR-142)

1. **Authority device:**
   - Trigger key rotation via /keys/rotate endpoint
   - All devices receive rotation notification

2. **All devices:**
   - Subscribe to rotation notification
   - Auto-request new wrapped key
   - Auto-unwrap new key via E0
   - Verify keyState remains keyResolved
   - Verify can still decrypt old messages (7-day grace period)

3. **After 7 days:**
   - Device marks old key as expired
   - Attempt to decrypt old-epoch message fails with P13 error
   - New messages use new key

## Test Scenario 4: AAD Binding (Topic + Sender)

1. **Device A publishes to topic X:**
   - Message is encrypted with topic X in AAD

2. **Device B attempts to decrypt as topic Y:**
   - Expect decrypt to fail (AAD mismatch)
   - Error message: "Decryption failed: authentication tag verification failed"

3. **If hub tampers with sender_device_id:**
   - Same failure (sender is in AAD)

## Debug Checklist

- [ ] keyState enum is three-valued (keyPending, keyResolved, keyExpired)
- [ ] householdContentKey is 32 bytes when keyState == keyResolved
- [ ] householdContentKey is null when keyState != keyResolved
- [ ] E1PublishButton grays out when keyState != keyResolved
- [ ] E1KeyStateIndicator shows correct icon (clock=pending, lock=resolved, lock-off=expired)
- [ ] Publish calls E1Crypto.publishEncrypted (once FRB bindings available)
- [ ] Receive decrypts via E1Crypto.decryptIfSealed (once FRB bindings available)
- [ ] Topic/sender AAD binding prevents cross-topic replay
''';
