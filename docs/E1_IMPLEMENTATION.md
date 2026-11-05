# E1 Implementation Guide (QR-141)

> **Moved from Courier** (`docs/E1_IMPLEMENTATION.md`, commit `b9af9d6`), text otherwise unchanged. It was written for
> Courier's `AppState`; in Fabric Kit's Dart package the same code is `FabricSession` (`dart/fabric_kit_dart`).
> Read paths and names with this map:
>
> | In this document | Now |
> |---|---|
> | `AppState`, `E1TestAppState` | `FabricSession`, `E1TestSession` (`package:fabric_kit_dart/testing.dart`) |
> | `lib/state.dart` key fields and methods | `dart/fabric_kit_dart/lib/src/fabric_session.dart` |
> | `lib/src/e1_crypto.dart` | `dart/fabric_kit_dart/lib/src/e1_crypto.dart` (takes a `FabricLink` / `FabricBridge`, not the generated `Courier`) |
> | `lib/src/data/e1_device_schema.dart`, `e1_encryption_mock.dart` | `dart/fabric_kit_dart/lib/src/` (the device schema is per session; the `e1DeviceSchema` singleton is gone) |
> | `lib/src/ui/e1_publish_gate.dart` (widgets) | not moved: Flutter and `provider`; stays in the host (dead code in Courier) |
> | `lib/src/rust/api/*` (generated bindings) | the host's own; reached only through `FabricBridge` |
>
> Status lines in the body ("awaiting FRB bindings", "pending") are as of the original date and are stale: the
> bindings exist and `FabricSession` uses them through the bridge interface.


This document describes the Courier-side (Dart) implementation of E1 end-to-end encryption for household content.

**Status:** Dart-side implementation complete. Waiting on FRB codegen to expose fabric-kit Rust methods.

---

## Overview

E1 enables devices to:
1. Publish encrypted household content to sealed topics (`qr.view/*`)
2. Decrypt sealed content received from other devices
3. Enforce P11 (KEY_PENDING blocks publish) via UI
4. Manage household content key lifecycle across rotations (with QR-142)

**Architecture:**
```
Device A                    Device B
    │                           │
    ├─ publish_encrypted        ├─ subscribe
    │  (content_key, plaintext) │
    │  ↓                        │
    └─ Courier.publish          │
       └─ FabricClient          │
          ├─ seal.rs (E0)       │
          └─ payload.rs (QRE1)  │
               ↓                │
           [hub] (blind)        │
               ↓                │
    ┌──────────────────────────┘
    │
    └─ delivery (ciphertext)
       ├─ decrypt_if_sealed
       │  (frame, content_key)
       │  ↓
       ├─ payload.rs (decode_frame)
       │  └─ XChaCha20Poly1305.decrypt
       │     ↓
       └─ plaintext
```

---

## State Management (AppState)

### KeyState Enum

```dart
enum KeyState {
  keyPending,    // Unwrap in progress; KEY_PENDING blocks publish (P11)
  keyResolved,   // Plaintext key available; publish allowed
  keyExpired,    // Key rotated; must obtain new key
}
```

### AppState Fields

```dart
class AppState {
  /// Current key lifecycle state
  KeyState keyState = KeyState.keyPending;

  /// Plaintext household content key (32 bytes)
  /// Only meaningful when keyState == KeyState.keyResolved
  List<int>? householdContentKey;

  /// Initialize key from persistent storage (SharedPreferences)
  Future<void> initializeKeyState();

  /// Update key state and persist
  Future<void> setKeyPending();
  Future<void> setKeyResolved(List<int> contentKey);
  Future<void> setKeyExpired();

  /// Restore key from persistent storage
  Future<void> restoreKeyFromStorage();
}
```

### Initialization

```dart
// main.dart
Future<void> main() async {
  final state = AppState.fromPrefs(prefs);
  
  // Restore key from persistent storage
  await state.initializeKeyState();
  
  // If a key was previously unwrapped, this restores it
  // without re-unwrapping (saves time on app restart)
  
  runApp(ChangeNotifierProvider.value(
    value: state,
    child: const CourierApp(),
  ));
}
```

---

## UI Integration (E1 Widgets)

### E1PublishGate

Conditional widget that gates UI on key state.

```dart
E1PublishGate(
  builder: (context, keyState, isReadyToPublish, child) {
    if (isReadyToPublish) {
      return ElevatedButton(
        onPressed: () { /* publish */ },
        child: Text('Send'),
      );
    } else {
      return ElevatedButton(
        onPressed: null, // Disabled
        child: Text('Waiting for key...'),
      );
    }
  },
)
```

### E1PublishButton

Ready-to-use button that grays out when key is not ready.

```dart
E1PublishButton(
  button: FloatingActionButton(
    onPressed: () {}, // Ignored; wrapper controls enabled state
    child: Icon(Icons.send),
  ),
  onPressed: () {
    // Only called when key is resolved (P11 enforced)
    publishMessage();
  },
  disabledTooltip: 'Household key not ready',
)
```

### E1KeyStateIndicator

Visual indicator showing key state (lock icon + label).

```dart
E1KeyStateIndicator(
  showLabel: true,
  resolvedColor: Colors.green,
  pendingColor: Colors.orange,
  expiredColor: Colors.red,
)
```

Output:
- 🔒 "Key ready" (green) — keyState == keyResolved
- 🕐 "Key loading..." (orange) — keyState == keyPending
- 🔓 "Key expired" (red) — keyState == keyExpired

### E1KeyGatedFuture

Async operation gate (wraps futures that require key).

```dart
E1KeyGatedFuture(
  asyncFunction: () => E1Crypto.publishEncrypted(
    topic: 'qr.view/household/messages',
    contentKey: appState.householdContentKey!,
    keyId: householdKeyId,
    plaintext: message.codeUnits,
  ),
  builder: (context, snapshot) {
    if (snapshot.hasData) {
      return Text('Message sent!');
    } else if (snapshot.hasError) {
      return Text('Error: ${snapshot.error}');
    } else {
      return Text('Sending...');
    }
  },
)
```

---

## Encryption/Decryption (E1Crypto)

### Publishing (Sender)

```dart
Future<void> publishMessage(String plaintext) async {
  final state = context.read<AppState>();

  // P11 check: key must be resolved
  if (state.keyState != KeyState.keyResolved) {
    throw Exception('Content key not ready');
  }

  // Call fabric-kit via FRB (once codegen completes)
  try {
    final receipt = await E1Crypto.publishEncrypted(
      topic: 'qr.view/household/messages',
      contentKey: Uint8List.fromList(state.householdContentKey!),
      keyId: householdKeyId,
      plaintext: plaintext.codeUnits,
    );

    // Message published with P22 sentinel ("qr.seal/box")
    // All devices will decrypt it with their own sealed keys
    print('Published: ${receipt.messageId}');
  } catch (e) {
    print('Publish failed: $e');
  }
}
```

### Decrypting (Receiver)

```dart
void _handleSealedDelivery(Delivery delivery) async {
  final state = context.read<AppState>();

  // Skip if not a sealed frame
  if (delivery.payloadType != 'qr.seal/box') {
    // Not a sealed message; handle as plaintext
    return;
  }

  // P11 check: need key to decrypt
  if (state.keyState != KeyState.keyResolved) {
    print('Received sealed message but key not ready; skipping');
    return;
  }

  // Decrypt via FRB
  try {
    final plaintext = await E1Crypto.decryptIfSealed(
      frame: delivery.bytes,
      contentKey: Uint8List.fromList(state.householdContentKey!),
      topic: delivery.topic,
      senderDeviceId: delivery.senderDeviceId,
    );

    // AAD binding verified; plaintext is authentic
    final message = String.fromCharCodes(plaintext);
    print('Decrypted from ${delivery.senderDeviceId}: $message');

    // Update UI with decrypted content
    _showMessage(message, sender: delivery.senderDeviceId);
  } catch (e) {
    print('Decrypt failed: $e');
    // Possible causes:
    // - Wrong key (device doesn't hold this epoch)
    // - Tampered ciphertext
    // - AAD mismatch (topic/sender tampered)
    // - P13: epoch mismatch (key has rotated)
  }
}
```

---

## Key Lifecycle

### 1. Initial Key Distribution (E0)

Device joins household:
1. Device receives wrapped content key from hub via `/keys/request`
2. Device calls E0 unwrap with device keypair
3. Device stores plaintext in AppState + SharedPreferences
4. `keyState` → keyResolved

```dart
Future<void> unwrapContentKey(WrappedContentKey wrapped) async {
  final state = context.read<AppState>();
  
  // Call E0 unwrap via FRB (already implemented)
  try {
    final plaintext = await E0Unwrap.unwrapContentKey(
      wrappedKey: wrapped.bytes,
      deviceKeypair: state.deviceKeypair,
      keyId: wrapped.keyId,
      deviceId: state.deviceId,
    );

    // Store unwrapped key
    await state.setKeyResolved(plaintext);
    print('Key unwrapped and ready');
  } catch (e) {
    print('Unwrap failed: $e');
    await state.setKeyPending();
  }
}
```

### 2. Key Rotation (QR-142, QR-143)

Authority rotates household key:
1. Authority publishes new key via `/keys/rotate`
2. Hub broadcasts rotation notification to all devices
3. Each device:
   - Receives notification
   - Requests new wrapped key
   - Unwraps via E0
   - Stores new key with status="active"
   - Marks old key as status="retiring" (7-day grace)
4. `keyState` remains keyResolved (no interruption)

```dart
Future<void> _handleKeyRotation(KeyRotationNotification rotation) async {
  final state = context.read<AppState>();
  
  print('Key rotation: epoch ${rotation.newEpoch}');
  
  // Request new wrapped key
  try {
    final wrapped = await hub.request('/keys/request', {
      'key_id': rotation.newKeyId,
    });

    // Unwrap with device keypair
    final plaintext = await E0Unwrap.unwrapContentKey(
      wrappedKey: wrapped.bytes,
      deviceKeypair: state.deviceKeypair,
      keyId: rotation.newKeyId,
      deviceId: state.deviceId,
    );

    // Store new key (remains keyResolved, no interruption)
    await state.setKeyResolved(plaintext);
    print('Rotated to new key successfully');
  } catch (e) {
    print('Key rotation failed: $e');
    await state.setKeyPending(); // Force re-request
  }
}
```

### 3. Key Sign-Out

When user signs out:
1. Clear plaintext key from memory + SharedPreferences
2. `keyState` → keyPending
3. Next login requires re-unwrap

```dart
Future<void> signOut() async {
  final state = context.read<AppState>();
  await state.signOut(); // Clears keyState and householdContentKey
}
```

---

## Testing

### Unit Tests

```dart
import 'package:flutter_test/flutter_test.dart';
import 'src/testing/e1_test_helpers.dart';

void main() {
  group('E1 KeyState', () {
    test('keyState initializes as keyPending', () {
      final state = E1TestAppState();
      expect(state.keyState, KeyState.keyPending);
      expect(state.householdContentKey, isNull);
    });

    test('setKeyResolved stores 32-byte key', () async {
      final state = E1TestAppState();
      final key = generateTestContentKey();
      
      await state.setKeyResolved(key);
      
      expect(state.keyState, KeyState.keyResolved);
      expect(state.householdContentKey, key);
    });

    test('setKeyPending clears key', () async {
      final state = E1TestAppState();
      state.setKeyResolvedForTesting();
      
      await state.setKeyPending();
      
      expect(state.keyState, KeyState.keyPending);
      expect(state.householdContentKey, isNull);
    });

    test('E1PublishButton disabled when keyPending', (tester) async {
      final state = E1TestAppState();
      state.setKeyPendingForTesting();

      await tester.pumpWidget(
        ChangeNotifierProvider.value(
          value: state,
          child: E1PublishButton(
            button: ElevatedButton(
              onPressed: () {},
              child: Text('Send'),
            ),
            onPressed: () { fail('Should not be called'); },
          ),
        ),
      );

      // Button should be in disabled state
      expect(find.byType(Opacity), findsOneWidget);
    });
  });
}
```

### Manual Testing

See `lib/src/testing/e1_test_helpers.dart` for `E1_MANUAL_TEST_GUIDE`.

---

## Proof Obligations

### P22: Payload Type Sentinel

**Definition:** Every sealed message has `payload_type = "qr.seal/box"` in the outer envelope.

**Implementation:**
- Rust side (fabric-kit): `publish_encrypted()` unconditionally sets sentinel
- Dart side: Check `delivery.payloadType == 'qr.seal/box'` before calling `decryptIfSealed()`

### P11: KEY_PENDING Blocks Publish

**Definition:** When `keyState == keyPending`, publish operations fail or are blocked.

**Implementation:**
- State checks: `if (state.keyState != KeyState.keyResolved) { throw ... }`
- UI enforcement: E1PublishGate grays out send button
- Caller responsibility: App verifies key state before calling `publishEncrypted()`

### P13: Epoch Rotation Fail-Closed (QR-142)

**Definition:** Decrypt with wrong epoch fails explicitly (not silently corrupted).

**Implementation:**
- Device tracks held epochs (held_keys SQLite table)
- On decrypt, check epoch in frame against held_keys
- Mismatch → explicit FabricError ("Cannot decrypt epoch N (no key held)")
- P13 test: Try to decrypt old-epoch message after rotation → error

---

## FRB Integration

**Status:** Awaiting FRB codegen to pick up fabric-kit methods.

Once codegen completes, these will be auto-generated in `lib/src/rust/api/fabric.dart`:

```dart
Future<PublishReceipt> publishEncrypted({
  required String topic,
  required Uint8List contentKey,
  required Uint8List keyId,
  required Uint8List plaintext,
});

Future<Uint8List> decryptIfSealed({
  required Uint8List frame,
  required Uint8List contentKey,
  required String topic,
  required String senderDeviceId,
});
```

Update E1Crypto to use these generated bindings (see `docs/E1_FRB_INTEGRATION.md`).

---

## Troubleshooting

### Build Fails with "method not found"

**Problem:** `publish_encrypted` or `decryptIfSealed` not found.

**Cause:** FRB codegen hasn't run yet (changes to fabric-kit are fresh).

**Solution:**
1. Run `flutter pub run build_runner build --release` to force codegen
2. Or wait for next `flutter run` (auto-triggers build_runner)
3. Verify `lib/src/rust/api/fabric.dart` now has the methods

### Key State Stuck at keyPending

**Problem:** User can't publish; key never transitions to keyResolved.

**Possible causes:**
1. Unwrap failed (check logs for FabricError)
2. Network error during `/keys/request`
3. Device lost connectivity mid-unwrap

**Debugging:**
1. Check `AppState.lastError` for recent errors
2. Manually trigger retry: `await state.initializeKeyState()`
3. If retry succeeds, likely a transient network error

### Decrypt Fails with "authentication tag verification failed"

**Problem:** Can't decrypt received message.

**Possible causes:**
1. Wrong device — doesn't hold the key
2. AAD mismatch (topic/sender tampered by hub)
3. Epoch mismatch (key rotated, device has new key)
4. Ciphertext corrupted in transit

**Debugging:**
1. Check `state.keyState == KeyState.keyResolved`
2. Check `state.householdContentKey` is 32 bytes
3. Verify sender device_id matches frame header
4. Check epoch in frame matches held_keys table

---

## References

- **Rust side:** `fabric-kit/src/client.rs`, `payload.rs`, `seal.rs`
- **Design:** `wiki/meta/qr-141-e1-household-content-encryption-design.md`
- **FRB guide:** `docs/E1_FRB_INTEGRATION.md`
- **QR-142:** `wiki/meta/qr-142-e1-epoch-key-storage-design.md`
- **Testing:** `lib/src/testing/e1_test_helpers.dart`
- **Spec:** `encryption.md` (§6.1 QRE1 frame, §6.3 AAD binding)
