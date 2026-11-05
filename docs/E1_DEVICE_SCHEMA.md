# E1 Device Schema — Held Keys Tracking

> **Moved from Courier** (`docs/E1_DEVICE_SCHEMA.md`, commit `b9af9d6`), text otherwise unchanged. It was written for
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


**Document:** QR-142 Device-side Implementation  
**Status:** Design + Skeleton Implementation  
**Last Updated:** 2026-08-18

---

## Overview

The device needs to track which household content keys it currently holds and is capable of decrypting. This is separate from (but related to) the hub's HOLDER records.

**Hub's HOLDER records:** Tracks which devices have received a wrapped copy of a key (persistent, security-relevant, stored in Redis).

**Device's held_keys table:** Tracks which keys *this device* has successfully unwrapped and can use locally (ephemeral, optimistic, stored on device).

This document describes the device schema and integration points.

---

## Data Model

### HeldKey Class

```dart
class HeldKey {
  String keyId;          // Hex-encoded [u8; 16] — matches hub KEYSTATE.current_key_id
  int epoch;             // Epoch number (0, 1, 2, ...)
  List<int> keyBytes;    // Plaintext 32-byte household content key
  String status;         // 'current' | 'retiring' | 'expired'
  int obtainedAtMs;      // When device unwrapped the key
  int createdAtMs;       // Server-side creation time
  int? notBeforeUseMs;   // Future proofing for clock skew
}
```

### E1DeviceSchema Manager

In-memory + SharedPreferences storage (no external database dependency):

```dart
final e1DeviceSchema = E1DeviceSchema();

e1DeviceSchema.storeHeldKey(key);           // Add to cache
e1DeviceSchema.getCurrentKey();             // Get latest valid key
e1DeviceSchema.getKeysByEpoch(epoch);       // Get key for specific epoch
e1DeviceSchema.holdsKeyForEpoch(epoch);     // Query "do we have this?"
e1DeviceSchema.markKeyExpired(keyId);       // Retire a key
e1DeviceSchema.clearAll();                  // Sign-out cleanup
```

---

## Integration Flow

### 1. Device Requests Key (GET /keys/request)

```
Device initiates unwrap:
  ↓
Calls GET /keys/request with device_id + bearer token
  ↓
Hub returns:
  {
    "key_id": "abc123...",
    "epoch": 1,
    "wrapped_key": "base64(...)",
    "payload_type": "application/octet-stream"
  }
  ↓
Device unwraps wrapped_key via E0 (HPKE)
  ↓
Device has plaintext household_contentKey [u8; 32]
  ↓
Create HeldKey instance:
  HeldKey(
    keyId: response.key_id,
    epoch: response.epoch,
    keyBytes: unwrapped_plaintext,
    status: 'current',
    obtainedAtMs: now(),
    createdAtMs: response.created_at_ms,
  )
  ↓
Store in device schema + AppState:
  e1DeviceSchema.storeHeldKey(heldKey)
  appState.householdContentKey = heldKey.keyBytes
  appState.keyState = KeyState.keyResolved
  ↓
Persist to SharedPreferences:
  prefs.setString('household_content_key_hex', hex.encode(keyBytes))
  prefs.setInt('household_content_key_epoch', epoch)
```

### 2. Device Publishes Encrypted Content

```
User publishes message:
  ↓
Check keyState == keyResolved (P11 enforcement)
  ↓
Get currentKey from e1DeviceSchema
  ↓
Call publishEncrypted(
    topic: 'qr.seal/box',
    householdKey: currentKey.keyBytes,
    epoch: currentKey.epoch,
    plaintext: message,
  )
  ↓
Hub receives, validates:
  - payload_type = 'application/octet-stream' (P22)
  - epoch matches current KEYSTATE.current_epoch
  - sender_device_id in roster (implicitly trusted via auth)
  ↓
Hub stores ciphertext
  ↓
All devices receive notification
```

### 3. Device Receives Encrypted Content

```
Device receives encrypted message:
  ↓
Extract metadata:
  - key_id: "abc123..."
  - epoch: 1
  - sender_device_id: "device-alice"
  ↓
Query device schema:
  heldKey = e1DeviceSchema.getKeysByEpoch(1)
  ↓
If found:
  plaintext = decryptIfSealed(ciphertext, heldKey.keyBytes)
  ↓
Else (missing epoch):
  Log: "Cannot decrypt; missing key for epoch 1"
  Optionally trigger catch-up: call GET /keys/request
  ↓
Render decrypted message to user
```

### 4. Key Rotation (Device Receives Notification)

```
Device receives on qr.keys/rotated:{account_id}:
  {
    "key_id": "def456...",
    "epoch": 2,
    "rotated_at_ms": 1692302400000
  }
  ↓
Old key at epoch 1 moves to 'retiring' status:
  e1DeviceSchema.getHeldKey('abc123...').status = 'retiring'
  ↓
Device calls GET /keys/request:
  → Receives wrapped key for epoch 2
  → Unwraps and stores
  ↓
Create new HeldKey:
  HeldKey(
    keyId: 'def456...',
    epoch: 2,
    keyBytes: newly_unwrapped,
    status: 'current',
    ...
  )
  ↓
Update AppState:
  appState.householdContentKey = new_keyBytes
  appState.keyState = KeyState.keyResolved
  ↓
Can now publish with new key
```

### 5. Offline Device Catches Up

```
Device offline during rotation(s) at epoch 0:
  Held: epoch 0 key
  ↓
Device comes online, sees current is epoch 2:
  ↓
Receives qr.keys/rotated notification for epoch 2
  ↓
Device schema shows:
  - holdsKeyForEpoch(0) = true
  - holdsKeyForEpoch(1) = false  ← Missing
  - holdsKeyForEpoch(2) = false  ← Missing
  ↓
Call GET /keys/request → returns epoch 2 (current)
  ↓
Old epoch 0 and 1 messages still decryptable during grace:
  Get old messages from local cache
  ↓
Query device schema:
  - Epoch 0: held ✓
  - Epoch 1: not held, but still valid_for_decrypt during grace
  ↓
For epoch 1 missing messages:
  Optionally store envelope and decrypt later once fetched
  ↓
Epoch 0 still decryptable (in grace):
  Use old key from device schema
```

---

## Integration with AppState

### Current AppState Fields (From state.dart)

```dart
class AppState extends ChangeNotifier {
  KeyState keyState = KeyState.keyPending;           // Overall lifecycle
  List<int>? householdContentKey;                    // Current plaintext key (32 bytes)
  
  Future<void> setKeyResolved() { ... }              // Transition on unwrap
  Future<void> setKeyPending() { ... }               // Transition on rotation
  Future<void> setKeyExpired() { ... }               // Transition on expire
  Future<void> restoreKeyFromStorage() { ... }       // Init on app startup
}
```

### Integration Points

**On unwrap (setKeyResolved):**
```dart
Future<void> setKeyResolved(List<int> keyBytes, int epoch) async {
  keyState = KeyState.keyResolved;
  householdContentKey = keyBytes;
  
  // NEW: Store in device schema
  final heldKey = HeldKey(
    keyId: currentKeyId,
    epoch: epoch,
    keyBytes: keyBytes,
    status: 'current',
    obtainedAtMs: now(),
    createdAtMs: serverTime,
  );
  e1DeviceSchema.storeHeldKey(heldKey);
  
  // Persist
  await _prefs.setString('household_content_key_hex', hex.encode(keyBytes));
  await _prefs.setInt('household_content_key_epoch', epoch);
  notifyListeners();
}
```

**On rotation (setKeyPending):**
```dart
Future<void> setKeyPending() async {
  keyState = KeyState.keyPending;
  householdContentKey = null;
  
  // NEW: Clear current key but preserve history
  // (don't call e1DeviceSchema.clearAll(), keep old keys for grace period)
  final currentKey = e1DeviceSchema.getCurrentKey();
  if (currentKey != null) {
    e1DeviceSchema.markKeyExpired(currentKey.keyId);
  }
  
  await _prefs.remove('household_content_key_hex');
  notifyListeners();
}
```

**On init (restoreKeyFromStorage):**
```dart
Future<void> restoreKeyFromStorage() async {
  final keyHex = _prefs.getString('household_content_key_hex');
  final epoch = _prefs.getInt('household_content_key_epoch');
  
  if (keyHex != null && epoch != null) {
    householdContentKey = hex.decode(keyHex);
    keyState = KeyState.keyResolved;
    
    // NEW: Restore to device schema as well
    final heldKey = HeldKey(
      keyId: '${epoch}', // Placeholder; should read from prefs too
      epoch: epoch,
      keyBytes: householdContentKey!,
      status: 'current',
      obtainedAtMs: now(),
      createdAtMs: now(),
    );
    e1DeviceSchema.storeHeldKey(heldKey);
  }
  notifyListeners();
}
```

---

## Testing Strategy

### Unit Tests (lib/src/data/e1_device_schema_test.dart)

```dart
test('HeldKey validation: keyBytes must be 32 bytes', () {
  expect(
    () => HeldKey(
      keyId: 'key1',
      epoch: 0,
      keyBytes: List<int>.filled(31, 0), // Too short
      obtainedAtMs: now(),
      createdAtMs: now(),
    ),
    throwsAssertionError,
  );
});

test('getCurrentKey returns latest valid epoch', () {
  final schema = E1DeviceSchema();
  
  schema.storeHeldKey(HeldKey(...epoch: 0, status: 'current'));
  schema.storeHeldKey(HeldKey(...epoch: 1, status: 'current'));
  
  final current = schema.getCurrentKey();
  expect(current?.epoch, equals(1));
});

test('isValidForDecrypt: current and retiring valid, expired not', () {
  final current = HeldKey(...status: 'current');
  final retiring = HeldKey(...status: 'retiring');
  final expired = HeldKey(...status: 'expired');
  
  expect(current.isValidForDecrypt(), isTrue);
  expect(retiring.isValidForDecrypt(), isTrue);
  expect(expired.isValidForDecrypt(), isFalse);
});

test('markKeyExpired transitions status correctly', () {
  final schema = E1DeviceSchema();
  final key = HeldKey(...status: 'current');
  
  schema.storeHeldKey(key);
  expect(schema.getHeldKey(key.keyId)?.status, equals('current'));
  
  schema.markKeyExpired(key.keyId);
  expect(schema.getHeldKey(key.keyId)?.status, equals('expired'));
});

test('JSON serialization round-trip', () {
  final original = HeldKey(
    keyId: 'abc123',
    epoch: 5,
    keyBytes: List<int>.filled(32, 42),
    status: 'current',
    obtainedAtMs: 1234567890,
    createdAtMs: 1234567800,
  );
  
  final json = original.toJson();
  final restored = HeldKey.fromJson(json);
  
  expect(restored.keyId, equals(original.keyId));
  expect(restored.epoch, equals(original.epoch));
  expect(restored.keyBytes, equals(original.keyBytes));
});
```

### Integration Tests (lib/src/testing/e1_device_schema_test.dart)

```dart
testWidgets('Device schema integrates with AppState', (WidgetTester tester) async {
  final prefs = await SharedPreferences.getInstance();
  final appState = AppState.fromPrefs(prefs);
  
  // Initially pending
  expect(appState.keyState, equals(KeyState.keyPending));
  
  // Simulate key unwrap
  const keyBytes = [1, 2, 3, ...]; // 32 bytes
  await appState.setKeyResolved(keyBytes, 0);
  
  expect(appState.keyState, equals(KeyState.keyResolved));
  expect(e1DeviceSchema.getCurrentKey()?.epoch, equals(0));
  
  // Simulate key rotation
  await appState.setKeyPending();
  expect(appState.keyState, equals(KeyState.keyPending));
  expect(e1DeviceSchema.getCurrentKey()?.status, equals('expired'));
});

testWidgets('Offline device catches up across epochs', (WidgetTester tester) async {
  // Device holds epoch 0
  e1DeviceSchema.storeHeldKey(HeldKey(...epoch: 0, status: 'retiring'));
  
  // Device comes online, sees epoch 2 is current
  // Can still decrypt epoch 0 messages (in grace)
  expect(
    e1DeviceSchema.getKeysByEpoch(0).first.isValidForDecrypt(),
    isTrue,
  );
  
  // Missing epochs 1 and 2
  expect(e1DeviceSchema.holdsKeyForEpoch(1), isFalse);
  expect(e1DeviceSchema.holdsKeyForEpoch(2), isFalse);
  
  // Fetch and store epoch 2
  e1DeviceSchema.storeHeldKey(HeldKey(...epoch: 2, status: 'current'));
  expect(e1DeviceSchema.holdsKeyForEpoch(2), isTrue);
});
```

---

## Production Readiness

| Aspect | Status | Notes |
|--------|--------|-------|
| **Data model** | ✅ Complete | HeldKey class defined |
| **Storage** | ✅ Complete | In-memory + SharedPreferences (no DB dependency) |
| **Queries** | ✅ Complete | getCurrentKey, getByEpoch, holdsEpoch, etc. |
| **Integration** | ⏳ Pending | Wire to AppState.setKeyResolved/setKeyPending |
| **Serialization** | ✅ Complete | toJson/fromJson for persistence |
| **Tests** | ⏳ Pending | Unit + integration tests in test suite |

---

## Next Steps

1. **Wire AppState integration** (30 minutes)
   - Update `setKeyResolved()` to store in device schema
   - Update `setKeyPending()` to mark keys expired
   - Update `restoreKeyFromStorage()` to reload schema

2. **Write unit tests** (45 minutes)
   - HeldKey validation
   - E1DeviceSchema queries
   - JSON serialization

3. **Write integration tests** (45 minutes)
   - AppState + schema interaction
   - Offline catchup scenario
   - Rotation flow

4. **E2E testing** (blocked on)
   - FRB codegen for publishEncrypted/decryptIfSealed
   - Real hub /keys/request endpoint
   - Real device rotation flow

---

## Notes on SQL Migration (Future)

When a real database is needed, migration path:

```sql
-- Future sqflite migration (if needed)
CREATE TABLE held_keys (
  key_id TEXT PRIMARY KEY,
  epoch INTEGER NOT NULL,
  key_bytes BLOB NOT NULL,
  status TEXT NOT NULL,
  obtained_at_ms INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  not_before_use_ms INTEGER,
  
  UNIQUE(epoch),  -- Only one key per epoch
  CHECK (status IN ('current', 'retiring', 'expired'))
);

CREATE INDEX idx_held_keys_epoch ON held_keys(epoch);
CREATE INDEX idx_held_keys_status ON held_keys(status);
```

For now, in-memory storage with SharedPreferences persistence is sufficient for MVP.

