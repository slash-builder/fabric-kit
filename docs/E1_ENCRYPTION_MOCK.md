# E1 Encryption Mock Infrastructure

> **Moved from Courier** (`docs/E1_ENCRYPTION_MOCK.md`, commit `b9af9d6`), text otherwise unchanged. It was written for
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


**Document:** E1 end-to-end encryption mock for UI testing  
**Status:** Ready for QA smoke testing; awaits E0 + FRB codegen for production wiring  
**Completed:** 2026-08-18  
**QR Tickets:** QR-141 (E1 household key storage), QR-142 (E1 key rotation)

---

## Overview

The E1 encryption mock enables Courier UI tests to validate encrypted message flows **without waiting for**:
- E0 sealing infrastructure (QR-137/139)
- FRB codegen and Rust bindings
- Real cryptographic libraries

Once `E1MockEncryption` is replaced with real crypto, the UI layer needs **zero changes** — the abstraction via `E1EncryptionProvider` makes the swap transparent.

---

## Architecture

### Core: E1MockEncryption

Implements `E1EncryptionProvider` with HMAC-SHA256 + XOR-based encryption:

```
Encryption flow:
  plaintext → [random IV (16 bytes)]
           → [derive key: HMAC-SHA256(contentKey, IV) → 32 bytes]
           → [XOR plaintext with derived key]
           → [auth tag: HMAC-SHA256(derived_key, plaintext) → 16 bytes]
           → [combine: IV + ciphertext + tag → base64]

Decryption flow:
  base64_ciphertext → [extract: IV (first 16 bytes)]
                   → [derive key: HMAC-SHA256(contentKey, IV)]
                   → [extract: tag (last 16 bytes)]
                   → [XOR ciphertext with derived key → plaintext]
                   → [verify: HMAC-SHA256(derived_key, plaintext) == tag]
                   → [return plaintext if tag valid, else null]
```

**Why this design:**
- **Deterministic key derivation:** Same IV + contentKey → same derived_key
- **Authenticated encryption:** HMAC prevents tampering
- **Stream-like:** Plaintext length ≤ 65KB (tests won't exceed)
- **Test-friendly:** XOR is obviously not crypto, fast, reversible
- **Obvious as mock:** Anyone examining the code sees it's not real encryption

**NOT production-ready:**
- XOR ≠ encryption (immediately obvious when examined)
- HMAC-SHA256 slower than real GCM auth tags
- No real nonce handling
- **Used ONLY in tests before FRB integration**

---

## Integration Points

### 1. AppState.publishText()

**Before (plaintext publish):**
```dart
Future<String?> publishText(String text) async {
  if (courier == null) return 'not connected';
  await courier.publishText(topic: broadcastTopic, text: text);
  return null;
}
```

**After (encrypted publish):**
```dart
Future<String?> publishText(String text) async {
  if (courier == null) return 'not connected';
  if (householdContentKey == null) return 'key not resolved';  // P11
  
  // Encrypt using E1 mock (or real crypto once available)
  final encrypted = await E1EncryptionProvider.instance.encrypt(
    text,
    contentKey: householdContentKey!,
  );
  if (encrypted == null) return 'encryption failed';
  
  // Publish encrypted message with payload_type marker
  await courier.publishTyped(
    topic: broadcastTopic,
    payloadType: 'text/encrypted+mock',  // TODO: 'text/encrypted' in prod
    body: utf8.encode(encrypted.base64Ciphertext),
  );
  return null;
}
```

**Enforces P11 (KEY_PENDING blocks publish):**
- If `keyState != keyResolved`, `householdContentKey == null`
- publishText returns 'key not resolved'
- UI disables send button

---

### 2. Subscription Handler: _decryptIfSealed()

**Before (plaintext subscription):**
```dart
courier.subscribe(topic: broadcastTopic).listen((event) {
  deliveries.insert(0, event);
  _deliveryEvents.add(event);
  notifyListeners();
});
```

**After (automatic decryption):**
```dart
courier.subscribe(topic: broadcastTopic).listen((event) async {
  // Decrypt if marked as encrypted (E1)
  final processedEvent = await _decryptIfSealed(event);
  deliveries.insert(0, processedEvent);
  _deliveryEvents.add(processedEvent);
  notifyListeners();
});
```

**_decryptIfSealed() logic:**
```dart
Future<DeliveryEvent> _decryptIfSealed(DeliveryEvent event) async {
  // Check if message is marked as encrypted
  final isEncrypted = event.payloadType?.contains('encrypted') ?? false;
  
  if (!isEncrypted || householdContentKey == null) {
    // Not encrypted, or we don't have the key — return as-is
    return event;
  }
  
  // Decrypt using E1 mock (or real crypto once available)
  final decrypted = await E1EncryptionProvider.instance.decrypt(
    utf8.decode(event.bytes),
    contentKey: householdContentKey!,
  );
  
  if (decrypted == null || !decrypted.authenticationValid) {
    // Decryption failed or auth tag invalid — return original
    return event;
  }
  
  // Return new event with decrypted plaintext
  return DeliveryEvent(
    topic: event.topic,
    messageId: event.messageId,
    senderDeviceId: event.senderDeviceId,
    serverTimeMs: event.serverTimeMs,
    payloadType: 'text/decrypted',  // Mark as decrypted
    bytes: utf8.encode(decrypted.plaintext),
  );
}
```

---

### 3. UI Gates: E1PublishGate & E1DeliveryGate

#### E1PublishGate: Can this device send encrypted messages?

```dart
final gate = E1PublishGate.fromAppState(
  keyState: state.keyState,
  hasKey: state.householdContentKey != null,
);

if (gate.canEncrypt) {
  // Enable send button
  sendButton.enabled = true;
} else {
  // Show unlock prompt
  showUnlockDialog();
}
```

**States:**
- `canEncrypt = true` ← keyState=keyResolved AND hasKey=true
- `canEncrypt = false` ← keyState=keyPending|keyExpired OR no key

#### E1DeliveryGate: Is this delivery safe to decrypt?

```dart
final gate = E1DeliveryGate.validate(
  payloadType: event.payloadType,
  bytes: event.bytes,
);

if (gate.canDecrypt) {
  // Attempt decryption
  return await _decryptIfSealed(event);
} else {
  // Log warning or skip
  log('Delivery rejected: ${gate.blockReason}');
  return event;
}
```

**Validations:**
- Accepts `text`, `text/...` payloadTypes (rejects `binary/file`, etc.)
- Rejects ciphertext < 33 bytes (IV 16 + ciphertext 1+ + tag 16)
- Accepts null payloadType (assumed plaintext)

---

## Test Coverage

### Unit Tests: E1MockEncryption (29 tests)

**Encryption (7 tests):**
- ✅ Encrypts plaintext to base64 ciphertext
- ✅ Rejects wrong key size
- ✅ Multiple encryptions → different ciphertexts (random IVs)
- ✅ Ciphertext contains IV, ciphertext, and tag
- ✅ Handles empty plaintext
- ✅ Handles long plaintext (10KB+)
- ✅ Handles UTF-8 with emoji

**Decryption (6 tests):**
- ✅ Decrypts matching ciphertext
- ✅ Rejects wrong key (auth tag fails)
- ✅ Rejects tampered ciphertext
- ✅ Rejects empty ciphertext
- ✅ Rejects too-short ciphertext
- ✅ Round-trip: encrypt → decrypt preserves plaintext

**Message Integrity (3 tests):**
- ✅ Auth tag prevents silent corruption
- ✅ Different keys → different ciphertexts
- ✅ Constant-time tag comparison

**Provider Singleton (3 tests):**
- ✅ Default provider is E1MockEncryption
- ✅ Can replace provider (for testing)
- ✅ resetToMock() restores default

**Gates (10 tests):**
- ✅ E1PublishGate: canEncrypt logic
- ✅ E1DeliveryGate: validation logic

### Integration Tests: AppState ↔ E1 (15 tests)

**publishText encryption (3 tests):**
- ✅ Encrypts message before publishing
- ✅ Rejected when no key available
- ✅ Creates payload_type marker

**_decryptIfSealed subscription (6 tests):**
- ✅ Decrypts encrypted deliveries
- ✅ Passes through plaintext unchanged
- ✅ Handles null payloadType
- ✅ Rejects corrupted messages
- ✅ Round-trip: device A → device B
- ✅ Multi-device: same key, different messages

**Key Rotation (2 tests):**
- ✅ Old key cannot decrypt new-key messages
- ✅ Grace period: both keys valid during rotation

**UI Gates (4 tests):**
- ✅ E1PublishGate blocks when keyPending
- ✅ E1PublishGate allows when keyResolved
- ✅ E1DeliveryGate validates format
- ✅ E1DeliveryGate rejects malformed

---

## Switching to Real Crypto

### Step 1: Create E1RealEncryption

```dart
class E1RealEncryption implements E1EncryptionProvider {
  @override
  Future<EncryptedMessage?> encrypt(String plaintext, {required List<int> contentKey}) async {
    // Use real AES-256-GCM (from FRB bindings)
    // Return EncryptedMessage(base64Ciphertext, plaintextLength)
  }
  
  @override
  Future<DecryptedMessage?> decrypt(String base64Ciphertext, {required List<int> contentKey}) async {
    // Use real AES-256-GCM (from FRB bindings)
    // Return DecryptedMessage(plaintext, decryptedLength, authenticationValid)
  }
}
```

### Step 2: Wire in AppState.initialize()

```dart
@override
void initialize() {
  // Once E0 + FRB available:
  if (kReleaseMode) {
    E1EncryptionProvider.setProvider(E1RealEncryption());
  } else {
    // Keep mock in debug for faster testing
    E1EncryptionProvider.resetToMock();
  }
  // ... rest of initialization
}
```

### Step 3: Update payload_type markers

```dart
// In AppState.publishText():
final payloadType = kReleaseMode 
  ? 'text/encrypted'           // Production: real crypto
  : 'text/encrypted+mock';     // Debug: mock crypto

// In _decryptIfSealed():
// Automatically handles both 'text/encrypted' and 'text/encrypted+mock'
final isEncrypted = event.payloadType?.contains('encrypted') ?? false;
```

**No UI changes required** — all test code continues to work.

---

## Testing Patterns

### Unit Test: Encrypt → Decrypt Round-trip

```dart
test('round-trip: encrypt then decrypt preserves plaintext', () async {
  const plaintext = 'Secret message';
  final encryption = E1MockEncryption();
  
  final encrypted = await encryption.encrypt(plaintext, contentKey: key);
  expect(encrypted, isNotNull);
  
  final decrypted = await encryption.decrypt(
    encrypted!.base64Ciphertext,
    contentKey: key,
  );
  
  expect(decrypted, isNotNull);
  expect(decrypted!.authenticationValid, isTrue);
  expect(decrypted.plaintext, equals(plaintext));
});
```

### Integration Test: Device A → Device B

```dart
test('device A encrypts, device B decrypts', () async {
  final encryption = E1MockEncryption();
  
  // Device A sends "Hello"
  final encrypted = await encryption.encrypt('Hello', contentKey: sharedKey);
  final event = DeliveryEvent(
    topic: 'qr.account/broadcast',
    messageId: 'msg-1',
    senderDeviceId: 'device-a',
    serverTimeMs: 1000,
    payloadType: 'text/encrypted+mock',
    bytes: utf8.encode(encrypted!.base64Ciphertext),
  );
  
  // Device B receives and decrypts
  final decrypted = await encryption.decrypt(
    utf8.decode(event.bytes),
    contentKey: sharedKey,
  );
  
  expect(decrypted!.plaintext, equals('Hello'));
});
```

### UI Test: Send Button State

```dart
testWidgets('send button disabled when keyPending', (WidgetTester tester) async {
  final state = AppState(/* with keyState: keyPending */);
  
  await tester.pumpWidget(
    ChangeNotifierProvider.value(
      value: state,
      child: const ChatScreen(),
    ),
  );
  
  final sendButton = find.byType(DzButton);
  expect(tester.widget<DzButton>(sendButton).onPressed, isNull); // Disabled
});
```

---

## Known Limitations

1. **Not real crypto** — XOR is obviously not secure; use only for testing
2. **No parallelism** — Encryption is synchronous (fine for ~1KB messages)
3. **No streaming** — Entire plaintext in memory (OK for chat messages)
4. **HMAC auth only** — Not GCM authenticated encryption (fine for testing)
5. **Random IV quality** — Uses DateTime-seeded PRNG (not cryptographically secure)

---

## Troubleshooting

### "auth tag invalid" on decryption

**Causes:**
- Wrong key passed to decrypt (expected)
- Ciphertext corrupted during transport (simulated in tests)
- Tampering detection (correct behavior)

**Fix:** Verify sender and receiver use same `householdContentKey`

### "decryption failed" null result

**Causes:**
- Base64 decode error (malformed ciphertext)
- Ciphertext too short (< 33 bytes)
- Invalid UTF-8 in plaintext

**Fix:** Check event.bytes format; log raw base64 for debugging

### "send button stays disabled"

**Causes:**
- `keyState != keyResolved` (awaiting key fetch from hub)
- `householdContentKey == null` (no key in AppState)

**Fix:** Call `appState.setKeyResolved(key)` after key fetch succeeds

---

## References

- [[QR-141]] Household key storage + device schema  
- [[QR-142]] E1 key rotation + broadcast notification  
- [[QR-141 E0]] QR-137/139 — E0 sealing (blocks FRB integration)
- [[E1DeviceSchema]] Multi-epoch key tracking  
- [[E1PublishGate]] UI check: can send encrypted?
