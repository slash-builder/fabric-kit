# E1 FRB Integration Guide (QR-141)

> **Moved from Courier** (`docs/E1_FRB_INTEGRATION.md`, commit `b9af9d6`), text otherwise unchanged. It was written for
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


This document describes how the FRB (flutter_rust_bridge) generated bindings integrate with E1 end-to-end encryption in Courier.

## Current Status

**Rust side:** ✅ Complete
- `fabric-kit/src/client.rs`: `publish_encrypted()` and `decrypt_if_sealed()` methods
- `fabric-kit/src/payload.rs`: `encode_frame()` and `decode_frame()` (QRE1 frame format §6.1)
- `fabric-kit/src/seal.rs`: `seal_to_devices()` (E0 key wrapping)

**Dart side:**
- ✅ `lib/state.dart`: KeyState enum + key lifecycle management
- ✅ `lib/src/e1_crypto.dart`: Abstract E1Crypto class (awaiting FRB bindings)
- ✅ `lib/src/ui/e1_publish_gate.dart`: UI widgets for P11 enforcement
- ⏳ FRB codegen: Will auto-generate `lib/src/rust/api/fabric.dart` with bindings

## FRB Codegen Process

The `flutter_rust_bridge` code generator runs as part of the build process:
1. Scans `fabric-kit/src/` for `pub` functions/methods
2. Generates Dart bindings in `lib/src/rust/api/` (automatically includes `fabric.dart`)
3. Creates FFI marshaling code for parameter passing and return values

**Trigger:** Run `flutter pub run build_runner build` to force regeneration

## Expected Generated Bindings

Once FRB re-gen completes, these will appear in `lib/src/rust/api/fabric.dart`:

### publish_encrypted()

```dart
/// Encrypt plaintext with the household content key and publish to a sealed topic.
///
/// # Arguments
/// * `topic`: Topic name (must start with `qr.view/` for sealed topics)
/// * `contentKey`: 32-byte household symmetric key
/// * `keyId`: 16-byte key identifier (persisted in frame header)
/// * `plaintext`: Payload to encrypt
///
/// # Returns
/// PublishReceipt with message_id and server_time_ms
///
/// # Throws
/// FabricError if encryption fails or validation fails
Future<PublishReceipt> publishEncrypted({
  required String topic,
  required Uint8List contentKey,
  required Uint8List keyId,
  required Uint8List plaintext,
});
```

### decrypt_if_sealed()

```dart
/// Decrypt a sealed frame (QRE1 ciphertext).
///
/// # Arguments
/// * `frame`: The QRE1 frame bytes from the wire
/// * `contentKey`: 32-byte household symmetric key
/// * `topic`: Topic this was received on (for AAD binding verification)
/// * `senderDeviceId`: Sender device ID (for AAD binding verification)
///
/// # Returns
/// Plaintext bytes (the decrypted payload)
///
/// # Throws
/// FabricError if:
/// - Frame is missing P22 sentinel ("qr.seal/box" expected)
/// - AEAD authentication fails (wrong key or tampered ciphertext)
/// - AAD binding fails (topic or sender mismatch)
/// - Epoch mismatch (key rotated, cannot decrypt)
Future<Uint8List> decryptIfSealed({
  required Uint8List frame,
  required Uint8List contentKey,
  required String topic,
  required String senderDeviceId,
});
```

## Integration Steps

### Step 1: Update E1Crypto to use generated bindings

Once `fabric.dart` exists, update `lib/src/e1_crypto.dart`:

```dart
import 'rust/api/fabric.dart';

abstract class E1Crypto {
  /// Encrypt and publish (uses generated publishEncrypted)
  static Future<PublishReceipt> publishEncrypted({
    required String topic,
    required Uint8List contentKey,
    required Uint8List keyId,
    required Uint8List plaintext,
  }) => publishEncrypted(
    topic: topic,
    contentKey: contentKey,
    keyId: keyId,
    plaintext: plaintext,
  );

  /// Decrypt sealed frame (uses generated decryptIfSealed)
  static Future<Uint8List> decryptIfSealed({
    required Uint8List frame,
    required Uint8List contentKey,
    required String topic,
    required String senderDeviceId,
  }) => decryptIfSealed(
    frame: frame,
    contentKey: contentKey,
    topic: topic,
    senderDeviceId: senderDeviceId,
  );
}
```

### Step 2: Wire E1PublishGate to call publishEncrypted

In the compose/publish UI (e.g., `screens/send_screen.dart` or similar):

```dart
E1PublishGate(
  builder: (context, keyState, isReadyToPublish, _) {
    return E1PublishButton(
      button: FloatingActionButton(
        onPressed: isReadyToPublish ? _onPublish : null,
        child: const Icon(Icons.send),
      ),
      onPressed: _onPublish,
    );
  },
)

Future<void> _onPublish() async {
  final state = context.read<AppState>();
  
  // Validate key is ready (P11)
  if (state.keyState != KeyState.keyResolved || 
      state.householdContentKey == null) {
    _showError("Content key not ready");
    return;
  }

  try {
    // Call fabric-kit via FRB
    final receipt = await E1Crypto.publishEncrypted(
      topic: 'qr.view/household/messages',
      contentKey: Uint8List.fromList(state.householdContentKey!),
      keyId: state.householdKeyId ?? Uint8List(16), // TODO: source key_id
      plaintext: _messageText.codeUnits,
    );
    
    _showSuccess("Message sent (${receipt.messageId})");
    _messageController.clear();
  } catch (e) {
    _showError("Publish failed: $e");
  }
}
```

### Step 3: Integrate decrypt into subscription handler

In the subscription/delivery handler (e.g., `screens/chat_screen.dart` or `state.dart`):

```dart
void _handleDelivery(Delivery delivery) async {
  final state = context.read<AppState>();
  
  // Skip if not a sealed frame
  if (delivery.payloadType != 'qr.seal/box') {
    // Handle plaintext delivery normally
    return;
  }

  // Key not ready; skip decryption (user will re-request when ready)
  if (state.keyState != KeyState.keyResolved || 
      state.householdContentKey == null) {
    print('Received sealed message but key not ready; skipping');
    return;
  }

  try {
    // Decrypt via FRB
    final plaintext = await E1Crypto.decryptIfSealed(
      frame: delivery.bytes,
      contentKey: Uint8List.fromList(state.householdContentKey!),
      topic: delivery.topic,
      senderDeviceId: delivery.senderDeviceId,
    );
    
    // Handle decrypted payload
    _showMessage(
      topic: delivery.topic,
      payload: plaintext,
      sender: delivery.senderDeviceId,
    );
  } catch (e) {
    // Decrypt failed; log and skip
    print('Decrypt failed: $e');
    _showError('Could not decrypt message from ${delivery.senderDeviceId}');
  }
}
```

## Key ID Management (QR-142 prerequisite)

The `keyId` parameter in `publishEncrypted()` must:
- Be 16 bytes (per §3.5)
- Be derived from CSPRNG, **not** from key material
- Be stable across rotations so devices can track epoch

**TODO:** Once QR-142 lands (hub epoch storage + key_id tracking), integrate:
```dart
final keyId = state.householdKeyId ?? Uint8List(16);
```

Currently, use placeholder all-zeros `Uint8List(16)`.

## Testing Integration

### Unit Tests

```dart
// Test E1PublishGate blocks when key not resolved
testWidgets('E1PublishButton disabled when keyState == keyPending', (tester) async {
  final state = AppState(...);
  state.keyState = KeyState.keyPending;
  
  await tester.pumpWidget(
    ChangeNotifierProvider.value(
      value: state,
      child: E1PublishButton(
        button: ElevatedButton(onPressed: () {}, child: Text('Send')),
        onPressed: () { fail('Should not call onPressed'); },
      ),
    ),
  );

  expect(find.byType(Opacity), findsOneWidget); // Disabled state
  await tester.tap(find.byType(ElevatedButton));
  // Verify onPressed NOT called
});
```

### Integration Tests

```dart
// Test end-to-end publish → receive → decrypt
testWidgets('E1 round-trip: publish encrypted, receive, decrypt', (tester) async {
  // 1. Resolve key state
  final state = AppState.fromPrefs(...);
  state.householdContentKey = Uint8List.fromList([42] * 32);
  state.keyState = KeyState.keyResolved;

  // 2. Publish encrypted message
  final receipt = await E1Crypto.publishEncrypted(
    topic: 'qr.view/household/test',
    contentKey: state.householdContentKey!,
    keyId: Uint8List(16),
    plaintext: 'Hello, E2E!'.codeUnits,
  );

  // 3. Simulate receiving the ciphertext
  final delivery = Delivery(
    messageId: receipt.messageId,
    topic: 'qr.view/household/test',
    payloadType: 'qr.seal/box', // P22 sentinel
    bytes: /* ciphertext from wire */,
    senderDeviceId: 'device-alice',
  );

  // 4. Decrypt
  final plaintext = await E1Crypto.decryptIfSealed(
    frame: delivery.bytes,
    contentKey: state.householdContentKey!,
    topic: delivery.topic,
    senderDeviceId: delivery.senderDeviceId,
  );

  expect(plaintext, 'Hello, E2E!'.codeUnits);
});
```

## Proof Obligations

### P22: Payload type sentinel
- ✅ Enforced by `fabric-kit/src/client.rs`: `publish_encrypted()` unconditionally sets `payload_type="qr.seal/box"`
- ✅ Verified in Dart: Check `delivery.payloadType == 'qr.seal/box'` before calling `decryptIfSealed()`

### P11: KEY_PENDING blocks publish
- ✅ Enforced in Dart: `E1PublishGate` and `E1PublishButton` check `keyState != keyPending`
- ✅ Caller responsibility: App checks key state before calling `publishEncrypted()`

### P13: Epoch rotation fail-closed (QR-142)
- ⏳ Implemented in Dart: `decryptIfSealed()` will fail if epoch in frame doesn't match current device epoch
- TODO: Coordinate with QR-142 schema to finalize epoch field

## Migration Path

### Phase 1 (Current)
1. ✅ Rust E1 implementation complete
2. ✅ Dart key state management complete
3. ✅ UI gate widgets complete
4. ⏳ FRB codegen to expose bindings

### Phase 2 (Waiting on FRB re-gen)
1. Update E1Crypto to use generated bindings
2. Wire E1PublishGate to call publishEncrypted()
3. Integrate decrypt into subscription handler
4. Add unit/integration tests

### Phase 3 (Waiting on QR-142 + live-verify)
1. Implement QR-142 epoch storage on hub
2. Integrate key_id tracking in Dart/Rust
3. Live-verify E0 → E1 flow on staging hub
4. Finalize P13 (epoch rotation fail-closed)

## Open Questions

1. **key_id source:** Currently using placeholder `Uint8List(16)`. Should come from hub via /keys/request (QR-142).
2. **Epoch value:** Currently hardcoded to 0. Will rotate via QR-142 and QR-143 (key rotation endpoints).
3. **AAD binding:** Currently topic + sender_device_id. Adequate, or extend with timestamp?
4. **Nonce collision:** Fresh per-frame via CSPRNG. No tracking needed; XChaCha20 96-bit space is adequate.

## References

- `encryption.md` §6.1: QRE1 frame format (52-byte header)
- `encryption.md` §6.3: AAD binding (topic + sender_device_id)
- `fabric-kit/src/payload.rs`: encode_frame/decode_frame implementation
- `fabric-kit/src/client.rs`: publish_encrypted/decrypt_if_sealed API
- `lib/src/e1_crypto.dart`: Abstract Dart API
- `lib/src/ui/e1_publish_gate.dart`: UI enforcement widgets
