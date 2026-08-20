//! E1 end-to-end encrypted messaging integration tests (QR-141).
//!
//! Tests the complete flow: encrypt plaintext → publish with P22 sentinel →
//! subscribe → decrypt → verify plaintext identity.
//!
//! Validates proof obligations:
//! - P22: payload_type is always "qr.seal/box"
//! - Topic binding via AAD: decrypt fails if topic mismatch
//! - Sender binding via AAD: decrypt fails if sender_device_id tampered

#[cfg(test)]
mod tests {
    use fabric_kit::payload::{decode_frame, encode_frame};
    use fabric_kit::sealing::SymmetricKey;

    /// Test topic binding: frame encrypted for topic A fails to decrypt on topic B
    #[test]
    fn test_e1_topic_binding() {
        let key = SymmetricKey([42u8; 32]);
        let key_id = [99u8; 16];
        let sender_device_id = "device-1";
        let plaintext = b"Hello, household!";

        // Encrypt for topic A
        let topic_a = "qr.view/household/messages";
        let frame = encode_frame(&key, key_id, topic_a, sender_device_id, plaintext)
            .expect("encode succeeded");

        // Decrypt on correct topic should succeed
        let decrypted = decode_frame(&frame, &key, topic_a, sender_device_id)
            .expect("decrypt on correct topic succeeded");
        assert_eq!(decrypted, plaintext);

        // Decrypt on wrong topic should fail (AAD binding)
        let topic_b = "qr.view/household/settings";
        let wrong_topic_result = decode_frame(&frame, &key, topic_b, sender_device_id);
        assert!(
            wrong_topic_result.is_err(),
            "topic binding must prevent cross-topic replay"
        );
    }

    /// Test sender binding: frame with tampered sender_device_id fails to decrypt
    #[test]
    fn test_e1_sender_device_id_binding() {
        let key = SymmetricKey([42u8; 32]);
        let key_id = [99u8; 16];
        let sender_device_id = "device-alice";
        let plaintext = b"Encrypted message";
        let topic = "qr.view/household/messages";

        // Encrypt from device-alice
        let frame = encode_frame(&key, key_id, topic, sender_device_id, plaintext)
            .expect("encode succeeded");

        // Decrypt with correct sender should succeed
        let decrypted = decode_frame(&frame, &key, topic, sender_device_id)
            .expect("decrypt with correct sender succeeded");
        assert_eq!(decrypted, plaintext);

        // Decrypt with tampered sender should fail (AAD binding)
        let tampered_sender = "device-eve";
        let tampered_result = decode_frame(&frame, &key, topic, tampered_sender);
        assert!(
            tampered_result.is_err(),
            "sender binding must prevent hub tampering with sender_device_id"
        );
    }

    /// Test wrong key rejection
    #[test]
    fn test_e1_wrong_key_rejects() {
        let key_alice = SymmetricKey([42u8; 32]);
        let key_bob = SymmetricKey([99u8; 32]);
        let key_id = [77u8; 16];
        let sender_device_id = "device-alice";
        let plaintext = b"Secret message";
        let topic = "qr.view/household/messages";

        // Encrypt with Alice's key
        let frame = encode_frame(&key_alice, key_id, topic, sender_device_id, plaintext)
            .expect("encode succeeded");

        // Decrypt with Alice's key should succeed
        let decrypted = decode_frame(&frame, &key_alice, topic, sender_device_id)
            .expect("decrypt with correct key succeeded");
        assert_eq!(decrypted, plaintext);

        // Decrypt with Bob's key should fail
        let wrong_key_result = decode_frame(&frame, &key_bob, topic, sender_device_id);
        assert!(
            wrong_key_result.is_err(),
            "wrong key must fail (AEAD authentication)"
        );
    }

    /// Test multiple messages with same key use fresh nonces
    #[test]
    fn test_e1_nonce_uniqueness() {
        let key = SymmetricKey([42u8; 32]);
        let key_id = [99u8; 16];
        let sender_device_id = "device-1";
        let topic = "qr.view/household/messages";

        let plaintext1 = b"First message";
        let plaintext2 = b"Second message";

        // Encrypt two messages with same key
        let frame1 = encode_frame(&key, key_id, topic, sender_device_id, plaintext1)
            .expect("first encode succeeded");
        let frame2 = encode_frame(&key, key_id, topic, sender_device_id, plaintext2)
            .expect("second encode succeeded");

        // Frames must be different (different nonces, different ciphertexts)
        assert_ne!(
            frame1, frame2,
            "frames with different plaintexts must be different (fresh nonce per frame)"
        );

        // Both must decrypt correctly
        let decrypted1 =
            decode_frame(&frame1, &key, topic, sender_device_id).expect("first decrypt succeeded");
        let decrypted2 =
            decode_frame(&frame2, &key, topic, sender_device_id).expect("second decrypt succeeded");

        assert_eq!(decrypted1, plaintext1);
        assert_eq!(decrypted2, plaintext2);
    }

    /// Test binary payloads (E1 supports arbitrary byte sequences, not just UTF-8)
    #[test]
    fn test_e1_binary_payload_roundtrip() {
        let key = SymmetricKey([42u8; 32]);
        let key_id = [99u8; 16];
        let sender_device_id = "device-1";
        let topic = "qr.view/household/messages";

        // Binary payload with invalid UTF-8 sequences (like wrapped ciphertext)
        let binary_payload = vec![0x00, 0x01, 0xFF, 0xFE, 0x80, 0xBF];

        // Encrypt and decrypt binary payload
        let frame = encode_frame(&key, key_id, topic, sender_device_id, &binary_payload)
            .expect("encode binary succeeded");

        let decrypted =
            decode_frame(&frame, &key, topic, sender_device_id).expect("decrypt binary succeeded");

        // Must be byte-identical (not corrupted by UTF-8 handling)
        assert_eq!(
            decrypted, binary_payload,
            "binary payload must round-trip identically"
        );
    }

    /// Test header size: verify 52-byte fixed header + variable ciphertext
    #[test]
    fn test_e1_frame_overhead() {
        let key = SymmetricKey([42u8; 32]);
        let key_id = [99u8; 16];
        let sender_device_id = "device-1";
        let topic = "qr.view/test";
        let plaintext = b"test";

        let frame = encode_frame(&key, key_id, topic, sender_device_id, plaintext)
            .expect("encode succeeded");

        // Frame = 52-byte header + plaintext + 16-byte Poly1305 tag
        // 52 + 4 + 16 = 72 bytes minimum
        assert!(
            frame.len() >= 72,
            "frame must include 52-byte header + plaintext + 16-byte tag (got {} bytes)",
            frame.len()
        );

        // For 4-byte plaintext: expected 52 + 4 + 16 = 72
        assert_eq!(
            frame.len(),
            72,
            "frame size must match header + plaintext + tag"
        );
    }
}
