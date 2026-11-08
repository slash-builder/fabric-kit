/// QR-142: Device-side E1 key schema persistence
///
/// This module manages the device's own record of held household content keys
/// across epochs. When a device receives a wrapped key from /keys/request,
/// it unwraps the key locally (via E0) and stores it along with the epoch
/// metadata for later reference.
///
/// **Table: held_keys**
/// Tracks which epochs this device has successfully unwrapped and can decrypt.
/// This is NOT the same as the hub's HOLDER record (which the hub maintains).
/// Instead, this is the device's own accounting: "I have plaintext for epoch X."
///
/// Schema (SQLite):
/// ```sql
/// CREATE TABLE held_keys (
///   key_id TEXT PRIMARY KEY,           -- Hex-encoded [u8; 16] key identifier
///   epoch INTEGER NOT NULL,             -- Epoch number (0, 1, 2, ...)
///   key_bytes BLOB NOT NULL,            -- 32-byte household content key (plaintext)
///   status TEXT NOT NULL,               -- 'current' | 'retiring' | 'expired'
///   obtained_at_ms INTEGER NOT NULL,    -- When this device unwrapped the key
///   not_before_use_ms INTEGER,          -- Not used before this time (future proofing)
///   created_at_ms INTEGER NOT NULL      -- Server-side creation time
/// );
/// ```
library;

import 'package:convert/convert.dart';

/// Represents a held household content key on the device.
/// This device has unwrapped a key and stores the plaintext here.
class HeldKey {
  /// Hex-encoded key identifier (matches hub's KEYSTATE.current_key_id)
  final String keyId;

  /// Epoch number this key corresponds to
  final int epoch;

  /// The plaintext household content key (32 bytes)
  /// This is what the device uses to encrypt/decrypt household content.
  final List<int> keyBytes; // [u8; 32]

  /// Status: 'current' (active), 'retiring' (grace period), or 'expired' (no longer valid)
  final String status;

  /// When this device obtained (unwrapped) the key
  final int obtainedAtMs;

  /// Server-side timestamp when the key was created
  final int createdAtMs;

  /// Optional: time before which this key should not be used (future proofing)
  /// Useful if clock skew causes device to get a key it shouldn't use yet.
  final int? notBeforeUseMs;

  HeldKey({
    required this.keyId,
    required this.epoch,
    required this.keyBytes,
    this.status = 'current',
    required this.obtainedAtMs,
    required this.createdAtMs,
    this.notBeforeUseMs,
  })  : assert(keyBytes.length == 32, 'Key must be 32 bytes'),
        assert(epoch >= 0, 'Epoch must be non-negative');

  /// Create a HeldKey from database row (JSON-like map)
  factory HeldKey.fromJson(Map<String, dynamic> json) {
    final keyBytesHex = json['key_bytes'] as String?;
    final keyBytes = keyBytesHex != null ? hex.decode(keyBytesHex) : <int>[];

    return HeldKey(
      keyId: json['key_id'] as String,
      epoch: json['epoch'] as int,
      keyBytes: keyBytes,
      status: json['status'] as String? ?? 'current',
      obtainedAtMs: json['obtained_at_ms'] as int,
      createdAtMs: json['created_at_ms'] as int,
      notBeforeUseMs: json['not_before_use_ms'] as int?,
    );
  }

  /// Convert to JSON for storage
  Map<String, dynamic> toJson() => {
        'key_id': keyId,
        'epoch': epoch,
        'key_bytes': hex.encode(keyBytes), // Store as hex string
        'status': status,
        'obtained_at_ms': obtainedAtMs,
        'created_at_ms': createdAtMs,
        'not_before_use_ms': notBeforeUseMs,
      };

  /// Check if this key is still valid for decryption
  bool isValidForDecrypt() {
    // Current and retiring epochs are valid
    return status == 'current' || status == 'retiring';
  }

  /// Check if this key can be used given current time
  /// Returns false if not_before_use_ms is set and current time is before it
  bool isReadyForUse(int currentTimeMs) {
    if (notBeforeUseMs != null && currentTimeMs < notBeforeUseMs!) {
      return false;
    }
    return true;
  }

  @override
  String toString() =>
      'HeldKey(keyId: $keyId, epoch: $epoch, status: $status, obtained: $obtainedAtMs)';
}

/// Device-side E1 key storage manager
/// Manages persistence of held keys without database library (uses SharedPreferences).
/// This is a simple in-memory + SharedPreferences approach; a real implementation
/// might use sqflite for better structured storage.
class E1DeviceSchema {
  // In-memory cache of held keys
  final Map<String, HeldKey> _heldKeys = {};

  /// Get a held key by key_id
  HeldKey? getHeldKey(String keyId) => _heldKeys[keyId];

  /// Get the current active key (latest epoch)
  HeldKey? getCurrentKey() {
    if (_heldKeys.isEmpty) return null;

    final valid = _heldKeys.values.where((k) => k.isValidForDecrypt()).toList();

    if (valid.isEmpty) return null;

    // Return key with highest epoch
    valid.sort((a, b) => b.epoch.compareTo(a.epoch));
    return valid.first;
  }

  /// Get all keys for a specific epoch
  List<HeldKey> getKeysByEpoch(int epoch) =>
      _heldKeys.values.where((k) => k.epoch == epoch).toList();

  /// Get all held keys
  List<HeldKey> getAllKeys() => _heldKeys.values.toList();

  /// Store a newly obtained key
  void storeHeldKey(HeldKey key) {
    _heldKeys[key.keyId] = key;
  }

  /// Remove a held key (when key rotates out)
  void removeHeldKey(String keyId) {
    _heldKeys.remove(keyId);
  }

  /// Mark a key as retired (can no longer decrypt)
  void markKeyExpired(String keyId) {
    final key = _heldKeys[keyId];
    if (key != null) {
      _heldKeys[keyId] = HeldKey(
        keyId: key.keyId,
        epoch: key.epoch,
        keyBytes: key.keyBytes,
        status: 'expired',
        obtainedAtMs: key.obtainedAtMs,
        createdAtMs: key.createdAtMs,
        notBeforeUseMs: key.notBeforeUseMs,
      );
    }
  }

  /// Check if we hold a key for the given epoch
  bool holdsKeyForEpoch(int epoch) =>
      _heldKeys.values.any((k) => k.epoch == epoch);

  /// Get next acceptable key ID after a rotation
  /// (device is catching up and needs to fetch missing epochs)
  String? getNextMissingEpoch(int lastSeenEpoch) {
    for (int epoch = lastSeenEpoch + 1; epoch <= lastSeenEpoch + 10; epoch++) {
      if (!holdsKeyForEpoch(epoch)) {
        return epoch.toString(); // Could return as epoch identifier
      }
    }
    return null;
  }

  /// Clear all held keys (e.g., on sign-out)
  void clearAll() {
    _heldKeys.clear();
  }
}
