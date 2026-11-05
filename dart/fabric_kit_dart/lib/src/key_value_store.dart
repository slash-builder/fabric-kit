// The slice of `SharedPreferences` the session needs, as an interface.
//
// The session persists its credentials, the pairing seeds and the E1 household
// content key through this. The host adapts whatever it already has
// (`SharedPreferences`, App Context Kit's settings, a keychain wrapper) in a
// few lines. Values the session stores here are secrets (bearer token, seeds,
// content key); a host that has a better place than plain preferences should
// back this interface with it. Where the secrets should live is
// security-engineer's call, not this package's.

/// Keys the session reads and writes. Kept here so a host that migrates its
/// storage knows every name.
abstract final class FabricPrefKeys {
  static const String hubUrl = 'hub_url';
  static const String bearerToken = 'bearer_token';
  static const String deviceId = 'device_id';
  static const String identitySeedHex = 'identity_seed_hex';
  static const String sealingKeypairSeedHex = 'sealing_keypair_seed_hex';
  static const String householdContentKeyHex = 'household_content_key_hex';
  static const String householdContentKeyIdHex = 'household_content_key_id_hex';
  static const String householdContentKeyEpoch = 'household_content_key_epoch';
  static const String householdContentKeyObtainedMs =
      'household_content_key_obtained_ms';
  static const String householdContentKeyCreatedMs =
      'household_content_key_created_ms';
}

abstract interface class FabricKeyValueStore {
  String? getString(String key);
  int? getInt(String key);
  Future<void> setString(String key, String value);
  Future<void> remove(String key);
}

/// A [FabricKeyValueStore] that keeps everything in memory.
class InMemoryKeyValueStore implements FabricKeyValueStore {
  InMemoryKeyValueStore([Map<String, Object>? initial])
      : values = {...?initial};

  final Map<String, Object> values;

  @override
  String? getString(String key) {
    final v = values[key];
    return v is String ? v : null;
  }

  @override
  int? getInt(String key) {
    final v = values[key];
    return v is int ? v : null;
  }

  @override
  Future<void> setString(String key, String value) async {
    values[key] = value;
  }

  @override
  Future<void> remove(String key) async {
    values.remove(key);
  }
}
