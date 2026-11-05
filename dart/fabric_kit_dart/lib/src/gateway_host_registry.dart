// Which household gateway hosts which mount — learned from the fabric, not
// typed by a human.
//
// The gateway has been broadcasting this the whole time. `cluster.rs`
// publishes `qr.cluster/advertise` every 20s on the *same*
// `account/<id>/broadcast` topic Courier already subscribes to, carrying
// `{device_id, hosted: ["/jellyfin", ...], at_ms, util}` — `hosted` is the
// gateway's active mount prefixes (`namespace.rs::mount_prefixes`).
//
// Nothing in Courier read it. So the first cut of remote browse made the
// operator paste a gateway device id into a text field — a value already
// arriving on the wire several times a minute. This store is that fix:
// fold the advertises, and let any screen that needs "who owns /jellyfin"
// ask instead of prompting.
//
// Deliberately a sibling of `MountFrameStore` rather than a branch inside
// it: that store folds `qr.view/patch` into per-path values and is about
// *state*, this one folds `qr.cluster/advertise` into per-mount ownership
// and is about *routing*. Same stream, same attach shape, different question.

import 'dart:async';
import 'dart:convert';

import 'package:meta/meta.dart';

import 'bridge.dart';
import 'notifier.dart';

/// How long an advertise stays trusted.
///
/// The gateway re-advertises every 20s (`cluster.rs`'s own cadence), so
/// three missed rounds is a real absence rather than one dropped frame.
/// Deliberately independent of the gateway's own `cluster::STALE_AFTER`:
/// that value governs *ownership failover between gateways*, a decision with
/// duplicate-execution stakes. This one only governs whether a phone still
/// offers to browse a box, so erring toward "still here" is the cheap
/// direction — a stale entry costs one timed-out request, not a double
/// execution.
const Duration kAdvertiseFreshFor = Duration(seconds: 60);

@immutable
class GatewayHost {
  const GatewayHost({
    required this.deviceId,
    required this.hosted,
    required this.seenAt,
  });

  final String deviceId;

  /// Mount prefixes this gateway reports serving, e.g. `/jellyfin`.
  final List<String> hosted;

  final DateTime seenAt;

  bool isFreshAt(DateTime now) => now.difference(seenAt) < kAdvertiseFreshFor;
}

/// Parse one `qr.cluster/advertise` body. Returns null for anything that
/// isn't one — tolerant by design, since this rides a shared topic whose
/// other payload types are none of this store's business.
@visibleForTesting
GatewayHost? parseAdvertiseBody(String body) {
  try {
    final decoded = jsonDecode(body);
    if (decoded is! Map) return null;
    final deviceId = decoded['device_id'];
    if (deviceId is! String || deviceId.isEmpty) return null;
    final hosted = decoded['hosted'];
    return GatewayHost(
      deviceId: deviceId,
      hosted: hosted is List ? hosted.whereType<String>().toList() : const [],
      seenAt: DateTime.now(),
    );
  } catch (_) {
    return null;
  }
}

/// Normalize a mount to its leading-slash form, so `jellyfin` and
/// `/jellyfin` are the same key. Callers pass whichever they hold — mold
/// code deals in bare mount names, the wire carries prefixes.
@visibleForTesting
String normalizeMount(String mount) {
  final trimmed = mount.trim();
  if (trimmed.isEmpty) return '';
  return trimmed.startsWith('/') ? trimmed : '/$trimmed';
}

class GatewayHostRegistry extends FabricNotifier {
  final Map<String, GatewayHost> _byDevice = {};
  StreamSubscription<FabricDelivery>? _sub;

  /// Wire to the same delivery stream `MountFrameStore` uses. Idempotent.
  void attach({
    required Iterable<FabricDelivery> backlog,
    required Stream<FabricDelivery> events,
  }) {
    _sub?.cancel();
    for (final event in backlog.toList().reversed) {
      _ingest(event);
    }
    _sub = events.listen(_ingest);
  }

  /// Inject a host directly. Test-only: the real path is [attach], which
  /// needs a live `FabricDelivery` stream, and the resolution logic below is
  /// what is actually worth pinning.
  @visibleForTesting
  void ingestForTest(GatewayHost host) {
    _byDevice[host.deviceId] = host;
    notifyListeners();
  }

  void _ingest(FabricDelivery event) {
    if (event.payloadType != 'qr.cluster/advertise') return;
    final host = parseAdvertiseBody(utf8.decode(event.bytes));
    if (host == null) return;
    _byDevice[host.deviceId] = host;
    notifyListeners();
  }

  /// The device id of a gateway currently advertising [mount], or null.
  ///
  /// Returns the **most recently seen** match when more than one gateway
  /// claims the same mount. That is a real possibility the cluster layer
  /// exists to arbitrate (`cluster.rs`'s claim/release/assign), and this
  /// store deliberately does not try to re-decide it — picking the freshest
  /// is a display-time tiebreak, not an ownership ruling. A caller that
  /// needs the authoritative owner should ask the cluster, not this cache.
  String? deviceHosting(String mount, {DateTime? now}) {
    final key = normalizeMount(mount);
    if (key.isEmpty) return null;
    final at = now ?? DateTime.now();
    GatewayHost? best;
    for (final host in _byDevice.values) {
      if (!host.hosted.contains(key)) continue;
      if (!host.isFreshAt(at)) continue;
      if (best == null || host.seenAt.isAfter(best.seenAt)) best = host;
    }
    return best?.deviceId;
  }

  /// The device id of a live gateway hosting **any** of [mounts].
  ///
  /// A virtual path like `/media` is not a mount and never appears in an
  /// advertise — the union is assembled by the gateway out of the real
  /// mounts it hosts. So "who serves `/media`" resolves to "who hosts at
  /// least one member of it", which is exactly this question.
  ///
  /// Freshest match wins, for the same display-time-tiebreak reason
  /// [deviceHosting] documents.
  String? deviceHostingAny(Iterable<String> mounts, {DateTime? now}) {
    final keys = mounts.map(normalizeMount).where((m) => m.isNotEmpty).toSet();
    if (keys.isEmpty) return null;
    final at = now ?? DateTime.now();
    GatewayHost? best;
    for (final host in _byDevice.values) {
      if (!host.isFreshAt(at)) continue;
      if (!host.hosted.any(keys.contains)) continue;
      if (best == null || host.seenAt.isAfter(best.seenAt)) best = host;
    }
    return best?.deviceId;
  }

  /// Every mount any live gateway currently advertises, as bare names
  /// (`jellyfin`, not `/jellyfin`), sorted.
  ///
  /// The household's real service list. Courier previously learned what
  /// existed from **local install records** plus mounts it had seen a
  /// `qr.view/patch` frame for — so a service installed from another
  /// device was invisible here until it happened to publish state. For
  /// Jellyfin that meant invisible until something was already playing,
  /// which is exactly backwards for a screen whose job is to start
  /// playback.
  List<String> hostedMounts({DateTime? now}) {
    final at = now ?? DateTime.now();
    final mounts = <String>{};
    for (final host in _byDevice.values) {
      if (!host.isFreshAt(at)) continue;
      for (final prefix in host.hosted) {
        final bare = prefix.startsWith('/') ? prefix.substring(1) : prefix;
        if (bare.isNotEmpty) mounts.add(bare);
      }
    }
    final sorted = mounts.toList()..sort();
    return List.unmodifiable(sorted);
  }

  /// Every gateway currently considered live, newest first — for a roster
  /// or a disambiguation prompt.
  List<GatewayHost> liveHosts({DateTime? now}) {
    final at = now ?? DateTime.now();
    final live = _byDevice.values.where((h) => h.isFreshAt(at)).toList()
      ..sort((a, b) => b.seenAt.compareTo(a.seenAt));
    return List.unmodifiable(live);
  }

  @override
  void dispose() {
    _sub?.cancel();
    super.dispose();
  }
}
