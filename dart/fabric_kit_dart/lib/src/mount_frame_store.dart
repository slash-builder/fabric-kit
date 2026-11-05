// The Courier half of §2.7's "fold the shared frames" algorithm — and, per
// §0.3 Finding C, the ONLY substrate every mold has to work with here
// (there is no `walk`, no point `read`; only `qr.view/patch` deliveries
// under a mount that happens to be shared). One instance lives on
// the session and every mold section reads from it; nothing else touches
// `qr.view/patch` deliveries directly.
//
// Deliberately generic over "mount" — it doesn't know or care whether a
// mount is a service Courier itself installed (`state.dart`'s
// `installedServices`) or one it merely observes frames for (a service
// installed by hand outside Courier, `/system`, `/hello`) — that's exactly
// what makes M1 ("never block") concrete for QR-106: a mount with frames
// gets a section regardless of how Courier learned about it.

import 'dart:async';
import 'dart:convert';

import 'bridge.dart';
import 'notifier.dart';

/// One path's last-known value, folded from `qr.view/patch` deliveries.
class PathFrame {
  const PathFrame({
    required this.path,
    required this.value,
    required this.updatedAt,
    required this.snapshot,
  });

  final String path;
  final dynamic value;
  final DateTime updatedAt;

  /// §3.4 — read from the wire today, previously ignored entirely. True on
  /// a delivery whose `snapshot` field is `true` — the evidence that
  /// distinguishes "connected, nothing has happened yet" (`liveIdle`) from
  /// "never connected" (`loading`), with zero protocol change.
  final bool snapshot;
}

/// Parse one `qr.view/patch` delivery body. Returns null for anything that
/// isn't a well-formed patch frame (malformed/unrelated deliveries are
/// skipped, not fatal — matches `ha_devices_screen.dart`'s existing
/// `_parsePatch` discipline).
({String path, dynamic value, bool snapshot})? parsePatchBody(String body) {
  try {
    final decoded = jsonDecode(body);
    if (decoded is! Map<String, dynamic>) return null;
    final path = decoded['path'];
    if (path is! String || !path.startsWith('/')) return null;
    return (
      path: path,
      value: decoded['value'],
      snapshot: decoded['snapshot'] == true,
    );
  } catch (_) {
    return null;
  }
}

String mountOf(String path) {
  final segments = path.split('/').where((s) => s.isNotEmpty);
  return segments.isEmpty ? '' : segments.first;
}

/// Folds every `qr.view/patch` delivery this device has seen, keyed by
/// mount then full path. A [FabricNotifier] so a host can forward changes into
/// its own `ChangeNotifier` (`store.addListener(notifyListeners)`).
class MountFrameStore extends FabricNotifier {
  final Map<String, Map<String, PathFrame>> _byMount = {};
  final Set<String> _everAnsweredMounts = {};

  StreamSubscription<FabricDelivery>? _sub;

  /// Wire this store to a [FabricSession]-shaped delivery stream. Idempotent —
  /// safe to call again after a reconnect (cancels the old subscription
  /// first) without double-folding.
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

  void _ingest(FabricDelivery event) {
    if (event.payloadType != 'qr.view/patch') return;
    final parsed = parsePatchBody(utf8.decode(event.bytes));
    if (parsed == null) return;
    final mount = mountOf(parsed.path);
    if (mount.isEmpty) return;
    _everAnsweredMounts.add(mount);
    final frames = _byMount.putIfAbsent(mount, () => {});
    frames[parsed.path] = PathFrame(
      path: parsed.path,
      value: parsed.value,
      updatedAt: DateTime.now(),
      snapshot: parsed.snapshot,
    );
    notifyListeners();
  }

  /// True once ANY frame has ever arrived for [mount] — the `everAnswered`
  /// input `resolveState` needs (distinguishes `loading` from every other
  /// state).
  bool everAnswered(String mount) => _everAnsweredMounts.contains(mount);

  /// Every path currently known under [mount], keyed by full path
  /// (`/jellyfin/sessions`, not just `sessions`).
  Map<String, PathFrame> framesFor(String mount) =>
      Map.unmodifiable(_byMount[mount] ?? const {});

  /// One specific path's frame, or null if never seen. [relativePath] is
  /// relative to the mount (`sessions`, not `/jellyfin/sessions`).
  PathFrame? frame(String mount, String relativePath) =>
      _byMount[mount]?['/$mount/$relativePath'];

  /// Every mount this device has ever received a frame for — the union
  /// half of QR-106's section list (the other half is
  /// the host's installed-services list, for a freshly-installed service with no
  /// frames yet).
  Set<String> get observedMounts => Set.unmodifiable(_everAnsweredMounts);

  @override
  void dispose() {
    _sub?.cancel();
    super.dispose();
  }
}
