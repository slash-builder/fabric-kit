// The registry exists to delete a text field, so the tests are about one
// question: given what the gateway actually broadcasts, can Courier answer
// "who hosts /jellyfin" without asking a human?

import 'dart:convert';

import 'package:fabric_kit_dart/fabric_kit_dart.dart';
import 'package:test/test.dart';

/// The real `qr.cluster/advertise` body, field-for-field from
/// `qr-gateway`'s `cluster.rs::Advertise` (serde, no rename_all, so the
/// keys are the snake_case field names as declared).
String advertise(String deviceId, List<String> hosted) => jsonEncode({
      'device_id': deviceId,
      'hosted': hosted,
      'at_ms': DateTime.now().millisecondsSinceEpoch,
      'util': null,
    });

void main() {
  group('parseAdvertiseBody', () {
    test('reads the real gateway advertise shape', () {
      final host = parseAdvertiseBody(
        advertise('4ddf0e3d-00b7-4f2a-84ec-ce75f4e4e556', ['/jellyfin']),
      );
      expect(host, isNotNull);
      expect(host!.deviceId, '4ddf0e3d-00b7-4f2a-84ec-ce75f4e4e556');
      expect(host.hosted, ['/jellyfin']);
    });

    test('tolerates every other payload on the shared topic', () {
      // This rides `account/<id>/broadcast` alongside qr.view/patch,
      // qr.view/invoke-result, signals and human correspondence. Anything
      // unparseable must be ignored, never throw.
      for (final body in [
        '{"path":"/ha/states/light.x","value":{}}',
        'not json at all',
        '[]',
        '{}',
        '{"device_id":""}',
        '{"hosted":["/jellyfin"]}', // no device_id -- unusable
      ]) {
        expect(parseAdvertiseBody(body), isNull, reason: 'body: $body');
      }
    });

    test('an advertise with no hosted mounts is still a live gateway', () {
      // A gateway with nothing mounted yet still announces itself; it just
      // hosts nothing. Dropping it would lose a device from the roster.
      final host = parseAdvertiseBody(advertise('gw-1', []));
      expect(host, isNotNull);
      expect(host!.hosted, isEmpty);
    });
  });

  group('normalizeMount', () {
    test('bare and prefixed mounts are the same key', () {
      // Mold code deals in bare names, the wire carries prefixes.
      expect(normalizeMount('jellyfin'), '/jellyfin');
      expect(normalizeMount('/jellyfin'), '/jellyfin');
      expect(normalizeMount('  jellyfin '), '/jellyfin');
      expect(normalizeMount(''), '');
    });
  });

  group('GatewayHost freshness', () {
    test('an advertise older than the window is not trusted', () {
      final now = DateTime.now();
      final stale = GatewayHost(
        deviceId: 'gw-1',
        hosted: const ['/jellyfin'],
        seenAt: now.subtract(kAdvertiseFreshFor * 2),
      );
      final fresh = GatewayHost(
        deviceId: 'gw-2',
        hosted: const ['/jellyfin'],
        seenAt: now,
      );
      expect(stale.isFreshAt(now), isFalse);
      expect(fresh.isFreshAt(now), isTrue);
    });

    test('the window spans several advertise rounds, not one', () {
      // cluster.rs re-advertises every 20s. A window at or below that would
      // make a single dropped frame look like an absent gateway.
      expect(kAdvertiseFreshFor.inSeconds, greaterThan(20 * 2));
    });
  });

  group('deviceHosting', () {
    // The registry folds a private stream, so these drive the resolution
    // logic through a store populated the same way `_ingest` would.
    GatewayHostRegistry registryWith(List<GatewayHost> hosts) {
      final r = GatewayHostRegistry();
      for (final h in hosts) {
        r.ingestForTest(h);
      }
      return r;
    }

    test('resolves the gateway that advertises the mount', () {
      final r = registryWith([
        GatewayHost(
            deviceId: 'gw-ha', hosted: const ['/ha'], seenAt: DateTime.now()),
        GatewayHost(
          deviceId: '4ddf0e3d',
          hosted: const ['/jellyfin'],
          seenAt: DateTime.now(),
        ),
      ]);
      expect(r.deviceHosting('/jellyfin'), '4ddf0e3d');
      expect(r.deviceHosting('jellyfin'), '4ddf0e3d', reason: 'bare name too');
      expect(r.deviceHosting('/ha'), 'gw-ha');
    });

    test('a mount nobody advertises resolves to null, never a guess', () {
      // The caller must be able to tell "no gateway here" from "this one" —
      // returning an arbitrary device would send a walk into the void and
      // surface as a timeout with no explanation.
      final r = registryWith([
        GatewayHost(
            deviceId: 'gw-1', hosted: const ['/ha'], seenAt: DateTime.now()),
      ]);
      expect(r.deviceHosting('/jellyfin'), isNull);
      expect(r.deviceHosting(''), isNull);
    });

    test('a stale gateway is not offered', () {
      final now = DateTime.now();
      final r = registryWith([
        GatewayHost(
          deviceId: 'gone',
          hosted: const ['/jellyfin'],
          seenAt: now.subtract(kAdvertiseFreshFor * 2),
        ),
      ]);
      expect(r.deviceHosting('/jellyfin', now: now), isNull);
    });

    test('when two gateways claim one mount, the freshest wins', () {
      // Real possibility the cluster layer arbitrates. This is a
      // display-time tiebreak, not an ownership ruling.
      final now = DateTime.now();
      final r = registryWith([
        GatewayHost(
          deviceId: 'older',
          hosted: const ['/jellyfin'],
          seenAt: now.subtract(const Duration(seconds: 30)),
        ),
        GatewayHost(
            deviceId: 'newer', hosted: const ['/jellyfin'], seenAt: now),
      ]);
      expect(r.deviceHosting('/jellyfin', now: now), 'newer');
    });

    test('liveHosts excludes the stale and orders newest first', () {
      final now = DateTime.now();
      final r = registryWith([
        GatewayHost(
            deviceId: 'a',
            hosted: const [],
            seenAt: now.subtract(const Duration(seconds: 5))),
        GatewayHost(deviceId: 'b', hosted: const [], seenAt: now),
        GatewayHost(
            deviceId: 'dead',
            hosted: const [],
            seenAt: now.subtract(kAdvertiseFreshFor * 3)),
      ]);
      expect(r.liveHosts(now: now).map((h) => h.deviceId), ['b', 'a']);
    });

    test('hostedMounts reports the household, bare and sorted', () {
      // The list Media/Services builds from. Bare names because mold code
      // deals in those; the wire carries prefixes.
      final now = DateTime.now();
      final r = registryWith([
        GatewayHost(
          deviceId: 'gw-a',
          hosted: const ['/jellyfin', '/ha'],
          seenAt: now,
        ),
        GatewayHost(deviceId: 'gw-b', hosted: const ['/jellyfin'], seenAt: now),
        GatewayHost(
          deviceId: 'dead',
          hosted: const ['/immich'],
          seenAt: now.subtract(kAdvertiseFreshFor * 2),
        ),
      ]);
      // Deduped across gateways, stale gateway's mounts excluded.
      expect(r.hostedMounts(now: now), ['ha', 'jellyfin']);
    });

    test('hostedMounts is empty when nothing is advertising', () {
      // Drives the "Nothing set up yet" empty state, which must not claim
      // an empty household while a gateway is announcing itself.
      expect(GatewayHostRegistry().hostedMounts(), isEmpty);
    });

    test('deviceHostingAny resolves a virtual path to a member host', () {
      // `/media` is not a mount and never appears in an advertise — the
      // gateway assembles it from the real mounts it hosts. So "who serves
      // /media" is "who hosts at least one member".
      final now = DateTime.now();
      final r = registryWith([
        GatewayHost(deviceId: 'gw-ha', hosted: const ['/ha'], seenAt: now),
        GatewayHost(
          deviceId: 'gw-media',
          hosted: const ['/jellyfin', '/immich'],
          seenAt: now,
        ),
      ]);
      expect(r.deviceHostingAny(['jellyfin', 'immich'], now: now), 'gw-media');
      // One member is enough — a household may run only one provider.
      expect(r.deviceHostingAny(['immich'], now: now), 'gw-media');
      // Nothing hosting any member resolves to null, never a guess.
      expect(r.deviceHostingAny(['sonarr'], now: now), isNull);
      expect(r.deviceHostingAny(const [], now: now), isNull);
    });

    test('deviceHostingAny ignores a stale gateway', () {
      final now = DateTime.now();
      final r = registryWith([
        GatewayHost(
          deviceId: 'gone',
          hosted: const ['/jellyfin'],
          seenAt: now.subtract(kAdvertiseFreshFor * 2),
        ),
      ]);
      expect(r.deviceHostingAny(['jellyfin'], now: now), isNull);
    });
  });
}
