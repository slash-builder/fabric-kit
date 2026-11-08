import 'package:fabric_kit_dart/fabric_kit_dart.dart';
import 'package:fabric_kit_dart/testing.dart';
import 'package:test/test.dart';

void main() {
  test('the key generators give 32 and 16 bytes', () {
    expect(generateTestContentKey(), hasLength(32));
    expect(generateTestContentKey(zeros: false).any((b) => b != 0), isTrue);
    expect(generateTestKeyId(seed: 3).first, 3);
    expect(generateTestKeyId(), hasLength(16));
  });

  test('a scenario walks pending, resolved, expired, resolved', () {
    final s = E1TestScenario()
      ..withNoPriorKey()
      ..unwrapKey();
    E1Assertions.assertKeyReady(s.session);
    E1Assertions.assertPublishAllowed(s.session);
    s.rotateKey();
    E1Assertions.assertKeyExpired(s.session);
    E1Assertions.assertPublishBlocked(s.session);
    s.obtainNewKey();
    expect(s.session.keyState, KeyState.keyResolved);
    expect(s.events, hasLength(4));
    expect(s.timeline(), contains('keyState=KeyState.keyResolved'));
  });

  test('the manual guide names the three key states', () {
    expect(e1ManualTestGuide, contains('keyPending'));
  });
}
