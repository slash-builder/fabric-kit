import 'package:fabric_kit_dart/fabric_kit_dart.dart';
import 'package:test/test.dart';

void main() {
  test('listeners run in order; removal and dispose stop them', () {
    final n = FabricNotifier();
    final seen = <int>[];
    void a() => seen.add(1);
    void b() => seen.add(2);
    n.addListener(a);
    n.addListener(b);
    expect(n.hasListeners, isTrue);
    n.notifyListeners();
    n.removeListener(a);
    n.notifyListeners();
    expect(seen, [1, 2, 2]);
    n.dispose();
    n.notifyListeners();
    n.dispose();
    expect(seen, [1, 2, 2]);
    expect(n.hasListeners, isFalse);
  });

  test(
      'a throwing listener does not stop the others; the first error is '
      'rethrown', () {
    final n = FabricNotifier();
    var ran = false;
    n.addListener(() => throw StateError('first'));
    n.addListener(() => ran = true);
    expect(n.notifyListeners, throwsStateError);
    expect(ran, isTrue);
  });

  test('a listener removed during notification is not called', () {
    final n = FabricNotifier();
    var second = 0;
    void secondListener() => second++;
    n.addListener(() => n.removeListener(secondListener));
    n.addListener(secondListener);
    n.notifyListeners();
    expect(second, 0);
  });
}
