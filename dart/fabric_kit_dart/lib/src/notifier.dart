// A pure-Dart change notifier with the same shape as Flutter's
// `ChangeNotifier` (`addListener`, `removeListener`, `notifyListeners`,
// `dispose`), so this package needs no Flutter SDK.
//
// A Flutter host forwards it into its own `ChangeNotifier` in one line:
// `session.addListener(notifyListeners)`.

/// Minimal observable. Listeners run synchronously, in registration order.
/// A listener added or removed while listeners are running takes effect on
/// the next notification, and a listener that throws does not stop the others
/// (the first error is rethrown after every listener has run).
class FabricNotifier {
  final List<void Function()> _listeners = [];
  bool _disposed = false;

  /// True once [dispose] has been called.
  bool get isDisposed => _disposed;

  /// True when at least one listener is registered.
  bool get hasListeners => _listeners.isNotEmpty;

  void addListener(void Function() listener) {
    if (_disposed) return;
    _listeners.add(listener);
  }

  void removeListener(void Function() listener) {
    _listeners.remove(listener);
  }

  /// Calls every listener. A no-op after [dispose].
  void notifyListeners() {
    if (_disposed) return;
    Object? firstError;
    StackTrace? firstStack;
    for (final listener in List<void Function()>.of(_listeners)) {
      if (!_listeners.contains(listener)) continue;
      try {
        listener();
      } catch (e, s) {
        firstError ??= e;
        firstStack ??= s;
      }
    }
    if (firstError != null) Error.throwWithStackTrace(firstError, firstStack!);
  }

  /// Drops every listener. Safe to call twice.
  void dispose() {
    _disposed = true;
    _listeners.clear();
  }
}
