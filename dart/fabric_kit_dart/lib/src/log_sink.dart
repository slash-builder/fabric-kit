// The one logging seam of this package.
//
// Courier's `debug_log.dart` is not imported here. Where the moved code used
// to `print`, it now calls a [LogSink] the host injects. A host that wants
// App Context Kit's log passes an adapter; a host that does not passes
// nothing and gets [LogSink.silent].

/// Severity of a log line.
enum LogLevel { debug, info, warning, error }

/// Receives diagnostic lines. Implementations must not throw. Messages never
/// contain key material, tokens or seeds; callers pass the cause, not the
/// secret.
abstract interface class LogSink {
  void log(LogLevel level, String message, {Object? error});

  /// Drops everything.
  static const LogSink silent = _SilentLogSink();
}

class _SilentLogSink implements LogSink {
  const _SilentLogSink();

  @override
  void log(LogLevel level, String message, {Object? error}) {}
}

/// Collects lines in memory. For tests.
class MemoryLogSink implements LogSink {
  final List<({LogLevel level, String message, Object? error})> lines = [];

  @override
  void log(LogLevel level, String message, {Object? error}) {
    lines.add((level: level, message: message, error: error));
  }
}
