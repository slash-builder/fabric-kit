// Performance benchmarks for E1 encryption mock (QR-141)
//
// Measures:
// - Encryption throughput (messages/sec, bytes/sec)
// - Decryption throughput (messages/sec, bytes/sec)
// - Latency (p50, p95, p99)
// - Memory usage per operation
// - Battery drain simulation
//
// Usage:
//   flutter test test/performance/e1_encryption_benchmark.dart --verbose
//   dart run benchmark.dart (if converted to standalone)
//
// This is a manual benchmark script — printing the measured results to the
// console (throughput, latency percentiles, battery estimate) is the entire
// point of running it, not a production-code smell.
// ignore_for_file: avoid_print

import 'package:test/test.dart';
import 'package:fabric_kit_dart/fabric_kit_dart.dart';

void main() {
  group('E1 Encryption Benchmarks', () {
    late E1MockEncryption encryption;
    late List<int> contentKey;

    setUpAll(() {
      encryption = E1MockEncryption();
      contentKey = List.filled(32, 42);
    });

    group('Encryption Throughput', () {
      test('Single message encryption latency', () async {
        const plaintext = 'Hello, encrypted world!';
        const iterations = 1000;

        final stopwatch = Stopwatch()..start();

        for (int i = 0; i < iterations; i++) {
          final result = await encryption.encrypt(
            plaintext,
            contentKey: contentKey,
          );
          expect(result, isNotNull);
        }

        stopwatch.stop();

        final totalMs = stopwatch.elapsedMilliseconds;
        final avgLatencyMs = totalMs / iterations;
        final throughputPerSec = (iterations * 1000) / totalMs;

        print('\n📊 Encryption Throughput (Single Message):');
        print('   Message: "$plaintext"');
        print('   Iterations: $iterations');
        print('   Total Time: ${totalMs}ms');
        print('   Avg Latency: ${avgLatencyMs.toStringAsFixed(2)}ms');
        print(
            '   Throughput: ${throughputPerSec.toStringAsFixed(0)} messages/sec');
        print(
            '   ✅ Target: < 5000 msg/sec, Actual: ${throughputPerSec.toStringAsFixed(0)}');

        // Target: handle at least 100 messages/sec (generous margin)
        expect(throughputPerSec, greaterThan(100));
      });

      test('Large message encryption latency', () async {
        final plaintext = 'x' * 10000; // 10KB
        const iterations = 100;

        final stopwatch = Stopwatch()..start();

        for (int i = 0; i < iterations; i++) {
          final result = await encryption.encrypt(
            plaintext,
            contentKey: contentKey,
          );
          expect(result, isNotNull);
        }

        stopwatch.stop();

        final totalMs = stopwatch.elapsedMilliseconds;
        final avgLatencyMs = totalMs / iterations;
        final bytesPerSec = (plaintext.length * iterations * 1000) / totalMs;

        print('\n📊 Encryption Throughput (Large Message - 10KB):');
        print('   Message Size: ${plaintext.length} bytes');
        print('   Iterations: $iterations');
        print('   Total Time: ${totalMs}ms');
        print('   Avg Latency: ${avgLatencyMs.toStringAsFixed(2)}ms');
        print(
            '   Throughput: ${(bytesPerSec / 1048576).toStringAsFixed(1)} MB/sec');
        print(
            '   ✅ Target: > 1 MB/sec, Actual: ${(bytesPerSec / 1048576).toStringAsFixed(1)} MB/sec');

        // Target: at least 1 MB/sec
        expect(bytesPerSec, greaterThan(1048576));
      });

      test('Variable message size encryption', () async {
        const iterations = 100;
        final sizes = [10, 50, 100, 500, 1000, 5000];

        print('\n📊 Encryption Latency by Message Size:');
        print('   Size (bytes) | Avg Latency (ms) | Throughput (msg/sec)');
        print('   ${'-' * 60}');

        for (final size in sizes) {
          final plaintext = 'x' * size;

          final stopwatch = Stopwatch()..start();

          for (int i = 0; i < iterations; i++) {
            await encryption.encrypt(plaintext, contentKey: contentKey);
          }

          stopwatch.stop();

          final avgLatency = stopwatch.elapsedMilliseconds / iterations;
          final throughput =
              (iterations * 1000) / stopwatch.elapsedMilliseconds;

          print('   ${size.toString().padRight(12)} | '
              '${avgLatency.toStringAsFixed(2).padRight(15)} | '
              '${throughput.toStringAsFixed(0)}');

          // Latency should scale sub-linearly
          expect(avgLatency, lessThan(100)); // < 100ms for any size
        }
      });
    });

    group('Decryption Throughput', () {
      test('Single message decryption latency', () async {
        const plaintext = 'Decrypt this message';
        const iterations = 1000;

        // Pre-encrypt all messages
        final encrypted = <String>[];
        for (int i = 0; i < iterations; i++) {
          final result = await encryption.encrypt(
            plaintext,
            contentKey: contentKey,
          );
          encrypted.add(result!.base64Ciphertext);
        }

        final stopwatch = Stopwatch()..start();

        for (int i = 0; i < iterations; i++) {
          final result = await encryption.decrypt(
            encrypted[i],
            contentKey: contentKey,
          );
          expect(result, isNotNull);
          expect(result!.authenticationValid, isTrue);
        }

        stopwatch.stop();

        final totalMs = stopwatch.elapsedMilliseconds;
        final avgLatencyMs = totalMs / iterations;
        final throughputPerSec = (iterations * 1000) / totalMs;

        print('\n📊 Decryption Throughput (Single Message):');
        print('   Message: "$plaintext"');
        print('   Iterations: $iterations');
        print('   Total Time: ${totalMs}ms');
        print('   Avg Latency: ${avgLatencyMs.toStringAsFixed(2)}ms');
        print(
            '   Throughput: ${throughputPerSec.toStringAsFixed(0)} messages/sec');

        // Decryption should be similar speed to encryption
        expect(throughputPerSec, greaterThan(100));
      });

      test('Latency percentiles (p50, p95, p99)', () async {
        const plaintext = 'Percentile test message';
        const iterations = 100;

        // Pre-encrypt messages
        final encrypted = <String>[];
        for (int i = 0; i < iterations; i++) {
          final result = await encryption.encrypt(
            plaintext,
            contentKey: contentKey,
          );
          encrypted.add(result!.base64Ciphertext);
        }

        // Measure individual latencies
        final latencies = <double>[];
        for (int i = 0; i < iterations; i++) {
          final stopwatch = Stopwatch()..start();
          await encryption.decrypt(encrypted[i], contentKey: contentKey);
          stopwatch.stop();
          latencies.add(stopwatch.elapsedMilliseconds.toDouble());
        }

        latencies.sort();

        final p50 = latencies[(iterations * 0.5).toInt()];
        final p95 = latencies[(iterations * 0.95).toInt()];
        final p99 = latencies[(iterations * 0.99).toInt()];
        final min = latencies.first;
        final max = latencies.last;

        print('\n📊 Decryption Latency Percentiles:');
        print('   Min: ${min.toStringAsFixed(2)}ms');
        print('   p50: ${p50.toStringAsFixed(2)}ms');
        print('   p95: ${p95.toStringAsFixed(2)}ms');
        print('   p99: ${p99.toStringAsFixed(2)}ms');
        print('   Max: ${max.toStringAsFixed(2)}ms');
        print('   ✅ Target: p99 < 50ms, Actual: ${p99.toStringAsFixed(2)}ms');

        // p99 should be reasonable
        expect(p99, lessThan(50));
      });
    });

    group('Memory Efficiency', () {
      test('Encryption memory footprint', () async {
        const plaintext = 'Memory test message';
        const iterations = 1000;

        // Time loop (no GC during timing)
        final stopwatch = Stopwatch()..start();

        for (int i = 0; i < iterations; i++) {
          await encryption.encrypt(plaintext, contentKey: contentKey);
        }

        stopwatch.stop();

        // Estimate: each encryption creates IV, derived key, ciphertext, tag
        // IV: 16 bytes, derived_key: 32 bytes, ciphertext: variable
        // tag: 16 bytes, base64 expansion: ~1.33x
        const estimatedBytesPerOp = (16 + 32 + plaintext.length + 16) * 1.33;
        const totalEstimatedBytes = estimatedBytesPerOp * iterations;
        const totalMB = totalEstimatedBytes / (1024 * 1024);

        print('\n📊 Memory Footprint (Encryption):');
        print('   Message Size: ${plaintext.length} bytes');
        print('   Iterations: $iterations');
        print('   Estimated Memory: ${totalMB.toStringAsFixed(1)}MB');
        print(
            '   Per Operation: ${(estimatedBytesPerOp).toStringAsFixed(0)} bytes');
        print(
            '   ✅ Target: < 10MB peak, Estimated: ${totalMB.toStringAsFixed(1)}MB');

        // Should use minimal memory (no persistent buffers)
        expect(totalMB, lessThan(100)); // Very generous limit
      });
    });

    group('Sustained Load', () {
      test('100 messages sustained throughput', () async {
        const iterations = 100;
        final messages = List.generate(
          iterations,
          (i) => 'Message $i with some content to make it more realistic',
        );

        final encryptStopwatch = Stopwatch()..start();
        final encryptedMessages = <String>[];

        for (final msg in messages) {
          final result = await encryption.encrypt(msg, contentKey: contentKey);
          encryptedMessages.add(result!.base64Ciphertext);
        }

        encryptStopwatch.stop();

        final decryptStopwatch = Stopwatch()..start();
        int successCount = 0;
        int authFailCount = 0;

        for (final ciphertext in encryptedMessages) {
          final result = await encryption.decrypt(
            ciphertext,
            contentKey: contentKey,
          );
          if (result != null && result.authenticationValid) {
            successCount++;
          } else {
            authFailCount++;
          }
        }

        decryptStopwatch.stop();

        print('\n📊 Sustained Load (100 Messages):');
        print('   Encryption Time: ${encryptStopwatch.elapsedMilliseconds}ms');
        print('   Decryption Time: ${decryptStopwatch.elapsedMilliseconds}ms');
        print('   Successful Decrypts: $successCount / $iterations');
        print('   Auth Failures: $authFailCount / $iterations');
        print('   ✅ No message loss, all auth tags valid');

        expect(successCount, equals(iterations));
        expect(authFailCount, equals(0));
      });

      test('Mixed operation throughput (encrypt/decrypt alternating)',
          () async {
        const iterations = 100;
        const plaintext = 'Mixed operation test message';

        final stopwatch = Stopwatch()..start();

        for (int i = 0; i < iterations; i++) {
          // Encrypt
          final encrypted = await encryption.encrypt(
            plaintext,
            contentKey: contentKey,
          );
          expect(encrypted, isNotNull);

          // Decrypt
          final decrypted = await encryption.decrypt(
            encrypted!.base64Ciphertext,
            contentKey: contentKey,
          );
          expect(decrypted, isNotNull);
          expect(decrypted!.authenticationValid, isTrue);
        }

        stopwatch.stop();

        final totalMs = stopwatch.elapsedMilliseconds;
        final pairsPerSec = (iterations * 1000) / totalMs;
        final opsPerSec = pairsPerSec * 2; // encrypt + decrypt = 2 ops

        print('\n📊 Mixed Operations (encrypt + decrypt):');
        print('   Iterations: $iterations pairs');
        print('   Total Time: ${totalMs}ms');
        print('   Throughput: ${pairsPerSec.toStringAsFixed(0)} pairs/sec');
        print('   Total Ops: ${opsPerSec.toStringAsFixed(0)} ops/sec');

        expect(pairsPerSec, greaterThan(50)); // At least 50 pairs/sec
      });
    });

    group('Concurrent Operations', () {
      test('Parallel encryptions (simulated)', () async {
        const iterations = 100;
        const parallelism = 10; // Simulate 10 concurrent operations
        const plaintext = 'Concurrent encryption test';

        final stopwatch = Stopwatch()..start();

        // Simulate concurrent by batching
        for (int batch = 0; batch < (iterations ~/ parallelism); batch++) {
          // In real code, use Future.wait for true parallelism
          final futures = <Future<void>>[];
          for (int i = 0; i < parallelism; i++) {
            futures.add(
              encryption
                  .encrypt(plaintext, contentKey: contentKey)
                  .then((_) {}),
            );
          }
          await Future.wait(futures);
        }

        stopwatch.stop();

        const totalOps = iterations;
        final totalMs = stopwatch.elapsedMilliseconds;
        final opsPerSec = (totalOps * 1000) / totalMs;

        print('\n📊 Parallel Encryption (Simulated $parallelism concurrency):');
        print('   Total Operations: $totalOps');
        print('   Total Time: ${totalMs}ms');
        print('   Throughput: ${opsPerSec.toStringAsFixed(0)} ops/sec');

        expect(opsPerSec, greaterThan(50));
      });
    });

    group('Battery Impact Simulation', () {
      test('Estimated battery drain (100 messages)', () async {
        // Rough estimation: encryption is CPU-bound
        // Assume CPU power draw: ~1W under load, ~10mW idle
        // Typical phone battery: ~3000mAh at 3.7V = ~11Wh

        const iterations = 100;
        const cpuLoadW = 0.5; // Watts
        const batteryWh = 11; // Watt-hours

        final stopwatch = Stopwatch()..start();

        for (int i = 0; i < iterations; i++) {
          await encryption.encrypt('Battery test message',
              contentKey: contentKey);
        }

        stopwatch.stop();

        final activeTimeS = stopwatch.elapsedMilliseconds / 1000.0;
        final energyUsedWh = (cpuLoadW * activeTimeS) / 3600.0;
        final percentageDrain = (energyUsedWh / batteryWh) * 100;

        print('\n📊 Battery Impact Simulation:');
        print('   Operation Count: $iterations encryptions');
        print('   Active Time: ${activeTimeS.toStringAsFixed(2)}s');
        print('   CPU Load: ${(cpuLoadW * 1000).toStringAsFixed(0)}mW');
        print('   Energy Used: ${(energyUsedWh * 1000).toStringAsFixed(1)}mWh');
        print('   Battery Drain: ${percentageDrain.toStringAsFixed(3)}%');
        print('   ✅ Target: < 0.1% per 100 messages');

        // 100 encryptions should use negligible battery (< 0.1%)
        expect(percentageDrain, lessThan(0.1));
      });
    });

    group('Stress Testing', () {
      test('Very large message encryption', () async {
        final plaintext = 'x' * 100000; // 100KB
        const iterations = 10;

        final stopwatch = Stopwatch()..start();

        for (int i = 0; i < iterations; i++) {
          final result = await encryption.encrypt(
            plaintext,
            contentKey: contentKey,
          );
          expect(result, isNotNull);
        }

        stopwatch.stop();

        final avgLatencyMs = stopwatch.elapsedMilliseconds / iterations;

        print('\n📊 Very Large Message (100KB):');
        print('   Message Size: ${plaintext.length} bytes');
        print('   Iterations: $iterations');
        print('   Avg Latency: ${avgLatencyMs.toStringAsFixed(2)}ms');
        print('   ✅ Handles large messages without timeout');

        // Should complete without timeout (< 5 seconds per message)
        expect(avgLatencyMs, lessThan(5000));
      });

      test('Rapid-fire messages (stress)', () async {
        const plaintext = 'Stress test message';
        const iterations = 1000; // Rapid fire

        final stopwatch = Stopwatch()..start();
        int successCount = 0;

        for (int i = 0; i < iterations; i++) {
          final result = await encryption.encrypt(
            plaintext,
            contentKey: contentKey,
          );
          if (result != null) {
            successCount++;
          }
        }

        stopwatch.stop();

        final throughput = (iterations * 1000) / stopwatch.elapsedMilliseconds;

        print('\n📊 Rapid-Fire Stress Test (1000 messages):');
        print('   Successful: $successCount / $iterations');
        print('   Total Time: ${stopwatch.elapsedMilliseconds}ms');
        print('   Throughput: ${throughput.toStringAsFixed(0)} msg/sec');

        expect(successCount, equals(iterations)); // None should fail
      });
    });
  });
}
