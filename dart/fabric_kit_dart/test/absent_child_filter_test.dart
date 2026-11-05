// Regression, 2026-10-04: the browse list offered `lastBuild` on Jenkins
// folders (`additiveprime.pr`, `dlockamy`) where opening it only failed.
//
// Moved from Courier `test/absent_child_filter_test.dart`. The pure filter
// group moved; the 'browse screen' widget group drives `MediaBrowseScreen` and
// stays in Courier (it needs Flutter, provider and the screen).

import 'package:fabric_kit_dart/fabric_kit_dart.dart';
import 'package:test/test.dart';

FabricViewEntry entry(String name, {List<String> ops = const ['walk']}) =>
    FabricViewEntry(name: name, ops: ops, watchable: false);

List<FabricViewEntry> get listing => [
      entry('jobs'),
      entry('lastBuild', ops: ['read'])
    ];

void main() {
  group('withoutAbsentLastBuild', () {
    test('a folder (no lastBuild field) loses the entry', () {
      final out = withoutAbsentLastBuild(listing,
          '{"_class":"com.cloudbees.hudson.plugins.folder.Folder","jobs":[]}');
      expect(out.map((e) => e.name), ['jobs']);
    });

    test('a job that never ran (lastBuild null) loses the entry', () {
      final out = withoutAbsentLastBuild(listing, '{"lastBuild":null}');
      expect(out.map((e) => e.name), ['jobs']);
    });

    test('a job with a build keeps it', () {
      final out = withoutAbsentLastBuild(listing, '{"lastBuild":{"number":3}}');
      expect(out.map((e) => e.name), ['jobs', 'lastBuild']);
    });

    test('an unreadable or odd parent hides nothing', () {
      expect(withoutAbsentLastBuild(listing, null), hasLength(2));
      expect(withoutAbsentLastBuild(listing, '<html>'), hasLength(2));
      expect(withoutAbsentLastBuild(listing, '[1,2]'), hasLength(2));
    });

    test('a plain job and an empty folder lose the dead-end jobs entry', () {
      expect(
          withoutEmptyJobs(listing, '{"lastBuild":{"number":3}}')
              .map((e) => e.name),
          ['lastBuild']);
      expect(withoutEmptyJobs(listing, '{"jobs":[]}').map((e) => e.name),
          ['lastBuild']);
    });

    test('a folder with children keeps jobs; unreadable parents hide nothing',
        () {
      expect(
          withoutEmptyJobs(listing, '{"jobs":[{"name":"a"}]}')
              .map((e) => e.name),
          ['jobs', 'lastBuild']);
      expect(withoutEmptyJobs(listing, null), hasLength(2));
      expect(withoutEmptyJobs(listing, '<html>'), hasLength(2));
    });

    test('emptyNodeNote says why a node is empty, never guesses', () {
      expect(emptyNodeNote(null), isNull);
      expect(emptyNodeNote('<html>'), isNull);
      expect(emptyNodeNote('{"jobs":[]}'), contains('no jobs in it'));
      expect(emptyNodeNote('{"lastBuild":null}'), contains("hasn't run yet"));
      expect(emptyNodeNote('{"jobs":[{"name":"deep"}]}'),
          contains('three levels deep'));
    });

    test('offersLastBuild only when the entry exists', () {
      expect(offersLastBuild(listing), isTrue);
      expect(offersLastBuild([entry('jobs')]), isFalse);
    });
  });
}
