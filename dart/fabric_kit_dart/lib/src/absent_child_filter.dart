// Hides a `lastBuild` entry that would only lead to an error.
//
// The Jenkins mapping offers `lastBuild` under EVERY job node (the gateway
// lists a node's mapped children statically; it cannot know what the upstream
// object is). On a folder, an organisation folder, a multibranch project or a
// job that has never run, opening it fails - found 2026-10-04 on
// `additiveprime.pr` and `dlockamy`. Jenkins' own description of the node
// already says: a job object carries a non-null `lastBuild`; a folder has none.
//
// The same one read of the parent also tells us whether the `jobs` child is a
// dead end: a plain job (no `jobs` field) and an empty folder (`jobs: []`) both
// answer a `jobs` walk with an empty list, which looked like a broken folder.
//
// Pure Dart, no IO. The caller reads the parent node and passes the JSON text.
// Moved from Courier `lib/services/absent_child_filter.dart`.

import 'dart:convert';

import 'bridge.dart' show FabricViewEntry;

const String kLastBuildEntry = 'lastBuild';
const String kJobsEntry = 'jobs';

/// Whether [entries] contains a `lastBuild` child (so a probe is worthwhile).
bool offersLastBuild(List<FabricViewEntry> entries) =>
    entries.any((e) => e.name == kLastBuildEntry);

/// Drops `lastBuild` when [parentJson] (the parent node's own `read`) is a JSON
/// object whose `lastBuild` is absent or null. When the parent could not be
/// read or understood, nothing is hidden: better a link that may fail
/// (with a readable message) than a build that silently vanished.
List<FabricViewEntry> withoutAbsentLastBuild(
    List<FabricViewEntry> entries, String? parentJson) {
  if (parentJson == null) return entries;
  Object? decoded;
  try {
    decoded = jsonDecode(parentJson);
  } on FormatException {
    return entries;
  }
  if (decoded is! Map) return entries;
  if (decoded['lastBuild'] is Map) return entries;
  return [
    for (final e in entries)
      if (e.name != kLastBuildEntry) e,
  ];
}

/// Drops the `jobs` child when [parentJson] is a JSON object that has no
/// children to open: no `jobs` field (a plain job) or an empty list (a folder
/// nothing has been found in yet). Unreadable or odd parents hide nothing.
List<FabricViewEntry> withoutEmptyJobs(
    List<FabricViewEntry> entries, String? parentJson) {
  final decoded = _decodeObject(parentJson);
  if (decoded == null) return entries;
  final jobs = decoded['jobs'];
  if (jobs is List && jobs.isNotEmpty) return entries;
  return [
    for (final e in entries)
      if (e.name != kJobsEntry) e,
  ];
}

/// What to say when a node has nothing to open after the filters above, given
/// the node's own `read` ([parentJson]). Null when the parent is unreadable,
/// so the caller falls back to its generic empty text rather than guessing.
String? emptyNodeNote(String? parentJson) {
  final decoded = _decodeObject(parentJson);
  if (decoded == null) return null;
  final jobs = decoded['jobs'];
  if (jobs is List && jobs.isNotEmpty) {
    // Children exist, but the manifest maps a fixed number of levels
    // (organization folder -> repository -> branch/PR job) and this is the last.
    return 'This item contains more jobs, but this app can only browse three '
        'levels deep (organization, repository, branch). Open it in Jenkins '
        'to go further.';
  }
  if (jobs is List) {
    return 'This folder has no jobs in it. Jenkins may not have scanned it '
        'yet, or it found no repositories to build.';
  }
  return "This job hasn't run yet, so there is no build to show.";
}

Map<String, dynamic>? _decodeObject(String? json) {
  if (json == null) return null;
  Object? decoded;
  try {
    decoded = jsonDecode(json);
  } on FormatException {
    return null;
  }
  return decoded is Map<String, dynamic> ? decoded : null;
}
