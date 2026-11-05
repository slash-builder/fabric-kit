// The one rule every `walk` consumer must follow, on the Dart side.
//
// `qr_proto::Entry`'s own doc states it: resolve a child's address as
// `path_segment.as_deref().unwrap_or(&name)`, **never `name` directly**.
// `name` is a display title — user-editable, not unique, not URL-safe. Using
// it as an address is the exact bug that made a Jellyfin library walk
// address itself by a title someone could rename (fixed by `libraries.id_key`
// upstream), and would make a browsed item build `/Videos/BigBuckBunny/stream`
// instead of its GUID.
//
// Deliberately Dart rather than a bridge call: it is a choice between two
// strings the caller already holds, so crossing the FFI boundary for it would
// force `RustLib.init()` on every consumer — tests included — and buy
// nothing. `view.rs`'s `ViewEntry::address` carries the same rule for
// Rust-side use and is `#[frb(ignore)]` for this reason.
//
// Moved from Courier `lib/src/view_entry_address.dart`; the receiver is now the
// Kit's [FabricViewEntry], which the host's bridge adapter fills from the
// generated `ViewEntry`.

import 'bridge.dart' show FabricViewEntry;

extension ViewEntryAddress on FabricViewEntry {
  /// The path segment to descend with, or to build a resource from.
  String get address => pathSegment ?? name;
}
