# ADR-0003: Flutter is the single presentation stack; Rust is the shared core and OS/compositor layer

**Status:** Proposed (Draft) — direction agreed in a design discussion on
2026-06-08; not yet ratified. Several sub-decisions are open (see **Open
Questions**). Written so we can resume cold and ratify after review.
**Date:** 2026-06-08
**Deciders:** Douglas Lockamy (Lockamy Studios). UI/OS architect TBD.
**Builds on:** ADR-0001 (wire contract is the portability boundary) and ADR-0002
(Quickring is one self-contained standard) — both establish "implementations
consume the standard, Rust owns the core." This ADR extends that split to the
*presentation* layer across the Kit ecosystem (Courier, the agent, DeviceNix
device surfaces, and BenixOS).

## Context

We already run a two-language architecture: **fabric-kit (Rust)** is the shared
SDK/core, and Flutter/Dart apps (the agent, Courier) are the UI, joined by
**flutter_rust_bridge (FRB)** — Dart UI calls into Rust logic. As we move toward
on-device surfaces (DeviceNix) and a full OS (**BenixOS**), a recurring question
arose: could we get a *write-once* UI/UX layer by building a **single Rust-based
rendering engine** for all UIs, leaving everything else in Flutter? And, more
pointedly, could a Rust lib *wrap the Flutter rendering engine* to render
Rust-defined UI while keeping Flutter's cross-platform reach?

Two facts frame the decision:

1. **"Wrap the Flutter engine from Rust" is not a real path.** Flutter's engine
   renders a widget tree defined in **Dart**; the engine sits downstream of the
   Dart framework. There is no supported way to hand the engine a Rust-defined
   UI tree. FRB only runs Dart→Rust (UI calling into logic), never the reverse.
   To render UI *from* Rust you must **replace** Flutter with a Rust-native GUI
   framework (Slint, Dioxus, makepad, egui, future Xilem/Vello), each bringing
   its own GPU/Skia renderer.
2. **Hardware tier is settled: GPU-class Linux.** BenixOS/DeviceNix target
   SoC-with-GPU and up — Raspberry Pi-class (ARM64) and amd64 mini/micro-ATX
   boards. This is decisively above the microcontroller regime where a
   Rust-native kit (Slint/LVGL) would be *required* by footprint. At GPU-class
   tier, Flutter runs well.

The strategic worry behind the question was a **"lonely Rust UI island"**: if
BenixOS needs native OS widgets and those are Rust, we'd have everything else in
Flutter with a Rust widget kit sitting by itself. This ADR resolves that worry.

## Decision (proposed)

**Flutter is the single presentation stack across every surface; Rust stays the
shared core and the OS/compositor/services layer. We do not build a Rust UI
rendering engine, and we do not wrap the Flutter engine in Rust.**

1. **One presentation stack.** Courier, the agent, DeviceNix device UIs, and the
   BenixOS shell are all Flutter. **fabric-kit (Rust)** remains the shared core
   via FRB. Two languages, each written once, at the seam that plays to its
   strength (Rust = behavior/protocol/state; Flutter = pixels/interaction).
2. **One shared widget vocabulary — Design Kit.** The "write-once UI/UX
   objects" live in a shared **Flutter package — `design_kit`, repo
   `lockamy-studios/design-kit`** (Lockamy Studios commons, tracked as epic
   **LS-42**; "Interface Kit" was an informal working alias) — that ships the
   **Digital Zen** design system as code (theme + reusable widgets + interaction
   patterns: typography, palette, the Golden Tab semantic-dot, household-surface
   primitives). Every Flutter surface consumes it. Canonical token values are
   sourced from the **`lockamy-studios/digital-zen`** repo, which holds both a
   Dart and a Rust side kept in lockstep by a token-parity script — so the same
   design tokens are available to native (Rust) widgets too (see §5 / the
   BenixOS shell). This package is the concrete artifact that delivers "write
   the UI once."
3. **Flutter on embedded Linux runs via a custom embedder, not the desktop GTK
   embedder.** The engine is portable C++ behind the **Embedder API**; we target
   embedded with:
   - **flutter-pi** — DRM/KMS + GLES, no desktop environment, boots straight to
     one app. (Despite the name it runs on any DRM/KMS Linux, incl. amd64.)
   - **Sony `flutter-embedded-linux` (eLinux)** — Wayland or DRM backends; the
     more production-grade option and the one used when a compositor is present.
   - **meta-flutter (Yocto)** to build either into a BenixOS image; both ARM64
     and amd64 are first-class Flutter Linux targets.
4. **Two host tiers, one widget vocabulary.** The *only* per-tier difference is
   the host shell, never the widgets:
   - **DeviceNix → single-surface / appliance.** One fullscreen Flutter app on
     flutter-pi (DRM/KMS), no compositor. For the small on-device base-layer
     screens.
   - **BenixOS → multi-window.** A **Wayland compositor** with Flutter apps and
     the shell chrome (launcher, panels) as Wayland clients via the eLinux
     embedder. Recommended compositor core: **Smithay (Rust)** — keeping the OS
     shell/window-management in Rust, where OS-level belongs, while apps stay in
     Flutter.
5. **Rust's UI-adjacent role is the system layer, not widget rendering** — the
   Smithay-based compositor/shell, device daemons, and message-kit. So the only
   thing "alone in Rust" is the OS *services and compositor*, which is exactly
   where Rust should be. No widget island.

### Reference architecture: Fuchsia (study the structure, don't lift the code)

Fuchsia's system UI **is** Flutter, and it ships (the **Nest Hub** runs Fuchsia
with a Flutter UI). Its architecture: **Scenic** (Vulkan-based system
compositor) does composition, and each app — including the **Ermine** shell — is
a **Flutter component producing a Scenic "view."** The load-bearing lesson:
**Flutter is the view producer, not the compositor.** That maps 1:1 onto our
plan, with **Wayland as our "Scenic"** and **Smithay (Rust) as its
implementation**, Flutter apps as Wayland clients. We borrow the *structure*; we
do **not** lift code — Fuchsia's stack is welded to Zircon, Scenic, and FIDL,
and its Flutter embedder targets Scenic, not Wayland/DRM.

## Options Considered

| Dimension | A — Rust-native UI everywhere (Slint/Dioxus/makepad) | B — Wrap Flutter engine in Rust | C — Flutter presentation + Rust core, embedders on Linux (chosen) |
|-----------|------------------------------------------------------|----------------------------------|-------------------------------------------------------------------|
| Feasibility | Real, but early on mobile | **Not feasible** (engine renders Dart trees) | Real and proven (incl. Fuchsia/Nest Hub) |
| Mobile/desktop maturity | Weaker (IME, a11y, scroll, store polish) | n/a | **Mature** (Courier targets iOS/Android/macOS) |
| Write-once UI | Yes (Rust) | n/a | **Yes (Design Kit, Dart)** |
| Reuses existing FRB seam | No (replaces Flutter) | n/a | **Yes** |
| Embedded Linux story | Good (Slint even on MCUs) | n/a | **Good at GPU-class via embedders** |
| OS multi-window shell | Build your own | n/a | **Wayland + Smithay (Rust), Flutter clients** |
| Rust "island" risk | Inverts it (Dart becomes the island) | n/a | **None — Rust is core+compositor, not widgets** |

## Trade-off Analysis

**C** wins because it keeps a single, mature presentation stack across the entire
fleet (phone → desktop → DeviceNix appliance → BenixOS), reuses the FRB seam we
already have, and — critically — does **not** force us off Flutter for the
consumer apps (Courier) where Rust-native UI is weakest today. Its costs are the
Flutter engine/Dart-runtime footprint (tens of MB — fine at GPU-class tier, the
settled target) and the two-language split (already accepted, at the right seam).

**A** is the right answer only in the MCU-class regime (no GPU, tiny RAM), which
our hardware tier excludes; if a future device drops below GPU-class, **A with
Slint** is the documented fallback for that device — not a fleet-wide change.
**B** is rejected on feasibility, full stop.

## Consequences

**Easier**
- One UI stack and one Design Kit across Courier, agent, DeviceNix, BenixOS.
- BenixOS multi-window has a proven shape (Fuchsia/Scenic ⇒ Wayland/Smithay).
- "Write-once UI/UX" is a concrete deliverable: the Design Kit package (LS-42).

**Harder / new obligations**
- We own a custom embedder integration (flutter-pi / eLinux) and a Yocto
  (meta-flutter) image path for two arches.
- BenixOS needs a Wayland compositor/shell — real engineering (Smithay-based).
- Accessibility / IME / input on the embedder must be validated (weaker than the
  desktop embedders out of the box).

**To revisit**
- A device below GPU-class → that device falls back to a Rust-native kit (Slint),
  still consuming Digital Zen as a design language even if not the Dart kit.

## Open Questions (resolve before ratifying)

1. **Digital Zen ↔ Design Kit boundary — largely resolved by LS-42.** *Digital
   Zen* is the design system, owned in repo `lockamy-studios/digital-zen` with a
   Dart side and a Rust side kept in lockstep via a token-parity script; *Design
   Kit* (`lockamy-studios/design-kit`, package `design_kit`, epic LS-42) is the
   Flutter package that ships it. Remaining boundary work: confirm how the Rust
   token side feeds native (BenixOS-shell) widgets, and how Design Kit consumes
   `digital-zen` (vendored vs. dependency).
2. **BenixOS compositor choice.** Smithay (Rust, build-our-own) vs. an
   off-the-shelf interim (labwc/weston for multi-window, cage for single).
   Recommend Smithay long-term; an off-the-shelf compositor may de-risk v0.
3. **Is the BenixOS shell chrome itself a Flutter Wayland client, or
   Smithay/Rust-native?** (Fuchsia made the shell Flutter; leaning that way.)
4. **Embedder selection per tier** — confirm flutter-pi for DeviceNix single
   surface and eLinux(Wayland) for BenixOS.
5. **a11y/IME/text-input** strategy on the chosen embedder(s).
6. **Where this ADR lives long-term.** It currently sits in `fabric-kit/docs/adr`
   to keep the ADR series together, but it spans BenixOS/DeviceNix; consider an
   ecosystem-level ADR home (e.g. `quickring.me`) and cross-link.

## Update — 2026-06-09 (Digital Zen consolidation; executed)

Acting on this ADR, the design-system layer was consolidated and the Rust UI
renderer retired:

1. **One UI monorepo.** `lockamy-studios/digital-zen` is now the single home for
   all UI. The separate `lockamy-studios/design-kit` repo is **retired**
   (tombstoned → digital-zen). "Design Kit" remains the *name of the consumable
   Dart artifact*, but it ships from `digital-zen/flutter/` (package
   `digital_zen`) rather than a separate repo — `flutter pub publish` works from
   a monorepo subdirectory, and keeping all renderers in one repo preserves the
   single-token-source parity invariant.
2. **Rust renderer reduced to tokens-only.** digital-zen's Rust crate was a full
   `iced` widget toolkit — the Rust-native UI we rejected here. The widgets,
   themes, and demo were removed; what remains is the palette as a
   renderer-agnostic `Rgb` type, retained for native surfaces that draw outside
   Flutter (a future BenixOS compositor splash / lock screen — open question #3).
   This *resolves the Rust-token-side note* under the original Decision §2.
3. **Static content stays on SCSS/Jekyll; Flutter is for apps.** Flutter web was
   explicitly NOT adopted for marketing/docs sites (SEO, payload, authoring), so
   the SCSS/Jekyll renderer remains first-class. The "Flutter everywhere"
   principle is scoped to *application* UI.
4. **Tokens are single-source codegen.** Colors live in `tokens/colors.json` and
   are generated into SCSS / Rust / Dart via `scripts/gen_tokens.py` (`make
   tokens`). Parity is now automatic (the hand-diff script became a
   regenerate-and-verify shim), so the renderer set is a config choice rather
   than a maintenance burden.

## References

- ADR-0001 (wire contract as portability boundary), ADR-0002 (Quickring as one
  self-contained standard) — the Rust-core / consume-the-standard precedent.
- Design system: `lockamy-studios/digital-zen` (monorepo: SCSS/Jekyll, Flutter,
  Rust tokens; single token source `tokens/colors.json`). Jira epic **LS-42**
  (Design Kit), scaffold **LS-47**. `lockamy-studios/design-kit` is retired.
- FRB seam in practice: `quickring/courier` (Courier — first consumer app),
  `fabric-kit/examples/agent` (the proven FRB-over-fabric-kit template).
- Embedders: flutter-pi (DRM/KMS), Sony `flutter-embedded-linux` (Wayland/DRM),
  `meta-flutter` (Yocto). Compositor: Smithay (Rust Wayland toolkit).
- Reference OS: Fuchsia (Scenic compositor + Flutter view-components; ships on
  Nest Hub) — structure to emulate, code not to lift.
