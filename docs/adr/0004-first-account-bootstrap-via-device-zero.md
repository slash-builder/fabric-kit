# ADR-0004: First-account bootstrap via an operator-held "device 0"

**Status:** Accepted (Quickring, 2026-06-15)
**Date:** 2026-06-15
**Deciders:** SlashBuilder maintainers
**Builds on:** ADR-0002 (Quickring is a single, self-contained open standard);
the protocol's device-pairing model (`docs/protocol.md` §"Device pairing")

## Context

Quickring's identity model is **device pairing**, not email/password: a device
joins an account by scanning a QR from a device already on that account, and the
existing device confirms a fingerprint before approving (`TPair`/`RPair`/
`DPairClaim`/`DPairResult`). Every path through that machine assumes the account
already has at least one trusted device to pair from.

That leaves a gap the wire protocol deliberately does not cover: **how does the
*first* device on a brand-new account come to exist?** There is no device to
scan from, so pairing cannot bootstrap itself. Today the hole is plugged by the
static dev token (`StaticCreds`), which the screen inventory (screens.md §2)
explicitly calls a stub that pairing is meant to replace. The screen inventory
carried this as open question §5a, and protocol.md's open questions touch the
same nerve (device identity is "issued at first device pairing").

Two things must both hold:

- **Vendor neutrality.** The open standard must not bake a hosted account server
  into the wire. An implementer should be able to ship Quickring with no
  operator account service at all.
- **A workable hosted product.** Quickring (the hosted offering) needs a real
  signup and a real account-recovery story for ordinary users, most of whom
  will start with a single device.

## Decision

Adopt an **operator-held "device 0"** that closes the bootstrap gap *above* the
protocol, leaving the wire pure device-to-device.

1. **The wire protocol is unchanged and stays vendor-neutral.** device 0 is
   invisible to the protocol — from the wire's point of view it is simply an
   ordinary account device that happens to be operator-hosted. The spec
   documents first-account bootstrap as **out of scope / a deployment concern**.
   Another implementation may instead bootstrap by self-issuing account keys on
   the first device (Option A below); the standard permits both.
2. **Quickring provisions device 0 at signup.** A user signs up on the web (or
   in-app via API). That provisions a cloud-held **device 0** holding the
   account's first key. The user's first *real* device then pairs against
   device 0 through the ordinary pairing flow: it runs `TPair(CLAIM)` against a
   device-0-issued bootstrap code, and the **authenticated signup session
   authorizes the `APPROVE`** (device 0 signs the challenge), standing in for
   the human tap that an existing user device would normally provide.
3. **device 0 doubles as a recovery anchor.** Because it is an operator-held key
   inside the account's trust boundary, it can re-authorize a new device after
   the user re-authenticates on the web — the recovery path for someone who has
   lost their only device.
4. **Recovery is an informed-consent choice, surfaced at first-device setup.**
   Right after the first real device is seated, the user is prompted to **keep**
   device 0 (recoverable later) or **remove** it (maximum independence). Removal
   carries an explicit warning: if device 0 is gone and the device/key is later
   lost, the account is **unrecoverable — by the user and by Quickring** —
   permanent lockout. This is the Courier `/welcome` recovery step.
5. **Trust disclosure.** Keeping device 0 means the operator holds standing
   authority to seat a device on the account, which is a departure from the
   steady-state pairing threat model (where `APPROVE` requires an existing
   *user* device key and the fingerprint is the user's defence against a
   hub-mediated attacker). That is the price of hosted recovery; it is disclosed
   in-product rather than left implicit.

## Options Considered

| Dimension | A — Pure local self-issue | B — Hub-minted account | C — Operator device 0 (chosen) |
|-----------|---------------------------|------------------------|--------------------------------|
| Protocol neutrality | **Highest** (no server account) | Low (account concept enters wire/hub) | **High** (device 0 invisible to wire) |
| Hosted signup hook | None | Native | **Web/API signup provisions it** |
| Recovery (single-device user) | **None** — sole-device loss is fatal | Operator-mediated | **User's choice** (keep = yes) |
| Operator in trust boundary | No | Yes (always) | Yes **iff user keeps device 0** |
| Maps onto existing pairing machine | N/A (no pairing) | Partial | **Yes** — device 0 is the "existing device" |
| Privacy-max option preserved | Is the only mode | No | **Yes** — "remove device 0" = Option A |

## Trade-off Analysis

C wins because it satisfies *both* constraints at once: the wire stays neutral
(device 0 is a product-layer construct the protocol never names), and Quickring
gets signup + recovery. Critically, C does not foreclose A — "remove device 0"
*is* Option A, chosen per-account by the user. B was rejected because minting
accounts on the hub pulls an account concept into the standard and erodes the
neutrality ADR-0002 is built to protect. A alone was rejected as the *product*
default because a hosted offering with no recovery for single-device users is a
poor consumer experience — but it remains available as the user's opt-out and as
a valid choice for other implementers.

The load-bearing cost is the trust disclosure in point 5: a retained device 0
puts the operator inside the account's bootstrap/recovery trust boundary. We
accept this for the hosted product, bound it to explicit user consent, and make
it revocable.

## Consequences

**Easier**
- First-account bootstrap is solved without touching the wire protocol or the
  pairing state machine — device 0 reuses the existing flow.
- Ordinary (single-device) Quickring users get account recovery.
- Privacy-maximal, fully device-to-device operation is preserved as a first-class
  user choice ("remove device 0").

**Harder / new obligations**
- Quickring must build device-0 provisioning at signup (web + in-app API) and
  the device-0 signing path that authorizes the first `APPROVE`.
- The recovery re-auth flow (web re-auth → device 0 re-seats a device) must be
  built and threat-modeled.
- The operator-trust implication of a retained device 0 must be disclosed
  in-product (done in Courier `/welcome`) and in the account/security docs.

**To revisit**
- E2E key management (`docs/encryption.md`, not yet drafted) must account for
  device 0 holding account key material if it participates in E2E.
- If the operator-held recovery key proves unacceptable for a security-sensitive
  tier, that tier ships device-0-removed by default (Option A).

## Action Items

1. [x] Courier `/welcome` onboarding implements the two branches (pair existing
       account vs. create account) and the keep/remove recovery-key decision
       with the lockout warning (UI-only).
2. [x] Record the resolution in the screen inventory (screens.md §2, §5a) and
       mark first-account bootstrap out of scope in protocol.md §"Device pairing".
3. [x] Build device-0 provisioning at signup (web + in-app API) and the
       device-0 `APPROVE`-signing path (backend). **Done 2026-08-03,
       shipped to production.** the hub implements the pairing state
       machine (`src/pairing.rs`: `TPair`/`RPair`/`DPairClaim`/`DPairResult`,
       Ed25519 signature verification) plus `POST /admin/device0`
       (`src/admin.rs`, gated by `QR_ADMIN_TOKEN`) to seed a device's public
       key and mint it a bearer token; the account API implements
       idempotent per-account provisioning (`src/device0.rs`) and
       `POST /me/bootstrap-device`, which initiates a real pairing session
       against device 0 and auto-approves on claim via a background task.
       Found and fixed a real concurrency bug along the way: two
       simultaneous first-provisioning calls for the same brand-new account
       could each generate a keypair, each register with the hub, and
       disagree about which one won — the hub's registration is a plain
       last-write-wins overwrite, entirely independent of which caller's
       DynamoDB conditional write happened to land first, so it's possible
       for the *persisted* keypair and the *hub-registered* keypair to
       silently diverge, breaking every future pairing approval for that
       account. Fixed by claiming the DynamoDB row (conditional write,
       no bearer token yet) *before* ever calling the hub, so only the
       claim winner ever registers a key — caught by an integration test
       that fires concurrent provisioning calls at a live hub, not reasoned
       about in the abstract. Both `quickring-hub-production` and
       `quickring-api-production` deployed and confirmed healthy. Courier's
       pairing screens (`pairing_screen.dart`, `new_device_screen.dart`)
       now use this real flow end-to-end instead of simulated transitions.
       Detail: `quickring.md`'s 2026-08-03 entries, session closeout
       `sessions/2026-08-device0-courier-pairing-prod-deploy-and-ci-archaeology.md`.
4. [ ] Design + threat-model the web re-auth → device-0 recovery flow.
       Still open — (web-portal device-0 endpoints, session
       auth, approval screen) cover this and have not been started.
5. [ ] Fold device 0 into the E2E key-management design (`docs/encryption.md`).
       Still open, unchanged by the 2026-08-03 work above.

## References

- ADR-0002: Quickring is a single, self-contained open standard
- Quickring spec: `docs/protocol.md` in https://github.com/slash-builder/hearth §"Device pairing",
  §"Open questions"
- Screen inventory: `docs/screens.md` in https://github.com/slash-builder/hearth §2 (Identity &
  pairing), §5a (first-account bootstrap)
- Courier UI: `quickring/courier/UI.md` ("First-account bootstrap"), `/welcome`
- Related work: the pairing flow and identity; the Courier UI build-out
