# ADR-0005: The operator console is a separate, VPN-only surface

**Status:** Accepted (Quickring, 2026-06-15)
**Date:** 2026-06-15
**Deciders:** Douglas Lockamy (Lockamy Studios)
**Builds on:** ADR-0002 (Quickring is a single, self-contained open standard);
ADR-0004 (device-0 bootstrap — end users have no password identity)

## Context

The screen inventory (screens.md §4) calls for a **Hub / Fabric admin operator
console**: a read-mostly window onto the relay (sessions, topics, presence,
metrics, the live envelope wire) plus a few audited actions (force-close a
session, suspend an account). It is net-new and internal.

The question is *where* it lives and *how* it is reached. The console is, by
nature, the highest-value target in the system: it can observe live traffic and
force-close sessions. At the same time, end-user identity gives us nothing to
reuse for operators — end users authenticate by device pairing and have no
password (ADR-0004), so operator auth is net-new regardless.

A new repo for the console already exists: `quickring/admin.quickring.me`.

## Decision

Build the operator console as a **fully separate surface**, isolated from
everything customer-facing, and lock it to **VPN-only** access.

1. **Separate repository and deployment.** The console lives in
   `quickring/admin.quickring.me`, distinct from the customer app
   (`quickring/courier`, shipped as **QuickRing**), the marketing site
   (`quickring.me`), and the end-user HTTP service (`api.quickring.me`).
2. **No shared surface with end users.** Separate origin, separate
   cookie/session store, separate identity provider. No cross-authentication or
   shared libraries that could bridge the two trust domains.
3. **VPN-only network access.** The console is network-gated (private
   subnet/ACL or WireGuard) and is never reachable from the public internet —
   no public ingress, no public OAuth callback, no CDN exposure. VPN gating is
   defence-in-depth *on top of* operator auth, not a replacement for it.
4. **Outside the hub process.** The hub stays headless. The console reads a
   net-new **operator read-API** and an **operator wire tap** (a scoped form of
   the `wire_events` stream, QR-9); it does not embed into the relay and does
   not touch Redis or hub internals directly.
5. **Operator SSO/IdP, separate from end users.** Which IdP is an open decision
   (screens.md §5d); this ADR fixes only that operator identity is separate and
   that VPN gating does not substitute for it.
6. **Read-mostly, audited writes.** Mutations are minimal, explicit, and written
   to the audit log.

## Options Considered

| Dimension | A — Surface inside the customer/web app | B — Embedded in the hub process | C — Separate VPN-only repo (chosen) |
|-----------|------------------------------------------|----------------------------------|-------------------------------------|
| Blast radius if public app is compromised | **Reaches operator tooling** | Reaches the relay | **Contained — no path in** |
| Hub stays headless | n/a | **No** (UI bolted into relay) | **Yes** |
| Network exposure | Public | Public (relay is public) | **VPN-only, no public ingress** |
| Identity bleed | Shared origin/cookies tempt reuse | n/a | **Separate origin + IdP** |
| Operational coupling | Ships with customer app | Ships with the relay | **Independent deploy** |

## Trade-off Analysis

C is chosen because the console's value as an attack target argues for the
strongest isolation available, and the cost of that isolation is low here: there
is no end-user identity to reuse anyway (ADR-0004), so a separate operator IdP is
not extra work created by this decision — it is inherent. A was rejected because
sharing an origin or session surface with the public app means a front-end
compromise can pivot into operator tooling. B was rejected because embedding admin
UI in the relay breaks the headless-hub stance (ADR-0002 layering) and puts a
richer, more vulnerable surface on a public service.

The load-bearing cost of C is operational: a second deployment, a VPN/network
boundary to run, and net-new hub-side read endpoints. Accepted as the price of
keeping the operator surface off the public internet and off the customer app.

## Consequences

**Easier**
- A public-app compromise cannot reach operator tooling — no shared origin,
  session, or IdP.
- The operator surface is off the public internet entirely (VPN-only).
- The hub stays headless; admin concerns don't accrete onto the relay.

**Harder / new obligations**
- A second repo and deployment to run, behind a VPN/network boundary.
- Net-new hub-side work: an operator read-API and an operator wire-tap feed.
- A separate operator IdP must be chosen and stood up (screens.md §5d).
- The console must reach the hub's operator API across the network boundary
  without widening the hub's public exposure.

**To revisit**
- If a future need requires operator access outside the VPN, revisit with a
  hardware-token / mTLS posture rather than relaxing the public-internet stance.

## Action Items

1. [x] Stand up the repo with README + AGENT + design doc
       (`quickring/admin.quickring.me`).
2. [ ] File the Jira epic + v1 stories (Overview, Sessions, Wire inspector) and
       the hub operator read-API/wire-tap dependency.
3. [ ] Decide the operator IdP (screens.md §5d).
4. [ ] Build the hub-side operator read-API and operator wire tap.
5. [ ] Define the VPN/network boundary and deploy target.

## References

- ADR-0002 (self-contained open standard; headless hub layering),
  ADR-0004 (device-0 bootstrap; end users have no password)
- Screen inventory: `quickring/quickring.me/docs/screens.md` §4, §5d
- Console repo: `quickring/admin.quickring.me` (`README.md`, `AGENT.md`,
  `docs/DESIGN.md`)
- `quickring/hub` (the relay observed), QR-9 (`wire_events` wire tap)
