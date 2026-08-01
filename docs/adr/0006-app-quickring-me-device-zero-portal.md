# ADR-0006: app.quickring.me is a separate site from quickring.me, backed by a thin api.quickring.me service (Option C)

**Status:** Accepted (Quickring, 2026-07-25; implemented 2026-08-01)
**Date:** 2026-07-25
**Deciders:** Douglas Lockamy (Lockamy Studios)
**Builds on:** ADR-0004 (first-account bootstrap via device zero);
ADR-0005 (operator console is a separate, VPN-only surface)

## Context

The original screen inventory (`quickring.me/docs/screens.md` §3, pre-2026-07-25)
described `quickring.me` as carrying marketing, docs, download, *and* a gated
web account/devices portal as a section of the same site (`/account`). Three
docs called this arrangement locked: `lockamy-studios-brand.md`,
`sites-pm.md`, and `cross-repo-context.md`.

QR-55's own writeup considered three shapes for a web account surface:

- **Option A** — no web portal at all; account/device management stays
  in-app only (Courier).
- **Option B** — the gated section of `quickring.me` as originally locked.
- **Option C** — a dedicated site, `app.quickring.me`, driven by a new thin
  HTTP API (`api.quickring.me`) that exposes device-0's capabilities.

Two things made B worth reversing. First, `quickring.me` is meant to stay a
simple, mostly-static marketing/spec/downloads surface (ADR-0002's
self-contained-standard framing leans on it being cheap to reason about and
cheap to deploy) — folding a gated, authenticated, dynamically-rendered
account portal into it means the marketing site now needs an app server,
sessions, and an auth flow, which changes its operational shape entirely.
Second, ADR-0004 already establishes that end-user identity is device-0,
not a traditional username/password account — a real account portal needs
its own auth surface (Cognito Hosted UI, in the implementation below)
regardless of which site hosts it, so keeping it separate costs nothing
extra and buys the same isolation benefit ADR-0005 already argued for the
operator console: a compromise of one surface doesn't reach the other.

## Decision

**Split the account/devices portal off `quickring.me` entirely, into its own
site (`app.quickring.me`), backed by its own thin HTTP API
(`api.quickring.me`) — QR-55's Option C.**

1. **`quickring.me` stays marketing/spec/downloads/identity-address only.**
   No gated section, no app server. Plain static HTML/JS on Cloudflare
   Pages, same as before this decision.
2. **`app.quickring.me` is a separate repo and deployment**
   (`quickring/app.quickring.me`), plain HTML/JS, no build step, its own
   Cloudflare Pages project — matching the `admin.quickring.me` precedent
   (ADR-0005) for a dedicated Quickring web frontend, though `app.quickring.me`
   is public-facing where the admin console is VPN-only.
3. **`api.quickring.me` is a new, separate Rust/axum service**
   (`quickring/api`), its own repo, own ECR, own IAM/CI identity, own
   Terraform — matching the independent-per-product pattern `quickring/hub`
   and `lockamy-studios/spec-up` both already use. It authenticates via
   Cognito-issued ID tokens (Authorization Code + PKCE, explicit `iss`/
   `aud`/`token_use` validation) and exposes `GET /health` (public),
   `GET /me` (auth; idempotently auto-provisions device-0 as a single
   DynamoDB row), and `GET /devices` (auth; returns the real, honest empty
   roster today).
4. **Device-0 provisioning here is logical/software-only.** `GET /me`
   writing a DynamoDB row is *not* the cryptographic keypair/`APPROVE`-signing
   flow ADR-0004 describes for a real device-0 — that's QR-50, deliberately
   not attempted in this slice. `GET /devices` returning `{"devices": []}`
   is the real, honest empty state, not a placeholder shape QR-50 will need
   to change.
5. **No multi-role RBAC.** Every authenticated `app.quickring.me` session is
   implicitly the account owner — QR-58's own stated v1 scope, not a cut
   corner (there is no persisted multi-user-per-household data model
   anywhere yet to build roles against).

## Options Considered

| Dimension | A — No web portal | B — Gated section of quickring.me (previously locked) | C — Separate app.quickring.me + api.quickring.me (chosen) |
|-----------|--------------------|--------------------------------------------------------|---------------------------------------------------------|
| quickring.me stays simple/static | n/a | **No** — needs an app server, sessions, auth | **Yes** — unchanged |
| Blast radius if the portal is compromised | n/a | Reaches the marketing site's origin | **Contained — separate origin, separate deploy** |
| Matches device-0's own auth shape (ADR-0004) | n/a | Would need its own auth bolted onto marketing site anyway | **Yes — Cognito is the portal's auth path, cleanly separate from hub's native device auth** |
| Operational coupling | n/a | Ships with the marketing site | **Independent deploy, independent CI identity** |
| Time to ship an MVP slice | Fastest (nothing to build) | Slower — retrofits auth onto an existing static site | **~1.5 days — ECS-on-EC2 reuses two already-proven Terraform patterns (hub, spec-up)** |

A was rejected because QR-55 and the operator both want *some* web-visible
account surface, even a minimal one, ahead of real device pairing (QR-50)
landing. B was rejected for the reasons in Context above — it was the
locked decision this ADR reverses.

## Trade-off Analysis

C is chosen for the same underlying reason ADR-0005 chose a separate
surface for the operator console: isolation is cheap here because there
was never a shared identity or session model to reuse across
`quickring.me` and an account portal, so splitting them costs nothing extra
architecturally and buys a real security boundary (a `quickring.me`
marketing-site compromise cannot reach `app.quickring.me`'s Cognito session
or `api.quickring.me`'s DynamoDB access, and vice versa).

The load-bearing cost is the same shape as ADR-0005's: a second (in this
case third, counting `api.quickring.me`) deployment to run. That cost was
judged acceptable because two of the three pieces (Cloudflare Pages static
site, ECS-on-EC2 service on the shared Sirius cluster) already have
proven, debugged patterns in this studio (`admin.quickring.me`/
`quickring.me` for the former; `quickring/hub` and `lockamy-studios/spec-up`
for the latter) — this was not a first-of-its-kind infrastructure bet.

Explicitly rejected as part of implementing this decision: replacing the
hub's native `THello` static-token device auth (QR-49) — Cognito is a
separate auth path for the portal, not a replacement for native device auth
on the already-live, already-monitored hub WebSocket service.

## Consequences

**Easier**
- `quickring.me` stays a simple static site — no app server, no session
  store, no auth surface added to it.
- A compromise of the marketing site cannot reach account data, and vice
  versa.
- `api.quickring.me`'s Cognito JWT verification is reusable, well-understood
  code (`jsonwebtoken` + JWKS caching) independent of anything the hub does.
- QR-50's real pairing work is a pure addition to `api.quickring.me` later —
  the `/devices` empty-array contract does not need to change shape.

**Harder / new obligations**
- Three deployments instead of one for this surface area:
  `quickring.me` (unchanged), `app.quickring.me` (new), `api.quickring.me`
  (new) — each with its own Cloudflare Pages project or ECS service, ALB
  listener rule, and (for `api.quickring.me`) Cognito user pool and
  DynamoDB table.
- A new per-repo Jenkins CI identity for `quickring/api` (mirroring
  `quickring/hub`'s SOF-21 pattern) and a new Cloudflare Pages-scoped token
  for the two new Pages projects — neither piggybacks on an existing
  product's credentials.
- `app.quickring.me`'s dashboard is honestly incomplete until QR-50 ships —
  it renders a real signed-in account against an always-empty device list,
  not a fully-featured account surface.

**To revisit**
- If QR-50 (real cryptographic pairing) or QR-57/58 (write endpoints:
  revoke/approve/reject) change the shape of what `api.quickring.me` needs
  to expose, this ADR's route/contract description should be updated
  alongside those tickets — not treated as a second locked decision.
- A custom `auth.quickring.me` Cognito domain (currently the default
  `<prefix>.auth.us-east-1.amazoncognito.com`) was deferred to avoid
  touching the shared ALB's ACM certificate SAN list; revisit if/when that
  becomes worth the extra ACM/DNS validation work.

## Action Items

1. [x] File the formal record (QR-56) revising the 2026-07-18 domain-roles
       lock.
2. [x] Update `quickring.me/docs/screens.md` — surface 3 trimmed to
       marketing-only, new surface 3a for `app.quickring.me`.
3. [x] Stand up `quickring/api` (Rust/axum, Cognito JWT auth, `/health`
       `/me` `/devices`) and its Terraform (Cognito, DynamoDB, ECR,
       ECS-on-EC2, ALB listener rule priority 300) — applied live
       2026-08-01, verified healthy through the real `api.quickring.me`
       domain.
4. [x] Stand up `quickring/app.quickring.me` (PKCE Hosted UI flow,
       dashboard) — deployed live 2026-08-01 to Cloudflare Pages, verified
       reachable through the real `app.quickring.me` domain.
5. [x] Cut `quickring.me`'s DNS over to Cloudflare Pages (unrelated
       GitHub-Pages-artifact cleanup bundled into the same QR-55 slice).
6. [ ] QR-50: real cryptographic device-0 pairing (`TPair`/`DPair`/
       `APPROVE`-signing) — not attempted in this ADR's implementation.
7. [ ] QR-57/58: write endpoints (revoke, approve/reject) and multi-role
       RBAC — not attempted in this ADR's implementation.
8. [ ] Mint `quickring/api`'s own Jenkins CI IAM access key and wire
       `quickring-cf-pages-token` into live Jenkins (Terraform for both is
       written and reviewed; applying either was treated as a separate,
       deliberate step from this ADR's implementation work).

## References

- ADR-0004 (first-account bootstrap via device zero — the identity model
  `api.quickring.me`'s `/me` partially implements)
- ADR-0005 (operator console as a separate, VPN-only surface — the isolation
  precedent this decision follows for a public-facing surface instead)
- QR-55 (parent epic, full Option A/B/C writeup), QR-56 (this decision's
  formal record and sign-off ticket)
- Screen inventory: `quickring/quickring.me/docs/screens.md` §3, §3a
- Implementation repos: `quickring/api`, `quickring/app.quickring.me`
- `dlockamy/vault` → `context/projects/quickring.md` (vault-side record of
  this decision as of 2026-07-25)
