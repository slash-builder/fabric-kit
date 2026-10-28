# Scheduled QA — `Jenkinsfile.qa`

A twice-daily health check that runs this repo's own `live_*`
integration suite against the **real, persistent dev hub** on
`ganymede.softsurve.com` (`quickring/hub`'s dev deployment, SOF-34/
SOF-42), instead of the ephemeral sidecar hub `Jenkinsfile`'s own CI
spins up per build. This is not CI (build/test/publish the crate) and
not CD (deploy an image) — it's ongoing proof that the deployed dev hub
still actually works, catching regressions CI alone can't (CI tests
against a fresh, empty hub every time; this tests the one real people
actually use for manual dev/demo work, with its real accumulated
state).

## What it runs

- `tests/live_hub.rs` — connect, publish/subscribe, presence, error
  surfacing, session negotiation.
- `tests/live_pairing.rs` — the real pairing flow via the SDK.
- `tests/live_roster.rs` — roster fetch/verify against a real hub.
- `tests/live_e1.rs` — the full E0-seal-then-E1-encrypt round trip.

`tests/live_prod_tls.rs` is **deliberately excluded** — it targets real
internet TLS against prod, not this internal dev target. "Partial" is
intentional, not an oversight.

Each suite runs with `QR_REQUIRE_HUB=1`/`QR_REQUIRE_REDIS=1` — an
unreachable hub or Redis is a hard failure here, never a silent skip.

## How it reaches the hub — and why not more simply

`live_pairing`/`live_roster`/`live_e1` seed state directly in Redis
(bypassing the hub API, by design — see those files' own docs), which
needs a real Redis connection, not just the hub. Publishing an
unauthenticated Redis port onto the wider Sol LAN just to reach it
remotely would be a materially bigger exposure than the
already-authenticated hub WS port. Instead, the QA container attaches
directly to hub's own Docker Compose network
(`quickring_default` on `ganymede`) and reaches `hub`/`redis` by their
compose-assigned service DNS aliases — no new network exposure
anywhere. Same posture as the SOF-42 internal-nginx-vhost decision for
`ws-dev.softsurve.com`.

## The image

`Dockerfile.qa` is a multi-stage build:

1. **Builder** (`rust:1.94`) compiles the four suites'
   test binaries via `cargo test --no-run`.
2. **Runtime** (`debian:trixie-slim` — must match the builder's own
   Debian release, not just "a slim Debian"; see the file's own
   comments for the exact `GLIBC_2.39' not found` failure a
   Debian-version mismatch produces) copies out just those four
   binaries by exact name. **~440MB**, not the ~4.5-5GB a naive
   single-stage `FROM rust:1.94` runtime image would ship on every
   push, twice a day, forever — found the hard way when the first real
   run's `docker push` stalled and hit the pipeline timeout before the
   suite ever ran once.

The entrypoint runs all four binaries in sequence and exits non-zero if
any of them failed — no `cargo` or Rust toolchain needed at runtime.

## Where it runs, where results land

`Jenkinsfile.qa` builds+pushes the image (Nexus, same registry/creds
`Jenkinsfile`'s own CI already uses), then SSHes to `ganymede`
(`io-ssh-key`) and runs it there, named `quickring-hub-qa`, **not**
`--rm` — the finished container is left in place so `docker logs
quickring-hub-qa` on `ganymede` always shows the latest run between
cron ticks (the next run's own `docker rm -f` clears it first).

No new logging plumbing needed: every Sol VM's promtail already tails
every container's stdout/stderr. Query Loki/Grafana with
`{host="ganymede", container="quickring-hub-qa"}`.

## Schedule

`triggers { cron('H H/12 * * *') }` — twice a day, randomized minute
within each 12-hour window (doesn't compete with other cron jobs'
exact top-of-hour slots).

**Gotcha inherited from Jenkins itself**: a newly-added `triggers{}`
block only takes effect after the Jenkinsfile has been successfully
parsed once (a failed or never-run build doesn't register it). If the
job doesn't seem to be firing on schedule, check whether its most
recent build actually succeeded — a syntax error or a stalled push
(see the image-size note above) silently prevents the cron trigger
from ever registering, with no separate error about the missing
schedule itself.

## Onboarding a new Jenkins org-folder variant

This job needed a new `orgName.qa` → `Jenkinsfile.qa` scan variant
added to `softsurve/sol`'s JCasC
(`services/jenkins/jcasc/jenkins.yaml.tpl`) before Jenkins would
discover it at all. If that variant list ever needs another entry: a
plain `SERVICE=jenkins ACTION=apply` is **not sufficient by itself** —
see `dlockamy/skills/jenkins-api-access.md`'s "Gotcha this unlocks"
section for the `/configuration-as-code/reload` step actually required
to make new JCasC-declared org folders/seed jobs appear on the live
controller.

## When the dev host is absent (CLUS-166)

The QA target is `ganymede`. That VM has had no Proxmox guest since the
2026-08-30 audit (SOF-44, "recreate, not retire", blocked on SOF-27), but its
DNS record still resolves, so from 2026-08-29 every main run failed in the SSH
step. The suite itself was fine: the same four `live_*` targets pass against
the 2026-08-22 hub and against current hub main, with a persistent Redis, run
three times in a row.

`Jenkinsfile.qa` now probes `ganymede:22` first. If it does not answer, the run
is marked **UNSTABLE** with the reason and the image build/push and the SSH run
are skipped, so the job stops reading as a hub regression. It does not go
green: an unreachable target is a state somebody has to fix (recreate the VM,
or retire this job). When `ganymede` is back the probe passes and the job runs
exactly as before.

## Manual run / troubleshooting

- Force a scan + build without waiting for cron or a push:
  `POST /job/slash-builder.qa/job/fabric-kit/build?delay=0sec` (see
  `dlockamy/skills/jenkins-api-access.md` for how to reach the API at
  all — the public hostname's oauth2-proxy exempts build-trigger paths,
  no SSH needed for this one).
- Latest result without waiting on Loki: `ssh jbot@ganymede.softsurve.com
  docker logs quickring-hub-qa`.
- The image itself, standalone: `docker run --rm --network
  quickring_default -e QR_HUB_URL=ws://hub:8080/v1 -e
  QR_REDIS_URL=redis://redis:6379 -e QR_REQUIRE_HUB=1 -e
  QR_REQUIRE_REDIS=1 docker-nexus.softsurve.com/quickring-hub-qa:latest`
  from a shell that's already on `ganymede`.

## Provenance

Built 2026-08-22/23 in response to "we have a partial QA suite for
hub, let's run it on a cron and log results somewhere." Three PRs to
get it fully working end to end: #21 (the job itself), #22 (a Groovy
string-escape syntax error in the `post{failure{}}` message — backticks
aren't a special character in Groovy, `\`` is an invalid escape), #23
(the multi-stage/slim-image fix above). Companion `softsurve/sol` PR
#18 added the `.qa` JCasC variant.
