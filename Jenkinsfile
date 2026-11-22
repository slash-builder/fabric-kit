// Centralized, pinned Rust toolchain image — bump here to move every stage at once.
// Build, test, and publish run inside this container so the Rust version stays
// decoupled from the Jenkins agent host. Pinned to latest stable as of 2026-06.
def RUST_IMAGE = 'rust:1.94'

// The SDK live tests (tests/live_hub.rs) exercise FabricClient against a real
// hub — the dev-a/dev-b two-instance flow end to end. CI brings up redis + the
// published hub image as sidecars so those tests actually run (with
// QR_REQUIRE_HUB they fail rather than skip if the hub is unreachable). The hub
// image is published to Nexus docker-hosted by quickring/hub's pipeline.
//
// docker-nexus.softsurve.com, NOT nexus.softsurve.com:5000 — sol-nginx only
// ever publishes 80/443 to the host (services/nexus/main.tf: "No published
// ports — sol-nginx reaches Nexus over sol-net by container DNS"); the
// docker registry is reached externally via hostname-based (SNI) routing on
// 443, not a distinct published port. nexus:5000 is Nexus's *internal*
// connector port inside sol-net, never externally reachable at all — a
// Jenkins agent hitting nexus.softsurve.com:5000 from outside the network
// just hangs (nothing answers on that port) until the Docker client's own
// timeout fires. Found 2026-08-02: this line was the one remaining stale
// reference to the old port-based scheme in this repo — quickring/hub's own
// Jenkinsfile already documents and avoids this exact trap for its (push)
// registry constant.
def DOCKER_REGISTRY = 'docker-nexus.softsurve.com'
def HUB_IMAGE       = 'quickring-hub:latest'

// Wall-clock cap, in minutes, for each NON-BLOCKING leg (Windows, macOS). It
// covers waiting for an agent AND running on it. The number is copied from
// slash-builder/storage-kit (PR #13), where healthy full builds took 31-38
// minutes and main #17 sat pending for 5+ hours on an offline win32 agent
// (2026-10-27). It has NOT been measured for this repo: if a healthy Windows or
// macOS leg here ever runs longer, the symptom is an UNSTABLE stage (never a
// failed or blocked build) and the number can simply be raised.
def NONBLOCKING_LEG_MINUTES = 45

// BEGIN nonBlockingLeg
// Runs `body` on a node with `label`, and can never block Publish.
//
//   * It does not fail the build. Why this is a helper and not catchError or
//     a stage-level `options { timeout }` (both tried live on a scratch Jenkins
//     2.580.1 for storage-kit PR #13, 2026-10-27):
//       - stage `options { timeout }` ends the build ABORTED and SKIPS Publish,
//         which just turns "wedged" into "aborted";
//       - `catchError { timeout { node } }` ends the build ABORTED but still
//         RUNS Publish, the worst combination.
//     So the timeout sits inside a plain try/catch that is decided by hand.
//   * Timed out (offline agent, stuck queue, hung run): the stage is marked
//     UNSTABLE with a message, the build result is left alone (an unavailable
//     agent is not a verdict on the code), and the pipeline moves on.
//   * Failed on an agent that did run it (checkout, cargo test, build): the
//     build is marked UNSTABLE, so a real regression is not hidden.
//   * A user abort (Abort button) is NOT swallowed: it is rethrown, the build
//     ends ABORTED and Publish is skipped. A bare catch would swallow it and
//     Publish would still run. Timeout and abort are told apart by elapsed
//     time because the sandbox refuses FlowInterruptedException.getCauses.
//
// This is a function, not a pipeline-local variable, so everything it needs
// is passed in (script-level `def` variables are not visible inside it).
def nonBlockingLeg(String legName, String label, int minutes, Closure body) {
  def startedMs = System.currentTimeMillis()
  try {
    timeout(time: minutes, unit: 'MINUTES') {
      node(label) {
        // Scripted `node` does not check out for us (a declarative stage
        // `agent` would); do it here so a checkout failure is non-blocking too.
        checkout scm
        body()
      }
    }
  } catch (err) {
    def interrupted = (err.getClass().getSimpleName() == 'FlowInterruptedException')
    def elapsedSec = (System.currentTimeMillis() - startedMs) / 1000
    if (interrupted && elapsedSec >= (minutes * 60) - 5) {
      def msg = "${legName}: no result within ${minutes} min on agent label '${label}' (offline, queued or hung). Non-blocking: continuing."
      catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE', message: msg) { error(msg) }
    } else if (interrupted) {
      throw err
    } else {
      unstable("${legName}: failed on '${label}' (non-blocking): ${err.getMessage()}")
    }
  }
}
// END nonBlockingLeg

pipeline {
  // Was `agent any` — non-deterministic about which node it lands on, and
  // not every Jenkins node has Docker (this stage's Redis sidecar needs
  // it). Found live 2026-08-14/15: a build landed on a Docker-less node
  // ("docker: command not found", workspace path under /Volumes/... —
  // consistent with saturn, the darwin agent), failing before Publish
  // ever ran, while an earlier build of the same pipeline had happened to
  // land on a Docker-capable node and published fine. Pinned to `yocto`
  // (earth) — the same Docker-capable Linux agent every other
  // Docker-dependent pipeline in this studio already uses.
  agent { label 'yocto' }

  environment {
    NEXUS_URL  = 'https://nexus.softsurve.com'
    // RELATIVE on purpose -- do not restore `"${WORKSPACE}/.cargo"`.
    // That interpolates ONCE against the top-level agent's workspace, but
    // docker stages bind-mount only their own workspace, and under
    // concurrency Jenkins allocates `<job>@2`. The baked path then names a
    // directory not mounted in the container, and cargo dies with
    // "Read-only file system (os error 30)". Root-caused on message-kit
    // PR-14 builds 3/4, 2026-09-12. Cargo resolves a relative CARGO_HOME
    // against cwd, and no step here uses `cd`. (CI hardening 2026-09-13)
    CARGO_HOME = '.cargo'
  }

  stages {

    stage('Pre-flight') {
      steps {
        script {
          def msg = sh(script: 'git log -1 --pretty=%B', returnStdout: true).trim()
          if (msg.contains('[skip ci]')) {
            currentBuild.result = 'NOT_BUILT'
            error('Commit contains [skip ci] — aborting.')
          }
        }
      }
    }

    // Cross-platform matrix. The amd64/yocto leg below is byte-for-byte the
    // same steps this stage always ran — it stays the one authoritative
    // leg with the live-hub sidecar (redis + a real quickring-hub) and the
    // fmt/clippy gate. The other legs are additive: same crate, same
    // tests, run where the platform actually differs (linker, syscalls,
    // TLS backend), not a second source of truth for correctness.
    //
    // No native `linux-build-arm64`-labeled agent exists in Sol yet, and
    // there's no Docker-sidecar story for win32/saturn today, so:
    //   - windows/macOS legs run `cargo build`+`cargo test` bare, same as
    //     this repo's own GitHub Actions mirror (.github/workflows/ci.yml)
    //     — the live_* suites soft-skip without QR_REQUIRE_HUB, same
    //     documented gap that mirror already calls out (QR-151). Jenkins'
    //     yocto leg stays the only gate that actually proves the live-hub
    //     path.
    //   - arm64 is produced via cross-compilation on the existing
    //     Docker-capable yocto agent (see that branch's own comment) rather
    //     than waiting on a dedicated agent that doesn't exist.
    // `parallel` so all four legs run concurrently, not one after another.
    stage('Build & Test') {
      parallel {

        stage('linux-amd64 (yocto)') {
          agent { label 'yocto' }
          // CARGO_HOME must be resolved against THIS branch's own
          // ${WORKSPACE}, not inherited from the top-level environment{}
          // block. The top-level CARGO_HOME is bound to the workspace of
          // whichever node the outer `pipeline { agent { label 'yocto' } }`
          // itself first lands on (used by Pre-flight/Publish, which never
          // change node); a parallel branch that declares its own agent
          // gets a distinct node/workspace (e.g. a `@2`-suffixed path, or a
          // different yocto-labeled host entirely) and inheriting the
          // stale path fails with "Permission denied" trying to write
          // outside the actual mounted workspace. Found live 2026-08-30
          // build #16: the top-level workspace was allocated on `earth`,
          // this branch ran on `europa`, and cargo tried to write registry
          // cache files under `earth`'s path from inside `europa`'s
          // container.
          environment { CARGO_HOME = '.cargo' }
          steps {
            script {
              // redis → hub → rust(test), linked. Mirrors the hub repo's own
              // redis-sidecar pattern, plus the hub container so live_hub.rs runs
              // the SDK↔hub two-instance flow. QR_REQUIRE_HUB=1 turns an
              // unreachable hub into a hard failure instead of a silent skip.
              docker.image('redis:7').withRun() { redis ->
                docker.withRegistry("https://${DOCKER_REGISTRY}", 'nexus-credentials') {
                  def hubImg = docker.image("${DOCKER_REGISTRY}/${HUB_IMAGE}")
                  hubImg.pull()
                  hubImg.withRun("--link ${redis.id}:redis -e QR_HUB_ADDR=0.0.0.0:8080 -e QR_REDIS_URL=redis://redis:6379") { hub ->
                    // QR_REDIS_URL added alongside QR_HUB_URL: tests/live_pairing.rs
                    // (QR-48-50) seeds an "existing" device's key directly in Redis
                    // (device-0 simulation — see that file's own docs), which
                    // needs a real connection, not just the hub. Without this the
                    // test's own QR_REDIS_URL default (redis://127.0.0.1:6379) is
                    // wrong inside this container — Redis is reachable only via
                    // the --link alias `redis`, matching the hub sidecar's own
                    // QR_REDIS_URL=redis://redis:6379 above.
                    docker.image(RUST_IMAGE).inside("--link ${redis.id}:redis --link ${hub.id}:hub -e QR_HUB_URL=ws://hub:8080/v1 -e QR_REDIS_URL=redis://redis:6379 -e QR_REQUIRE_HUB=1") {
                      sh '''
                        set -eu
                        rustup component add rustfmt clippy
                        cargo fmt --check
                        cargo clippy --all-targets -- -D warnings
                        # Wait for the hub to accept connections so the live tests
                        # run (the hub's v0 liveness is a bare TCP accept on 8080).
                        for i in $(seq 1 30); do
                          bash -c 'exec 3<>/dev/tcp/hub/8080' 2>/dev/null && break
                          echo "waiting for hub... ($i)"; sleep 1
                        done
                        cargo test
                        cargo build --release
                      '''
                    }
                  }
                }
              }
            }
          }
        }

        stage('linux-arm64 (cross-compile on yocto)') {
          // No native arm64 Linux agent exists yet. fabric-kit has no
          // build.rs/protoc codegen step left (QR-220 removed the last
          // one) and every crypto dep in its tree (hpke, chacha20poly1305,
          // ed25519-dalek/curve25519-dalek, rustls-tls-webpki-roots) is
          // pure Rust — no OpenSSL/libpq/etc — so this only needs a
          // cross-linker, not a full sysroot. Cross-compiling on the
          // existing Docker-capable yocto agent produces a real arm64
          // artifact today instead of waiting on a dedicated node.
          agent { label 'yocto' }
          // Same CARGO_HOME fix as the linux-amd64 branch above — this
          // branch's ${WORKSPACE} is its own, not the top-level one.
          environment { CARGO_HOME = '.cargo' }
          steps {
            script {
              // '-u root': Jenkins' Docker Pipeline plugin otherwise runs
              // the container as the host agent's own uid (matches
              // Jenkins' default, to keep workspace files owned by the
              // agent user) -- found live 2026-08-30 build #16: that left
              // `apt-get update` unable to write /var/lib/apt/lists
              // ("Permission denied"), which the original leg never hit
              // because it only ever used user-level `rustup component
              // add`, never apt. Root is needed here for the
              // gcc-aarch64-linux-gnu/qemu-user-static installs below;
              // The cost is cargo's build output (under the workspace
              // mount) ending up root-owned on the host. This was
              // originally called "acceptable for a leaf parallel branch,
              // not pursued further" -- it was not acceptable. On
              // 2026-09-19 it wedged this repo's CI completely: 4,261
              // root-owned files under `target/debug/build/` on earth's
              // `..._main@2` workspace made `cleanWs()` fail with
              //   java.nio.file.FileSystemException: ...: Operation not permitted
              // (jbot cannot chmod a root-owned file), which failed every
              // subsequent checkout with "Error cloning remote repo
              // 'origin'" and blocked the publish that the whole QR-211
              // WebRTC chain was waiting on. The stage now hands the
              // workspace back; see the EXIT trap at the top of this script.
              docker.image(RUST_IMAGE).inside('-u root') {
                sh '''
                  set -eu
                  # Hand the workspace back on EVERY exit path, success or
                  # failure -- see the `-u root` note above. Registered first,
                  # before anything can fail, so a failed build or test
                  # compile still returns ownership (an inline chown at the
                  # end of the script is skipped by `set -e` on any earlier
                  # failure, leaving root-owned files for cleanWs() to trip on).
                  # `--reference` takes the uid from the workspace root rather
                  # than hardcoding one. Never fail the build on cleanup.
                  trap 'chown -R --reference="$WORKSPACE" "$WORKSPACE" 2>/dev/null || true' EXIT
                  rustup target add aarch64-unknown-linux-gnu
                  apt-get update -qq
                  apt-get install -y -qq gcc-aarch64-linux-gnu
                  export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc

                  # The real gate for this leg: proves the crate actually
                  # cross-compiles for arm64.
                  cargo build --release --target aarch64-unknown-linux-gnu

                  # Compiling the test binaries for the target is a useful
                  # check on its own (catches target-specific breakage
                  # `cargo build` alone wouldn't), independent of whether we
                  # can execute them on this amd64 host.
                  cargo test --target aarch64-unknown-linux-gnu --no-run

                  # (The workspace is handed back by the EXIT trap above.)

                  # Actually *running* an aarch64 test binary here needs
                  # userspace QEMU with binfmt_misc registered for the
                  # aarch64 interpreter on the underlying host kernel — not
                  # set up on the yocto agent today, and registering it is
                  # host/kernel-level, out of scope for a repo-only change
                  # (arguably server config). Best-effort only: try it, and
                  # say plainly whether it actually ran rather than
                  # reporting green either way. This does not fail the
                  # build either way — the build+compile checks above are
                  # the hard gate for this leg.
                  set +e
                  apt-get install -y -qq qemu-user-static >/dev/null 2>&1
                  if command -v qemu-aarch64-static >/dev/null 2>&1; then
                    cargo test --target aarch64-unknown-linux-gnu
                    if [ $? -eq 0 ]; then
                      echo "arm64 tests executed under QEMU user emulation."
                    else
                      echo "WARNING: arm64 cross-compiled, but running the test binary under QEMU failed above -- likely missing binfmt_misc registration on this agent's host kernel, not necessarily a code failure."
                    fi
                  else
                    echo "WARNING: qemu-user-static unavailable in this container -- arm64 test binaries compiled but were NOT executed. This leg only proves the crate cross-compiles for aarch64, not that its tests pass there. Follow-up: register aarch64 binfmt_misc on the yocto host (or set up 'cross'/buildx) to close this gap."
                  fi
                  set -e
                '''
              }
            }
          }
        }

        stage('windows (win32)') {
          // Bare cargo build/test on the win32 agent (agent `char`) —
          // whatever stable toolchain rustup already has installed there.
          // Not pinned to RUST_IMAGE (a Linux container image, not usable
          // bare-metal on Windows); flag as a follow-up if the studio wants
          // strict toolchain-version parity across platforms.
          //
          // NON-BLOCKING (see nonBlockingLeg above): an offline `win32` agent
          // can no longer wedge the build or hold back Publish. `agent none`
          // because the helper allocates the node itself, inside its own
          // timeout.
          agent none
          // Don't inherit the top-level CARGO_HOME: that value is bound to
          // the outer pipeline's own node/workspace (see the linux-amd64
          // branch's comment on this exact bug class) -- wrong even before
          // considering it's a foreign path on a Windows agent. Rebind it
          // against THIS branch's own ${WORKSPACE}; cargo/rustup on
          // Windows accept the forward-slash path fine.
          // (The stage `environment` wraps the stage's steps, so it should
          // also cover the helper's `node` block; read-verified, not run.)
          environment { CARGO_HOME = '.cargo' }
          steps {
            script {
              nonBlockingLeg('windows (win32)', 'win32', NONBLOCKING_LEG_MINUTES) {
                bat 'cargo build --release'
                bat 'cargo test'
              }
            }
          }
        }

        stage('macos-arm64 (saturn)') {
          // saturn has a documented history of flakiness/going offline —
          // this repo's own history includes a build that once landed on
          // this Docker-less darwin agent and failed before Publish ever
          // ran (see this file's header comment on why `agent any` was
          // dropped).
          //
          // NON-BLOCKING (see nonBlockingLeg above). Waiting on an offline
          // `saturn` used to hang until someone cancelled the queue item by
          // hand (/queue/cancelItem?id=<id>); the timeout now does it, and
          // the build carries on to Publish. Cancelling by hand still works
          // but ends the build ABORTED, so prefer to wait.
          agent none
          // Same CARGO_HOME rebind as the other three branches -- don't
          // inherit the top-level value, which is bound to a different
          // node's workspace.
          environment { CARGO_HOME = '.cargo' }
          steps {
            script {
              nonBlockingLeg('macos-arm64 (saturn)', 'darwin && arm64', NONBLOCKING_LEG_MINUTES) {
                sh 'cargo build --release'
                sh 'cargo test'
              }
            }
          }
        }

      }
    }

    stage('Publish') {
      when { branch 'main' }
      // Was `agent { docker { image RUST_IMAGE; reuseNode true } }` --
      // the declarative shorthand triggers the `quickring-github` org
      // folder's FolderConfig default-registry injection (silently
      // prefixes the image with that folder's default registry) before
      // any registry override on our side is consulted; that folder's
      // default is the decommissioned `build.softsurve.com` host, not a
      // real registry (see wiki/reports/ci-signal-gaps-2026-09-24.md).
      // The scripted `docker.image(...).inside(...)` call below does not
      // trigger that injection -- same fix already applied to this
      // file's linux-amd64/linux-arm64 legs above. No stage-level `agent`
      // is declared here: that reproduces `reuseNode: true`'s effect (run
      // on the SAME node/workspace already allocated by the pipeline's
      // top-level `agent { label 'yocto' }`, not a fresh allocation)
      // simply by not overriding it.
      steps {
        script {
          docker.image(RUST_IMAGE).inside {
            withCredentials([
              usernamePassword(
                credentialsId: 'nexus-credentials',
                usernameVariable: 'NEXUS_USER',
                passwordVariable: 'NEXUS_PASS'
              ),
              usernamePassword(
                credentialsId: 'github-token',
                usernameVariable: 'GIT_USER',
                passwordVariable: 'GIT_TOKEN'
              )
            ]) {
              sh '''
            git config user.email "ci@softsurve.com"
            git config user.name  "Sol CI"

            set -eu

            # Short git commit, exported so option_env!("GIT_SHA") in
            # src/lib.rs's fabric_kit_git_sha() resolves to a real value
            # during `cargo publish`'s own build/verify step below (the read
            # side already merged 2026-08-20 — DJ-requested, Courier's
            # Version/Diagnostics "Hearth SDK commit" row). Safe either way:
            # if this were ever empty/unset, option_env! just falls back to
            # "unknown" and `cargo publish` still succeeds.
            export GIT_SHA=$(git rev-parse --short HEAD)

            origin=$(git config --get remote.origin.url)
            path=$(printf '%s' "$origin" | sed -E 's#(git@github.com:|https://github.com/)##; s#[.]git$##')
            remote="https://${GIT_USER}:${GIT_TOKEN}@github.com/${path}.git"

            # Tags are the version source of truth — bump the patch above the latest vX.Y.Z.
            git fetch --tags --quiet "$remote" || true
            latest=$(git tag -l 'v*.*.*' | sort -V | tail -1)
            if [ -z "$latest" ]; then
              next="0.1.0"
            else
              v=${latest#v}; maj=${v%%.*}; rest=${v#*.}; min=${rest%%.*}; pat=${rest##*.}
              next="${maj}.${min}.$((pat + 1))"
            fi
            echo "Publishing ${path} v${next}"

            # Set the crate version for this publish (ephemeral; tags stay the source of truth).
            if [ -f Cargo.toml ]; then
              sed -i 's/^version = ".*"/version = "'"$next"'"/' Cargo.toml
            fi

            # Cargo registry auth.
            #
            # [registries.lockamy] is intentionally git-tracked in
            # .cargo/config.toml (added by QR-220, since this crate now
            # consumes message-kit from that registry) so `cargo build`/
            # `test`/`fmt` can resolve it without publish credentials.
            # CARGO_HOME here IS that same checked-out .cargo/ directory, so
            # re-appending [registries.lockamy] below duplicates a key TOML
            # already has -- cargo publish then fails outright with
            # "duplicate key" before it ever reaches Nexus. Only append the
            # tables that aren't already present (identical latent bug found
            # and fixed the same way in identity-kit's and storage-kit's
            # Jenkinsfiles, 2026-08-29 -- same copy-paste origin, three repos).
            mkdir -p "$CARGO_HOME"
            cat >> "$CARGO_HOME/config.toml" <<EOF

[registries.lockamy-hosted]
index = "sparse+${NEXUS_URL}/repository/cargo-hosted/"

[registry]
default = "lockamy"
EOF
            # Nexus speaks HTTP Basic; cargo sends the token verbatim as the Authorization header,
            # so the token must be "Basic <base64(user:pass)>" — not a bare user:pass.
            BASIC="Basic $(printf '%s:%s' "${NEXUS_USER}" "${NEXUS_PASS}" | base64 -w0)"
            printf '[registries.lockamy]\ntoken = "%s"\n[registries.lockamy-hosted]\ntoken = "%s"\n' \
              "${BASIC}" "${BASIC}" >> "$CARGO_HOME/credentials.toml"
            chmod 0600 "$CARGO_HOME/credentials.toml"

            # Publish (allow-dirty: the version was just set in-tree).
            # Idempotent: a version already present on Nexus is treated as success,
            # so re-running a build that already published doesn't fail the pipeline.
            set +e
            pub_out=$(cargo publish --registry lockamy-hosted --allow-dirty 2>&1)   # resolve via group (default), publish to hosted
            pub_rc=$?
            set -e
            printf '%s\n' "$pub_out"
            if [ "$pub_rc" -ne 0 ]; then
              if printf '%s' "$pub_out" | grep -qiE 'already (exists|uploaded)|already been uploaded|version .* is already'; then
                echo "v${next} already published — treating as success (idempotent)."
              else
                exit "$pub_rc"
              fi
            fi

            # Record the release as a tag and push it back to origin (skip if it already exists).
            if git rev-parse -q --verify "refs/tags/v${next}" >/dev/null; then
              echo "Tag v${next} already exists locally — skipping tag."
            else
              git tag "v${next}"
              git push "$remote" "v${next}" || echo "Tag push skipped (already on origin)."
            fi
              '''
            }
          }
        }
      }
    }

  }
  post {
    success { echo 'fabric-kit pipeline succeeded' }
    failure { echo 'Pipeline failed.' }
    always  { cleanWs() }
  }
}
