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
    CARGO_HOME = "${WORKSPACE}/.cargo"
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

    stage('Build & Test') {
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

    stage('Publish') {
      when { branch 'main' }
      agent { docker { image RUST_IMAGE; reuseNode true } }
      steps {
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
  post {
    success { echo 'fabric-kit pipeline succeeded' }
    failure { echo 'Pipeline failed.' }
    always  { cleanWs() }
  }
}
