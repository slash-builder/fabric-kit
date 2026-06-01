// Centralized, pinned Rust toolchain image — bump here to move every stage at once.
// Build, test, and publish run inside this container so the Rust version stays
// decoupled from the Jenkins agent host. Pinned to latest stable as of 2026-06.
def RUST_IMAGE = 'rust:1.94-slim'

pipeline {
  agent any

  environment {
    NEXUS_URL = 'https://nexus.softsurve.com'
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
      agent { docker { image RUST_IMAGE; reuseNode true } }
      steps {
        sh '''
          cargo fmt --check
          cargo clippy --all-targets -- -D warnings
          cargo test
          cargo build --release
        '''
      }
    }

    stage('Publish') {
      when { buildingTag() }
      agent { docker { image RUST_IMAGE; reuseNode true } }
      steps {
        withCredentials([usernamePassword(
          credentialsId: 'nexus-credentials',
          usernameVariable: 'NEXUS_USER',
          passwordVariable: 'NEXUS_PASS'
        )]) {
          sh '''
            mkdir -p ~/.cargo
            cat >> ~/.cargo/config.toml <<EOF
[registries.lockamy]
index = "${NEXUS_URL}/repository/cargo-hosted/"

[registry]
default = "lockamy"
EOF
            printf '[registries.lockamy]\ntoken = "%s:%s"\n' \
              "${NEXUS_USER}" "${NEXUS_PASS}" >> ~/.cargo/credentials.toml
            chmod 0600 ~/.cargo/credentials.toml

            cargo publish --registry lockamy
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
