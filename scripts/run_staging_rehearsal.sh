#!/usr/bin/env bash
# Staging rehearsal: the Render start command and staging settings, run
# against fresh Firebase emulators (demo-agentshield). Never contacts a real
# Firebase project. Requires Java 21+ (firebase-tools). See
# docs/STAGING_SECURITY_TEST_REPORT.md.
set -euo pipefail
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"
if [[ -z "${JAVA_HOME:-}" && -d /opt/homebrew/opt/openjdk@21 ]]; then
  export JAVA_HOME=/opt/homebrew/opt/openjdk@21
  export PATH="$JAVA_HOME/bin:$PATH"
fi
firebase emulators:exec --only auth,firestore --project demo-agentshield '
  set -euo pipefail
  export GCLOUD_PROJECT=demo-agentshield
  unset GOOGLE_APPLICATION_CREDENTIALS FIREBASE_CLOUD_PROJECT_CONFIRM
  .venv/bin/python scripts/staging_rehearsal.py
'
