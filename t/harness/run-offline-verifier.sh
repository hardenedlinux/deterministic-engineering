#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Smart dispatcher for the pure Gerbil Scheme Offline Attestation Verifier:
# - Uses the standalone compiled native binary `.gerbil/bin/de-offline-verifier`
#   (~36ms total wall time, ZERO gxi/Bun/openssl overhead) whenever built and
#   strictly newer than all Scheme sources.
# - Transparently falls back to `t/harness/run-gxtest.sh script none
#   t/support/offline-attestation-verifier.ss` when the binary is absent or stale.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN="$ROOT/.gerbil/bin/de-offline-verifier"

if [ -x "$BIN" ] && [ -z "$(find \
  "$ROOT/library/verification-flow/attestation.ss" \
  "$ROOT/t/support/offline-attestation-verifier.ss" \
  "$ROOT/t/support/offline-verifier/crypto.ss" \
  "$ROOT/t/support/offline-verifier/policy.ss" \
  "$ROOT/t/support/offline-verifier/verify.ss" \
  -type f -newer "$BIN" -print -quit 2>/dev/null)" ]; then
  exec "$BIN" "$@"
fi

exec "$ROOT/t/harness/run-gxtest.sh" script none t/support/offline-attestation-verifier.ss "$@"
