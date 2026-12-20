#!/bin/bash
# Builds the HE1 host-exec Rattle core and runs both conformance suites: the HE1 vectors +
# randomized differential (tests/rattle_twin.rs) against the built binary, and the reused
# verified-core VC1 conformance + differential (tests/verified_conformance.rs) against the
# verified-core Rattle binary. Needs RATTLE_HOME (see build.sh) and a built verified-core binary
# (VERIFIED_CORE_BIN, or the sibling checkout verified-core-rs/rattle/build/verified-core-rattle).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bash "$here/build.sh"
cd "$here/.."
verified=${VERIFIED_CORE_BIN:-}
if [ -z "$verified" ]; then
  for candidate in \
    "$HOME/projects/verified-core-rs/rattle/build/verified-core-rattle" \
    "$HOME/.local/share/host-exec/verified-core-rattle"; do
    if [ -f "$candidate" ]; then
      verified=$candidate
      break
    fi
  done
fi
if [ -z "$verified" ] || [ ! -f "$verified" ]; then
  echo "check.sh: need the verified-core Rattle binary (set VERIFIED_CORE_BIN)" >&2
  exit 1
fi
export VERIFIED_CORE_BIN=$verified
export HOST_EXEC_RATTLE_CORE_BIN="$here/build/host-exec-rattle"
cargo test --locked --test rattle_twin --test verified_conformance
