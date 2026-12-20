#!/bin/bash
# Builds the host-exec Rattle core without proofs: `rattle build --unproved`, library crates from
# source. RATTLE_HOME = the Rattle checkout's `rattle/` folder, already bootstrapped (build/rattle).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
home=${RATTLE_HOME:-$HOME/.local/share/rattle-toolchain/rattle-main/rattle}
out=${1:-$here/build/host-exec-rattle}
mkdir -p "$(dirname "$out")"
L=$home/library
exec "$home/build/rattle" build --unproved --crate-name host_exec_rattle --output "$out" \
  --library-crates core,os,access,heap,global,alloc,std \
  core=$L/core/src/lib.rt os=$L/os/src/lib.rt,core access=$L/access/src/lib.rt,core,os \
  heap=$L/heap/src/lib.rt,core,access,os global=$L/global/src/lib.rt,core \
  alloc=$L/alloc/src/lib.rt,core,global std=$L/std/src/lib.rt,core,access,alloc,global,heap,os \
  host_exec_rattle="$here/core/src/main.rt",core,std
