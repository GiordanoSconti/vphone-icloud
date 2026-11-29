#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/guest/AnisetteRemote.tweak"
make clean all
echo "OK: $ROOT/guest/AnisetteRemote.tweak/AnisetteRemote.dylib"
