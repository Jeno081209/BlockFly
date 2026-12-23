#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/.ci-ws/_work/bf-fix"
bash build.sh
mkdir -p "$ROOT/release"
( cd dist && zip -X -q "$ROOT/release/BlockFly_1.7.16.levipack" manifest.json libblockfly.so icon.png )
