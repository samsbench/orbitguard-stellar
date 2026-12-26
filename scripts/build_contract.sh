#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTRACT_DIR="$ROOT_DIR/contracts/spend_policy"

export PATH="$HOME/.cargo/bin:/usr/bin:/bin:$PATH"
if [ -x /usr/bin/gcc ]; then
  export CC=/usr/bin/gcc
  export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/gcc
fi

cd "$CONTRACT_DIR"
echo "[1/2] Running Rust Soroban contract unit tests..."
cargo test

echo "[2/2] Building Soroban WASM with stellar contract build (Protocol 30)..."
stellar contract build

WASM_PATH="$CONTRACT_DIR/target/wasm32v1-none/release/orbitguard_spend_policy.wasm"
ls -lh "$WASM_PATH"
echo "Contract build succeeded: $WASM_PATH"
