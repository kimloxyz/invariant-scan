#!/usr/bin/env bash
# The generator proof bar, reproducibly:
#   generated suite FAILS on examples/Vulnerable.sol
#   generated suite PASSES on examples/Safe.sol (skips reported as skips)
#
# Regenerates proof/generated/ (not examples/: a directory scan of
# examples/ must keep meaning the two teaching contracts), builds a throwaway Foundry project per
# example (fresh, so no cached invariant failures), runs forge with a fixed
# fuzz seed, and writes the exact output to proof/generator-proof.txt
# (override with PROOF_OUT). Exit 0 only if vulnerable fails and safe passes.
# Needs forge: $FORGE, else forge on PATH, else ~/.foundry/bin/forge.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${PROOF_OUT:-$ROOT/proof/generator-proof.txt}"
FORGE="${FORGE:-$(command -v forge || echo "$HOME/.foundry/bin/forge")}"
[ -x "$FORGE" ] || { echo "forge not found (looked at $FORGE)" >&2; exit 2; }

run() {
  echo "invariant-scan generator proof"
  echo "date: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  echo "forge: $("$FORGE" --version | head -1)"
  echo
  echo "\$ python3 invariant_scan.py examples/Vulnerable.sol examples/Safe.sol --emit-tests proof/generated/"
  (cd "$ROOT" && python3 invariant_scan.py examples/Vulnerable.sol examples/Safe.sol \
      --emit-tests proof/generated/) || return 2
  local name contract expect code proj failures=0
  for spec in "Vulnerable VulnerableVault 1" "Safe SafeVault 0"; do
    set -- $spec; name=$1; contract=$2; expect=$3
    proj="$(mktemp -d)"
    mkdir -p "$proj/examples" "$proj/proof/generated"
    cp "$ROOT/examples/$name.sol" "$proj/examples/"
    cp "$ROOT/proof/generated/$contract.invariant.t.sol" "$proj/proof/generated/"
    cat > "$proj/foundry.toml" <<'TOML'
[profile.default]
src = "examples"
test = "proof/generated"
out = "out"
solc = "0.8.24"
TOML
    echo
    echo "=================================================================="
    echo "$name: \$ forge test --fuzz-seed 0x1   (expected exit $expect)"
    echo "=================================================================="
    (cd "$proj" && "$FORGE" test --fuzz-seed 0x1 2>&1)
    code=$?
    echo "[forge exit $code, expected $expect]"
    rm -rf "$proj"
    [ "$code" = "$expect" ] || failures=1
  done
  echo
  if [ "$failures" = 0 ]; then
    echo "PROOF OK: generated suite fails on Vulnerable, passes on Safe."
    echo "Skipped tests above are unwired invariants (see the TODO in the"
    echo "generated file), not passes."
  else
    echo "PROOF FAILED: exit codes were not vulnerable=1 safe=0."
  fi
  return $failures
}

mkdir -p "$(dirname "$OUT")"
run | tee "$OUT"
exit "${PIPESTATUS[0]}"
