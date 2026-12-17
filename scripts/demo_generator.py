#!/usr/bin/env python3
"""Compact real demo of the test generator, for screenshots.

Runs proof/run_proof.sh for real (emit + forge on both examples, fixed fuzz
seed), then tabulates forge's own per-test results. Nothing is invented:
every FAIL/PASS/SKIP below is parsed from that run, and the exact unabridged
output is in proof/generator-proof.txt.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
r = subprocess.run(["bash", str(ROOT / "proof/run_proof.sh")],
                   capture_output=True, text=True, cwd=ROOT)
out = r.stdout + r.stderr

sections, current = {}, None
for line in out.splitlines():
    m = re.match(r"(Vulnerable|Safe): \$ forge test", line)
    if m:
        current = sections.setdefault(m.group(1), {"tests": {}, "suite": ""})
    elif current is not None:
        m = re.match(r"\[(FAIL|PASS|SKIP)(?::[^\]]*)?\] "
                     r"((?:test|invariant)_\w+)", line)
        if m:
            current["tests"].setdefault(m.group(2), m.group(1))
        elif line.startswith("Suite result:"):
            current["suite"] = line.split("; finished")[0]

print("$ python3 invariant_scan.py examples/Vulnerable.sol examples/Safe.sol "
      "--emit-tests proof/generated/")
for line in out.splitlines():
    if "findings ->" in line:
        print(" ", line)
print()
print("$ forge test --fuzz-seed 0x1        # one throwaway project per example")
print(f"{'generated test':52} {'Vulnerable':12} Safe")
names = list(sections.get("Vulnerable", {}).get("tests", {}))
names += [n for n in sections.get("Safe", {}).get("tests", {}) if n not in names]
for n in sorted(names, key=lambda x: (x.startswith("invariant"), x)):
    v = sections["Vulnerable"]["tests"].get(n, "-")
    s = sections["Safe"]["tests"].get(n, "no surface")
    print(f"{n:52} {v:12} {s}")
print()
for name in ("Vulnerable", "Safe"):
    print(f"{name:11} {sections[name]['suite']}")
print("full exact output: proof/generator-proof.txt")
sys.exit(r.returncode)
