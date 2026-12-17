#!/usr/bin/env python3
"""CI ground truth: the examples must keep producing exactly this.

examples/Vulnerable.sol -> 13 findings (4 critical, 6 high, 3 medium),
every rule IS001..IS011 hit, CLI exit 1 at the default threshold.
examples/Safe.sol -> 0 findings, exit 0. A missing path exits 2.

If a rule change moves these numbers on purpose, change them here in the
same commit and say why. Silent drift is how scanners rot.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(*args):
    return subprocess.run([sys.executable, str(ROOT / "invariant_scan.py"), *args],
                          capture_output=True, text=True, cwd=ROOT)


def main() -> int:
    failures = []

    def check(label, got, want):
        print(f"{'ok  ' if got == want else 'FAIL'} {label}: {got!r}"
              + ("" if got == want else f" (want {want!r})"))
        if got != want:
            failures.append(label)

    proc = run("--json", "examples/Vulnerable.sol")
    report = json.loads(proc.stdout)
    findings = report["findings"]
    check("Vulnerable.sol exit code", proc.returncode, 1)
    check("Vulnerable.sol findings", len(findings), 13)
    check("Vulnerable.sol severities",
          {s: sum(f["severity"] == s for f in findings)
           for s in ("critical", "high", "medium")},
          {"critical": 4, "high": 6, "medium": 3})
    check("Vulnerable.sol rules hit", sorted({f["rule"] for f in findings}),
          [f"IS{i:03d}" for i in range(1, 12)])

    proc = run("--json", "examples/Safe.sol")
    check("Safe.sol exit code", proc.returncode, 0)
    check("Safe.sol findings", len(json.loads(proc.stdout)["findings"]), 0)

    check("missing path exit code", run("examples/nope.sol").returncode, 2)
    check("--fail-on critical, Safe.sol",
          run("--fail-on", "critical", "examples/Safe.sol").returncode, 0)
    check("--rules lists 11",
          len(run("--rules").stdout.strip().splitlines()), 11)

    print("examples: " + ("all expectations hold" if not failures
                          else f"{len(failures)} FAILED: {', '.join(failures)}"))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
