#!/usr/bin/env python3
"""GitHub Action runner for invariant-scan. Stdlib only.

action.yml passes every input through the environment (never interpolated
into a shell string), this runs the scanner as an argv list, then:

- prints the normal text report,
- emits GitHub annotations (::error / ::warning) unless turned off,
- writes JSON and/or SARIF 2.1.0 if asked (the scanner itself speaks
  JSON; SARIF is converted here, so code scanning can ingest it),
- writes findings-count / files-scanned to $GITHUB_OUTPUT and a markdown
  report to $GITHUB_STEP_SUMMARY when those exist,
- exits with the scanner's code: 0 clean at the threshold, 1 findings
  at or above --fail-on, 2 bad path.

Also runnable locally, which is how it is tested:

    python3 scripts/run_action.py --paths examples --sarif-file out.sarif
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import invariant_scan as scanner  # noqa: E402

VERSION = "0.2.0"  # keep in step with invariant_scan_mcp.SERVER_VERSION
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
               "low": "note", "info": "note"}
ANNOTATION = {"critical": "error", "high": "error", "medium": "warning",
              "low": "notice", "info": "notice"}
SECURITY_SEVERITY = {"critical": "9.0", "high": "7.0", "medium": "5.0",
                     "low": "3.0", "info": "1.0"}


def split_paths(raw: str) -> list[str]:
    """Newline- or space-separated paths; quotes keep spaces in a path."""
    paths = []
    for line in raw.splitlines():
        paths += shlex.split(line)
    return paths


def _esc_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _esc_prop(text: str) -> str:
    return _esc_data(text).replace(":", "%3A").replace(",", "%2C")


def annotation(f: dict) -> str:
    return (f"::{ANNOTATION[f['severity']]} file={_esc_prop(f['file'])},"
            f"line={f['line']},title={_esc_prop(f['rule'] + ' ' + f['title'])}::"
            f"{_esc_data(f['why'] + '. Invariant: ' + f['invariant'] + '.')}")


def _uri(path: str) -> str:
    p = Path(path)
    if p.is_absolute():
        try:
            p = p.relative_to(Path.cwd())
        except ValueError:
            pass
    uri = p.as_posix()
    return uri[2:] if uri.startswith("./") else uri


def to_sarif(report: dict) -> dict:
    rules = []
    for rid, (sev, title, why, invariant, test) in sorted(scanner.RULES.items()):
        rules.append({
            "id": rid,
            "name": "".join(w.capitalize() for w in
                            title.replace("-", " ").replace("/", " ").split()
                            if w.isalnum()),
            "shortDescription": {"text": title},
            "fullDescription": {"text": f"{why}. Invariant: {invariant}."},
            "help": {"text": f"Invariant: {invariant}.\n\n"
                             f"Foundry test sketch:\n{test}\n\n"
                             "Pattern scanner output, not an audit."},
            "defaultConfiguration": {"level": SARIF_LEVEL[sev]},
            "properties": {"security-severity": SECURITY_SEVERITY[sev],
                           "tags": ["security", "solidity", "invariant"]},
        })
    results = []
    for f in report["findings"]:
        fingerprint = hashlib.sha256(
            f"{f['rule']}|{_uri(f['file'])}|{f['snippet']}".encode()
        ).hexdigest()[:16]
        results.append({
            "ruleId": f["rule"],
            "level": SARIF_LEVEL[f["severity"]],
            "message": {"text": f"{f['title']}: {f['why']}. "
                                f"Invariant: {f['invariant']}."},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": _uri(f["file"])},
                "region": {"startLine": f["line"],
                           "snippet": {"text": f["snippet"]}},
            }}],
            "partialFingerprints": {"invariantScan/v1": fingerprint},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "invariant-scan",
                "version": VERSION,
                "informationUri": "https://github.com/kimloxyz/invariant-scan",
                "rules": rules,
            }},
            "results": results,
        }],
    }


def _write(path_str: str, text: str) -> None:
    path = Path(path_str)
    if path.parent != Path("."):
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def main(argv=None) -> int:
    env = os.environ
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--paths", default=env.get("INVARIANT_SCAN_PATHS", "."))
    ap.add_argument("--fail-on", default=env.get("INVARIANT_SCAN_FAIL_ON", "high"),
                    choices=scanner.SEVERITIES)
    ap.add_argument("--json-file", default=env.get("INVARIANT_SCAN_JSON_FILE", ""))
    ap.add_argument("--sarif-file", default=env.get("INVARIANT_SCAN_SARIF_FILE", ""))
    ap.add_argument("--annotations",
                    default=env.get("INVARIANT_SCAN_ANNOTATIONS", "true"),
                    choices=("true", "false"))
    a = ap.parse_args(argv)

    paths = split_paths(a.paths)
    if not paths:
        print("invariant-scan action: no paths given", file=sys.stderr)
        return 2
    proc = subprocess.run(
        [sys.executable, str(ROOT / "invariant_scan.py"), "--json",
         "--fail-on", a.fail_on, *paths],
        capture_output=True, text=True)
    if proc.returncode == 2 or not proc.stdout.strip():
        sys.stderr.write(proc.stderr or "invariant-scan: no output\n")
        return 2
    report = json.loads(proc.stdout)
    findings = [scanner.Finding(**f) for f in report["findings"]]

    print(scanner.render_text(findings, report["files"], report["lines"]))
    if a.annotations == "true":
        for f in report["findings"]:
            print(annotation(f))
    if a.json_file:
        _write(a.json_file, json.dumps(report, indent=2) + "\n")
    if a.sarif_file:
        _write(a.sarif_file, json.dumps(to_sarif(report), indent=2) + "\n")
    if env.get("GITHUB_OUTPUT"):
        with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
            fh.write(f"findings-count={len(findings)}\n"
                     f"files-scanned={report['files']}\n")
    if env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(scanner.render_md(findings, report["files"],
                                       report["lines"]))
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
