#!/usr/bin/env python3
"""Run invariant-scan against real open-source Solidity, honestly.

Fetches each repo in manifest.json at its pinned commit into corpus/.cache
(gitignored -- third-party code is NEVER copied into this repo), re-checks
the license file, scans production paths only (tests/mocks excluded per
manifest), and writes corpus/reports/<date>.json + <date>.md containing
rule/file/line only. Source snippets are stripped unless --keep-snippets,
so a report can be committed for any license.

This measures noise, not detection power: these are audited, battle-tested
codebases, so most findings here are expected to be false positives. That
is the point. Detection power needs a labelled vulnerable corpus, which
this is not.

Usage:
  python3 corpus/run_corpus.py                 # fetch missing, scan, report
  python3 corpus/run_corpus.py --offline       # fail instead of fetching
  python3 corpus/run_corpus.py --only solady
  python3 corpus/run_corpus.py --summary       # re-print latest report
"""
import argparse
import datetime
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CACHE = HERE / ".cache"
REPORTS = HERE / "reports"
SCANNER = ROOT / "invariant_scan.py"


def sh(*args, cwd=None):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True)


def fetch(repo, offline):
    dest = CACHE / repo["name"]
    if (dest / ".git").exists():
        head = sh("git", "-C", str(dest), "rev-parse", "HEAD").stdout.strip()
        if not repo.get("commit") or head == repo["commit"]:
            return dest, head
        if offline:
            sys.exit(f"{repo['name']}: cache at {head[:12]}, manifest pins "
                     f"{repo['commit'][:12]}, and --offline is set")
        # Wrong commit cached: fetch just the pinned one.
        r = sh("git", "-C", str(dest), "fetch", "--depth", "1", "origin", repo["commit"])
        if r.returncode == 0:
            sh("git", "-C", str(dest), "checkout", "--quiet", "FETCH_HEAD")
            return dest, sh("git", "-C", str(dest), "rev-parse", "HEAD").stdout.strip()
        sys.exit(f"{repo['name']}: could not fetch pinned commit: {r.stderr.strip()}")
    if offline:
        sys.exit(f"{repo['name']}: not in cache and --offline is set")
    dest.mkdir(parents=True, exist_ok=True)
    if repo.get("commit"):
        # Shallow-fetch exactly the pinned commit (GitHub allows fetch-by-SHA).
        steps = [("git", "init", "--quiet", str(dest)),
                 ("git", "-C", str(dest), "remote", "add", "origin", repo["url"]),
                 ("git", "-C", str(dest), "fetch", "--depth", "1", "--quiet",
                  "origin", repo["commit"]),
                 ("git", "-C", str(dest), "checkout", "--quiet", "FETCH_HEAD")]
    else:
        steps = [("git", "clone", "--depth", "1", "--quiet", repo["url"], str(dest))]
    for step in steps:
        r = sh(*step)
        if r.returncode != 0:
            sys.exit(f"{repo['name']}: {' '.join(step)} failed: {r.stderr.strip()}")
    return dest, sh("git", "-C", str(dest), "rev-parse", "HEAD").stdout.strip()


def check_license(repo, dest):
    f = dest / repo["license_file"]
    if not f.exists():
        sys.exit(f"{repo['name']}: {repo['license_file']} missing, refusing to scan")
    if repo.get("license_contains") and repo["license_contains"] not in f.read_text(errors="replace"):
        sys.exit(f"{repo['name']}: license file no longer matches manifest "
                 f"({repo['license']!r}), refusing to scan until manifest is updated")


def sol_files(repo, dest):
    files = []
    for p in repo["scan_paths"]:
        for f in sorted((dest / p).rglob("*.sol")):
            rel = f.relative_to(dest).as_posix()
            if not any(rel.startswith(x) for x in repo.get("exclude", [])):
                files.append(f)
    return files


def scan(repo, dest, keep_snippets):
    files = sol_files(repo, dest)
    if not files:
        sys.exit(f"{repo['name']}: no .sol files under {repo['scan_paths']}")
    r = subprocess.run([sys.executable, str(SCANNER), "--json",
                        *[str(f) for f in files]],
                       capture_output=True, text=True)
    if r.returncode not in (0, 1):  # 1 = findings at/above threshold, expected
        sys.exit(f"{repo['name']}: scanner exit {r.returncode}: {r.stderr.strip()}")
    data = json.loads(r.stdout)
    findings = []
    for f in data["findings"]:
        row = {"rule": f["rule"], "severity": f["severity"], "title": f["title"],
               "file": Path(f["file"]).relative_to(dest).as_posix(), "line": f["line"]}
        if keep_snippets:
            row["snippet"] = f["snippet"]
        findings.append(row)
    return data["files"], data["lines"], findings


def summarise(report):
    lines = [f"invariant-scan real corpus  {report['date']}  "
             f"(audited code: findings here are mostly noise, by design)", ""]
    rules = sorted({f["rule"] for r in report["repos"] for f in r["findings"]})
    lines.append(f"{'repo':<16}{'files':>6}{'lines':>8}{'findings':>10}{'per 1k lines':>14}")
    for r in report["repos"]:
        lines.append(f"{r['name']:<16}{r['files']:>6}{r['lines']:>8}"
                     f"{len(r['findings']):>10}{1000*len(r['findings'])/max(r['lines'],1):>14.2f}"
                     f"   {r['license']} @ {r['commit'][:12]}")
    t = report["totals"]
    lines += [f"{'TOTAL':<16}{t['files']:>6}{t['lines']:>8}{t['findings']:>10}"
              f"{1000*t['findings']/max(t['lines'],1):>14.2f}", "",
              "by rule:  " + ("  ".join(
                  f"{rule}={sum(f['rule']==rule for r in report['repos'] for f in r['findings'])}"
                  for rule in rules) or "none"),
              "silent:   " + (", ".join(report["silent_rules"]) or "none"),
              "", "see corpus/REPORT.md for manual false-positive triage"]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--offline", action="store_true", help="never fetch")
    ap.add_argument("--only", action="append", help="repo name (repeatable)")
    ap.add_argument("--keep-snippets", action="store_true",
                    help="include source lines in the JSON report (local use)")
    ap.add_argument("--summary", action="store_true", help="re-print latest report")
    a = ap.parse_args()

    if a.summary:
        latest = sorted(REPORTS.glob("*.json"))
        if not latest:
            sys.exit("no reports yet; run without --summary first")
        print(summarise(json.loads(latest[-1].read_text())))
        return 0

    manifest = json.loads((HERE / "manifest.json").read_text())
    repos = [r for r in manifest["repos"] if not a.only or r["name"] in a.only]
    if not repos:
        sys.exit(f"no repos match --only {a.only}")
    all_rules = [l.split()[0] for l in
                 sh(sys.executable, str(SCANNER), "--rules").stdout.splitlines() if l.strip()]

    out = []
    for repo in repos:
        dest, head = fetch(repo, a.offline)
        check_license(repo, dest)
        nfiles, nlines, findings = scan(repo, dest, a.keep_snippets)
        out.append({"name": repo["name"], "title": repo["title"], "url": repo["url"],
                    "commit": head, "license": repo["license"],
                    "scan_paths": repo["scan_paths"], "exclude": repo.get("exclude", []),
                    "files": nfiles, "lines": nlines,
                    "by_rule": dict(sorted(Counter(f["rule"] for f in findings).items())),
                    "by_severity": dict(Counter(f["severity"] for f in findings)),
                    "findings": findings})
        print(f"scanned {repo['name']}: {nfiles} files, {nlines} lines, "
              f"{len(findings)} findings", file=sys.stderr)

    fired = {f["rule"] for r in out for f in r["findings"]}
    report = {"date": datetime.date.today().isoformat(),
              "scanner": "invariant_scan.py", "rules_total": len(all_rules),
              "silent_rules": [r for r in all_rules if r not in fired],
              "totals": {"files": sum(r["files"] for r in out),
                         "lines": sum(r["lines"] for r in out),
                         "findings": sum(len(r["findings"]) for r in out)},
              "repos": out}
    if a.only:  # a partial run must not overwrite the day's full report
        print(summarise(report))
        return 0
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / f"{report['date']}.json").write_text(json.dumps(report, indent=2) + "\n")
    md = [f"# corpus run {report['date']}", "", "```text", summarise(report), "```", ""]
    for r in out:
        md += [f"## {r['title']} ({r['license']}, `{r['commit']}`)", "",
               f"{r['files']} files, {r['lines']} lines, {len(r['findings'])} findings. "
               f"Paths: {', '.join(r['scan_paths'])}"
               + (f"; excluded: {', '.join(r['exclude'])}" if r["exclude"] else ""), ""]
        md += [f"- `{f['file']}:{f['line']}` {f['rule']} ({f['severity']}) {f['title']}"
               for f in r["findings"]] or ["- no findings"]
        md.append("")
    (REPORTS / f"{report['date']}.md").write_text("\n".join(md))
    print(summarise(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
