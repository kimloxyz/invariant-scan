#!/usr/bin/env python3
"""invariant-scan: a pattern scanner for Solidity risk shapes.

It does not audit your contract. It flags concrete code shapes that have
broken real protocols, and for each one states the invariant that should
hold plus a Foundry-style test sketch to prove it. Stdlib only.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
import tomllib
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    file: str
    line: int
    snippet: str
    why: str
    invariant: str
    foundry_test: str


RULES = {
    "IS001": ("high", "unchecked low-level call",
              "a failed call returns false instead of reverting, so accounting "
              "continues as if value moved when it did not",
              "every external value transfer either succeeds or the whole "
              "transaction reverts",
              "function invariant_callsSettle() public { assertEq(vault.totalPaid(), paidGhost); }"),
    "IS002": ("critical", "external call before state write (reentrancy shape)",
              "the callee gets control while balances still show the old value, "
              "so a second entry spends the same balance again",
              "sum of user balances never exceeds assets held, even mid-call",
              "function invariant_solvency() public { assertGe(token.balanceOf(address(vault)), vault.totalBalances()); }"),
    "IS003": ("high", "tx.origin authorization",
              "tx.origin is the externally owned account that started the "
              "transaction, so any contract it touches can act as it",
              "only msg.sender, never tx.origin, can satisfy an auth check",
              "function test_txOriginCannotAuth() public { vm.prank(attacker, owner); vm.expectRevert(); vault.admin(); }"),
    "IS004": ("critical", "delegatecall to a non-constant target",
              "delegatecall runs foreign code against your storage; a movable "
              "target is a movable owner of every slot",
              "the delegatecall target is immutable or behind timelocked governance",
              "function invariant_implPinned() public { assertEq(proxy.implementation(), EXPECTED_IMPL); }"),
    "IS005": ("medium", "unchecked arithmetic block",
              "unchecked removes overflow checks; safe only where bounds are "
              "proven, and bounds rot as code changes",
              "values inside unchecked blocks stay inside their proven bounds",
              "function invariant_noWrap() public { assertLe(vault.totalShares(), vault.MAX_SHARES()); }"),
    "IS006": ("high", "spot price from pool reserves/slot0",
              "reserves and slot0 are movable inside one transaction with a "
              "flash loan, so the price is whatever the attacker needs",
              "valuation price cannot move more than x% inside one block",
              "function invariant_priceBounded() public { assertApproxEqRel(oracle.price(), twap, 0.02e18); }"),
    "IS007": ("medium", "address setter without zero-address check",
              "one fat-fingered setter bricks withdrawals or hands control to "
              "address(0) with no recovery path",
              "critical addresses are never address(0) after initialization",
              "function invariant_addressesSet() public { assertTrue(vault.owner() != address(0)); }"),
    "IS008": ("medium", "unbounded loop over a growable array",
              "gas cost grows with array length until the function exceeds the "
              "block limit and funds freeze in place",
              "every state-changing loop has a hard iteration cap",
              "function test_loopGasBounded() public { seed(10_000); vault.distribute(0, 100); }"),
    "IS009": ("high", "erc-4626 share math without virtual offset",
              "the first depositor can donate assets, inflate share price, and "
              "round the next depositor down to zero shares",
              "a deposit of assets always mints shares worth ~those assets",
              "function invariant_noFreeShares() public { assertGe(vault.convertToAssets(vault.totalSupply()), vault.totalAssets() - 1); }"),
    "IS010": ("high", "ecrecover without nonce or deadline",
              "a signature with no nonce or expiry is valid forever, on every "
              "replay, until the balance behind it is gone",
              "each signature authorizes exactly one execution before its deadline",
              "function test_sigReplayReverts() public { vault.execute(sig); vm.expectRevert(); vault.execute(sig); }"),
    "IS011": ("critical", "sensitive function without access control",
              "mint, pause, upgrade, sweep or setter logic reachable by anyone "
              "is ownership by whoever calls first",
              "only the designated role can change supply, code, or critical config",
              "function test_strangerCannotAdmin() public { vm.prank(stranger); vm.expectRevert(); vault.mint(stranger, 1e18); }"),
}


# --------------------------------------------------------------------------
# Config and ignores
#
# invariant-scan.toml (auto-discovered in the current directory, or given
# with --config; --no-config disables discovery):
#
#   [scan]
#   ignore_rules = ["IS005"]          # rule ids to drop entirely
#   ignore_paths = ["test/*", "*/mocks/*"]   # fnmatch globs, files skipped
#   min_severity = "medium"           # drop findings below this
#   fail_on = "high"                  # default for --fail-on
#
# Inline, in the Solidity source (rule ids optional; none listed = all):
#   x.call("");  // invariant-scan: ignore IS001
#   // invariant-scan: ignore-next-line IS001 IS002
#   // invariant-scan: ignore-file IS005
#
# Defaults change nothing: with no config and no inline comments the output
# is byte-identical to the unconfigured scanner (the browser parity test
# depends on that).

CONFIG_NAME = "invariant-scan.toml"


@dataclass
class ScanConfig:
    ignore_rules: frozenset = frozenset()
    ignore_paths: tuple = ()
    min_severity: str = "info"
    fail_on: str | None = None
    source: Path | None = None

    def path_ignored(self, path: Path) -> bool:
        p = path.as_posix()
        return any(fnmatch.fnmatch(p, pat) or fnmatch.fnmatch(path.name, pat)
                   for pat in self.ignore_paths)

    def keep(self, f: "Finding") -> bool:
        return (f.rule not in self.ignore_rules
                and SEVERITIES.index(f.severity) >= SEVERITIES.index(self.min_severity))


def load_config(path: Path) -> ScanConfig:
    """Parse an invariant-scan.toml. Raises ValueError with a usable message."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ValueError(f"cannot read config {path}: {e}") from e
    scan = data.get("scan", {})
    if not isinstance(scan, dict):
        raise ValueError(f"{path}: [scan] must be a table")
    unknown = set(scan) - {"ignore_rules", "ignore_paths", "min_severity", "fail_on"}
    if unknown:
        raise ValueError(f"{path}: unknown [scan] key(s): {', '.join(sorted(unknown))}")
    rules = scan.get("ignore_rules", [])
    paths = scan.get("ignore_paths", [])
    if not isinstance(rules, list) or not isinstance(paths, list) or \
            not all(isinstance(x, str) for x in rules + paths):
        raise ValueError(f"{path}: ignore_rules/ignore_paths must be lists of strings")
    bad = [r for r in rules if r not in RULES]
    if bad:
        raise ValueError(f"{path}: unknown rule id(s) {bad}; known: {', '.join(RULES)}")
    cfg = ScanConfig(frozenset(rules), tuple(paths), source=path)
    for key in ("min_severity", "fail_on"):
        if key in scan:
            if scan[key] not in SEVERITIES:
                raise ValueError(f"{path}: {key} must be one of {', '.join(SEVERITIES)}")
            setattr(cfg, key, scan[key])
    return cfg


_INLINE = re.compile(
    r"invariant-scan:\s*(ignore-next-line|ignore-file|ignore)\b([^\n]*)")


def inline_ignores(src: str):
    """Return (file_rules, {line: rules}); a rules value of None means all."""
    file_rules, per_line = set(), {}

    def merge(old, new):
        return None if old is None or new is None else old | new

    file_all = False
    for i, line in enumerate(src.splitlines(), 1):
        m = _INLINE.search(line)
        if not m:
            continue
        listed = set(re.findall(r"\bIS\d{3}\b", m.group(2))) or None
        if m.group(1) == "ignore-file":
            file_all = file_all or listed is None
            if listed:
                file_rules |= listed
        else:
            at = i + 1 if m.group(1) == "ignore-next-line" else i
            per_line[at] = merge(per_line.get(at, set()), listed)
    return (None if file_all else file_rules), per_line


def strip_comments_and_strings(src: str) -> str:
    """Blank out comments and string literals, preserving line numbers."""
    out, i, n = [], 0, len(src)
    while i < n:
        two = src[i:i + 2]
        if two == "//":
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i)); i = j
        elif two == "/*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join(c if c == "\n" else " " for c in src[i:j])); i = j
        elif src[i] in "\"'":
            q, j = src[i], i + 1
            while j < n and src[j] != q:
                j += 2 if src[j] == "\\" else 1
            j = min(n, j + 1)
            out.append("".join(c if c == "\n" else " " for c in src[i:j])); i = j
        else:
            out.append(src[i]); i += 1
    return "".join(out)


@dataclass
class Function:
    name: str
    header: str
    start: int          # 1-based line of header
    body_start: int     # 1-based line of opening brace
    body: str


def extract_functions(code: str) -> list[Function]:
    funcs = []
    for m in re.finditer(r"\bfunction\s+(\w+)\s*\(", code):
        brace = code.find("{", m.end())
        semi = code.find(";", m.end())
        if brace < 0 or (0 <= semi < brace):
            continue  # interface / abstract declaration
        depth, j = 0, brace
        while j < len(code):
            depth += (code[j] == "{") - (code[j] == "}")
            if depth == 0:
                break
            j += 1
        funcs.append(Function(
            name=m.group(1), header=" ".join(code[m.start():brace].split()),
            start=code.count("\n", 0, m.start()) + 1,
            body_start=code.count("\n", 0, brace) + 1,
            body=code[brace + 1:j]))
    return funcs


EXT_CALL = re.compile(
    r"\.(call|send|transfer|transferFrom|safeTransfer|safeTransferFrom|delegatecall)\s*[({]")
STATE_WRITE = re.compile(
    r"(?m)^\s*(\w+)\s*(\[[^\]\n]*\])?\s*(\+\+|--|[-+*/]?=(?!=))")
LOCAL_DECL = re.compile(
    r"\b(uint\d*|int\d*|address|bool|bytes\d*|string)\s+(?:memory\s+|calldata\s+)?(\w+)")
SENSITIVE = re.compile(
    r"^(mint|burn|pause|unpause|upgrade\w*|sweep\w*|rescue\w*|set[A-Z]\w*|"
    r"withdrawFees|initialize|grantRole|revokeRole)$")
AUTH_HINT = re.compile(
    r"onlyOwner|onlyRole|onlyAdmin|onlyGovernance|onlyGuardian|requiresAuth|"
    r"auth\b|_checkOwner|_checkRole|msg\.sender\s*==|==\s*msg\.sender|initializer")


def _line_of(base_line: int, text: str, pos: int) -> int:
    return base_line + text.count("\n", 0, pos)


class Scanner:
    def __init__(self, path: Path, src: str):
        self.path, self.src = path, src
        self.code = strip_comments_and_strings(src)
        self.lines = src.splitlines()
        self.findings: list[Finding] = []
        self._file_ignores, self._line_ignores = inline_ignores(src)

    def _ignored(self, rule: str, line: int) -> bool:
        if self._file_ignores is None or rule in self._file_ignores:
            return True
        listed = self._line_ignores.get(line, set())
        return listed is None or rule in listed

    def add(self, rule: str, line: int):
        if self._ignored(rule, line):
            return
        sev, title, why, inv, test = RULES[rule]
        snippet = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        self.findings.append(Finding(rule, sev, title, str(self.path), line,
                                     snippet, why, inv, test))

    def scan(self) -> list[Finding]:
        funcs = extract_functions(self.code)
        self._line_rules()
        for fn in funcs:
            self._function_rules(fn)
        self._vault_rule()
        # de-duplicate identical rule+line, sort by location
        seen, out = set(), []
        for f in sorted(self.findings, key=lambda f: (f.line, f.rule)):
            if (f.rule, f.line) not in seen:
                seen.add((f.rule, f.line)); out.append(f)
        return out

    def _line_rules(self):
        for i, line in enumerate(self.code.splitlines(), 1):
            if re.search(r"\btx\.origin\b", line):
                self.add("IS003", i)
            if re.search(r"\bunchecked\s*\{", line):
                self.add("IS005", i)
            if re.search(r"\.(getReserves|slot0)\s*\(", line):
                self.add("IS006", i)
            m = re.search(r"(\w+)\.delegatecall\s*[({]", line)
            if m and not re.search(rf"\b(immutable|constant)\b[^;]*\b{m.group(1)}\b|"
                                   rf"\b{m.group(1)}\b[^;]*\b(immutable|constant)\b",
                                   self.code):
                self.add("IS004", i)
            # low-level call whose return value is plainly dropped
            if re.search(r"\.(call|send)\s*[({]", line) and not re.search(
                    r"\(?\s*bool\s+\w+|=\s*[^=]*\.(call|send)\s*[({]|"
                    r"require\s*\(|if\s*\(|return\b|assert\s*\(", line):
                self.add("IS001", i)
            if re.search(r"\bfor\s*\([^)]*\.length", line) and not re.search(
                    r"min\s*\(|MAX|cap|limit|batch|end\b", line, re.I):
                self.add("IS008", i)

    def _function_rules(self, fn: Function):
        body = fn.body
        # IS002: external call, then a write to something not declared locally
        locals_ = set(LOCAL_DECL.findall(body) and
                      [g[1] for g in LOCAL_DECL.findall(body)])
        locals_ |= set(re.findall(r"\(\s*bool\s+(\w+)", body))
        call = EXT_CALL.search(body)
        if call and "nonReentrant" not in fn.header:
            for w in STATE_WRITE.finditer(body, call.end()):
                if w.group(1) not in locals_ and w.group(1) not in ("return",):
                    self.add("IS002", _line_of(fn.body_start, body, call.start()))
                    break
        # IS007: setter taking an address, no zero check anywhere in body
        if re.match(r"set[A-Z]", fn.name) and re.search(r"\(\s*address\s+\w+", fn.header) \
                and "address(0)" not in body:
            self.add("IS007", fn.start)
        # IS010: ecrecover with no nonce/deadline in header+body
        if "ecrecover" in body and not re.search(
                r"nonce|deadline|expiry|validUntil", fn.header + body, re.I):
            self.add("IS010", _line_of(fn.body_start, body, body.index("ecrecover")))
        # IS011: sensitive, externally reachable, no auth hint
        if SENSITIVE.match(fn.name) and re.search(r"\b(external|public)\b", fn.header) \
                and not re.search(r"\b(view|pure)\b", fn.header) \
                and not AUTH_HINT.search(fn.header + body):
            self.add("IS011", fn.start)

    def _vault_rule(self):
        if re.search(r"\bconvertToShares\b", self.code) and not re.search(
                r"virtual|_decimalsOffset|DECIMALS_OFFSET|totalSupply(\(\))?\s*\+(?!=)|"
                r"totalAssets(\(\))?\s*\+(?!=)", self.code, re.I):
            m = re.search(r"\bfunction\s+convertToShares\b", self.code) or \
                re.search(r"\bconvertToShares\b", self.code)
            self.add("IS009", self.code.count("\n", 0, m.start()) + 1)


def scan_paths(paths: list[Path], config: ScanConfig | None = None
               ) -> tuple[list[Finding], int, int]:
    config = config or ScanConfig()
    files: list[Path] = []
    for p in paths:
        files += sorted(p.rglob("*.sol")) if p.is_dir() else [p]
    files = [f for f in files if not config.path_ignored(f)]
    findings, loc = [], 0
    for f in files:
        src = f.read_text(encoding="utf-8", errors="replace")
        loc += len(src.splitlines())
        findings += [x for x in Scanner(f, src).scan() if config.keep(x)]
    return findings, len(files), loc


def render_text(findings, nfiles, loc) -> str:
    out = []
    for f in findings:
        out += [f"{f.file}:{f.line}  [{f.severity.upper()}] {f.rule} {f.title}",
                f"    {f.snippet}",
                f"    why: {f.why}",
                f"    invariant: {f.invariant}",
                f"    foundry: {f.foundry_test}", ""]
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITIES}
    out.append(f"{len(findings)} findings in {nfiles} files ({loc} lines): " +
               ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES) if counts[s])
               if findings else f"0 findings in {nfiles} files ({loc} lines)")
    return "\n".join(out)


def render_md(findings, nfiles, loc) -> str:
    out = ["# invariant-scan report", "",
           f"{len(findings)} findings in {nfiles} files ({loc} lines). "
           "Pattern scanner output, not an audit.", "",
           "| severity | rule | location | title |", "|---|---|---|---|"]
    out += [f"| {f.severity} | {f.rule} | {f.file}:{f.line} | {f.title} |"
            for f in findings]
    for f in findings:
        out += ["", f"## {f.rule} {f.title} ({f.severity})", "",
                f"`{f.file}:{f.line}`", "", "```solidity", f.snippet, "```", "",
                f"**Why it breaks:** {f.why}.", "",
                f"**Invariant:** {f.invariant}.", "",
                "```solidity", f.foundry_test, "```"]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="invariant-scan",
                                 description="Flag Solidity risk shapes and the invariant each one threatens.")
    ap.add_argument("paths", nargs="*", type=Path, help=".sol files or directories")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--md", type=Path, help="also write a markdown report here")
    ap.add_argument("--fail-on", choices=SEVERITIES, default=None,
                    help="exit 1 if any finding is at least this severe "
                         "(default: config fail_on, else high)")
    ap.add_argument("--rules", action="store_true", help="list rules and exit")
    ap.add_argument("--config", type=Path,
                    help=f"config file (default: ./{CONFIG_NAME} if present)")
    ap.add_argument("--no-config", action="store_true",
                    help="do not auto-discover a config file")
    ap.add_argument("--emit-tests", type=Path, metavar="DIR",
                    help="generate runnable Foundry invariant tests into DIR "
                         "and exit 0 (findings are expected input, not a "
                         "failure); see invariant_generator.py")
    ap.add_argument("--force", action="store_true",
                    help="with --emit-tests, overwrite files not generated "
                         "by invariant-scan")
    a = ap.parse_args(argv)
    if a.rules:
        for rid, (sev, title, *_ ) in RULES.items():
            print(f"{rid}  {sev:<8} {title}")
        return 0
    if not a.paths:
        ap.error("paths are required unless --rules is given")
    missing = [p for p in a.paths if not p.exists()]
    if missing:
        print(f"invariant-scan: no such path: {missing[0]}", file=sys.stderr)
        return 2
    config = ScanConfig()
    config_path = a.config or (None if a.no_config else
                               Path(CONFIG_NAME) if Path(CONFIG_NAME).is_file() else None)
    if config_path:
        try:
            config = load_config(config_path)
        except ValueError as e:
            print(f"invariant-scan: {e}", file=sys.stderr)
            return 2
    if a.emit_tests:
        from invariant_generator import emit_tests
        try:
            reports = emit_tests(a.paths, a.emit_tests, config, force=a.force)
        except ValueError as e:
            print(f"invariant-scan: {e}", file=sys.stderr)
            return 2
        for r in reports:
            print(r)
        return 0
    findings, nfiles, loc = scan_paths(a.paths, config)
    if a.md:
        a.md.write_text(render_md(findings, nfiles, loc))
    print(json.dumps({"files": nfiles, "lines": loc,
                      "findings": [asdict(f) for f in findings]}, indent=2)
          if a.json else render_text(findings, nfiles, loc))
    threshold = SEVERITIES.index(a.fail_on or config.fail_on or "high")
    return 1 if any(SEVERITIES.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
