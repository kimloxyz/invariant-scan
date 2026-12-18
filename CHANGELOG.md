# Changelog

## Unreleased

- **CI run #1 fixes**: browser parity and action smoke passed on
  GitHub; the test matrix failed on every Python. The pre-commit
  script's executable bit had been dropped by the text-snapshot
  sync (1 failure, 2 PermissionErrors, reproduced in a clean
  644-only copy), and Python 3.10 was in the matrix while
  `invariant_scan.py` imports `tomllib` (3.11+). Hook is now
  `language: python` with a console script (`pyproject.toml`, no
  dependencies, `requires-python >=3.11`); the workflow matrix
  is 3.11/3.12/3.13 to match.
- **CI green**: run #3 on GitHub runners, 2026-12-18. Test matrix
  (3.11/3.12/3.13), browser-scanner parity, and the Action itself
  all passed. README and ROADMAP no longer claim CI is unverified.

## 0.2.0 — 2026-12-18

The whole core, built in a day (see JOURNEY.md for why the six-season
schedule was thrown out). One minor bump, not 0.6.0: the number should
track how much to trust it, and the corpus below says "not much yet".

- **Generator**: `--emit-tests dir/` — Foundry suite per contract,
  handlers, ghost variables, no forge-std, surface-driven so clean
  contracts still get tests. `invariant-scan.toml` + inline ignores.
  Proof (forge 1.11.0, `proof/generator-proof.txt`): Vulnerable
  13 findings -> 12 wired + 2 invariants, 0 passed / 13 failed; Safe
  0 findings -> 8 wired + 2, 8 passed / 1 skipped (IS010 digest
  scheme not inferred, skip says what to wire).
- **Library**: vault/AMM/lending/staking/bridge, 21 invariants,
  1,634 lines of Solidity. 16 passed on safe, 5/5 suites red on
  vulnerable. Lending: fixed price, no liquidation. Bridge: trusted
  relayer, no proof verification.
- **MCP server**: read-only stdio, `scan_contract`, `list_rules`,
  `explain_finding`, `generate_tests` (in-memory, suite as text,
  nothing written, no subprocess).
- **CI**: GitHub Action with SARIF conversion, pre-commit hook, repo
  workflow. Locally tested only; unverified on GitHub runners.
- **Site**: browser detector at JS/Python parity (13/0), copy-sketch,
  counts-only share links, 9-finding challenge, 0-finding solution.
- **Corpus, first run**: 110,351 lines (OpenZeppelin, Solady, Seaport,
  ERC721A; MIT, pinned), **433 findings, 0 confirmed bugs** — IS005
  256, IS008 103, IS011 49/49 false criticals. `corpus/REPORT.md`.
  Recall unmeasured. This is the headline, not a footnote.
- Tests: 50 Python, JS parity, 16 landing checks.

## 0.1.0 — 2026-12-18

- 11 Solidity risk rules (IS001–IS011), each with the threatened invariant
  and a Foundry test sketch.
- Text, JSON, and markdown output; --rules, --fail-on; exit codes 0/1/2.
- Examples: Vulnerable.sol 13 findings, Safe.sol 0. 11 unit tests.
- Measured: 500 generated variants / 34,500 lines in 1.6s median.
- Public repo: https://github.com/kimloxyz/invariant-scan
