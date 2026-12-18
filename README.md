# invariant-scan

Generates runnable Foundry invariant tests from your Solidity contract.
That is the product. The small pattern scanner inside it is just the
detector that decides which invariants are worth testing.

Why not another scanner: Slither and Aderyn already detect far more
than this ever will — real ASTs, dataflow, years of rules. Use them
for detection. What they don't hand you is the test. A warning says
"this looks like reentrancy"; it doesn't give you the invariant that
should hold or the Foundry handler that tries to break it. Writing
that test from scratch is the part most devs skip, so that's the part
this tool does.

## Status: the core exists, the proof is thin

v0.2.0, 2026-12-18. All of this was built in one day with an AI agent
doing the typing, and pretending otherwise would be theatre. Code is
the cheap part now. What is *not* done is proving any of it is good
on contracts we didn't write, and the first real measurement below
says the detector is noisy. Read that before the features.

**Corpus headline, honestly: 433 findings on 110,351 lines of
OpenZeppelin, Solady, Seaport and ERC721A, 0 confirmed bugs.**
3.92 findings per 1,000 lines, including 49 "critical" IS011 hits
that are false positives 49 times out of 49. IS005 (256, fires on
every `unchecked {`) and IS008 (103, 98 of them loops over calldata
the caller pays for) are 83% of the output. Three rules never fired
and are untested by that corpus. Full triage, causes and the fix
list: [`corpus/REPORT.md`](corpus/REPORT.md). A generated test that
passes filters its own false positive, but 433 mostly-pointless tests
is a tool nobody runs twice, so burning this down — with the corpus
re-run published each time — is the actual work now. Detection power
(recall) is still unmeasured; that needs a labelled vulnerable
corpus, which does not exist here yet.

What exists and runs today:

- **Test generator** — `--emit-tests dir/` writes one Foundry suite
  per contract: wired tests, handler, ghost variables, no forge-std
  needed. Surface-driven, not findings-driven, so a clean contract
  still gets tests. Config (`invariant-scan.toml`) and inline ignores.
- **Invariant library** — [`library/`](library/): vault, AMM, lending,
  staking, bridge. 21 invariants, vulnerable/safe pair per suite.
- **MCP server for agents** — read-only, stdio, 4 tools:
  `scan_contract`, `list_rules`, `explain_finding`, `generate_tests`
  (suite returned as text, nothing written). See
  [`INTEGRATIONS.md`](INTEGRATIONS.md).
- **CI pieces** — GitHub Action (`action.yml`, SARIF), pre-commit
  hook, this repo's workflow. Verified on GitHub runners 2026-12-18
  (run #3): tests on Python 3.11/3.12/3.13, browser-scanner parity,
  and the Action itself all passed.
- **Browser detector** — same 11 rules in JS, parity-tested, with a
  fix-it challenge. `site/`.

Python standard library only, no dependencies.

## The proof, exact numbers

Generator (`proof/run_proof.sh`, output in `proof/generator-proof.txt`,
forge 1.11.0, solc 0.8.24, fixed fuzz seed):

```text
examples/Vulnerable.sol: 13 findings -> 12 wired tests, 2 invariants
  forge: FAILED. 0 passed; 13 failed; 0 skipped
examples/Safe.sol:        0 findings ->  8 wired tests, 2 invariants
  forge: ok. 8 passed; 0 failed; 1 skipped
```

The skip is real and counts against us:
`test_IS010_signatureReplayReverts_claim` skips on Safe.sol because
its signature digest is not the raw hash the generator probes with,
and inferring a digest scheme is exactly the kind of guessing that
produces fake green. The generated file says what a human must wire.
Forge groups the 2 invariant campaigns into one test entry, which is
why 12+2 shows as 13 and 8+2 as 9.

Library (`library/proof.txt`): safe suites plus deterministic attack
tests, 16 passed / 0 failed; the same suites against the vulnerable
contracts, 5 of 5 red. 128 runs × 32 depth.

Both proofs use contracts written by the same project as the rules.
That proves the machinery works end to end. It does not prove the
tool is useful on your contract — the corpus number above is the
better guide to what a first run on real code feels like today.

## Quickstart

Python >= 3.11 (config parsing uses `tomllib`), standard library only.

```bash
git clone https://github.com/kimloxyz/invariant-scan
cd invariant-scan

# generate tests (the point)
python3 invariant_scan.py examples/Vulnerable.sol --emit-tests proof/generated/
python3 invariant_scan.py src/Vault.sol --emit-tests test/   # then: forge test

# just scan
python3 invariant_scan.py src/                 # text report
python3 invariant_scan.py --json src/          # machine readable
python3 invariant_scan.py --md report.md src/  # markdown report too
python3 invariant_scan.py --rules              # rule list
python3 invariant_scan.py --fail-on medium src/
```

Exit codes: `0` clean at the threshold, `1` findings at or above
`--fail-on` (default `high`), `2` bad path. `--emit-tests` exits 0 —
findings are its expected input, not a failure. Config and inline
ignores: `invariant-scan.example.toml`.

Library:

```bash
cd library
forge test                        # safe suites: green
forge test --profile vulnerable   # same suites, vulnerable contracts: red on purpose
```

MCP (any client that takes `mcpServers`; full notes in INTEGRATIONS.md):

```json
{ "mcpServers": { "invariant-scan": {
  "command": "python3",
  "args": ["/absolute/path/to/invariant-scan/invariant_scan_mcp.py"] } } }
```

```bash
python3 scripts/mcp_demo.py   # real handshake, no client needed
```

GitHub Action — pin a full SHA you have reviewed, not a moving ref.
It ran green on GitHub runners in CI run #3 (2026-12-18):

```yaml
- uses: actions/checkout@v4
- uses: kimloxyz/invariant-scan@<full-sha>
  with:
    paths: src/
    fail-on: high
    sarif-file: invariant-scan.sarif
```

## Rules

The detector, 11 shapes. Severities are ours and the corpus says at
least IS005's is wrong (a language feature is not a "medium").

| id | severity | shape |
|---|---|---|
| IS001 | high | unchecked low-level call |
| IS002 | critical | external call before state write (reentrancy shape) |
| IS003 | high | tx.origin authorization |
| IS004 | critical | delegatecall to a non-constant target |
| IS005 | medium | unchecked arithmetic block |
| IS006 | high | spot price from pool reserves/slot0 |
| IS007 | medium | address setter without zero-address check |
| IS008 | medium | unbounded loop over a growable array |
| IS009 | high | erc-4626 share math without virtual offset |
| IS010 | high | ecrecover without nonce or deadline |
| IS011 | critical | sensitive function without access control |

`examples/Vulnerable.sol` produces 13 findings (4 critical, 6 high,
3 medium); `examples/Safe.sol`, the same surface written defensively,
produces 0. New rules only get built when a generated test needs one.

## Honest limits

- Not an audit, not a Slither/Aderyn replacement. Pattern matching,
  not semantics: it misses logic bugs, cross-contract flows,
  inheritance, proxies, and everything inside `assembly {` — 2,084
  invisible blocks in the corpus, which is why Solady "scored best".
  A clean run means "none of these 11 shapes", nothing more.
- Noise, measured: 433 findings, 0 confirmed bugs, on reviewed code
  (above). Until the burn-down lands, expect to ignore most output
  on a mature codebase. Unaudited protocol code — the actual target
  — has not been measured at all.
- Generated tests cover the invariants we know to write, with the
  standard names we know (`owner`, `balances`, `totalSupply`,
  `treasury`, ...). Unreachable state is seeded with `vm.store` and
  read back; a failed readback skips rather than asserts. A
  deliberately public mint will fail its access test — delete the
  test and say why. Skips are unwired invariants, not passes.
- Library pairs are teaching contracts. Lending has a fixed price
  and no liquidation; the bridge has a trusted relayer and no proof
  verification. Plain ERC-20 only. Those gaps are where real money
  is lost and they are explicitly not covered yet.
- MCP `generate_tests` assumes the suite lands in `test/` and the
  contract at `src/<filename>`; fix that one import line otherwise.
- CI run #1 on GitHub: browser parity and the action smoke job
  passed; the test matrix failed. Two real causes, both ours: the
  pre-commit script had lost its executable bit in a text-snapshot
  sync, and the matrix claimed Python 3.10 while config parsing
  needs `tomllib` (3.11+). The hook is a console script now and
  3.11 is the stated floor; run #3 (2026-12-18) is green.
  No external users, no issues from strangers, no bug caught that we
  didn't plant. None of that gets claimed before it happens.

## Tests

```bash
python3 -m unittest discover -s tests   # 50 tests
node tests/test_browser_scanner.js      # JS/Python parity, 13 vs 0
node site/tests/test_landing.js         # 16 checks: challenge, share
bash proof/run_proof.sh                 # generator proof (needs forge)
```

Roadmap in [`ROADMAP.md`](ROADMAP.md) — weeks of proving, not months
of coding. Log in [`JOURNEY.md`](JOURNEY.md). MIT.
