# invariant-scan — the journey

A long build-in-public log. Day 1 is 2026-12-18. One real increment per
build session (Tue/Thu/Sat), seasons in ROADMAP.md, numbers always from
actual runs. Setbacks go in too. Milestones are goals until they happen;
nothing here is claimed before it is measured or publicly true.

How to append (every build session): add an entry under the current
season with day number, date, what shipped, measured numbers (tests,
rules, findings, timing), what broke, post scheduled/queued, repo sync
status. First session of each month also writes a monthly recap entry.

## Starting line

- Account: @kimloxyz, 93 followers on day 1, no Premium.
- Tool: invariant-scan, public repo github.com/kimloxyz/invariant-scan.
- Promise: useful for other Solidity devs first, content second. A
  pattern scanner is not an audit, and the log never pretends otherwise.

## Season 1 — Test generator core (renamed day 1; see pivot below)

### Day 1 — 2026-12-18

- Shipped v0.1.0: 322 lines of stdlib Python, zero dependencies, 11 rules
  (IS001-IS011), each finding carrying the threatened invariant and a
  Foundry test sketch. Text/JSON/markdown, --fail-on, exit codes 0/1/2.
- Measured: deliberately vulnerable example 13 findings (4 critical,
  6 high, 3 medium), defensive rewrite 0. 11 unit tests passing.
  500 generated contract variants / 34,500 lines scanned in 1.6s median
  over 5 runs (generated corpus, throughput only).
- Broke: the ERC-4626 inflation rule (IS009) stayed silent on a
  vulnerable vault because a supply increment matched the virtual-offset
  regex. Caught only because a test demanded every rule fire. Fixed.
  `--rules` also crashed without a path; fixed.
- Public: GitHub account and repo created the same day, MIT, linked in
  the X bio. Five-post intro series prepared with real banners.
- Setback on the record: scheduled X sessions could not reach the user's
  Chrome on 2026-12-17, so posting reliability is unproven; builds run
  locally regardless, post packs queue when scheduling is blocked.

### Day 1, later — the pivot

- The hard question came from the owner, not the timeline: "bukannya
  scanner begitu sudah banyak?" — aren't there already plenty of
  scanners like this? Yes. Slither has real ASTs and dataflow, Aderyn
  is faster, Mythril does symbolic execution. A 322-line pattern
  scanner beats none of them at detection, and building a public
  journey on "another Solidity scanner" would have earned that exact
  reply from every builder who saw it.
- What survives the criticism is one piece: those tools stop at the
  warning. Nobody focused hands you the runnable Foundry invariant
  test, the library of invariants per protocol type, or a way for a
  coding agent to check its own contract with real tests.
- So, still day 1: detection demoted to the small detector inside.
  Product = invariant test generator + library + MCP server for
  agents. Roadmap reordered around that wedge (generator first, MCP
  season 3, CI after there's something worth adopting), README
  rewritten to credit Slither/Aderyn and state the wedge plainly.
  New bar for every generated test: fails on the vulnerable example,
  passes on the defensive rewrite.
- Nothing shipped in this entry and no numbers changed. The pivot is a
  decision, not a feature; the generator doesn't exist yet. First
  build session under the new roadmap: `--emit-tests` v1.

### Day 1, evening — the turbo build, and the bad number

- The owner killed the roadmap's premise: an AI agent is doing the
  typing, so why would the generator take five weeks and the corpus
  until June? It wouldn't. Pretending to build slowly so the journey
  looks like a journey is theatre, and anyone who has used a coding
  agent in 2026 would see through it in one reply. So the core got
  built the same day, in parallel, and the roadmap got rewritten
  around the part that is genuinely slow.
- Shipped that evening (v0.2.0): generator (`--emit-tests`, handlers,
  ghosts, config + inline ignores), library (vault/AMM/lending/
  staking/bridge, 21 invariants), read-only MCP server with real
  `generate_tests`, GitHub Action + SARIF + pre-commit + CI, site
  challenge/share/copy-sketch, and a pinned real-world corpus.
  1,934 lines of core Python, 1,634 of library Solidity, 50 Python
  tests, JS parity 13/0, 16 landing checks.
- Measured, forge 1.11.0: generated suite on Vulnerable.sol 0 passed
  / 13 failed; on Safe.sol 8 passed / 1 skipped — the skip is IS010,
  whose digest scheme the generator refuses to guess. Library: 16
  passed on the safe contracts, 5 of 5 suites red on the vulnerable
  ones. Both proofs are against contracts we wrote ourselves.
- Then the number that matters: **433 findings on 110,351 lines of
  OpenZeppelin, Solady, Seaport and ERC721A, 0 confirmed bugs.**
  IS005 fired 256 times on deliberate `unchecked {`. IS008 fired 103
  times, 98 on arrays the caller supplies and pays gas for. IS011
  produced 49 criticals and was wrong 49 times — `onlyAuthorized`,
  `_authorizeUpgrade`, ERC-4626 `mint`, assembly admin checks, all
  invisible to a hint list. Solady looked cleanest only because 1,581
  `assembly {` blocks are invisible to the detector. Three rules
  never fired. Full triage in corpus/REPORT.md, published as-is.
- Broke / unfinished, on the record: MCP `generate_tests` initially
  shipped as an honest error because the generator hadn't landed when
  it was written; integration replaced the discovery machinery with a
  direct in-memory call. CI and the Action have never run on a GitHub
  runner. Recall is unmeasured. The generator has never been pointed
  at a contract we didn't write. Zero users.
- Version: v0.2.0, not v0.6.0. Six seasons of features landed at once,
  but a version number should say how much to trust it, and trust is
  at "machinery works, noise unburned". Inflating it would be the
  same theatre in a smaller font.
- What the journey is now: weeks of proving. IS005/IS008/IS011
  burn-down with the corpus diff published each session, a labelled
  vulnerable corpus for recall, generated tests on foreign contracts,
  weekly `/invariants/` pages, a bug gallery, an agent demo, and
  trying to earn one real user. Code was a day. This part won't be,
  and that is the honest story.

### Day 1, CI actually ran

- Correction to the entry above: CI has now run on GitHub runners
  and is green, run #3 on 2026-12-18 (Python 3.11/3.12/3.13,
  browser-scanner parity, the Action itself). Run #1 failed for two
  real reasons local testing missed: the sync dropped the pre-commit
  script's executable bit, and Python 3.10 was in the matrix while
  the scanner imports `tomllib`. Fixed at the cause, no tests
  skipped to go green. README and ROADMAP updated to match; they
  still said "unverified" after the green run, which is its own
  kind of false claim.
