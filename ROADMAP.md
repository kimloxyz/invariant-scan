# invariant-scan roadmap

**Honest timeline first.** The original version of this file spread
the core over six seasons and ~33 weeks: generator by late January,
library by March, MCP by April, corpus by June. Then the owner asked
the obvious question — an AI agent is doing the typing, why would
code take months? It wouldn't. Pretending to build slowly is theatre,
so on 2026-12-18 the whole core was built in a day and this roadmap
was rewritten around the part that is actually slow.

What is slow, and cannot be turbo-built: proving the tool is good.
Noise burn-down needs triage per rule. Recall needs a labelled
vulnerable corpus with licenses checked. Users arrive at their own
speed, or not at all. Trust is a queue of published measurements,
including the embarrassing ones. So: **weeks of proving, not months
of coding.** Sessions stay Tue/Thu/Sat 15:00 WIB, but a session now
ships a measurement, a fix with before/after counts, a page, or a
user-facing proof — not a dripped feature. If a fix takes an hour,
the session does three fixes and publishes the corpus diff; it does
not save two for next week to look busy.

The pivot still stands: Slither and Aderyn detect more than this ever
will, so detection is the small detector inside. The product is the
runnable Foundry invariant test, the library, and the MCP server.
New rules only when a generated test needs one. The bar for every
generated test: fails on the vulnerable example, passes on the fix.

Status key: [ ] next, [x] shipped (with date). Dates are target slots,
not promises; if something slips, JOURNEY.md says so. Nothing goes on
the landing before it is real.

## Shipped — 2026-12-18, one day

- [x] v0.1.0 detector: 11 rules (IS001–IS011), invariant + test sketch
  per finding, text/JSON/markdown, --fail-on, exit codes, 13 vs 0 on
  the examples. Same day: the pivot away from "another scanner".
- [x] **Generator**: `--emit-tests`, handlers, ghosts, config + inline
  ignores, no forge-std. Proof (forge 1.11.0): Vulnerable 13 findings
  -> 12 wired + 2 invariants, 0 passed / 13 failed; Safe 0 findings
  -> 8 wired + 2, 8 passed / 1 skipped (IS010 digest, honestly
  unwired). `proof/generator-proof.txt`.
- [x] **Library**: vault/AMM/lending/staking/bridge, 21 invariants,
  16 passed on safe, 5/5 suites red on vulnerable. Limits on the
  record: lending fixed price, no liquidation; bridge trusted
  relayer, no proofs.
- [x] **MCP + CI**: read-only stdio server, 4 tools including real
  `generate_tests`; Action + SARIF, pre-commit, repo CI. Verified
  green on GitHub runners 2026-12-18, run #3 (Python 3.11/3.12/3.13,
  browser parity, the Action itself).
- [x] **Site**: browser detector at parity (13/0), copy-sketch,
  counts-only share, 9-finding challenge with a 0-finding solution.
- [x] **First corpus, and the bad news**: 110,351 lines of
  OpenZeppelin/Solady/Seaport/ERC721A, **433 findings, 0 confirmed
  bugs**, ~100% noise on reviewed code (`corpus/REPORT.md`). This is
  the most valuable thing built that day, because it tells us what
  the work actually is.
- [x] v0.2.0 — one minor bump for the whole core, deliberately not
  v0.6.0: version numbers should track how much to trust it, and
  right now that is "machinery works, noise unburned, recall
  unmeasured, zero users".

Not built that day, not claimed: contract shape detection,
`--init invariants <type>`, policy gates/receipts, SARIF-native
output (it is converted), pipx, baseline mode, badge, dashboard.
Most of those are now *un*schedulable on purpose — they get built if
proving or a real user demands them, in an afternoon, not as seasons.

## Now: proving (weeks, starting 2026-12-19)

Order is by evidence value. Every item ends with a published number.

1. [ ] **Noise burn-down, IS005 + IS008 first** (359 of 433 findings).
   IS005 -> info or skip loop counters/lengths; IS008 only on state
   variables. Re-run the pinned corpus, publish the diff, keep the
   examples at 13/0 or explain why they moved. Target: first sessions,
   not a season.
2. [ ] **IS011 burn-down** — 49/49 false criticals is the worst
   severity-weighted noise we have. Auth hints (`only*`/`is*` with
   care, `_authorize*`, `_checkAuthorized`, `super.` delegation,
   assembly `caller()`, `_msgSender()`), self-scoped exemptions
   (ERC-4626 `mint`, `setApprovalForAll`, own-token `burn`, once-only
   `initialize`). Then the cheap ones from the report: skip interfaces
   and `ecrecover` wrappers, IS002 return params are locals, print how
   much `assembly {` was skipped. Corpus diff published per session.
   The report predicts single-digit findings after this; prediction
   is not a result until the re-run says so.
3. [x] **CI actually runs** — done 2026-12-18, green on run #3.
   Run #1 caught two real things local testing missed: the
   text-snapshot sync dropped the pre-commit script's executable bit,
   and Python 3.10 was in the matrix while the scanner needs
   `tomllib` (3.11+). Both fixed at the cause, no tests skipped.
4. [ ] **Labelled vulnerable corpus = recall.** Intentionally
   vulnerable teaching repos and/or pre-fix exploit versions,
   licenses verified first, plus an AMM so IS006 stops being untested.
   Per-rule recall published including the misses. Until this lands,
   "detection power is unmeasured" stays in the README.
5. [ ] **Ordinary unaudited code** — the actual target audience,
   measured the same way, noise and all.
6. [ ] **Generated tests on contracts we didn't write** — run the
   generator on corpus contracts, count wired/skipped/won't-compile,
   fix the top wiring failures. This is the product's real test and
   it has never been run.
7. [ ] **Exploit fixtures + bug gallery** — known exploit shapes as
   minimal own-code contracts, cited post-mortems, one page per case:
   shape, generated test failing, fix passing. No case without a test
   that actually fails. Starts as soon as fixtures exist, not in June.
8. [ ] **Agent demo** — a coding agent writes a vault, calls the MCP
   server, generated tests fail, agent fixes until green. Recorded
   real run, diffs and output per round, failures included, labeled
   as recorded — not a live agent taking visitor input.
9. [ ] **Real users, attempted honestly** — the library pages and
   gallery are the outreach; answer issues fast; a stranger's false
   positive outranks our whole queue. Goals, never claimed early:
   first external user, first issue/PR from a stranger, first repo
   that isn't ours running the Action, first bug caught that we
   didn't plant.
10. [ ] **v1.0 when earned** — CLI/config freeze, README claim audit,
    day-1 vs v1.0 numbers. Earned means: corpus noise in single
    digits or explained, recall measured, CI green on GitHub, and at
    least one user who is not us. No date; dates for that would be
    the same theatre this rewrite removed.

## Public site track (kept, dated)

Thursdays are `/invariants/` page sessions until the set is done;
Tue/Sat are proving sessions above. One page per week is a publishing
cadence, not a coding limit — each page needs its vulnerable/safe
pair and test verified, and a reference nobody can absorb 11 of in a
day is not better for existing in a day. If a Thursday is lost, the
page moves to the next session and later dates shift; pages are not
silently dropped.

- [ ] **`/invariants/` — Thursdays, 2026-12-24 to 2027-03-04.** The
  shape, the invariant in plain words, a minimal vulnerable/safe pair
  (own code), the Foundry test, what the detector misses — including
  that rule's corpus false positives, now that we have them.
  1. Thu 2026-12-24 — IS002 solvency mid-call (reentrancy shape)
  2. Thu 2026-12-31 — IS009 share price / first depositor
  3. Thu 2027-01-07 — IS006 price cannot move inside one block
  4. Thu 2027-01-14 — IS011 only the role changes supply/code/config
  5. Thu 2027-01-21 — IS010 one signature, one execution
  6. Thu 2027-01-28 — IS001 every call settles or reverts
  7. Thu 2027-02-04 — IS004 delegatecall target pinned
  8. Thu 2027-02-11 — IS003 tx.origin never satisfies auth
  9. Thu 2027-02-18 — IS008 loops have a hard cap
  10. Thu 2027-02-25 — IS007 critical addresses never address(0)
  11. Thu 2027-03-04 — IS005 unchecked stays inside proven bounds,
      plus the `/invariants/` index page
- [ ] **Journey log on the landing, every session.** Local site
  updated in the same session; sync to kimloxyz.github.io when a route
  works, pending sync recorded otherwise — never claimed live.
- [ ] Library pages per protocol type and the bug gallery (#7) join
  the site as their evidence exists. Repo badge only after CI runs
  green on a non-toy repo; absent rather than green when nothing ran.

## Later / if devs ask

- Slither interop (consume its findings, generate our tests — the
  honest endgame for detection), shape detection, `--init`, policy
  gates and receipts, baseline mode, pipx, Vyper, editor extension.
  Each is an afternoon if demanded; none is a season, and none
  outranks noise, recall, or a real user's issue.

## Session rules

- Tests must pass before anything is called shipped; generated tests
  must fail on vulnerable and pass on safe.
- Every number in a post or screenshot comes from an actual run that
  day. Corpus claims come with the re-run diff, not a prediction.
- Never claim detection superiority over Slither/Aderyn/Mythril. Our
  claim is the test, not the warning.
- No slow-drip: if it's built, it ships and gets measured; if it's
  embarrassing, it gets published anyway.
- What broke during the session is content, not a secret.
- Update README, CHANGELOG.md, JOURNEY.md, and this file every session;
  sync the GitHub repo and the site when a route is available,
  otherwise note pending sync.
