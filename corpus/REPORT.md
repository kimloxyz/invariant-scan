# Real corpus report — first run, 2026-12-18

**Headline, honestly: 433 findings on 110,351 lines of widely used, heavily reviewed code, 0
confirmed bugs.** 3.92 findings per 1,000 lines, including 50 "critical"
and 4 "high", every one of which is a false positive or a documented
design decision. As a bug finder pointed at good code, the detector is
noisy. Two rules (IS005, IS008) are 359 of the 433 findings (83%), and
both are fixable in ways this report quantifies. Three rules never fired
and this corpus cannot test them.

That is what this corpus is for. Code this reviewed should contain ~0 known
bugs, so this measures **noise rate, not precision in the wild and not
detection power**. Detection power needs a labelled vulnerable corpus
(see "Next corpus"). Anyone quoting these numbers as a detection claim,
in either direction, is misreading them.

Why the noise matters less here than for a scanner, and still matters:
invariant-scan's product is a generated test, and a test that passes on
your contract filters its own false positive. But 433 generated tests of
which ~430 are pointless is a tool nobody runs twice. Detector noise is
a UX budget.

## Methodology

- Harness: `corpus/run_corpus.py` + `corpus/manifest.json`. Fetches each
  repo at a pinned commit into `corpus/.cache/` (gitignored), re-checks
  the license file against the manifest before scanning, scans
  production paths only, writes `corpus/reports/<date>.json|.md` with
  rule/file/line only — source snippets stripped by default, so no
  third-party code enters this repo.
- Excluded: tests, mocks (`contracts/mocks/`, `contracts/test/`), scripts,
  docs, vendored `lib/`. Interfaces were *not* excluded, which turns out
  to matter (IS009 below).
- Scanner: `invariant_scan.py` as of 2026-12-18,
  sha256 `4359c30bd7a7b15052a16f1f56e8cd0363b8c88825a33ec7ec4f147b8e97dbd4`,
  11 rules, `--json`. Whole corpus scanned in ~4 seconds.
- Triage: manual. Read every IS002/IS003/IS009/IS010 finding (5), all 49
  IS011 functions, all 20 IS007 locations, classified all 103 IS008 loops
  by where the array is declared and read the non-parameter remainder,
  and sampled IS005 (which fires on every `unchecked {` by definition,
  so sampling is about character, not count). IS005 blocks were not
  individually proof-checked for overflow safety; "0 confirmed bugs"
  means none found, not "256 proven safe".

## What was scanned

| repo | commit | license (verified in repo) | files | lines | findings | /1k lines |
|---|---|---|---|---|---|---|
| OpenZeppelin Contracts | `391c6c2cca6e` | MIT | 264 | 44,276 | 195 | 4.40 |
| Solady | `017c8fcfb811` | MIT | 114 | 53,292 | 140 | 2.63 |
| Seaport | `cb29ff3fe467` | MIT | 48 | 10,211 | 78 | 7.64 |
| ERC721A | `338e327ae4ab` | MIT | 18 | 2,572 | 20 | 7.78 |
| **total** | | | **444** | **110,351** | **433** | **3.92** |

Full hashes, URLs and paths in `manifest.json`. MIT-only on purpose:
Uniswap v2/v3 and Solmate carry copyleft/BUSL terms (not re-verified
here); scanning them locally would be legal, but MIT-only keeps reports
unambiguously redistributable. The cost is real: **no AMM in the corpus**,
so IS006 is untested.

Solady looking "cleanest" is an artefact, not a result: it has 1,581
`assembly {` blocks in `src/` (OpenZeppelin 453, Seaport 23, ERC721A 27)
and the detector cannot see inside any of them. The repo it understands
least scores best. Remember that before trusting any per-repo ranking.

## Findings by rule

| rule | sev | n | verdict |
|---|---|---|---|
| IS005 unchecked arithmetic | medium | 256 | noise by definition |
| IS008 unbounded loop | medium | 103 | 98 provably not storage; 5 bounded/fixed |
| IS011 sensitive fn, no access control | critical | 49 | 49/49 false positives |
| IS007 address setter, no zero check | medium | 20 | mostly self-scoped or target-keyed |
| IS003 tx.origin | high | 2 | deliberate, documented |
| IS002 call before state write | critical | 1 | false positive |
| IS009 ERC-4626 no virtual offset | high | 1 | false positive (an interface) |
| IS010 ecrecover, no nonce/deadline | high | 1 | false positive (library primitive) |
| IS001 / IS004 / IS006 | — | 0 | untested here, not validated |

## False positives, concretely

**IS005 — 256, the whole problem in one rule.** It fires on every
`unchecked {`. In reviewed code that is a deliberate, usually commented
gas decision: `AccessManager.sol:465` increments a nonce with the comment
that overflow takes over 1000 years; most of the rest are loop counters
and length arithmetic (Solady `ERC7821.sol:151`, ERC721A throughout).
A rule that flags a language feature is a linter opinion wearing a
"medium" severity. It should be `info`, or fire only when the block does
arithmetic on values that are not loop counters/lengths.

**IS008 — 103, and the detector cannot tell storage from calldata.**
96 loops are over `calldata`/`memory` parameters or locals (plus 2 over
memory-struct fields), where the caller supplies the array and pays the
gas: Seaport's 45 are almost all order/fulfilment arrays the filler
chose, `Governor.sol:440` loops over proposal targets. Self-DoS is not a
vulnerability. Of the 5 storage-shaped remainder, 4 are OpenZeppelin
`ERC7540EpochDeposit.sol:160/172` and `ERC7540EpochRedeem.sol:159/171` —
per-account queues, documented as bounded by `_depositRequestQueueLimit`
(default 32), with cross-user DoS explicitly analysed in the comment
above the loop — and one is Seaport `SeaportNavigator.sol:87`, a
`helpers` array pushed 6 times in the constructor and never again.
Fix: only fire when the array is a state variable. That deletes ~95% of
this rule's output and keeps the shape that actually bricks contracts.

**IS011 — 49 criticals, 0 real. The worst rule by severity-weighted
noise.** Causes, all mundane:

- Auth modifiers not in the hint list: `onlyAuthorized`
  (`AccessManager.sol:242` and 7 more), `onlyRescuer` (Solady
  `Lifebuoy.sol:133`, 5 rescue functions), `isController`/`isPauser`
  (Seaport `PausableZone.sol:125`, `PausableZoneController.sol:125`).
- Authorization hooks: `_authorizeUpgrade` (`UUPSUpgradeable.sol:88`,
  Solady's too), `_authorizeSetRole`, `_authorizeSetTimedRole`,
  `_checkAuthorized` (`ERC1155Burnable.sol:13`).
- Delegation: `super.grantRole` (`AccessControlDefaultAdminRules.sol:79`)
  inherits the check the detector cannot see.
- Manual/assembly checks: `AccessManaged.sol:72` reverts unless caller
  is the authority; Solady `ERC1967Factory.sol:112` checks the admin in
  assembly; `Timelock.sol:299` requires `caller() == address()`;
  ERC721A `ERC4907A.sol:36` checks owner/approved by hand.
- Permissionless by design: ERC-4626 `mint` is a paid deposit
  (`ERC4626.sol:203`, Solady `ERC4626.sol:392`), `setApprovalForAll` /
  `setOperator` only touch the caller's own approvals (10 findings),
  `burn` burns your own tokens, `initialize` is once-only inside
  (`ERC4337.sol:77`).

A `critical` that is wrong 49 times out of 49 trains users to ignore
criticals. Fix the hint list and the self-scoped exemptions before
shipping any new rule.

**IS007 — 20.** Same family: `setApprovalForAll`/`setOperator` (zero
operator is harmless), target-keyed config where the address is a mapping
key, not a stored pointer (`AccessManager.sol:395/413`), and
`AccessManaged.sol:72`, which does check — `newAuthority.code.length == 0`
rejects the zero address along with every other codeless address. A few
governance/admin setters (`GovernorProposalGuardian.sol:30`,
`ERC3643.sol:205`) genuinely accept zero; whether that is a bug or an
intentional "disable" is a design question the detector cannot settle,
and calling it a finding is a coin flip.

**IS003 — 2, the only findings worth a human look, and both are
deliberate.** Solady `Timelock.sol:127` stores `tx.origin` immutably to
guard `initialize`; `Lifebuoy.sol:124` returns it as default deployer,
with the author commenting on EIP-7645 and the tradeoff. Not bugs.
Arguably the rule did its job: it surfaced the two places a reviewer
should consciously accept.

**IS002 — 1.** OpenZeppelin `SimulateCall.sol:40`: a delegatecall
followed by `success = !success`. `success` is a named return parameter,
not state, but the detector's locals set does not include return
parameters. One-line fix, and the only reentrancy-shaped hit in 110k lines.

**IS009 — 1.** `IERC4626.sol:54`, the interface declaration. The actual
implementation (`ERC4626.sol:241`) has the virtual offset and was
correctly silent. Skip files with no function bodies.

**IS010 — 1.** OpenZeppelin `ECDSA.sol:190`, the `ecrecover` wrapper
itself. Nonces and deadlines belong to callers; a library primitive
cannot have them. Same for any signature library.

**Silent rules prove nothing.** IS006: zero `getReserves`/`slot0` calls
exist in this corpus. IS004: zero lines match `word.delegatecall(` —
real delegatecalls here are in assembly or behind `getSimulator().`
(`SimulateCall.sol:40`, which the regex misses). IS001: only 8 raw
`.call`/`.send` lines outside assembly, all checked. These rules are
untested, and IS004's regex is known-blind to call-expression targets.

## Top fixes, in order of noise removed

1. **IS005 → info, or skip loop counters/lengths.** −256 mediums (59%).
2. **IS008 only on state variables.** −98 of 103, keeps the real shape.
3. **IS011 hints + exemptions:** `only\w+`/`is\w+` modifiers (with care:
   `onlyProxy` alone is not authorization), `_authorize\w*`,
   `_checkAuthorized`, `super.` delegation, assembly `caller()`,
   `_msgSender()` comparisons, revert-on-mismatch; exempt
   `setApprovalForAll`, `setOperator`, own-token `burn`, ERC-4626 `mint`,
   once-only `initialize`. Should take 49 criticals to near zero here.
4. **Skip interfaces** (no bodies) and known library primitives
   (`ecrecover` wrappers). −2, but they are embarrassing ones.
5. **IS002: return parameters are locals.** −1 critical, one line.
6. **Say the assembly limit out loud in output.** 2,084 `assembly {`
   blocks in this corpus were invisible. A clean run on Solady-style code
   means almost nothing, and the report should print how much it skipped.

After 1–5, this corpus would plausibly produce single-digit findings,
mostly the two `tx.origin` design decisions — which is the right output
for code this reviewed. Re-run and publish the diff rather than asserting it.

## Next corpus

Noise is only half the measurement. Needed, with licenses verified first:
a labelled vulnerable set (intentionally vulnerable teaching repos and/or
pre-fix versions of real exploits) to measure recall per rule, an AMM for
IS006, and ordinary unaudited protocol code, which is the actual target
audience. Until then: **detection power is unmeasured.** The examples in
`examples/` were written by the same person who wrote the rules.

Reproduce: `python3 corpus/run_corpus.py` (fetches pinned commits), or
`--offline` with a warm cache, `--summary` to re-print the latest report.
Raw findings: `corpus/reports/2026-12-18.json`.
