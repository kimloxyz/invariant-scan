# invariant-scan

A Solidity pattern scanner that flags concrete risk shapes and, for each
one, states the invariant that should hold plus a Foundry test sketch to
prove it. Python standard library only, no compiler, no dependencies.

**Honest limits:** this is a pattern scanner, not an audit. It reads code
shapes, not semantics. It will miss logic bugs, cross-contract flows,
assembly, and anything hidden behind indirection, and it can false-positive
on defensive code it does not recognize. A clean run means "none of these
11 shapes", nothing more.

## Run

```bash
python3 invariant_scan.py src/                 # text report
python3 invariant_scan.py --json src/          # machine readable
python3 invariant_scan.py --md report.md src/  # markdown report too
python3 invariant_scan.py --rules              # rule list
python3 invariant_scan.py --fail-on medium src/
```

Exit codes: `0` clean at the threshold, `1` findings at or above
`--fail-on` (default `high`), `2` bad path. CI-friendly.

## Rules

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

## Example (real run, 2026-12-18)

```text
examples/Vulnerable.sol:21  [HIGH] IS001 unchecked low-level call
    msg.sender.call{value: amount}("");
    why: a failed call returns false instead of reverting, so accounting continues as if value moved when it did not
    invariant: every external value transfer either succeeds or the whole transaction reverts
    foundry: function invariant_callsSettle() public { assertEq(vault.totalPaid(), paidGhost); }

examples/Vulnerable.sol:21  [CRITICAL] IS002 external call before state write (reentrancy shape)
    msg.sender.call{value: amount}("");
    why: the callee gets control while balances still show the old value, so a second entry spends the same balance again
    invariant: sum of user balances never exceeds assets held, even mid-call
    foundry: function invariant_solvency() public { assertGe(token.balanceOf(address(vault)), vault.totalBalances()); }
```

`examples/Vulnerable.sol` produces 13 findings (4 critical, 6 high,
3 medium); `examples/Safe.sol`, the same surface written defensively,
produces 0.

## Measured benchmark (2026-12-18, this machine, 5 runs)

| corpus | files | lines | findings | median |
|---|---|---|---|---|
| examples | 2 | 134 | 13 | 10.3 ms |
| generated variants | 500 | 34,500 | 3,250 | 1,605 ms |

The 500-file corpus is generated variants of the two examples, so treat
it as a throughput number (~21,500 lines/sec), not a detection claim
about real-world code.

## Tests

```bash
python3 -m unittest discover -s tests   # 11 tests
```
