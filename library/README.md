# Invariant library

"Which invariants does my protocol even have" is the hard question.
This is one runnable Foundry suite per protocol type, each with the
invariants in plain words, an adversarial handler, and a
vulnerable/safe contract pair written for this library (MIT, no
external dependencies — not even forge-std; `common/TestShim.sol`
covers the handful of cheatcodes and assertions used, with names
matching forge-std so you can swap it out).

| suite | invariants | planted bug the fuzzer finds |
|---|---|---|
| [vault](vault/) | 4 | first-depositor donation, zero-share deposit (IS009) |
| [amm](amm/) | 5 | spot-price swap, k falls, round trip prints money (IS006 shape) |
| [lending](lending/) | 5 | borrow check forgets existing debt |
| [staking](staking/) | 4 | claim never records payment, double claim |
| [bridge](bridge/) | 3 | nonce marked processed, never checked (IS010 shape) |

21 invariants total. Quality bar, per suite: the same suite passes on
the safe contract and the fuzzer breaks it on the vulnerable one,
plus a deterministic attack test with exact numbers. Real output
from both runs is in [proof.txt](proof.txt).

```bash
forge test                        # safe suites + deterministic proofs: green
forge test --profile vulnerable   # same suites vs vulnerable contracts: RED on purpose
```

Defaults are 128 runs x 32 depth (`foundry.toml`), a few seconds.
Raise both in CI; invariant suites get better the longer they run.

## Wiring a suite to your contract

Each suite defines a small interface (`IVault`, `IAMM`, ...). If your
contract matches it, inherit the `*InvariantBase`, implement
`_deploy()`, done. It usually won't match exactly — then copy the
handler and adapt the calls, keeping the ghost flags. The ghosts are
the point: a zero-share deposit, a k decrease, a borrow that creates
bad debt leave no trace in final state, so the handler records the
violation standing next to the action.

## Honest limits

- Teaching pairs, not production contracts. Minimal surfaces, no
  fees/pausing/upgrades/governance, plain ERC-20 only (no
  fee-on-transfer, rebasing, or callback tokens — those break
  several invariants here legitimately and need their own handlers).
- Lending has a fixed price and no liquidation; the bridge has a
  trusted relayer and no proof verification. Those are where the
  real money is lost and they are explicitly not covered yet.
- A passing suite is evidence about the invariants we knew to write,
  at the runs/depth you gave it. Not proof of safety, not an audit.
- Handler bounds are tuned so attacks are reachable in 32 calls
  (donations far above deposits, borrows up to the full limit).
  Retune for your amounts; unguided fuzzing mostly tests reverts.
