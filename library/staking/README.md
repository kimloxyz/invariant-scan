# Staking invariants

| invariant | plain words | bug it catches |
|---|---|---|
| no double claim | a second claim in the same block pays zero | harvest that never records payment (rewardDebt not updated) |
| unstake always possible | stake comes back whatever rewards did | drained reward pot bricking withdrawals; reward transfer on the exit path |
| rewards conserved | pot + paid = funded, paid <= funded | accrual past the funded window, rewards minted from nothing |
| stake accounting | balance = totalStaked = sum of stakers | stake/unstake ledger drift |

The handler always claims twice back to back, and records unstake
reverts as a ghost instead of letting try/catch swallow them. The
second-order bug is the interesting one: double claims drain the
pot, then everyone else's unstake starts reverting — the fuzzer
breaks both invariants on the vulnerable contract.

Example pair: accumulator-per-share rewards, funded up front,
accrual capped at the window end. `VulnerableStaking` pays pending
and forgets. Deterministic proof: sole staker, 1/sec, 10,000s —
claims pay 10,000 then 10,000 again vulnerable, 10,000 then 0 safe.

Not covered: lockups/vesting (unstake-always needs a time
condition), epoch or points systems, reward-rate changes mid-window,
emergency-withdraw paths — if you have one, it deserves its own
handler action, it is where accounting usually breaks.
