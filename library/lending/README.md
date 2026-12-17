# Lending invariants

| invariant | plain words | bug it catches |
|---|---|---|
| no action creates bad debt | no borrow or withdrawal leaves debt above the collateral limit | borrow check that forgets existing debt; collateral withdrawal with no health check |
| solvency | cash + what borrowers owe covers what suppliers put in | debt written down without payment, interest under-accrued |
| interest monotonic | the borrow index never runs backwards | accrual timestamp bugs, rate applied with the wrong sign or window |
| collateral / debt accounting | books sum to balances and borrowers | one-ledger updates |

Why bad debt is a ghost flag, not "debt <= limit always": interest
alone pushes a maxed position past the limit given enough time, in a
correct protocol. The true invariant is that no *action* creates
that position, and only the handler next to the action can check it.
+1 tolerance is index rounding, stated rather than hidden.

Example pair: `VulnerableLending` checks this borrow against the
limit and ignores debt already there — looks right in review, only a
stateful test borrowing twice sees it. Deterministic proof: 1,000
collateral, limit 1,500, borrow 1,500 twice = 3,000 debt vulnerable,
revert safe; interest is exactly 10% after a year.

Honest scope cut: fixed price, no liquidation, one market. Oracle
moves and liquidation are where lending actually dies. Next
increments, in order: price-move handler action (then "liquidatable
positions can be liquidated" and "liquidation never worsens
solvency"), stale-oracle rejection, supply-side shares. Do not read
this suite as lending coverage; it is the accounting layer.
