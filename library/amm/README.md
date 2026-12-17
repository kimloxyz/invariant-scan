# AMM invariants (constant product)

| invariant | plain words | bug it catches |
|---|---|---|
| k never decreases on a swap | the curve only moves in LPs' favour on a trade | spot-price output, fee taken the wrong way, rounding out instead of in |
| no free tokens | swapping there and straight back never profits | any pricing an arbitrageur can milk in one block, no market needed |
| reserves match balances | bookkeeping equals reality | transfers that failed silently, reserves updated before the transfer |
| LP supply accounting | supply = sum of holders | liquidity minted/burned off-ledger |
| pool never drained | neither reserve hits zero | output not bounded below the reserve |

k is checked by the handler around each swap (ghost flag), because
adding/removing liquidity moves k legitimately — a global "k never
falls" invariant is simply false. `roundTrip` is the adversary
action: trade in, trade everything back, check for profit.

Example pair: `VulnerableAMM` prices the whole trade at the
pre-trade spot price (`amountIn * rOut / rIn`, the IS006 shape) vs
`SafeAMM` constant product with 0.3% kept in the pool.
Deterministic proof: 10k/10k pool, swap 1,000 in and back —
vulnerable returns more than 1,000, safe returns less and k grew.

Wire it: adapt `AMMHandler` to your router/pair calls; keep the
seeder who never withdraws, or the never-drained invariant needs a
supply condition. If your pool accepts donations or has `skim`,
reserves-match-balances becomes `>=` and should say why. Not
covered: concentrated liquidity, flash swaps, TWAP/oracle
manipulation, slippage/deadline handling, multi-hop routing.
