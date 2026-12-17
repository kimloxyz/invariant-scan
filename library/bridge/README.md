# Bridge / messaging invariants

| invariant | plain words | bug it catches |
|---|---|---|
| minted never exceeds locked | wrapped supply is backed, always | replay, double delivery, mint on a failed lock |
| nonce executes once | one lock, one mint | processed-nonce check missing (IS010 shape) |
| accounting | supply = totalMinted, lockbox balance = totalLocked | off-ledger mints or locks |

The handler is the relayer and delivers any past message, including
ones already delivered. Real relayers retry, race each other, and
restart from old checkpoints; the destination has to make a second
delivery harmless. `VulnerableBridgeMinter` even marks the nonce
processed — it just never checks it, which is exactly how this bug
survives code review.

Deterministic proof: lock 500 once, relay three times — 1,500
minted vulnerable, revert on the second delivery safe.

Honest scope cut, and it is a big one: a trusted relayer carries
real locks only. Signature/Merkle verification, validator sets,
source-chain reorgs and forged messages are the hard part of a real
bridge and are not modelled. This suite is the accounting floor:
if minted <= locked does not hold under an honest-but-retrying
relayer, nothing above it matters.
