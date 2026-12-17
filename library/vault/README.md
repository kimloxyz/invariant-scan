# Vault invariants (ERC-4626 shape)

| invariant | plain words | bug it catches |
|---|---|---|
| solvency | shares never claim more than the vault holds | share math that mints claims on nothing, unchecked transfers |
| no zero-share deposit | a deposit that succeeded minted shares | first-depositor / donation inflation (IS009): deposit 1, donate a lot, next depositor rounds to 0 and their money is trapped |
| share price monotonic | deposits, redeems, donations only round in the vault's favour | rounding the wrong way (ceil on mint, ceil on redeem) slowly bleeding holders |
| supply accounting | totalSupply = sum of holders | mint/burn paths that update one ledger and not the other |

The handler donates. That is the whole trick: a vault handler with
only deposit/redeem will fuzz forever and never find the
first-depositor bug, because the attack is a direct transfer.
Donation amounts go far above deposit amounts on purpose.

Price is measured via `convertToAssets(1e12)`, not raw
`totalAssets/totalSupply` — raw price is not monotonic in a
virtual-offset vault and would false-positive on the fix.

Example pair: `VulnerableVault4626` (no offset, no zero check) vs
`SafeVault4626` (virtual shares/assets offset, reverts on zero
shares). Deterministic proof: deposit 1, donate 100,000, victim
deposits 50,000 — vulnerable victim gets 0 shares and the attacker
redeems all 150,001 for 1 share; safe victim recovers ~50,000.

Wire it: implement `IVault` or adapt `VaultHandler` calls. Drop or
bound share-price-monotonic if your vault can take strategy losses
or charges fees from assets — say so in a comment, don't just delete
the test. Not covered: fees, withdrawal queues, strategy accounting,
fee-on-transfer assets, reentrancy via callback tokens (that is
IS002's suite).
