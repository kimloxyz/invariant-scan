// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// The exact same invariant suites as tests/, pointed at the vulnerable
// contracts. `forge test --profile vulnerable` is EXPECTED TO FAIL:
// the fuzzer finding the planted bug on its own is the proof.

import {MockERC20} from "../common/MockERC20.sol";
import {IVault, VulnerableVault4626} from "../vault/Vault.sol";
import {VaultInvariantBase} from "../vault/VaultInvariants.sol";
import {IAMM, VulnerableAMM} from "../amm/AMM.sol";
import {AMMInvariantBase} from "../amm/AMMInvariants.sol";
import {ILending, VulnerableLending} from "../lending/Lending.sol";
import {LendingInvariantBase} from "../lending/LendingInvariants.sol";
import {IStaking, VulnerableStaking} from "../staking/Staking.sol";
import {StakingInvariantBase} from "../staking/StakingInvariants.sol";
import {IBridgeMinter, VulnerableBridgeMinter} from "../bridge/Bridge.sol";
import {BridgeInvariantBase} from "../bridge/BridgeInvariants.sol";

contract VulnerableVaultInvariantTest is VaultInvariantBase {
    function _deploy(MockERC20 t) internal override returns (IVault) {
        return new VulnerableVault4626(t);
    }
}

contract VulnerableAMMInvariantTest is AMMInvariantBase {
    function _deploy(MockERC20 x, MockERC20 y) internal override returns (IAMM) {
        return new VulnerableAMM(x, y);
    }
}

contract VulnerableLendingInvariantTest is LendingInvariantBase {
    function _deploy(MockERC20 c, MockERC20 d) internal override returns (ILending) {
        return new VulnerableLending(c, d);
    }
}

contract VulnerableStakingInvariantTest is StakingInvariantBase {
    function _deploy(MockERC20 s, MockERC20 r) internal override returns (IStaking) {
        return new VulnerableStaking(s, r, 1, 100_000);
    }
}

contract VulnerableBridgeInvariantTest is BridgeInvariantBase {
    function _deployMinter(MockERC20 dest) internal override returns (IBridgeMinter) {
        return new VulnerableBridgeMinter(dest);
    }
}
