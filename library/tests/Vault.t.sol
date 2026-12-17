// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {IVault, SafeVault4626, VulnerableVault4626} from "../vault/Vault.sol";
import {VaultInvariantBase} from "../vault/VaultInvariants.sol";

contract SafeVaultInvariantTest is VaultInvariantBase {
    function _deploy(MockERC20 t) internal override returns (IVault) {
        return new SafeVault4626(t);
    }
}

/// Deterministic first-depositor attack, same script both sides:
/// deposit 1, donate 100k, victim deposits 50k.
contract VaultProofTest is TestShim {
    address internal attacker = address(0xA1);
    address internal victim = address(0xB1);

    function _attack(bool safe) internal returns (IVault vault, MockERC20 token, uint256 victimShares) {
        token = new MockERC20("Asset");
        vault = safe ? IVault(new SafeVault4626(token)) : IVault(new VulnerableVault4626(token));
        token.mint(attacker, 100_001);
        token.mint(victim, 50_000);
        vm.startPrank(attacker);
        token.approve(address(vault), type(uint256).max);
        vault.deposit(1, attacker);
        token.transfer(address(vault), 100_000); // the donation
        vm.stopPrank();
        vm.startPrank(victim);
        token.approve(address(vault), type(uint256).max);
        victimShares = vault.deposit(50_000, victim);
        vm.stopPrank();
    }

    function test_vulnerable_victimGetsZeroShares() public {
        (IVault vault, MockERC20 token, uint256 victimShares) = _attack(false);
        assertEq(victimShares, 0, "victim should be rounded to zero");
        assertEq(token.balanceOf(address(vault)), 150_001, "victim assets trapped in vault");
        vm.prank(attacker);
        uint256 loot = vault.redeem(1, attacker, attacker);
        assertEq(loot, 150_001, "attacker redeems everything for 1 share");
    }

    function test_safe_victimKeepsDeposit() public {
        (IVault vault,, uint256 victimShares) = _attack(true);
        assertTrue(victimShares > 0, "victim minted shares");
        vm.prank(victim);
        uint256 back = vault.redeem(victimShares, victim, victim);
        assertGe(back, 49_000, "victim recovers ~all of 50k");
    }
}
