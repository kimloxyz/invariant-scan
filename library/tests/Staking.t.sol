// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {IStaking, SafeStaking, VulnerableStaking} from "../staking/Staking.sol";
import {StakingInvariantBase} from "../staking/StakingInvariants.sol";

contract SafeStakingInvariantTest is StakingInvariantBase {
    function _deploy(MockERC20 s, MockERC20 r) internal override returns (IStaking) {
        return new SafeStaking(s, r, 1, 100_000);
    }
}

/// Sole staker, 1 reward/sec, wait 10,000s, claim twice in one block.
contract StakingProofTest is TestShim {
    address internal user = address(0xA4);

    function _claims(bool safe) internal returns (uint256 first, uint256 second) {
        MockERC20 s = new MockERC20("Stake");
        MockERC20 r = new MockERC20("Reward");
        IStaking pool =
            safe ? IStaking(new SafeStaking(s, r, 1, 100_000)) : IStaking(new VulnerableStaking(s, r, 1, 100_000));
        r.mint(address(pool), pool.funded());
        s.mint(user, 1_000);
        vm.startPrank(user);
        s.approve(address(pool), type(uint256).max);
        pool.stake(1_000);
        vm.stopPrank();
        vm.warp(block.timestamp + 10_000);
        vm.startPrank(user);
        first = pool.claim();
        second = pool.claim();
        vm.stopPrank();
    }

    function test_vulnerable_doubleClaim() public {
        (uint256 first, uint256 second) = _claims(false);
        assertEq(first, 10_000, "10k seconds at 1/s");
        assertEq(second, 10_000, "paid again for the same seconds");
    }

    function test_safe_secondClaimPaysZero() public {
        (uint256 first, uint256 second) = _claims(true);
        assertEq(first, 10_000, "10k seconds at 1/s");
        assertEq(second, 0, "already paid");
    }
}
