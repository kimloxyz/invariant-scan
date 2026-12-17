// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {IStaking} from "./Staking.sol";
import {StakingHandler} from "./StakingHandler.sol";

abstract contract StakingInvariantBase is TestShim {
    MockERC20 internal stakeToken;
    MockERC20 internal rewardToken;
    IStaking internal pool;
    StakingHandler internal handler;

    function _deploy(MockERC20 s, MockERC20 r) internal virtual returns (IStaking);

    function setUp() public {
        stakeToken = new MockERC20("Stake");
        rewardToken = new MockERC20("Reward");
        pool = _deploy(stakeToken, rewardToken); // rate 1/s, 100_000s in the examples
        rewardToken.mint(address(pool), pool.funded());
        handler = new StakingHandler(pool, stakeToken, rewardToken);
        targetContract(address(handler));
    }

    /// The same rewards are never paid twice.
    function invariant_noDoubleClaim() public view {
        assertTrue(!handler.ghost_doubleClaimPaid(), "second claim in one block paid out");
    }

    /// Stake is always withdrawable, whatever rewards did.
    function invariant_unstakeAlwaysPossible() public view {
        assertTrue(!handler.ghost_unstakeFailed(), "unstake reverted with stake present");
    }

    /// Every reward unit is either still in the pot or with a staker,
    /// and the total is exactly what was funded.
    function invariant_rewardsConserved() public view {
        assertEq(
            rewardToken.balanceOf(address(pool)) + handler.sumRewardsPaid(),
            pool.funded(),
            "rewards created or lost"
        );
        assertLe(handler.sumRewardsPaid(), pool.funded(), "paid more than funded");
    }

    function invariant_stakeAccounting() public view {
        assertEq(stakeToken.balanceOf(address(pool)), pool.totalStaked(), "stake balance != totalStaked");
        assertEq(pool.totalStaked(), handler.sumStaked(), "totalStaked != sum of stakers");
    }
}
