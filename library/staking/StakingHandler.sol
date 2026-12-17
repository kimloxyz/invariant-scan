// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {IStaking} from "./Staking.sol";

/// claim() always claims twice back to back: the second claim paying
/// anything is the double-claim bug, visible only if the handler
/// actually tries it. unstake records failure as a ghost, because
/// "you can always get your stake back" breaking is how a drained
/// reward pot shows up for everyone else.
contract StakingHandler is TestShim {
    IStaking public pool;
    MockERC20 public stakeToken;
    MockERC20 public rewardToken;
    address[4] public actors;

    bool public ghost_doubleClaimPaid;
    bool public ghost_unstakeFailed;
    uint256 public ghost_claims;

    constructor(IStaking pool_, MockERC20 s, MockERC20 r) {
        pool = pool_;
        stakeToken = s;
        rewardToken = r;
        actors = [address(0x4001), address(0x4002), address(0x4003), address(0x4004)];
        for (uint256 i = 0; i < 4; i++) {
            vm.prank(actors[i]);
            stakeToken.approve(address(pool), type(uint256).max);
        }
    }

    function stake(uint256 actorSeed, uint256 amount) public {
        address actor = actors[actorSeed % 4];
        amount = bound(amount, 1, 1_000);
        stakeToken.mint(actor, amount);
        vm.prank(actor);
        try pool.stake(amount) {} catch {}
    }

    function unstake(uint256 actorSeed, uint256 amount) public {
        address actor = actors[actorSeed % 4];
        uint256 held = pool.stakedOf(actor);
        if (held == 0) return;
        vm.prank(actor);
        try pool.unstake(bound(amount, 1, held)) {} catch {
            ghost_unstakeFailed = true;
        }
    }

    function claimTwice(uint256 actorSeed) public {
        address actor = actors[actorSeed % 4];
        vm.prank(actor);
        try pool.claim() returns (uint256 first) {
            if (first > 0) ghost_claims++;
        } catch {
            return;
        }
        vm.prank(actor);
        try pool.claim() returns (uint256 second) {
            if (second > 0) ghost_doubleClaimPaid = true;
        } catch {}
    }

    function warp(uint256 seconds_) public {
        vm.warp(block.timestamp + bound(seconds_, 1, 20_000));
    }

    function sumStaked() public view returns (uint256 total) {
        for (uint256 i = 0; i < 4; i++) total += pool.stakedOf(actors[i]);
    }

    function sumRewardsPaid() public view returns (uint256 total) {
        for (uint256 i = 0; i < 4; i++) total += rewardToken.balanceOf(actors[i]);
    }
}
