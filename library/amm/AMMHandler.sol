// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {IAMM} from "./AMM.sol";

/// k is only meaningful across a swap (adding/removing liquidity moves
/// it legitimately), so the handler checks it around each swap and
/// records a ghost flag, instead of the invariant comparing snapshots
/// it cannot attribute. roundTrip is the adversary action: trade there
/// and immediately back, and see if the pool paid you for nothing.
contract AMMHandler is TestShim {
    IAMM public pool;
    MockERC20 public tokenX;
    MockERC20 public tokenY;
    address public seeder;
    address[4] public actors;

    bool public ghost_kDecreasedOnSwap;
    bool public ghost_roundTripProfit;
    uint256 public ghost_swaps;

    constructor(IAMM pool_, MockERC20 x, MockERC20 y, address seeder_) {
        pool = pool_;
        tokenX = x;
        tokenY = y;
        seeder = seeder_;
        actors = [address(0x2001), address(0x2002), address(0x2003), address(0x2004)];
        for (uint256 i = 0; i < 4; i++) {
            vm.startPrank(actors[i]);
            tokenX.approve(address(pool), type(uint256).max);
            tokenY.approve(address(pool), type(uint256).max);
            vm.stopPrank();
        }
    }

    function swapXForY(uint256 actorSeed, uint256 amount) public {
        address actor = actors[actorSeed % 4];
        amount = bound(amount, 1, pool.reserveX() / 4 + 1);
        tokenX.mint(actor, amount);
        _swapX(actor, amount);
    }

    function swapYForX(uint256 actorSeed, uint256 amount) public {
        address actor = actors[actorSeed % 4];
        amount = bound(amount, 1, pool.reserveY() / 4 + 1);
        tokenY.mint(actor, amount);
        _swapY(actor, amount);
    }

    function roundTrip(uint256 actorSeed, uint256 amount) public {
        address actor = actors[actorSeed % 4];
        amount = bound(amount, 10, pool.reserveX() / 4 + 10);
        tokenX.mint(actor, amount);
        uint256 got = _swapX(actor, amount);
        if (got == 0) return;
        uint256 back = _swapY(actor, got);
        if (back > amount) ghost_roundTripProfit = true;
    }

    function addLiquidity(uint256 actorSeed, uint256 amount) public {
        address actor = actors[actorSeed % 4];
        uint256 x = bound(amount, 1, 2_000);
        uint256 y = pool.reserveX() == 0 ? x : x * pool.reserveY() / pool.reserveX();
        if (y == 0) y = 1;
        tokenX.mint(actor, x);
        tokenY.mint(actor, y);
        vm.prank(actor);
        try pool.addLiquidity(x, y) {} catch {}
    }

    function removeLiquidity(uint256 actorSeed, uint256 amount) public {
        address actor = actors[actorSeed % 4];
        uint256 shares = pool.balanceOf(actor);
        if (shares == 0) return;
        vm.prank(actor);
        try pool.removeLiquidity(bound(amount, 1, shares)) {} catch {}
    }

    function _k() private view returns (uint256) {
        return pool.reserveX() * pool.reserveY();
    }

    function _swapX(address actor, uint256 amount) private returns (uint256 out) {
        uint256 kBefore = _k();
        vm.prank(actor);
        try pool.swapXForY(amount) returns (uint256 o) {
            out = o;
            ghost_swaps++;
            if (_k() < kBefore) ghost_kDecreasedOnSwap = true;
        } catch {}
    }

    function _swapY(address actor, uint256 amount) private returns (uint256 out) {
        uint256 kBefore = _k();
        vm.prank(actor);
        try pool.swapYForX(amount) returns (uint256 o) {
            out = o;
            ghost_swaps++;
            if (_k() < kBefore) ghost_kDecreasedOnSwap = true;
        } catch {}
    }

    function sumLPShares() public view returns (uint256 total) {
        total = pool.balanceOf(seeder);
        for (uint256 i = 0; i < 4; i++) total += pool.balanceOf(actors[i]);
    }
}
