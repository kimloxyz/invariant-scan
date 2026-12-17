// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {ILending} from "./Lending.sol";

/// Why the bad-debt check is a ghost flag and not a global invariant:
/// interest alone can push a maxed-out position past the borrow limit
/// given enough time, in a perfectly correct protocol. "Debt <= limit
/// always" is false; "no borrow or withdrawal CREATES a position past
/// the limit" is the true invariant, and only the handler, standing
/// next to the action, can check it. +1 tolerance is index rounding.
contract LendingHandler is TestShim {
    ILending public pool;
    MockERC20 public collateralToken;
    MockERC20 public debtToken;
    uint256 public seededLiquidity;
    address[4] public actors;

    bool public ghost_actionCreatedBadDebt;
    bool public ghost_indexDecreased;
    uint256 public ghost_borrows;
    uint256 private _lastIndex;

    constructor(ILending pool_, MockERC20 c, MockERC20 d, uint256 seeded_) {
        pool = pool_;
        collateralToken = c;
        debtToken = d;
        seededLiquidity = seeded_;
        _lastIndex = pool.borrowIndex();
        actors = [address(0x3001), address(0x3002), address(0x3003), address(0x3004)];
        for (uint256 i = 0; i < 4; i++) {
            vm.startPrank(actors[i]);
            collateralToken.approve(address(pool), type(uint256).max);
            debtToken.approve(address(pool), type(uint256).max);
            vm.stopPrank();
        }
    }

    function depositCollateral(uint256 actorSeed, uint256 amount) public {
        address actor = actors[actorSeed % 4];
        amount = bound(amount, 1, 1_000);
        collateralToken.mint(actor, amount);
        vm.prank(actor);
        try pool.depositCollateral(amount) {} catch {}
    }

    /// Guided bounds: borrow up to the full limit, not a random dust
    /// amount. Unguided amounts mostly revert and fuzz nothing.
    function borrow(uint256 actorSeed, uint256 amount) public {
        address actor = actors[actorSeed % 4];
        uint256 limit = pool.maxBorrow(actor);
        if (limit == 0) return;
        vm.prank(actor);
        try pool.borrow(bound(amount, 1, limit)) {
            ghost_borrows++;
            _checkHealth(actor);
        } catch {}
    }

    function withdrawCollateral(uint256 actorSeed, uint256 amount) public {
        address actor = actors[actorSeed % 4];
        uint256 held = pool.collateralOf(actor);
        if (held == 0) return;
        vm.prank(actor);
        try pool.withdrawCollateral(bound(amount, 1, held)) {
            _checkHealth(actor);
        } catch {}
    }

    function repay(uint256 actorSeed, uint256 amount) public {
        address actor = actors[actorSeed % 4];
        uint256 debt = pool.debtOf(actor);
        if (debt == 0) return;
        debtToken.mint(actor, debt); // top up so interest is repayable
        vm.prank(actor);
        try pool.repay(bound(amount, 1, debt)) {} catch {}
    }

    function warp(uint256 seconds_) public {
        vm.warp(block.timestamp + bound(seconds_, 1 hours, 30 days));
        pool.accrue();
        uint256 index = pool.borrowIndex();
        if (index < _lastIndex) ghost_indexDecreased = true;
        _lastIndex = index;
    }

    function _checkHealth(address actor) private {
        if (pool.debtOf(actor) > pool.maxBorrow(actor) + 1) ghost_actionCreatedBadDebt = true;
    }

    function sumScaledDebt() public view returns (uint256 total) {
        for (uint256 i = 0; i < 4; i++) total += pool.scaledDebtOf(actors[i]);
    }
}
