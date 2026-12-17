// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {IAMM} from "./AMM.sol";
import {AMMHandler} from "./AMMHandler.sol";

abstract contract AMMInvariantBase is TestShim {
    MockERC20 internal tokenX;
    MockERC20 internal tokenY;
    IAMM internal pool;
    AMMHandler internal handler;

    function _deploy(MockERC20 x, MockERC20 y) internal virtual returns (IAMM);

    function setUp() public {
        tokenX = new MockERC20("X");
        tokenY = new MockERC20("Y");
        pool = _deploy(tokenX, tokenY);
        // Seed 10k/10k from this contract; the seeder never withdraws,
        // so reserves must stay positive whatever the handler does.
        tokenX.mint(address(this), 10_000);
        tokenY.mint(address(this), 10_000);
        tokenX.approve(address(pool), type(uint256).max);
        tokenY.approve(address(pool), type(uint256).max);
        pool.addLiquidity(10_000, 10_000);
        handler = new AMMHandler(pool, tokenX, tokenY, address(this));
        targetContract(address(handler));
    }

    /// The curve only ever moves in LPs' favour on a trade.
    function invariant_kNeverDecreasesOnSwap() public view {
        assertTrue(!handler.ghost_kDecreasedOnSwap(), "k decreased on a swap");
    }

    /// Trading there and back in one block never prints money.
    function invariant_noFreeTokens() public view {
        assertTrue(!handler.ghost_roundTripProfit(), "round trip profited");
    }

    /// Bookkeeping equals reality. (A pool that accepts donations or
    /// skims needs >= here, and should say so.)
    function invariant_reservesMatchBalances() public view {
        assertEq(pool.reserveX(), tokenX.balanceOf(address(pool)), "reserveX != balance");
        assertEq(pool.reserveY(), tokenY.balanceOf(address(pool)), "reserveY != balance");
    }

    function invariant_lpSupplyAccounting() public view {
        assertEq(pool.totalSupply(), handler.sumLPShares(), "LP supply != sum of holders");
    }

    function invariant_poolNeverDrained() public view {
        assertTrue(pool.reserveX() > 0 && pool.reserveY() > 0, "a reserve hit zero");
    }
}
