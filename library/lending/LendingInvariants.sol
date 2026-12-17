// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {ILending} from "./Lending.sol";
import {LendingHandler} from "./LendingHandler.sol";

abstract contract LendingInvariantBase is TestShim {
    uint256 internal constant SEEDED = 1_000_000;
    MockERC20 internal collateralToken;
    MockERC20 internal debtToken;
    ILending internal pool;
    LendingHandler internal handler;

    function _deploy(MockERC20 c, MockERC20 d) internal virtual returns (ILending);

    function setUp() public {
        collateralToken = new MockERC20("Collateral");
        debtToken = new MockERC20("Debt");
        pool = _deploy(collateralToken, debtToken);
        debtToken.mint(address(pool), SEEDED); // supplier liquidity
        handler = new LendingHandler(pool, collateralToken, debtToken, SEEDED);
        targetContract(address(handler));
    }

    /// No borrow or withdrawal ever left debt above the collateral limit.
    function invariant_noActionCreatesBadDebt() public view {
        assertTrue(!handler.ghost_actionCreatedBadDebt(), "an action created debt past the limit");
    }

    /// Cash on hand plus what borrowers owe covers what suppliers put
    /// in. Interest only grows the right side's claim, never shrinks it.
    function invariant_solvency() public view {
        assertGe(
            debtToken.balanceOf(address(pool)) + pool.totalDebt(),
            SEEDED,
            "pool cash + debt below supplied liquidity"
        );
    }

    function invariant_interestMonotonic() public view {
        assertTrue(!handler.ghost_indexDecreased(), "borrow index decreased");
        assertGe(pool.borrowIndex(), 1e18, "borrow index below start");
    }

    function invariant_collateralAccounting() public view {
        assertEq(collateralToken.balanceOf(address(pool)), pool.totalCollateral(), "collateral books != balance");
    }

    function invariant_debtAccounting() public view {
        assertEq(pool.totalScaledDebt(), handler.sumScaledDebt(), "scaled debt != sum of borrowers");
    }
}
