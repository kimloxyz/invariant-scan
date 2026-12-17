// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {ILending, SafeLending, VulnerableLending} from "../lending/Lending.sol";
import {LendingInvariantBase} from "../lending/LendingInvariants.sol";

contract SafeLendingInvariantTest is LendingInvariantBase {
    function _deploy(MockERC20 c, MockERC20 d) internal override returns (ILending) {
        return new SafeLending(c, d);
    }
}

/// 1,000 collateral (worth 2,000, limit 1,500). Borrow the limit twice.
contract LendingProofTest is TestShim {
    address internal user = address(0xA3);

    function _setup(bool safe) internal returns (ILending pool) {
        MockERC20 c = new MockERC20("Collateral");
        MockERC20 d = new MockERC20("Debt");
        pool = safe ? ILending(new SafeLending(c, d)) : ILending(new VulnerableLending(c, d));
        d.mint(address(pool), 1_000_000);
        c.mint(user, 1_000);
        vm.startPrank(user);
        c.approve(address(pool), type(uint256).max);
        pool.depositCollateral(1_000);
        pool.borrow(1_500);
        vm.stopPrank();
    }

    function test_vulnerable_borrowLimitTwice() public {
        ILending pool = _setup(false);
        vm.prank(user);
        pool.borrow(1_500);
        assertEq(pool.debtOf(user), 3_000, "twice the limit");
        assertTrue(pool.debtOf(user) > pool.maxBorrow(user), "bad debt created");
    }

    function test_safe_secondBorrowReverts() public {
        ILending pool = _setup(true);
        bool reverted;
        vm.prank(user);
        try pool.borrow(1_500) {} catch {
            reverted = true;
        }
        assertTrue(reverted, "existing debt counts");
        assertEq(pool.debtOf(user), 1_500, "debt stays at limit");
    }

    function test_safe_interestOnlyGrows() public {
        ILending pool = _setup(true);
        uint256 before = pool.borrowIndex();
        vm.warp(block.timestamp + 365 days);
        pool.accrue();
        assertTrue(pool.borrowIndex() > before, "index grew");
        assertEq(pool.debtOf(user), 1_650, "10% on 1,500 after a year");
    }
}
