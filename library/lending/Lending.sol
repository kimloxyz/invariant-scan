// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MockERC20} from "../common/MockERC20.sol";

interface ILending {
    function collateralOf(address user) external view returns (uint256);
    function scaledDebtOf(address user) external view returns (uint256);
    function totalCollateral() external view returns (uint256);
    function totalScaledDebt() external view returns (uint256);
    function borrowIndex() external view returns (uint256);
    function debtOf(address user) external view returns (uint256);
    function maxBorrow(address user) external view returns (uint256);
    function totalDebt() external view returns (uint256);
    function accrue() external;
    function depositCollateral(uint256 amount) external;
    function withdrawCollateral(uint256 amount) external;
    function borrow(uint256 amount) external;
    function repay(uint256 amount) external;
}

/// One collateral, one debt token, FIXED price, linear interest index,
/// no liquidation. That is a deliberate scope cut, stated plainly:
/// oracle moves and liquidation are where lending actually dies, and
/// they need their own suite (see README). What is here catches the
/// accounting class: borrowing past your collateral, interest that
/// runs backwards, books that do not sum.
abstract contract LendingBase is ILending {
    MockERC20 public immutable collateralToken;
    MockERC20 public immutable debtToken;

    uint256 public constant COLLATERAL_PRICE = 2; // 1 collateral = 2 debt units
    uint256 public constant LTV_BPS = 7_500; // borrow at most 75% of value
    uint256 public constant RATE_BPS_PER_YEAR = 1_000; // 10% APR, linear on the index

    uint256 public borrowIndex = 1e18;
    uint256 public lastAccrual;
    uint256 public totalCollateral;
    uint256 public totalScaledDebt;
    mapping(address => uint256) public collateralOf;
    mapping(address => uint256) public scaledDebtOf;

    constructor(MockERC20 collateral_, MockERC20 debt_) {
        collateralToken = collateral_;
        debtToken = debt_;
        lastAccrual = block.timestamp;
    }

    function accrue() public {
        uint256 dt = block.timestamp - lastAccrual;
        if (dt == 0) return;
        borrowIndex += borrowIndex * RATE_BPS_PER_YEAR * dt / (10_000 * 365 days);
        lastAccrual = block.timestamp;
    }

    function debtOf(address user) public view returns (uint256) {
        return scaledDebtOf[user] * borrowIndex / 1e18;
    }

    function totalDebt() public view returns (uint256) {
        return totalScaledDebt * borrowIndex / 1e18;
    }

    function maxBorrow(address user) public view returns (uint256) {
        return collateralOf[user] * COLLATERAL_PRICE * LTV_BPS / 10_000;
    }

    function depositCollateral(uint256 amount) external {
        require(amount > 0, "zero");
        require(collateralToken.transferFrom(msg.sender, address(this), amount), "transfer");
        collateralOf[msg.sender] += amount;
        totalCollateral += amount;
    }

    function withdrawCollateral(uint256 amount) external {
        accrue();
        require(amount > 0 && collateralOf[msg.sender] >= amount, "collateral");
        collateralOf[msg.sender] -= amount;
        totalCollateral -= amount;
        // Health is checked on the way out too, in both versions.
        require(debtOf(msg.sender) <= maxBorrow(msg.sender) + 1, "unhealthy");
        require(collateralToken.transfer(msg.sender, amount), "transfer");
    }

    function borrow(uint256 amount) external {
        accrue();
        require(amount > 0, "zero");
        _checkBorrow(msg.sender, amount);
        uint256 scaled = (amount * 1e18 + borrowIndex - 1) / borrowIndex; // round up: debt never understated
        scaledDebtOf[msg.sender] += scaled;
        totalScaledDebt += scaled;
        require(debtToken.transfer(msg.sender, amount), "liquidity");
    }

    function repay(uint256 amount) external {
        accrue();
        uint256 debt = debtOf(msg.sender);
        if (amount > debt) amount = debt;
        require(amount > 0, "no debt");
        require(debtToken.transferFrom(msg.sender, address(this), amount), "transfer");
        if (amount == debt) {
            totalScaledDebt -= scaledDebtOf[msg.sender];
            scaledDebtOf[msg.sender] = 0;
        } else {
            uint256 scaled = amount * 1e18 / borrowIndex;
            scaledDebtOf[msg.sender] -= scaled;
            totalScaledDebt -= scaled;
        }
    }

    function _checkBorrow(address user, uint256 amount) internal view virtual;
}

/// BUG: checks this borrow against the limit and forgets the debt
/// already there. Borrow the max, then borrow the max again, forever,
/// until the pool is empty. The per-call check looks right in review;
/// only a stateful test that borrows twice sees it.
contract VulnerableLending is LendingBase {
    constructor(MockERC20 c, MockERC20 d) LendingBase(c, d) {}

    function _checkBorrow(address user, uint256 amount) internal view override {
        require(amount <= maxBorrow(user), "over limit");
    }
}

contract SafeLending is LendingBase {
    constructor(MockERC20 c, MockERC20 d) LendingBase(c, d) {}

    function _checkBorrow(address user, uint256 amount) internal view override {
        require(debtOf(user) + amount <= maxBorrow(user), "over limit");
    }
}
