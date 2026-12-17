// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MockERC20} from "../common/MockERC20.sol";

interface IAMM {
    function reserveX() external view returns (uint256);
    function reserveY() external view returns (uint256);
    function totalSupply() external view returns (uint256);
    function balanceOf(address user) external view returns (uint256);
    function addLiquidity(uint256 x, uint256 y) external returns (uint256 shares);
    function removeLiquidity(uint256 shares) external returns (uint256 x, uint256 y);
    function swapXForY(uint256 amountIn) external returns (uint256 amountOut);
    function swapYForX(uint256 amountIn) external returns (uint256 amountOut);
}

/// Constant-product pool, LP shares as an internal ledger. No router,
/// no deadlines/slippage parameters, no flash swaps, no protocol fee:
/// those are real surfaces this teaching pair does not model. The only
/// safe/vulnerable diff is the swap output formula.
abstract contract AMMBase is IAMM {
    MockERC20 public immutable tokenX;
    MockERC20 public immutable tokenY;
    uint256 public reserveX;
    uint256 public reserveY;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    constructor(MockERC20 x, MockERC20 y) {
        tokenX = x;
        tokenY = y;
    }

    function addLiquidity(uint256 x, uint256 y) external returns (uint256 shares) {
        require(x > 0 && y > 0, "zero");
        if (totalSupply == 0) {
            shares = _sqrt(x * y);
        } else {
            uint256 sx = x * totalSupply / reserveX;
            uint256 sy = y * totalSupply / reserveY;
            shares = sx < sy ? sx : sy;
        }
        require(shares > 0, "zero shares");
        require(tokenX.transferFrom(msg.sender, address(this), x), "x");
        require(tokenY.transferFrom(msg.sender, address(this), y), "y");
        reserveX += x;
        reserveY += y;
        totalSupply += shares;
        balanceOf[msg.sender] += shares;
    }

    function removeLiquidity(uint256 shares) external returns (uint256 x, uint256 y) {
        require(shares > 0 && balanceOf[msg.sender] >= shares, "shares");
        x = shares * reserveX / totalSupply;
        y = shares * reserveY / totalSupply;
        balanceOf[msg.sender] -= shares;
        totalSupply -= shares;
        reserveX -= x;
        reserveY -= y;
        require(tokenX.transfer(msg.sender, x), "x");
        require(tokenY.transfer(msg.sender, y), "y");
    }

    function swapXForY(uint256 amountIn) external returns (uint256 amountOut) {
        amountOut = _amountOut(amountIn, reserveX, reserveY);
        require(amountOut > 0 && amountOut < reserveY, "out");
        require(tokenX.transferFrom(msg.sender, address(this), amountIn), "x");
        reserveX += amountIn;
        reserveY -= amountOut;
        require(tokenY.transfer(msg.sender, amountOut), "y");
    }

    function swapYForX(uint256 amountIn) external returns (uint256 amountOut) {
        amountOut = _amountOut(amountIn, reserveY, reserveX);
        require(amountOut > 0 && amountOut < reserveX, "out");
        require(tokenY.transferFrom(msg.sender, address(this), amountIn), "y");
        reserveY += amountIn;
        reserveX -= amountOut;
        require(tokenX.transfer(msg.sender, amountOut), "x");
    }

    function _amountOut(uint256 amountIn, uint256 rIn, uint256 rOut) internal pure virtual returns (uint256);

    function _sqrt(uint256 n) private pure returns (uint256 r) {
        if (n == 0) return 0;
        r = n;
        uint256 next = (r + 1) / 2;
        while (next < r) {
            r = next;
            next = (r + n / r) / 2;
        }
    }
}

/// BUG: prices the whole trade at the pre-trade spot price. No curve,
/// no fee. Swap in, swap straight back, walk away with more than you
/// started with; repeat until the pool is a shell. This is the shape
/// of every "amountOut = amountIn * reserveOut / reserveIn" found in
/// the wild, and of pricing off getReserves() (IS006) generally.
contract VulnerableAMM is AMMBase {
    constructor(MockERC20 x, MockERC20 y) AMMBase(x, y) {}

    function _amountOut(uint256 amountIn, uint256 rIn, uint256 rOut) internal pure override returns (uint256) {
        return amountIn * rOut / rIn;
    }
}

/// Constant product with a 0.3% fee kept in the pool: k grows on every
/// swap, and a round trip always costs the trader.
contract SafeAMM is AMMBase {
    constructor(MockERC20 x, MockERC20 y) AMMBase(x, y) {}

    function _amountOut(uint256 amountIn, uint256 rIn, uint256 rOut) internal pure override returns (uint256) {
        uint256 inWithFee = amountIn * 997;
        return inWithFee * rOut / (rIn * 1000 + inWithFee);
    }
}
