// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {IAMM, SafeAMM, VulnerableAMM} from "../amm/AMM.sol";
import {AMMInvariantBase} from "../amm/AMMInvariants.sol";

contract SafeAMMInvariantTest is AMMInvariantBase {
    function _deploy(MockERC20 x, MockERC20 y) internal override returns (IAMM) {
        return new SafeAMM(x, y);
    }
}

/// Same script both sides: 10k/10k pool, swap 1,000 X in, swap
/// everything received straight back.
contract AMMProofTest is TestShim {
    address internal trader = address(0xA2);

    function _roundTrip(bool safe) internal returns (IAMM pool, uint256 back) {
        MockERC20 x = new MockERC20("X");
        MockERC20 y = new MockERC20("Y");
        pool = safe ? IAMM(new SafeAMM(x, y)) : IAMM(new VulnerableAMM(x, y));
        x.mint(address(this), 10_000);
        y.mint(address(this), 10_000);
        x.approve(address(pool), type(uint256).max);
        y.approve(address(pool), type(uint256).max);
        pool.addLiquidity(10_000, 10_000);
        x.mint(trader, 1_000);
        vm.startPrank(trader);
        x.approve(address(pool), type(uint256).max);
        y.approve(address(pool), type(uint256).max);
        uint256 got = pool.swapXForY(1_000);
        back = pool.swapYForX(got);
        vm.stopPrank();
    }

    function test_vulnerable_roundTripPrintsMoney() public {
        (, uint256 back) = _roundTrip(false);
        assertTrue(back > 1_000, "spot-price pool pays the round trip");
    }

    function test_safe_roundTripCostsAndKGrows() public {
        (IAMM pool, uint256 back) = _roundTrip(true);
        assertTrue(back < 1_000, "fees and curve cost the trader");
        assertGe(pool.reserveX() * pool.reserveY(), 10_000 * 10_000, "k never fell");
    }
}
