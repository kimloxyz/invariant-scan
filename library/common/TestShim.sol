// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Minimal, self-contained stand-in for the parts of forge-std these
/// suites use, so the library runs with a bare `forge test` and no
/// vendored dependencies. If your project already has forge-std, you
/// can delete this file and inherit `Test` instead: the names used
/// here (vm, bound, assertEq/Ge/Le/True, targetContract) match.
///
/// What this is NOT: a forge-std replacement. No console logging, no
/// expectRevert helpers, no deal/hoax. Just enough to run.
interface Vm {
    function prank(address sender) external;
    function startPrank(address sender) external;
    function stopPrank() external;
    function warp(uint256 timestamp) external;
    function label(address account, string calldata name) external;
}

abstract contract TestShim {
    Vm internal constant vm = Vm(address(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D));

    address[] private _targeted;

    /// Foundry's invariant runner asks the test contract which contracts
    /// to fuzz by calling targetContracts(). We only ever want the
    /// handler fuzzed, never the token or the protocol directly.
    function targetContract(address target) internal {
        _targeted.push(target);
    }

    function targetContracts() public view returns (address[] memory) {
        return _targeted;
    }

    function bound(uint256 x, uint256 min, uint256 max) internal pure returns (uint256) {
        if (max <= min) return min;
        return min + (x % (max - min + 1));
    }

    function assertTrue(bool condition, string memory message) internal pure {
        require(condition, message);
    }

    function assertEq(uint256 a, uint256 b, string memory message) internal pure {
        require(a == b, message);
    }

    function assertGe(uint256 a, uint256 b, string memory message) internal pure {
        require(a >= b, message);
    }

    function assertLe(uint256 a, uint256 b, string memory message) internal pure {
        require(a <= b, message);
    }
}
