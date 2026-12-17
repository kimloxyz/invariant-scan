// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {LockBox, IBridgeMinter} from "./Bridge.sol";
import {BridgeHandler} from "./BridgeHandler.sol";

abstract contract BridgeInvariantBase is TestShim {
    MockERC20 internal sourceToken;
    MockERC20 internal destToken;
    LockBox internal lockBox;
    IBridgeMinter internal minter;
    BridgeHandler internal handler;

    function _deployMinter(MockERC20 dest) internal virtual returns (IBridgeMinter);

    function setUp() public {
        sourceToken = new MockERC20("Source");
        destToken = new MockERC20("Wrapped");
        lockBox = new LockBox(sourceToken);
        minter = _deployMinter(destToken);
        destToken.setMinter(address(minter));
        handler = new BridgeHandler(lockBox, minter, sourceToken);
        minter.setRelayer(address(handler));
        targetContract(address(handler));
    }

    /// The whole bridge in one line: wrapped supply is backed.
    function invariant_mintedNeverExceedsLocked() public view {
        assertLe(minter.totalMinted(), lockBox.totalLocked(), "minted more than locked");
        assertLe(destToken.totalSupply(), sourceToken.balanceOf(address(lockBox)), "wrapped supply unbacked");
    }

    function invariant_nonceExecutesOnce() public view {
        assertTrue(!handler.ghost_nonceExecutedTwice(), "a nonce executed twice");
    }

    function invariant_accounting() public view {
        assertEq(destToken.totalSupply(), minter.totalMinted(), "supply != totalMinted");
        assertEq(sourceToken.balanceOf(address(lockBox)), lockBox.totalLocked(), "locked balance != totalLocked");
    }
}
