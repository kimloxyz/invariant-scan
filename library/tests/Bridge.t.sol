// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {LockBox, IBridgeMinter, SafeBridgeMinter, VulnerableBridgeMinter} from "../bridge/Bridge.sol";
import {BridgeInvariantBase} from "../bridge/BridgeInvariants.sol";

contract SafeBridgeInvariantTest is BridgeInvariantBase {
    function _deployMinter(MockERC20 dest) internal override returns (IBridgeMinter) {
        return new SafeBridgeMinter(dest);
    }
}

/// Lock 500 once, deliver the same message three times.
contract BridgeProofTest is TestShim {
    address internal user = address(0xA5);

    function _setup(bool safe) internal returns (LockBox lockBox, IBridgeMinter minter, uint256 nonce) {
        MockERC20 source = new MockERC20("Source");
        MockERC20 dest = new MockERC20("Wrapped");
        lockBox = new LockBox(source);
        minter = safe ? IBridgeMinter(new SafeBridgeMinter(dest)) : IBridgeMinter(new VulnerableBridgeMinter(dest));
        dest.setMinter(address(minter));
        minter.setRelayer(address(this));
        source.mint(user, 500);
        vm.startPrank(user);
        source.approve(address(lockBox), type(uint256).max);
        nonce = lockBox.lock(500, user);
        vm.stopPrank();
    }

    function test_vulnerable_replayMintsThrice() public {
        (LockBox lockBox, IBridgeMinter minter, uint256 nonce) = _setup(false);
        minter.relay(nonce, user, 500);
        minter.relay(nonce, user, 500);
        minter.relay(nonce, user, 500);
        assertEq(minter.totalMinted(), 1_500, "one lock, three mints");
        assertTrue(minter.totalMinted() > lockBox.totalLocked(), "unbacked supply");
    }

    function test_safe_replayReverts() public {
        (, IBridgeMinter minter, uint256 nonce) = _setup(true);
        minter.relay(nonce, user, 500);
        bool reverted;
        try minter.relay(nonce, user, 500) {} catch {
            reverted = true;
        }
        assertTrue(reverted, "nonce already processed");
        assertEq(minter.totalMinted(), 500, "minted equals locked");
    }
}
