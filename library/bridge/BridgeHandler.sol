// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {LockBox, IBridgeMinter} from "./Bridge.sol";

/// The handler is the relayer, and relay() picks any past message,
/// including ones already delivered. Real relayers retry, race, and
/// restart from old checkpoints; the destination must make a second
/// delivery harmless. Messages are only ever real locks: forging a
/// message is the verification layer's problem, out of scope here.
contract BridgeHandler is TestShim {
    LockBox public lockBox;
    IBridgeMinter public minter;
    MockERC20 public sourceToken;
    address[4] public actors;

    uint256[] public nonces;
    bool public ghost_nonceExecutedTwice;
    uint256 public ghost_relays;
    mapping(uint256 => uint256) public executionsOf;

    constructor(LockBox lockBox_, IBridgeMinter minter_, MockERC20 source_) {
        lockBox = lockBox_;
        minter = minter_;
        sourceToken = source_;
        actors = [address(0x5001), address(0x5002), address(0x5003), address(0x5004)];
        for (uint256 i = 0; i < 4; i++) {
            vm.prank(actors[i]);
            sourceToken.approve(address(lockBox), type(uint256).max);
        }
    }

    function lock(uint256 actorSeed, uint256 amount) public {
        address actor = actors[actorSeed % 4];
        amount = bound(amount, 1, 1_000);
        sourceToken.mint(actor, amount);
        vm.prank(actor);
        try lockBox.lock(amount, actor) returns (uint256 nonce) {
            nonces.push(nonce);
        } catch {}
    }

    function relay(uint256 messageSeed) public {
        if (nonces.length == 0) return;
        uint256 nonce = nonces[messageSeed % nonces.length];
        try minter.relay(nonce, lockBox.recipientOf(nonce), lockBox.amountOf(nonce)) {
            ghost_relays++;
            executionsOf[nonce]++;
            if (executionsOf[nonce] > 1) ghost_nonceExecutedTwice = true;
        } catch {}
    }
}
