// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MockERC20} from "../common/MockERC20.sol";

/// Source side: lock tokens, get a nonce. Same in both versions.
contract LockBox {
    MockERC20 public immutable token;
    uint256 public nextNonce = 1;
    uint256 public totalLocked;
    mapping(uint256 => address) public recipientOf;
    mapping(uint256 => uint256) public amountOf;

    event Locked(uint256 indexed nonce, address indexed recipient, uint256 amount);

    constructor(MockERC20 token_) {
        token = token_;
    }

    function lock(uint256 amount, address recipient) external returns (uint256 nonce) {
        require(amount > 0 && recipient != address(0), "bad lock");
        require(token.transferFrom(msg.sender, address(this), amount), "transfer");
        nonce = nextNonce++;
        totalLocked += amount;
        recipientOf[nonce] = recipient;
        amountOf[nonce] = amount;
        emit Locked(nonce, recipient, amount);
    }
}

interface IBridgeMinter {
    function totalMinted() external view returns (uint256);
    function processed(uint256 nonce) external view returns (bool);
    function setRelayer(address relayer_) external;
    function relay(uint256 nonce, address recipient, uint256 amount) external;
}

/// Destination side. A trusted relayer carries (nonce, recipient,
/// amount) across: signature/Merkle verification of the source event
/// is the hard part of a real bridge and is NOT modelled here. This
/// suite covers the accounting that must hold even with an honest
/// relayer and a buggy destination: replay.
abstract contract BridgeMinterBase is IBridgeMinter {
    MockERC20 public immutable token;
    address public relayer;
    uint256 public totalMinted;
    mapping(uint256 => bool) public processed;

    constructor(MockERC20 token_) {
        token = token_;
    }

    function setRelayer(address relayer_) external {
        require(relayer == address(0) && relayer_ != address(0), "relayer");
        relayer = relayer_;
    }

    function relay(uint256 nonce, address recipient, uint256 amount) external {
        require(msg.sender == relayer, "not relayer");
        _checkNonce(nonce);
        processed[nonce] = true;
        totalMinted += amount;
        token.mint(recipient, amount);
    }

    function _checkNonce(uint256 nonce) internal view virtual;
}

/// BUG (IS010 shape): marks the nonce processed and never checks it.
/// One lock, relayed ten times, is ten mints backed by one deposit.
/// The processed mapping even looks reassuring in review.
contract VulnerableBridgeMinter is BridgeMinterBase {
    constructor(MockERC20 token_) BridgeMinterBase(token_) {}

    function _checkNonce(uint256) internal pure override {}
}

contract SafeBridgeMinter is BridgeMinterBase {
    constructor(MockERC20 token_) BridgeMinterBase(token_) {}

    function _checkNonce(uint256 nonce) internal view override {
        require(!processed[nonce], "replay");
    }
}
