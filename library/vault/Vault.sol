// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MockERC20} from "../common/MockERC20.sol";

/// The ERC-4626 surface the suite needs. Point the handler at your own
/// vault by making it satisfy this (or adapt the handler's calls).
interface IVault {
    function totalSupply() external view returns (uint256);
    function totalAssets() external view returns (uint256);
    function balanceOf(address user) external view returns (uint256);
    function convertToShares(uint256 assets) external view returns (uint256);
    function convertToAssets(uint256 shares) external view returns (uint256);
    function deposit(uint256 assets, address receiver) external returns (uint256 shares);
    function redeem(uint256 shares, address receiver, address owner) external returns (uint256 assets);
}

/// Shared plumbing so the safe/vulnerable diff is only the share math.
/// Deliberately small: no fees, no strategies, no pausing, redeem only
/// by the owner. A teaching pair, not a vault to deploy.
abstract contract VaultBase is IVault {
    MockERC20 public immutable token;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    constructor(MockERC20 token_) {
        token = token_;
    }

    /// Assets are whatever the vault holds, donations included. That
    /// last part is the whole first-depositor problem.
    function totalAssets() public view returns (uint256) {
        return token.balanceOf(address(this));
    }

    function deposit(uint256 assets, address receiver) external returns (uint256 shares) {
        require(assets > 0, "zero assets");
        shares = convertToShares(assets);
        _checkShares(shares);
        require(token.transferFrom(msg.sender, address(this), assets), "transfer");
        totalSupply += shares;
        balanceOf[receiver] += shares;
    }

    function redeem(uint256 shares, address receiver, address owner) external returns (uint256 assets) {
        require(msg.sender == owner, "only owner");
        require(shares > 0 && balanceOf[owner] >= shares, "shares");
        assets = convertToAssets(shares);
        balanceOf[owner] -= shares;
        totalSupply -= shares;
        require(token.transfer(receiver, assets), "transfer");
    }

    function convertToShares(uint256 assets) public view virtual returns (uint256);
    function convertToAssets(uint256 shares) public view virtual returns (uint256);
    function _checkShares(uint256 shares) internal pure virtual;
}

/// BUG (IS009): no virtual offset, no zero-share check. First depositor
/// deposits 1 wei, donates a large amount directly to the vault, and
/// the next depositor's shares round down to zero. Their assets stay
/// in the vault; the attacker redeems everything.
contract VulnerableVault4626 is VaultBase {
    constructor(MockERC20 token_) VaultBase(token_) {}

    function convertToShares(uint256 assets) public view override returns (uint256) {
        if (totalSupply == 0) return assets;
        return assets * totalSupply / totalAssets();
    }

    function convertToAssets(uint256 shares) public view override returns (uint256) {
        if (totalSupply == 0) return shares;
        return shares * totalAssets() / totalSupply;
    }

    function _checkShares(uint256) internal pure override {}
}

/// Virtual shares/assets offset (the OpenZeppelin-style mitigation,
/// reimplemented here) plus a hard revert on zero-share deposits.
/// The offset makes the donation attack cost the attacker roughly as
/// much as it can steal; the revert means a deposit can never silently
/// become a donation.
contract SafeVault4626 is VaultBase {
    uint256 public constant VIRTUAL_SHARES = 1e6;
    uint256 public constant VIRTUAL_ASSETS = 1;

    constructor(MockERC20 token_) VaultBase(token_) {}

    function convertToShares(uint256 assets) public view override returns (uint256) {
        return assets * (totalSupply + VIRTUAL_SHARES) / (totalAssets() + VIRTUAL_ASSETS);
    }

    function convertToAssets(uint256 shares) public view override returns (uint256) {
        return shares * (totalAssets() + VIRTUAL_ASSETS) / (totalSupply + VIRTUAL_SHARES);
    }

    function _checkShares(uint256 shares) internal pure override {
        require(shares > 0, "zero shares");
    }
}
