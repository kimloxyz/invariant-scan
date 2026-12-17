// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {IVault} from "./Vault.sol";

/// Adversarial handler: deposits, redeems, and DONATES. A vault handler
/// without a donate action will never find the first-depositor bug,
/// because donations are the attack. Ghost flags record violations the
/// invariant function cannot see after the fact (a zero-share deposit
/// leaves no trace in vault state).
contract VaultHandler is TestShim {
    IVault public vault;
    MockERC20 public token;
    address[4] public actors;

    bool public ghost_zeroShareDeposit;
    bool public ghost_sharePriceDecreased;
    uint256 public ghost_deposits;
    uint256 public ghost_donations;
    uint256 private _lastPrice;

    constructor(IVault vault_, MockERC20 token_) {
        vault = vault_;
        token = token_;
        actors = [address(0x1001), address(0x1002), address(0x1003), address(0x1004)];
        for (uint256 i = 0; i < 4; i++) {
            vm.prank(actors[i]);
            token.approve(address(vault), type(uint256).max);
        }
    }

    function deposit(uint256 actorSeed, uint256 amount) public {
        address actor = actors[actorSeed % 4];
        amount = bound(amount, 1, 1_000);
        token.mint(actor, amount);
        vm.prank(actor);
        try vault.deposit(amount, actor) returns (uint256 shares) {
            ghost_deposits++;
            if (shares == 0) ghost_zeroShareDeposit = true;
        } catch {}
        _trackPrice();
    }

    /// Direct transfer, bypassing deposit(): how share price gets
    /// inflated. Amounts go far above deposit amounts on purpose.
    function donate(uint256 amount) public {
        amount = bound(amount, 1, 1_000_000);
        token.mint(address(this), amount);
        token.transfer(address(vault), amount);
        ghost_donations++;
        _trackPrice();
    }

    function redeem(uint256 actorSeed, uint256 amount) public {
        address actor = actors[actorSeed % 4];
        uint256 shares = vault.balanceOf(actor);
        if (shares == 0) return;
        amount = bound(amount, 1, shares);
        vm.prank(actor);
        try vault.redeem(amount, actor, actor) {} catch {}
        _trackPrice();
    }

    /// Price of a fixed share unit via convertToAssets, so virtual
    /// offsets are included (raw totalAssets/totalSupply is NOT
    /// monotonic in an offset vault and would false-positive).
    /// Reset when the vault empties: a new vault life, a new price.
    function _trackPrice() private {
        if (vault.totalSupply() == 0) {
            _lastPrice = 0;
            return;
        }
        uint256 price = vault.convertToAssets(1e12);
        if (_lastPrice != 0 && price < _lastPrice) ghost_sharePriceDecreased = true;
        _lastPrice = price;
    }

    function sumActorShares() public view returns (uint256 total) {
        for (uint256 i = 0; i < 4; i++) total += vault.balanceOf(actors[i]);
    }
}
