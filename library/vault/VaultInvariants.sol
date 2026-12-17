// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestShim} from "../common/TestShim.sol";
import {MockERC20} from "../common/MockERC20.sol";
import {IVault} from "./Vault.sol";
import {VaultHandler} from "./VaultHandler.sol";

/// Inherit this, implement _deploy() with your vault, done.
abstract contract VaultInvariantBase is TestShim {
    MockERC20 internal token;
    IVault internal vault;
    VaultHandler internal handler;

    function _deploy(MockERC20 token_) internal virtual returns (IVault);

    function setUp() public {
        token = new MockERC20("Asset");
        vault = _deploy(token);
        handler = new VaultHandler(vault, token);
        targetContract(address(handler));
    }

    /// Everything shares claim is actually in the vault.
    function invariant_solvency() public view {
        assertLe(
            vault.convertToAssets(vault.totalSupply()),
            token.balanceOf(address(vault)),
            "shares claim more than the vault holds"
        );
    }

    /// A deposit that succeeded minted shares. Never a silent donation.
    function invariant_noZeroShareDeposit() public view {
        assertTrue(!handler.ghost_zeroShareDeposit(), "deposit minted zero shares");
    }

    /// Deposits, redeems and donations only ever round in the vault's
    /// favour, so the share price never drops. (A vault with strategy
    /// losses or fees taken from assets must drop or bound this one.)
    function invariant_sharePriceMonotonic() public view {
        assertTrue(!handler.ghost_sharePriceDecreased(), "share price decreased");
    }

    function invariant_supplyAccounting() public view {
        assertEq(vault.totalSupply(), handler.sumActorShares(), "supply != sum of holders");
    }
}
