// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IPool {
    function getReserves() external view returns (uint112, uint112, uint32);
}

/// Deliberately vulnerable teaching contract. Do not deploy.
contract VulnerableVault {
    mapping(address => uint256) public balances;
    address[] public users;
    address public owner;
    address public treasury;
    address public logic;
    IPool public pool;
    uint256 public totalSupply;
    uint256 public totalAssets;

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount);
        msg.sender.call{value: amount}("");
        balances[msg.sender] -= amount;
    }

    function adminSweep() external {
        require(tx.origin == owner);
        treasury.call{value: address(this).balance}("");
    }

    function executeLogic(bytes calldata data) external {
        logic.delegatecall(data);
    }

    function accrue(uint256 x) external {
        unchecked {
            totalAssets += x * 1e18;
        }
    }

    function spotPrice() external view returns (uint256) {
        (uint112 r0, uint112 r1,) = pool.getReserves();
        return uint256(r1) * 1e18 / uint256(r0);
    }

    function setTreasury(address next) external {
        treasury = next;
    }

    function distribute() external {
        for (uint256 i = 0; i < users.length; i++) {
            balances[users[i]] += 1;
        }
    }

    function convertToShares(uint256 assets) public view returns (uint256) {
        return totalSupply == 0 ? assets : assets * totalSupply / totalAssets;
    }

    function claim(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external {
        address signer = ecrecover(hash, v, r, s);
        require(signer == owner);
        balances[msg.sender] += 1e18;
    }

    function mint(address to, uint256 amount) external {
        balances[to] += amount;
        totalSupply += amount;
    }
}
