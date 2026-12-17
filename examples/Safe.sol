// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// The same surface, written defensively. Scanner should stay quiet.
contract SafeVault {
    mapping(address => uint256) public balances;
    mapping(address => uint256) public nonces;
    address[] public users;
    address public owner;
    address public treasury;
    uint256 public totalSupply;
    uint256 public totalAssets;
    uint256 public constant MAX_BATCH = 100;
    bool private entered;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier nonReentrant() {
        require(!entered, "reentered");
        entered = true;
        _;
        entered = false;
    }

    function withdraw(uint256 amount) external nonReentrant {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }

    function setTreasury(address next) external onlyOwner {
        require(next != address(0), "zero");
        treasury = next;
    }

    function distribute(uint256 start) external onlyOwner {
        uint256 end = start + MAX_BATCH;
        if (end > users.length) end = users.length;
        for (uint256 i = start; i < end; i++) {
            balances[users[i]] += 1;
        }
    }

    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets * (totalSupply + 1) / (totalAssets + 1);
    }

    function claim(bytes32 hash, uint8 v, bytes32 r, bytes32 s, uint256 deadline) external {
        require(block.timestamp <= deadline, "expired");
        uint256 nonce = nonces[msg.sender]++;
        bytes32 digest = keccak256(abi.encode(hash, nonce, deadline));
        address signer = ecrecover(digest, v, r, s);
        require(signer == owner, "bad sig");
        balances[msg.sender] += 1e18;
    }

    function mint(address to, uint256 amount) external onlyOwner {
        balances[to] += amount;
        totalSupply += amount;
    }
}
