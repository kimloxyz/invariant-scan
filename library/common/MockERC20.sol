// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Test token. Permissionless mint by default (handlers mint on demand);
/// call setMinter once to restrict minting, as the bridge suite does for
/// the destination token. Not for production: no decimals handling
/// beyond the constant, no permit, no hooks. Fee-on-transfer and
/// rebasing tokens are explicitly out of scope for every suite here.
contract MockERC20 {
    string public name;
    uint8 public constant decimals = 18;
    uint256 public totalSupply;
    address public minter; // zero = anyone may mint (test setup only)
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 amount);
    event Approval(address indexed owner, address indexed spender, uint256 amount);

    constructor(string memory name_) {
        name = name_;
    }

    function setMinter(address minter_) external {
        require(minter == address(0), "minter set");
        require(minter_ != address(0), "zero");
        minter = minter_;
    }

    function mint(address to, uint256 amount) external {
        require(minter == address(0) || msg.sender == minter, "not minter");
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _move(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "allowance");
        if (allowed != type(uint256).max) allowance[from][msg.sender] = allowed - amount;
        _move(from, to, amount);
        return true;
    }

    function _move(address from, address to, uint256 amount) private {
        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}
