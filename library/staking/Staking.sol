// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MockERC20} from "../common/MockERC20.sol";

interface IStaking {
    function stakedOf(address user) external view returns (uint256);
    function totalStaked() external view returns (uint256);
    function funded() external view returns (uint256);
    function stake(uint256 amount) external;
    function unstake(uint256 amount) external;
    function claim() external returns (uint256 paid);
}

/// Fixed-rate rewards over a fixed window, accumulator-per-share
/// accounting (the MasterChef shape, reimplemented). Rewards are
/// funded up front and accrual stops at the window's end, so "paid <=
/// funded" is a real property and not a hope. No lockups, no epochs,
/// no reward-rate changes: not modelled, see README.
abstract contract StakingBase is IStaking {
    MockERC20 public immutable stakeToken;
    MockERC20 public immutable rewardToken;
    uint256 public immutable rewardRate; // reward units per second
    uint256 public immutable rewardEnd;
    uint256 public immutable funded;

    uint256 public totalStaked;
    uint256 public accPerShare; // scaled 1e18
    uint256 public lastUpdate;
    mapping(address => uint256) public stakedOf;
    mapping(address => uint256) public rewardDebtOf;

    constructor(MockERC20 stake_, MockERC20 reward_, uint256 rate, uint256 duration) {
        stakeToken = stake_;
        rewardToken = reward_;
        rewardRate = rate;
        rewardEnd = block.timestamp + duration;
        funded = rate * duration;
        lastUpdate = block.timestamp;
    }

    function stake(uint256 amount) external {
        require(amount > 0, "zero");
        _update();
        _harvest(msg.sender);
        require(stakeToken.transferFrom(msg.sender, address(this), amount), "transfer");
        stakedOf[msg.sender] += amount;
        totalStaked += amount;
        rewardDebtOf[msg.sender] = stakedOf[msg.sender] * accPerShare / 1e18;
    }

    function unstake(uint256 amount) external {
        require(amount > 0 && stakedOf[msg.sender] >= amount, "staked");
        _update();
        _harvest(msg.sender);
        stakedOf[msg.sender] -= amount;
        totalStaked -= amount;
        rewardDebtOf[msg.sender] = stakedOf[msg.sender] * accPerShare / 1e18;
        require(stakeToken.transfer(msg.sender, amount), "transfer");
    }

    function claim() external returns (uint256) {
        _update();
        return _harvest(msg.sender);
    }

    function _update() internal {
        uint256 end = block.timestamp < rewardEnd ? block.timestamp : rewardEnd;
        if (end <= lastUpdate) return;
        if (totalStaked > 0) {
            accPerShare += (end - lastUpdate) * rewardRate * 1e18 / totalStaked;
        }
        lastUpdate = end;
    }

    function _pending(address user) internal view returns (uint256) {
        return stakedOf[user] * accPerShare / 1e18 - rewardDebtOf[user];
    }

    function _harvest(address user) internal virtual returns (uint256);
}

/// BUG: pays the pending reward and never records that it paid.
/// Claim again in the same block, get paid again, until the reward
/// pot is empty and everyone else's unstake starts reverting.
contract VulnerableStaking is StakingBase {
    constructor(MockERC20 s, MockERC20 r, uint256 rate, uint256 duration) StakingBase(s, r, rate, duration) {}

    function _harvest(address user) internal override returns (uint256 paid) {
        paid = _pending(user);
        if (paid > 0) require(rewardToken.transfer(user, paid), "reward");
    }
}

contract SafeStaking is StakingBase {
    constructor(MockERC20 s, MockERC20 r, uint256 rate, uint256 duration) StakingBase(s, r, rate, duration) {}

    function _harvest(address user) internal override returns (uint256 paid) {
        paid = _pending(user);
        rewardDebtOf[user] = stakedOf[user] * accPerShare / 1e18;
        if (paid > 0) require(rewardToken.transfer(user, paid), "reward");
    }
}
