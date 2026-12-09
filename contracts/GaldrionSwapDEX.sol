// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @title GaldrionSwapDEX — Constant-Product (x * y = k) Native GALD / ERC-20 AMM Pool
contract GaldrionSwapDEX {
    address public immutable token;
    uint256 public reserveGald;
    uint256 public reserveToken;

    event Swap(
        address indexed sender,
        uint256 galdIn,
        uint256 tokenIn,
        uint256 galdOut,
        uint256 tokenOut
    );
    event LiquidityAdded(address indexed provider, uint256 galdAmount, uint256 tokenAmount);

    constructor(address _token) {
        require(_token != address(0), "zero token");
        token = _token;
    }

    function getReserves() external view returns (uint256, uint256) {
        return (reserveGald, reserveToken);
    }

    function getAmountOut(
        uint256 amountIn,
        uint256 resIn,
        uint256 resOut
    ) public pure returns (uint256) {
        require(amountIn > 0 && resIn > 0 && resOut > 0, "invalid amounts");
        uint256 amountInWithFee = amountIn * 997;
        uint256 numerator = amountInWithFee * resOut;
        uint256 denominator = (resIn * 1000) + amountInWithFee;
        return numerator / denominator;
    }

    function addLiquidity(uint256 tokenAmount) external payable {
        require(msg.value > 0 && tokenAmount > 0, "zero liquidity");
        require(IERC20(token).transferFrom(msg.sender, address(this), tokenAmount), "transferFrom failed");
        reserveGald += msg.value;
        reserveToken += tokenAmount;
        emit LiquidityAdded(msg.sender, msg.value, tokenAmount);
    }

    function swapGaldForToken(uint256 minTokenOut) external payable returns (uint256 tokenOut) {
        require(msg.value > 0, "zero GALD");
        tokenOut = getAmountOut(msg.value, reserveGald, reserveToken);
        require(tokenOut >= minTokenOut && tokenOut > 0, "slippage exceeded");

        reserveGald += msg.value;
        reserveToken -= tokenOut;

        require(IERC20(token).transfer(msg.sender, tokenOut), "token transfer failed");
        emit Swap(msg.sender, msg.value, 0, 0, tokenOut);
    }

    function swapTokenForGald(uint256 tokenIn, uint256 minGaldOut) external returns (uint256 galdOut) {
        require(tokenIn > 0, "zero token");
        galdOut = getAmountOut(tokenIn, reserveToken, reserveGald);
        require(galdOut >= minGaldOut && galdOut > 0, "slippage exceeded");

        reserveToken += tokenIn;
        reserveGald -= galdOut;

        require(IERC20(token).transferFrom(msg.sender, address(this), tokenIn), "transferFrom failed");
        (bool ok, ) = payable(msg.sender).call{value: galdOut}("");
        require(ok, "GALD transfer failed");
        emit Swap(msg.sender, 0, tokenIn, galdOut, 0);
    }
}
