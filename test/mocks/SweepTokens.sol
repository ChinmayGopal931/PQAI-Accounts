// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import "@openzeppelin/contracts/token/ERC1155/ERC1155.sol";
import "@openzeppelin/contracts/mocks/token/ERC20NoReturnMock.sol";

/// Tokens for the Sweeper7702 tests and gas script.
contract TestToken is ERC20 {
    constructor() ERC20("Test", "TST") {}
    function mint(address to, uint256 amount) external { _mint(to, amount); }
}

/// USDT-style: transfer returns nothing.
contract NoReturnToken is ERC20NoReturnMock {
    constructor() ERC20("NoReturn", "NR") {}
    function mint(address to, uint256 amount) external { _mint(to, amount); }
}

contract TestNft is ERC721 {
    constructor() ERC721("Nft", "NFT") {}
    function mint(address to, uint256 id) external { _mint(to, id); }
}

contract TestMulti is ERC1155 {
    constructor() ERC1155("") {}
    function mint(address to, uint256 id, uint256 amount) external { _mint(to, id, amount, ""); }
}

contract Counter7702 {
    uint256 public count;
    function inc() external payable { count++; }
}

