// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Minimal {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/// @title QuantumVault — Sovereign Dual Post-Quantum Smart Vault on Galdrion L1
/// @notice Protects native GALD and ERC-20 tokens using NIST FIPS 204 ML-DSA-65 signatures
///         (precompile 0x0100, ~30,000 gas) with optional Dual-PQ defense-in-depth combining
///         NIST FIPS 205 SLH-DSA-SHA2-128s stateless hash-based signatures (precompile 0x0101,
///         ~80,000 gas), replay nonces, deadlines, and optional rolling 24h cold-storage caps.
contract QuantumVault {
    address public constant ML_DSA_65_PRECOMPILE = address(0x0100);
    address public constant SLH_DSA_128S_PRECOMPILE = address(0x0101);

    uint256 public constant PUBLIC_KEY_LEN = 1952;
    uint256 public constant SIGNATURE_LEN = 3309;
    uint256 public constant SLH_PUBLIC_KEY_LEN = 32;
    uint256 public constant SLH_SIGNATURE_LEN = 7856;

    /// @notice Derived 20-byte Galdrion post-quantum address of the vault owner.
    address public immutable pqOwner;
    /// @notice Full 256-bit keccak256 commitment to the owner's 1952-byte ML-DSA-65 public key.
    bytes32 public immutable pqPublicKeyHash;
    /// @notice EVM or PQ address that originally deployed this vault via Factory or direct deploy.
    address public immutable creator;

    /// @notice Optional 32-byte NIST FIPS 205 SLH-DSA-SHA2-128s public key for Dual-PQ mode.
    ///         When non-zero, every outbound execution MUST pass BOTH 0x0100 (Lattice) and 0x0101 (Hash-Based).
    bytes32 public slhPublicKey;

    string public vaultLabel;
    uint256 public nonce;

    /// @notice Optional 24h native GALD withdrawal limit (0 = unlimited instant PQ withdrawals).
    uint256 public dailyLimitWei;
    uint256 public currentDayIndex;
    uint256 public spentTodayWei;
    /// @notice 24h timelock required to raise or remove a non-zero `dailyLimitWei` (cold-storage theft brake).
    uint256 public constant LIMIT_INCREASE_DELAY = 24 hours;
    uint256 public pendingDailyLimitWei;
    uint256 public pendingDailyLimitEta;

    uint256 private _locked = 1;

    event Deposited(address indexed sender, uint256 amount);
    event Executed(address indexed to, uint256 value, bytes data, uint256 indexed nonce);
    event ERC20Withdrawn(address indexed token, address indexed to, uint256 amount, uint256 indexed nonce);
    event DailyLimitUpdated(uint256 oldLimitWei, uint256 newLimitWei);
    event DailyLimitIncreaseScheduled(uint256 newLimitWei, uint256 eta);
    event DailyLimitIncreaseCancelled();
    event DualPqEnabled(bytes32 indexed slhPublicKey);

    error InvalidPublicKeyLength();
    error InvalidSignatureLength();
    error InvalidSlhSignatureLength();
    error InvalidOwnerPublicKey();
    error InvalidQuantumSignature();
    error InvalidSlhSignature();
    error DualPqRequired();
    error DualPqNotEnabled();
    error DualPqAlreadyEnabled();
    error ZeroSlhPublicKey();
    error SignatureExpired();
    error DailyLimitExceeded(uint256 requested, uint256 remainingToday);
    error DailyLimitTimelockRequired();
    error DailyLimitTimelockNotReady(uint256 eta);
    error NoPendingDailyLimitChange();
    error ExecutionFailed();
    error TokenTransferFailed();
    error OnlySelfVault();
    error ReentrantCall();

    modifier nonReentrant() {
        if (_locked == 2) revert ReentrantCall();
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor(
        bytes memory ownerPublicKey,
        uint256 initialDailyLimitWei,
        string memory label,
        address vaultCreator
    ) {
        if (ownerPublicKey.length != PUBLIC_KEY_LEN) revert InvalidPublicKeyLength();
        pqOwner = derivePqAddress(ownerPublicKey);
        pqPublicKeyHash = keccak256(ownerPublicKey);
        dailyLimitWei = initialDailyLimitWei;
        vaultLabel = label;
        creator = vaultCreator == address(0) ? msg.sender : vaultCreator;
    }

    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    /// @notice Derives the canonical 20-byte Galdrion post-quantum address from an ML-DSA-65 public key.
    function derivePqAddress(bytes memory publicKey) public pure returns (address) {
        bytes32 hash = keccak256(abi.encodePacked("GALDRION-PQ-ADDR", publicKey));
        return address(uint160(uint256(hash)));
    }

    /// @notice Verifies an ML-DSA-65 signature via Galdrion precompile 0x0100.
    function verifyMlDsa65(
        bytes memory publicKey,
        bytes memory signature,
        bytes memory message
    ) public view returns (bool valid) {
        if (publicKey.length != PUBLIC_KEY_LEN) revert InvalidPublicKeyLength();
        if (signature.length != SIGNATURE_LEN) revert InvalidSignatureLength();

        bytes memory input = bytes.concat(publicKey, signature, message);
        (bool ok, bytes memory out) = ML_DSA_65_PRECOMPILE.staticcall(input);
        return ok && out.length == 32 && uint256(bytes32(out)) == 1;
    }

    /// @notice Verifies a NIST FIPS 205 SLH-DSA-SHA2-128s stateless hash-based signature via precompile 0x0101.
    function verifySlhDsa128s(
        bytes32 publicKey,
        bytes memory signature,
        bytes memory message
    ) public view returns (bool valid) {
        if (signature.length != SLH_SIGNATURE_LEN) revert InvalidSlhSignatureLength();

        bytes memory input = bytes.concat(publicKey, signature, message);
        (bool ok, bytes memory out) = SLH_DSA_128S_PRECOMPILE.staticcall(input);
        return ok && out.length == 32 && uint256(bytes32(out)) == 1;
    }

    /// @notice Defense-in-depth Dual-PQ verifier requiring BOTH ML-DSA-65 (Lattice, 0x0100)
    ///         and SLH-DSA-SHA2-128s (Hash-Based, 0x0101) to validate the exact same message.
    function verifyDualPq(
        bytes memory mlPublicKey,
        bytes memory mlSignature,
        bytes32 slhPubKey,
        bytes memory slhSignature,
        bytes memory message
    ) public view returns (bool valid) {
        return verifyMlDsa65(mlPublicKey, mlSignature, message)
            && verifySlhDsa128s(slhPubKey, slhSignature, message);
    }

    /// @notice Permanently enables Dual-PQ defense-in-depth by binding an SLH-DSA-SHA2-128s co-signing key.
    ///         Callable only via an ML-DSA-65 signed `execute` self-call.
    function enableDualPq(bytes32 newSlhPublicKey) external {
        if (msg.sender != address(this)) revert OnlySelfVault();
        if (newSlhPublicKey == bytes32(0)) revert ZeroSlhPublicKey();
        if (slhPublicKey != bytes32(0)) revert DualPqAlreadyEnabled();
        slhPublicKey = newSlhPublicKey;
        emit DualPqEnabled(newSlhPublicKey);
    }

    function _checkAndConsumeDailyLimit(uint256 value) internal {
        if (dailyLimitWei == 0 || value == 0) return;
        uint256 today = block.timestamp / 1 days;
        uint256 spent = (today == currentDayIndex) ? spentTodayWei : 0;
        if (spent + value > dailyLimitWei) {
            uint256 rem = dailyLimitWei > spent ? dailyLimitWei - spent : 0;
            revert DailyLimitExceeded(value, rem);
        }
        currentDayIndex = today;
        spentTodayWei = spent + value;
    }

    /// @notice Remaining native GALD withdrawable today (returns type(uint256).max if dailyLimitWei == 0).
    function remainingDailyAllowance() external view returns (uint256) {
        if (dailyLimitWei == 0) return type(uint256).max;
        uint256 today = block.timestamp / 1 days;
        uint256 spent = (today == currentDayIndex) ? spentTodayWei : 0;
        return dailyLimitWei > spent ? dailyLimitWei - spent : 0;
    }

    /// @notice Tightens (lowers) or initially enables the rolling 24h native withdrawal limit instantly.
    ///         Raising or removing (setting to 0) an active limit requires `scheduleDailyLimitIncrease` (24h timelock).
    function setDailyLimit(uint256 newDailyLimitWei) external {
        if (msg.sender != address(this)) revert OnlySelfVault();
        if (dailyLimitWei != 0 && (newDailyLimitWei == 0 || newDailyLimitWei > dailyLimitWei)) {
            revert DailyLimitTimelockRequired();
        }
        uint256 old = dailyLimitWei;
        dailyLimitWei = newDailyLimitWei;
        pendingDailyLimitEta = 0;
        pendingDailyLimitWei = 0;
        emit DailyLimitUpdated(old, newDailyLimitWei);
    }

    /// @notice Schedules a daily limit increase or removal (`0`) behind a 24-hour cold-storage timelock.
    function scheduleDailyLimitIncrease(uint256 newDailyLimitWei) external {
        if (msg.sender != address(this)) revert OnlySelfVault();
        pendingDailyLimitWei = newDailyLimitWei;
        pendingDailyLimitEta = block.timestamp + LIMIT_INCREASE_DELAY;
        emit DailyLimitIncreaseScheduled(newDailyLimitWei, pendingDailyLimitEta);
    }

    /// @notice Executes a previously scheduled daily limit increase after `LIMIT_INCREASE_DELAY` elapses.
    function executeDailyLimitIncrease() external {
        if (pendingDailyLimitEta == 0) revert NoPendingDailyLimitChange();
        if (block.timestamp < pendingDailyLimitEta) revert DailyLimitTimelockNotReady(pendingDailyLimitEta);
        uint256 old = dailyLimitWei;
        uint256 next = pendingDailyLimitWei;
        dailyLimitWei = next;
        pendingDailyLimitEta = 0;
        pendingDailyLimitWei = 0;
        emit DailyLimitUpdated(old, next);
    }

    /// @notice Cancels a pending daily limit increase (callable via vault self-call).
    function cancelDailyLimitIncrease() external {
        if (msg.sender != address(this)) revert OnlySelfVault();
        pendingDailyLimitEta = 0;
        pendingDailyLimitWei = 0;
        emit DailyLimitIncreaseCancelled();
    }

    /// @notice Executes an arbitrary call or native GALD withdrawal authorized by an ML-DSA-65 signature.
    ///         Can be submitted directly via a Type 0x7A PQ transaction or relayed by any EVM wallet (e.g. MetaMask).
    function execute(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 deadline,
        bytes calldata publicKey,
        bytes calldata signature
    ) external nonReentrant returns (bytes memory result) {
        if (slhPublicKey != bytes32(0)) revert DualPqRequired();
        if (block.timestamp > deadline) revert SignatureExpired();
        if (keccak256(publicKey) != pqPublicKeyHash) revert InvalidOwnerPublicKey();

        // Allow self-governance calls (e.g. setDailyLimit) with value == 0; enforce daily limit on external value transfers
        if (to != address(this)) {
            _checkAndConsumeDailyLimit(value);
        }

        uint256 currentNonce = nonce++;
        bytes memory message = abi.encode(
            "GALDRION-QVAULT-EXEC-v2",
            block.chainid,
            address(this),
            to,
            value,
            keccak256(data),
            currentNonce,
            deadline
        );

        if (!verifyMlDsa65(publicKey, signature, message)) {
            revert InvalidQuantumSignature();
        }

        (bool success, bytes memory ret) = to.call{value: value}(data);
        if (!success) revert ExecutionFailed();

        emit Executed(to, value, data, currentNonce);
        return ret;
    }

    /// @notice Withdraws ERC-20 tokens (WGALD, GUSD, bridged assets) authorized by an ML-DSA-65 signature.
    function transferERC20(
        address token,
        address to,
        uint256 amount,
        uint256 deadline,
        bytes calldata publicKey,
        bytes calldata signature
    ) external nonReentrant {
        if (slhPublicKey != bytes32(0)) revert DualPqRequired();
        if (block.timestamp > deadline) revert SignatureExpired();
        if (keccak256(publicKey) != pqPublicKeyHash) revert InvalidOwnerPublicKey();

        uint256 currentNonce = nonce++;
        bytes memory message = abi.encode(
            "GALDRION-QVAULT-ERC20-v2",
            block.chainid,
            address(this),
            token,
            to,
            amount,
            currentNonce,
            deadline
        );

        if (!verifyMlDsa65(publicKey, signature, message)) {
            revert InvalidQuantumSignature();
        }

        if (token.code.length == 0) revert TokenTransferFailed();
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(IERC20Minimal.transfer.selector, to, amount));
        if (!ok || (ret.length > 0 && !abi.decode(ret, (bool)))) {
            revert TokenTransferFailed();
        }

        emit ERC20Withdrawn(token, to, amount, currentNonce);
    }

    /// @notice Dual-PQ defense-in-depth execution requiring BOTH an ML-DSA-65 (0x0100, Lattice)
    ///         signature AND an SLH-DSA-SHA2-128s (0x0101, Hash-Based) signature.
    function executeDualPq(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 deadline,
        bytes calldata mlPublicKey,
        bytes calldata mlSignature,
        bytes calldata slhSignature
    ) external nonReentrant returns (bytes memory result) {
        bytes32 activeSlhKey = slhPublicKey;
        if (activeSlhKey == bytes32(0)) revert DualPqNotEnabled();
        if (block.timestamp > deadline) revert SignatureExpired();
        if (keccak256(mlPublicKey) != pqPublicKeyHash) revert InvalidOwnerPublicKey();

        if (to != address(this)) {
            _checkAndConsumeDailyLimit(value);
        }

        uint256 currentNonce = nonce++;
        bytes memory message = abi.encode(
            "GALDRION-QVAULT-DUAL-EXEC-v2",
            block.chainid,
            address(this),
            to,
            value,
            keccak256(data),
            currentNonce,
            deadline
        );

        if (!verifyMlDsa65(mlPublicKey, mlSignature, message)) {
            revert InvalidQuantumSignature();
        }
        if (!verifySlhDsa128s(activeSlhKey, slhSignature, message)) {
            revert InvalidSlhSignature();
        }

        (bool success, bytes memory ret) = to.call{value: value}(data);
        if (!success) revert ExecutionFailed();

        emit Executed(to, value, data, currentNonce);
        return ret;
    }

    /// @notice Dual-PQ defense-in-depth ERC-20 withdrawal requiring BOTH ML-DSA-65 (0x0100)
    ///         and SLH-DSA-SHA2-128s (0x0101) signatures.
    function transferERC20DualPq(
        address token,
        address to,
        uint256 amount,
        uint256 deadline,
        bytes calldata mlPublicKey,
        bytes calldata mlSignature,
        bytes calldata slhSignature
    ) external nonReentrant {
        bytes32 activeSlhKey = slhPublicKey;
        if (activeSlhKey == bytes32(0)) revert DualPqNotEnabled();
        if (block.timestamp > deadline) revert SignatureExpired();
        if (keccak256(mlPublicKey) != pqPublicKeyHash) revert InvalidOwnerPublicKey();

        uint256 currentNonce = nonce++;
        bytes memory message = abi.encode(
            "GALDRION-QVAULT-DUAL-ERC20-v2",
            block.chainid,
            address(this),
            token,
            to,
            amount,
            currentNonce,
            deadline
        );

        if (!verifyMlDsa65(mlPublicKey, mlSignature, message)) {
            revert InvalidQuantumSignature();
        }
        if (!verifySlhDsa128s(activeSlhKey, slhSignature, message)) {
            revert InvalidSlhSignature();
        }

        if (token.code.length == 0) revert TokenTransferFailed();
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(IERC20Minimal.transfer.selector, to, amount));
        if (!ok || (ret.length > 0 && !abi.decode(ret, (bool)))) {
            revert TokenTransferFailed();
        }

        emit ERC20Withdrawn(token, to, amount, currentNonce);
    }
}

/// @title QuantumVaultFactory — 1-Click Deterministic Post-Quantum Vault Deployer
/// @notice Deploys and indexes personal & DAO QuantumVault instances via CREATE2 on Galdrion L1.
contract QuantumVaultFactory {
    uint256 public constant PUBLIC_KEY_LEN = 1952;

    address[] public allVaults;
    mapping(address => address[]) private _vaultsByCreator;
    mapping(address => address[]) private _vaultsByPqOwner;
    mapping(address => bool) public isFactoryVault;

    event VaultCreated(
        address indexed vault,
        address indexed creator,
        address indexed pqOwner,
        string label,
        uint256 dailyLimitWei,
        uint256 initialDeposit
    );

    error InvalidPublicKeyLength();

    /// @notice Deploys a new QuantumVault bound to `ownerPublicKey` (and optionally deposits `msg.value` GALD immediately).
    function createVault(
        bytes calldata ownerPublicKey,
        uint256 dailyLimitWei,
        string calldata label,
        bytes32 salt
    ) external payable returns (address vaultAddr) {
        if (ownerPublicKey.length != PUBLIC_KEY_LEN) revert InvalidPublicKeyLength();

        bytes32 effectiveSalt = keccak256(abi.encodePacked(msg.sender, salt, _vaultsByCreator[msg.sender].length));
        QuantumVault vault = new QuantumVault{salt: effectiveSalt}(
            ownerPublicKey,
            dailyLimitWei,
            label,
            msg.sender
        );
        vaultAddr = address(vault);

        isFactoryVault[vaultAddr] = true;
        allVaults.push(vaultAddr);
        _vaultsByCreator[msg.sender].push(vaultAddr);
        _vaultsByPqOwner[vault.pqOwner()].push(vaultAddr);

        if (msg.value > 0) {
            (bool sent, ) = payable(vaultAddr).call{value: msg.value}("");
            require(sent, "Initial vault deposit failed");
        }

        emit VaultCreated(vaultAddr, msg.sender, vault.pqOwner(), label, dailyLimitWei, msg.value);
    }

    function totalVaults() external view returns (uint256) {
        return allVaults.length;
    }

    function getVaultsByCreator(address creatorAddr) external view returns (address[] memory) {
        return _vaultsByCreator[creatorAddr];
    }

    function getVaultsByPqOwner(address pqOwnerAddr) external view returns (address[] memory) {
        return _vaultsByPqOwner[pqOwnerAddr];
    }
}
