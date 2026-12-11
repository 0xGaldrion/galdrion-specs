# Galdrion Quantum Readiness Specification

Last updated: December 12, 2026.

This document records Galdrion's current cryptographic state across transaction signing, validator consensus seals, public key exposure, key rotation, and third-party audit status. Every parameter below matches the running node implementation and deployed Solidity contracts on public Testnet (`641371`).

## Summary Matrix

| Criterion | Status | Evidence & Notes |
| :--- | :--- | :--- |
| Signs With | `secp256k1` (`ECDSA`), `ML-DSA-65` (FIPS 204), `SLH-DSA-SHA2-128s` (FIPS 205), `WOTS+` Merkle | Standard EVM txs stay enabled for MetaMask/viem compatibility unless `--strict-pq` is set; Type `0x7A` txs sign natively with ML-DSA-65; smart vaults verify `0x0100`, `0x0101`, or pure-Keccak WOTS+. |
| Key Exposure | After first spend | ECDSA addresses use `keccak256(pk)[12..]`. Native PQ addresses use `keccak256("GALDRION-PQ-ADDR" \|\| pk)[12..]`. Public keys stay hidden behind a 160-bit hash until an account sends its first outgoing transaction. |
| Key Rotation | Partly | `GaldrionShieldVault.rotateRoot` replaces the active WOTS+ Merkle root in place at the same vault address. Plain EOAs (ECDSA and Type `0x7A`) and `QuantumVault.pqOwner` (immutable) require moving funds to a new address. |
| Post-Quantum Stage | Testnet | Native Type `0x7A` transactions, `0x0100`/`0x0101` precompiles, and ML-DSA-65 block seals are live on public Testnet `641371`. Mainnet `64137` is in Guarded Mainnet Alpha with single-proposer operation. |
| Post-Quantum Scheme | Lattice + Hash-based | NIST FIPS 204 `ML-DSA-65` (module-lattice, Category 3), NIST FIPS 205 `SLH-DSA-SHA2-128s` (stateless SHA-256 hash-based, Category 1), and Keccak-256 `WOTS+` Merkle trees (`w = 16`, 67 chains). |
| Usable Today | Experimental only | Users can send Type `0x7A` txs and deploy `QuantumVault` or `GaldrionShieldVault` on public Testnet today. External third-party audits of the node, precompiles, and wallet have not been completed yet. |

## Post-Quantum Plan

Galdrion includes post-quantum verification in the execution layer from genesis. Both NIST-standardized families are active on public Testnet `641371`:

1. Lattice signatures via NIST FIPS 204 (`ML-DSA-65`) for native Type `0x7A` user transactions, validator block seals, and EVM precompile `0x0100`.
2. Stateless hash-based signatures via NIST FIPS 205 (`SLH-DSA-SHA2-128s`) for EVM precompile `0x0101`, giving smart vaults a second independent cryptographic assumption with zero lattice reliance.
3. Chain-agnostic Keccak-256 `WOTS+` Merkle vaults (`GaldrionShieldVault`) that verify signatures in pure EVM bytecode with optional 2-step commit-reveal mempool protection.

Nodes also implement a `--strict-pq` consensus flag that rejects classical ECDSA transactions at mempool and block execution time. On current Testnet (`641371`), `--strict-pq` is set to `false` so standard EVM tooling (MetaMask, Hardhat, Foundry, viem) works alongside native PQ wallets during onboarding.

Open mainnet milestones before requesting production-ready status:

- Multi-validator BFT quorum operation across independent operators using ML-DSA-65 attestations.
- Independent third-party security audits covering the Rust verification precompiles, `QuantumVault.sol`, `GaldrionShieldVault.sol`, and the Galdrion PQ Wallet extension.
- Public release tags and reproducible builds for verifier nodes.

## Public Keys Exposed

All account types on Galdrion derive 20-byte addresses through Keccak-256 hashing:

- Standard EVM EOAs derive addresses from the last 20 bytes of `keccak256(uncompressed_secp256k1_pubkey)`. The raw public key becomes recoverable from `(v, r, s)` only after the first outgoing transaction.
- Native Type `0x7A` ML-DSA-65 accounts derive addresses from `keccak256("GALDRION-PQ-ADDR" || pk)[12..]`. The 1,952-byte public key is serialized inside the signed EIP-2718 envelope on the first spend. Once an address is derived from an ML-DSA-65 key, the node PQ-locks that address and rejects any ECDSA transaction claiming to originate from it.
- SLH-DSA-SHA2-128s helper addresses derive from `keccak256("GALDRION-SLH-ADDR" || pk)[12..]`.
- `QuantumVault` stores only the 20-byte `pqOwner` and the 32-byte `pqPublicKeyHash = keccak256(ownerPublicKey)` on deployment. The full 1,952-byte key is passed in calldata only during vault execution.
- `GaldrionShieldVault` stores only a 32-byte `merkleRoot` and 32-byte `pubSeed`. Each WOTS+ leaf is consumed once, and optional commit-reveal hides the signature until a prior block confirms the commitment hash.

## Key Rotation

Key rotation support depends on the account type:

- `GaldrionShieldVault` (`contracts/GaldrionShieldVault.sol`) supports full in-place key rotation through `rotateRoot(newMerkleRoot, newPubSeed, newTreeHeight, ...)`. A user can replace an exhausted or compromised WOTS+ Merkle tree while keeping the exact same vault contract address and balances.
- `QuantumVault` (`contracts/QuantumVault.sol`) stores `pqOwner` and `pqPublicKeyHash` as `immutable`. Owners cannot swap the primary ML-DSA-65 key without migrating funds to a newly deployed vault. Owners can upgrade an existing vault in place from single-PQ to Dual-PQ via `enableDualPq(bytes32 newSlhPublicKey)`, which permanently requires both `0x0100` and `0x0101` signatures on every withdrawal.
- Plain EOAs (both ECDSA and native Type `0x7A`) do not support protocol-level key rotation. Migrating an EOA requires sending balances to a fresh address.

## Usable Today

Current usability is classified as `Experimental only`:

- Precompiles `0x0100` (`ML-DSA-65`, base gas `30,000 + 6/word`) and `0x0101` (`SLH-DSA-128s`, Protocol v2 base gas `120,000 + 6/word` from Testnet block `#600` / Mainnet `#1`; legacy pre-v2 `#0..#599` was `80,000 + 6/word`) are live on public Testnet `641371` and verifiable via `node verify/verify-live-pq.mjs`.
- Public Testnet `641371` runs a 4-validator `ML-DSA-65` BFT quorum (`3/4` threshold, `f = 1` fault tolerance) with Protocol v2 (`GALDRION-HEADER-v2` + cryptographic `receiptsRoot`) active since block `#600`.
- Native Type `0x7A` ML-DSA-65 transactions are confirmed on Testnet (for example, Block `#209`, tx `0x61672e7ecd10129a34ffb8ab5402fe271fda49226fdc7c20d166974d0402bf3c`).
- `QuantumVaultFactory` (`0x4db535865e2936a4b6254bc744d23f10c20064eb`) and `GaldrionShieldFactory` (`0x6F87E53eb053db4174E6f5fd59E4D848e8f406d9`) are deployed on Testnet `641371`.
- Independent external security audits are not yet finished. Until public audit reports are published and open multi-validator mainnet is live, users should treat all contracts and wallets as experimental.

## Signatures

### Transaction Signatures

- Curves and schemes: `secp256k1` (`ECDSA`, legacy / EIP-2930 / EIP-1559 / EIP-7702) and native `ML-DSA-65` (EIP-2718 Type `0x7A`).
- Native Type `0x7A` parameters: 1,952-byte public key, 3,309-byte deterministic FIPS 204 signature, domain context `GALDRION-TX-v1`.
- Smart-contract verification: `0x0100` verifies 1,952-byte ML-DSA-65 keys and 3,309-byte signatures with an empty FIPS 204 context; `0x0101` verifies 32-byte SLH-DSA-SHA2-128s keys and 7,856-byte signatures with an empty FIPS 205 context.

### Validator Signatures

- Curve and scheme: `ML-DSA-65` (NIST FIPS 204, lattice). No ECDSA or BLS12-381 keys are used for block sealing.
- Every block header is sealed by the block proposer under FIPS 204 domain context `GALDRION-SEAL-v1` (3,309-byte signature). Multi-validator attestations use the same ML-DSA-65 scheme.
- JSON-RPC block responses expose the active seal scheme directly in the `galdrionSealScheme` field (`"ML-DSA-65"`).

## Primary Sources

- Precompile & Type `0x7A` wire specification: `specs/PRECOMPILES.md`
- Protocol v2 & core hardening specification: `specs/PROTOCOL_V2.md`
- Dynamic validator governance specification: `specs/DYNAMIC_VALIDATORS.md`
- Dual-PQ smart vault contract: `contracts/QuantumVault.sol`
- Hash-based WOTS+ vault with `rotateRoot`: `contracts/GaldrionShieldVault.sol`
- Testnet `641371` deployed factory addresses: `contracts/deployments/641371.json` and `contracts/deployments/shield-641371.json`
- Live RPC & precompile verification script: `verify/verify-live-pq.mjs`
- Public Testnet block `#209` (ML-DSA-65 seal + Type `0x7A` tx): `https://testnet.galdrionscan.com`
- Chainlist registry entries: `DefiLlama/chainlist` PR `#3378` and PR `#3434`
- Documentation portal: `https://docs.galdrion.com/#quantum-readiness`
