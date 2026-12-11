# Galdrion Public Specifications & Verification Suite

Public protocol specifications, post-quantum readiness documentation, Solidity vault contracts, and an independent live RPC verifier for Galdrion L1.

Galdrion's core Rust node binary stays closed-source during active Testnet hardening. Every post-quantum claim in this repository can be tested directly against the live public Testnet RPC without running a local node.

## Quantum Readiness Summary

| Field | Galdrion Current Status |
| :--- | :--- |
| Chain | Galdrion (Testnet `641371`, Guarded Mainnet Alpha `64137`) |
| Signs With | `secp256k1` (`ECDSA`), `ML-DSA-65` (native Type `0x7A`), `SLH-DSA-SHA2-128s` (`0x0101`), `WOTS+` Merkle (`GaldrionShieldVault`) |
| Key Exposure | After first spend (20-byte Keccak-256 hash addresses for both ECDSA and PQ accounts) |
| Key Rotation | Partly (`GaldrionShieldVault.rotateRoot` rotates keys in place; plain EOAs and `QuantumVault` primary ML-DSA keys require moving funds) |
| Post-Quantum Stage | Testnet (public Testnet `641371` live with Type `0x7A`, precompiles `0x0100`/`0x0101`, and ML-DSA-65 block seals) |
| Post-Quantum Scheme | Lattice (`ML-DSA-65`, FIPS 204) and Hash-based (`SLH-DSA-SHA2-128s`, FIPS 205; `WOTS+` Keccak-256) |
| Usable Today | Experimental only (live on public Testnet; independent third-party audits scheduled prior to open mainnet) |

Full breakdown: [specs/QUANTUM_READINESS.md](specs/QUANTUM_READINESS.md).

## Repository Contents

- `specs/QUANTUM_READINESS.md`: cryptographic posture across transaction signing, validator seals, key exposure, key rotation, and audit status.
- `specs/PRECOMPILES.md`: binary input layouts, Protocol v2 gas formulas, domain separation strings, and EIP-2718 Type `0x7A` wire format for `0x0100` and `0x0101`.
- `specs/PROTOCOL_V2.md`: Protocol v2 activation heights (`#600` Testnet, `#1` Mainnet), `GALDRION-HEADER-v2` and `receiptsRoot` encoding, calibrated `0x0101` gas (`120,000 + 6/word`), EIP-7825 transaction gas cap (`30M`), mempool/block bounds, BFT equivocation proofs, and disk-backed storage.
- `specs/DYNAMIC_VALIDATORS.md`: on-chain `ML-DSA-65` dynamic validator governance at `0x0102`, Proof-of-Possession binding, BFT quorum rules, and `galdrion_validators` RPC schema.
- `contracts/`: Solidity sources for `QuantumVault.sol`, `GaldrionShieldVault.sol`, `GaldrionSwapDEX.sol`, `WrappedGALD.sol`, and `GaldrionERC20.sol`, plus Testnet `641371` deployment addresses.
- `verify/verify-live-pq.mjs`: zero-dependency Node.js script (Node 18+) that runs live positive and 1-bit tamper tests against precompiles `0x0100` and `0x0101`, checks `galdrionSealScheme`, verifies Protocol v2 (`receiptsRoot`, `protocolVersion`, `maxTxGasLimit`), validates `galdrion_validators` dynamic BFT governance state, and confirms deployed vault bytecode.
- `assets/rsz_galdrion.jpg`: canonical 400x400 chain icon.

## Live Verification

Run the standalone check with Node.js 18 or newer:

```bash
node verify/verify-live-pq.mjs
```

To target another endpoint, pass `--rpc`:

```bash
node verify/verify-live-pq.mjs --rpc https://rpc-testnet.galdrionscan.com
```

## Public Endpoints

| Network | Chain ID | JSON-RPC | WebSocket | Explorer |
| :--- | :--- | :--- | :--- | :--- |
| Galdrion Testnet | `641371` (`0x9c95b`) | `https://rpc-testnet.galdrionscan.com` | `wss://ws-testnet.galdrionscan.com/ws` | `https://testnet.galdrionscan.com` |
| Galdrion Mainnet (Guarded Alpha) | `64137` (`0xfa89`) | `https://rpc-mainnet.galdrionscan.com` | `wss://ws.galdrionscan.com/ws` | `https://galdrionscan.com` |

Documentation portal: https://docs.galdrion.com
