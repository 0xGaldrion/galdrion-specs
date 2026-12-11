# Galdrion Protocol v2 & Core Hardening Specification

Last updated: December 12, 2026.

This document specifies Galdrion Protocol v2 activation heights, header and receipt commitments, calibrated Dual-PQ precompile gas pricing, mempool and block admission bounds, BFT equivocation tracking, and disk-backed storage behavior.

## 1. Height-Gated Activation Schedule

Protocol v2 activates deterministically by block height so every historical pre-v2 block remains reproducible during full replay from genesis.

| Network | Chain ID | `v2ActivationBlock` | Header Domain (v1 -> v2) |
| :--- | :--- | :--- | :--- |
| Galdrion Testnet | `641371` | `#600` (active) | `GALDRION-HEADER-v1` -> `GALDRION-HEADER-v2` |
| Galdrion Mainnet | `64137` | `#1` (from first post-genesis block) | `GALDRION-HEADER-v1` -> `GALDRION-HEADER-v2` |
| Local Devnet | custom | `#1` | `GALDRION-HEADER-v1` -> `GALDRION-HEADER-v2` |

Clients can inspect active parameters live via `galdrion_info`, which returns `protocolVersion`, `v2ActivationBlock`, and `maxTxGasLimit`.

## 2. Header Format & `receiptsRoot` Commitment

Starting at `v2ActivationBlock`, block headers hash under domain tag `GALDRION-HEADER-v2` and include the 32-byte `receipts_root`:

```text
header_hash_v2 = keccak256(
  "GALDRION-HEADER-v2"
  || number_be_u64
  || parent_hash_32B
  || timestamp_ms_be_u64
  || proposer_20B
  || gas_limit_be_u64
  || gas_used_be_u64
  || base_fee_be_u64
  || tx_root_32B
  || state_commitment_32B
  || diff_hash_32B
  || receipts_root_32B
)
```

`receipts_root` commits deterministically to every executed transaction outcome and emitted log in block order:

```text
receipts_root = keccak256(
  "GALDRION-RECEIPTS-v1"
  || tx_count_be_u64
  || for each tx outcome:
       tx_hash_32B
       || status_u8 (0 or 1)
       || cumulative_gas_used_be_u64
       || (0x01 || contract_address_20B) or 0x00
       || log_count_be_u64
       || for each log:
            address_20B
            || topic_count_be_u64 || topics...
            || data_len_be_u64 || data
)
```

JSON-RPC block objects expose this 32-byte commitment directly in the standard `receiptsRoot` field instead of `0x0000...0000`.

## 3. Calibrated Dual-PQ Gas Pricing

Precompile `0x0101` (`SLH-DSA-SHA2-128s`) takes roughly 3.67x more CPU time per verification than `0x0100` (`ML-DSA-65`) on commodity hardware (measured at 1,989 us vs 542 us per verify). Protocol v2 recalibrates the base gas cost of `0x0101` to match CPU load and block repeated in-memory `STATICCALL` DoS loops:

| Precompile | Scheme | Pre-v2 Gas | Protocol v2 Gas | 32-Byte Digest Cost (v2) |
| :--- | :--- | :--- | :--- | :--- |
| `0x0100` | `ML-DSA-65` (FIPS 204) | `30,000 + 6 * words` | `30,000 + 6 * words` | `30,996` gas |
| `0x0101` | `SLH-DSA-SHA2-128s` (FIPS 205) | `80,000 + 6 * words` | `120,000 + 6 * words` | `121,488` gas |

## 4. Transaction, Mempool, and Block Bounds

Node admission and block packing enforce fixed ceilings so heavy post-quantum calldata bursts cannot starve consensus or blow up peer memory:

- **Per-transaction gas cap (v2):** `MAX_TX_GAS_LIMIT = 30,000,000` gas (aligned with Ethereum EIP-7825).
- **Raw transaction byte cap:** `MAX_RAW_TX_BYTES = 131,072` bytes (128 KiB) at RPC and P2P ingress.
- **Intrinsic gas validation:** Every submitted transaction must carry `gas_limit >= intrinsic_gas` (including calldata, create cost, and EIP-7623 floor) before entering the mempool.
- **Cumulative pending balance check:** A sender's queued transactions cannot exceed `account_balance` in cumulative `value + gas_limit * max_fee_per_gas`. Same-nonce EIP-1559 replacement (RBF) nets out the replaced transaction's reservation.
- **Per-sender mempool quota:** Maximum `64` queued transactions per sender; lower-nonce arrivals evict the highest future nonce so gap-free execution is never blocked by future-nonce spam.
- **Per-block packing limits:** Maximum `250` transactions and `524,288` bytes (`512 KiB`) of raw signed transaction payloads per block (always admitting at least one valid transaction if its gas fits).

## 5. P2P Sync & BFT Equivocation Detection

- **Authenticated mesh:** Every TCP connection completes a signed `ML-DSA-65` `Hello` handshake bound to `chain_id`, `genesis_hash`, timestamp, and nonce (`GALDRION-P2P-v1`). Duplicate connections to the same validator address are deduplicated deterministically.
- **Active peer discovery and anti-entropy sync:** Peers exchange dialable endpoints (`GetPeers`/`Peers`) and emit a lightweight `Status` heartbeat (`head_number`, `head_hash`, `finalized_height`) every 3 seconds. Catch-up sync uses an `8 MiB` frame budget (`16 MiB` hard frame cap) with multi-frame branch reassembly for unfinalized fork healing.
- **BFT equivocation proofs:** If a validator signs two conflicting block hashes on a finalized height or future unimported slot, nodes record a cryptographic `EquivocationEvidence` proof (both hashes and both 3,309-byte `ML-DSA-65` signatures) and expose it via `galdrion_validators.equivocations`.

## 6. Disk-Backed Storage & Fast Snapshot Boot

Nodes store full block records, block-hash lookups, transaction indexes, and per-address transaction histories in embedded `chain.redb` tables while bounding active in-memory hot blocks to `MAX_HOT_BLOCKS = 64`. Historical blocks outside RAM are served directly from disk.

Consensus checkpoints (world state, PQ-locked accounts, historical validator sets, governance state, and lifetime counters) flush every 16 blocks and on graceful shutdown, allowing nodes to restart from disk in under a second while checking the head block's `ML-DSA-65` seal and preserving identical state against full genesis replay.
