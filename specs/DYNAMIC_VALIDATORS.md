# Dynamic Validator Governance Specification (`0x0102`)

Galdrion updates its active `ML-DSA-65` consensus validator set on-chain through the reserved system address `0x0000000000000000000000000000000000000102`. Active validators vote to add or remove consensus keys without resetting genesis or invalidating historical block seals.

## 1. Admission & Authorization Rules

Every governance vote is checked at mempool admission and re-checked deterministically during block replay:

- **Transaction type:** top-level Post-Quantum Type `0x7A` (`ML-DSA-65`, FIPS 204) only. Classical `secp256k1` ECDSA transactions targeting `0x0102` are rejected.
- **Value:** `msg.value` must equal `0` to prevent accidental burns to the system address.
- **Caller:** sender address must belong to `validators_at(H)`, the active validator set at block height `H`.
- **Activation height:** when a proposal reaches quorum in block `H`, the updated validator set takes effect starting at block `H + 1`.
- **Historical verification:** each block height keeps verifying against `validators_at(block_number)`. Removing a validator at block `H` does not break `verify_block` or `galdrion_getBlockSeal` for blocks sealed at `<= H`.
- **Set bounds:** minimum `1` active validator, maximum `64` active validators (`MAX_VALIDATORS = 64`), maximum `64` concurrent pending proposals (`MAX_PENDING_PROPOSALS = 64`). Any removal that would leave zero validators is rejected.
- **PQ lock:** newly added validator addresses are automatically marked PQ-locked, rejecting future ECDSA transactions from that address.

## 2. Calldata Wire Format

Transactions target `0x0000000000000000000000000000000000000102` with a 1-byte action tag followed by raw fixed-width fields:

| Tag | Action | Byte Layout | Total Length |
| :--- | :--- | :--- | :--- |
| `0x01` | `AddValidator` | `0x01 \|\| public_key (1,952 B) \|\| pop_signature (3,309 B)` | `5,262` bytes |
| `0x02` | `RemoveValidator` | `0x02 \|\| target_address (20 B)` | `21` bytes |
| `0x03` | `CancelProposal` | `0x03 \|\| proposal_id (32 B)` | `33` bytes |

Proposal identifiers are derived deterministically:

```text
AddValidator    : keccak256("GALDRION-GOV-ADD-v1" || pq_address(public_key) || public_key)
RemoveValidator : keccak256("GALDRION-GOV-REM-v1" || target_address)
```

`CancelProposal` withdraws the caller's own vote from a pending proposal. When a `RemoveValidator` proposal executes, votes previously cast by the removed validator are pruned from all remaining pending proposals.

## 3. Proof-of-Possession (Anti-Replay)

`AddValidator` requires a 3,309-byte `ML-DSA-65` Proof-of-Possession signature created by the candidate validator's private key under FIPS 204 context string `GALDRION-VALIDATOR-POP-v1`:

```text
digest = keccak256(
  "GALDRION-VALIDATOR-POP-v1"
  || chain_id_be_u64
  || genesis_hash_32B
  || pq_address(public_key)_20B
)
```

Binding `chain_id` and `genesis_hash` stops a Testnet Proof-of-Possession from being replayed on Mainnet, and verifies that the candidate controls the corresponding private key before joining consensus.

## 4. BFT Quorum, Rotation & Tie-Breaking

Quorum threshold for both governance proposals and block attestations follows `floor(2N / 3) + 1`:

| Active Validators (`N`) | Quorum Required | Offline Tolerance (`f`) |
| :--- | :--- | :--- |
| `1` | `1` | `0` |
| `2` | `2` | `0` |
| `3` | `3` | `0` |
| `4` | `3` | `1` |
| `7` | `5` | `2` |

Block production rotates across `validators_at(height)` using a failover turn window of `max(10 * block_time_ms, 1000)` (`2,500 ms` at the default `250 ms` block interval). If an unfinalized competing head appears at the current height, nodes converge deterministically in this order:

1. Any valid competing block carrying quorum-finalized attestations wins.
2. Otherwise, lower `(proposer_round, block_hash)` wins.

Blocks that have already reached `floor(2N / 3) + 1` valid `ML-DSA-65` attestations are irreversible and cannot be replaced.

## 5. JSON-RPC Method (`galdrion_validators`)

Active on both Testnet (`641371`) and Mainnet (`64137`):

```bash
curl -s -X POST -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"galdrion_validators","params":[]}' \
  https://rpc-testnet.galdrionscan.com/
```

Response fields:

- `validatorManager`: `0x0000000000000000000000000000000000000102`
- `activeCount`: current active validator count
- `quorumThreshold`: `floor(2 * activeCount / 3) + 1`
- `maxValidators`: `64`
- `headBlock`: hex block height
- `genesisHash`: genesis block hash bound into PoP verification
- `validators`: array of `{ address, publicKey }` (`1,952`-byte hex public keys)
- `pendingProposals`: array of unexecuted proposals with vote counts and voter lists
- `history`: chronological record of executed `add_validator` and `remove_validator` transitions with `blockNumber` and `effectiveBlock`

## 6. Operator CLI Workflow

Governance CLI subcommands read `genesis.json` and keystores directly without locking `chain.redb`, allowing live voting without stopping the running node:

```bash
# 1. Joining node: copy genesis.json into --data-dir, then generate PoP bundle
./galdrion validator-pop --testnet --data-dir /opt/galdrion-val/data > pop.json

# 2. Active validators: vote to add the candidate key (repeat until quorum)
./galdrion validator-add --testnet --data-dir /opt/galdrion/data --pop-file pop.json --rpc http://127.0.0.1:8545

# 3. Optional removal or vote withdrawal
./galdrion validator-remove --testnet --data-dir /opt/galdrion/data --target 0xValidatorAddress --rpc http://127.0.0.1:8545
./galdrion validator-cancel --testnet --data-dir /opt/galdrion/data --proposal-id 0xProposalId --rpc http://127.0.0.1:8545
```

For air-gapped signing, omit `--rpc` and pass `--nonce <N>`. The CLI prints the signed Type `0x7A` raw transaction hex ready for `eth_sendRawTransaction`.

## 7. Live Verification Status

Galdrion Testnet (`641371`) currently runs a live 4-validator `ML-DSA-65` BFT set (`quorumThreshold = 3`, `f = 1`) onboarded on-chain through `0x0102` across separate Oracle Cloud Tokyo VMs. Query `galdrion_validators` and `galdrion_getBlockSeal` against `https://rpc-testnet.galdrionscan.com` or run `node verify/verify-live-pq.mjs`.
