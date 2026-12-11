# Galdrion Dual-PQ Precompiles & Type 0x7A Wire Specification

This specification defines the exact byte layouts, gas schedules, and domain separation strings for Galdrion's native post-quantum precompiles and EIP-2718 Type `0x7A` transaction envelope.

## 1. Precompile `0x0100` (`ML_DSA_65_VERIFY`)

- Address: `0x0000000000000000000000000000000000000100`
- Standard: NIST FIPS 204 (`ML-DSA-65`, security Category 3, module-lattice)
- FIPS 204 Context String: `""` (empty byte slice)
- Warm address set: pre-warmed at transaction start alongside standard Ethereum precompiles (`0x01..0x11`).

### Input Layout

Raw packed bytes (no ABI length prefix):

```text
[0 .. 1952)     public_key  (1,952 bytes, encoded FIPS 204 verifying key)
[1952 .. 5261)  signature   (3,309 bytes, encoded FIPS 204 signature)
[5261 .. N)     message     (arbitrary length >= 0 bytes)
```

Minimum valid length is `5,261` bytes. Shorter inputs do not revert; they consume gas and return `0`.

### Output Layout

Always 32 bytes (big-endian `uint256`):

- Valid signature: `0x0000000000000000000000000000000000000000000000000000000000000001`
- Invalid signature or malformed input: `0x0000000000000000000000000000000000000000000000000000000000000000`

### Gas Formula

```text
words = ceil(input.len / 32)
gas   = 30_000 + 6 * words
```

For a 32-byte message digest (`input.len = 5,293`, `words = 166`), verification costs `30,996` gas. If `gas > gas_limit`, execution halts with `OutOfGas`.

## 2. Precompile `0x0101` (`SLH_DSA_SHA2_128S_VERIFY`)

- Address: `0x0000000000000000000000000000000000000101`
- Standard: NIST FIPS 205 (`SLH-DSA-SHA2-128s`, security Category 1, stateless SHA-256 hash-based)
- FIPS 205 Context String: `""` (empty byte slice)
- Warm address set: pre-warmed at transaction start.

### Input Layout

Raw packed bytes (no ABI length prefix):

```text
[0 .. 32)       public_key  (32 bytes, PK.seed || PK.root)
[32 .. 7888)    signature   (7,856 bytes, encoded FIPS 205 signature)
[7888 .. N)     message     (arbitrary length >= 0 bytes)
```

Minimum valid length is `7,888` bytes. Shorter inputs return 32 zero bytes without reverting.

### Output Layout

Always 32 bytes (big-endian `uint256`): `1` for valid, `0` for invalid or malformed.

### Gas Formula

Protocol v2 activates at Testnet block `#600` and Mainnet block `#1` (see [specs/PROTOCOL_V2.md](PROTOCOL_V2.md)):

```text
words = ceil(input.len / 32)
gas (Protocol v2, active) = 120_000 + 6 * words
gas (pre-v2 historical)   =  80_000 + 6 * words
```

For a 32-byte message digest (`input.len = 7,920`, `words = 248`), Protocol v2 verification costs `121,488` gas (`81,488` gas on pre-v2 blocks `#0..#599` on Testnet). The base cost reflects measured CPU verification time (1,989 us for `0x0101` vs 542 us for `0x0100`, a 3.67x ratio).

## 3. Native EIP-2718 Type `0x7A` Transaction Envelope

Galdrion accepts native ML-DSA-65 signed transactions using EIP-2718 type byte `0x7A`:

```text
envelope = 0x7A || rlp([
  chain_id,
  nonce,
  max_priority_fee_per_gas,
  max_fee_per_gas,
  gas_limit,
  to,
  value,
  input,
  access_list,
  public_key,
  signature
])
```

Signing and recovery rules:

1. Build `unsigned_payload = 0x7A || rlp([chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas, gas_limit, to, value, input, access_list, public_key])`.
2. Compute `signing_hash = keccak256(unsigned_payload)` (32 bytes).
3. Sign `signing_hash` with deterministic FIPS 204 `ML-DSA-65` under context string `"GALDRION-TX-v1"`.
4. Derive the 20-byte sender address as `keccak256("GALDRION-PQ-ADDR" || public_key)[12..]`.
5. Transaction hash is `keccak256(envelope)`. Execution follows EIP-1559 fee semantics.

Once a sender address is derived from an ML-DSA-65 public key, the node registers it as PQ-locked and rejects any classical ECDSA transaction from that address.

## 4. Address Derivation & Domain Separation Constants

| Purpose | Domain Prefix / Context | Formula |
| :--- | :--- | :--- |
| ML-DSA-65 Account Address | `"GALDRION-PQ-ADDR"` | `keccak256("GALDRION-PQ-ADDR" \|\| pk_1952)[12..]` |
| SLH-DSA-128s Account Address | `"GALDRION-SLH-ADDR"` | `keccak256("GALDRION-SLH-ADDR" \|\| pk_32)[12..]` |
| Type `0x7A` Tx Signing Context | `"GALDRION-TX-v1"` | FIPS 204 `ctx` parameter |
| Block Seal Signing Context | `"GALDRION-SEAL-v1"` | FIPS 204 `ctx` parameter |
| EVM Precompile Context (`0x0100`/`0x0101`) | `""` (empty) | FIPS 204 / FIPS 205 `ctx` parameter |
