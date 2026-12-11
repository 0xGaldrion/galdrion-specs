import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(fs.readFileSync(path.join(__dirname, 'vectors.json'), 'utf8'));

const args = process.argv.slice(2);
const rpcIdx = args.indexOf('--rpc');
const RPC_URL =
  (rpcIdx !== -1 && args[rpcIdx + 1]) ||
  process.env.GALDRION_RPC_URL ||
  'https://rpc-testnet.galdrionscan.com';

const WORD_TRUE = '0x' + '0'.repeat(63) + '1';
const WORD_FALSE = '0x' + '0'.repeat(64);

let rpcId = 1;
async function rpc(method, params = []) {
  const res = await fetch(RPC_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: rpcId++, method, params })
  });
  if (!res.ok) {
    throw new Error(`RPC HTTP ${res.status} for ${method}`);
  }
  const body = await res.json();
  if (body.error) {
    throw new Error(`RPC error for ${method}: ${JSON.stringify(body.error)}`);
  }
  return body.result;
}

function concatHex(...hexParts) {
  return '0x' + hexParts.map((h) => h.replace(/^0x/i, '')).join('');
}

function flipFirstSignatureByte(sigHex) {
  const raw = sigHex.replace(/^0x/i, '');
  const flipped = (parseInt(raw.slice(0, 2), 16) ^ 0x01).toString(16).padStart(2, '0');
  return '0x' + flipped + raw.slice(2);
}

async function main() {
  console.log(`Target RPC: ${RPC_URL}`);

  // 1. Chain ID & latest block seal verification
  const chainIdHex = await rpc('eth_chainId');
  const chainId = parseInt(chainIdHex, 16);
  assert.ok(chainId === 641371 || chainId === 64137, `Unexpected chainId ${chainId}`);
  console.log(`[PASS] eth_chainId = ${chainId} (${chainIdHex})`);

  const latestBlock = await rpc('eth_getBlockByNumber', ['latest', false]);
  const blockNum = parseInt(latestBlock.number, 16);
  assert.equal(latestBlock.galdrionSealScheme, 'ML-DSA-65', 'Block seal must use ML-DSA-65');
  console.log(`[PASS] Block #${blockNum} sealed with ${latestBlock.galdrionSealScheme} (hash ${latestBlock.hash.slice(0, 18)}...)`);

  // 2. Precompile 0x0100 (NIST FIPS 204 ML-DSA-65) positive + negative test
  const ml = vectors.mlDsa65;
  const mlValidInput = concatHex(ml.publicKeyHex, ml.signatureHex, ml.messageHex);
  const mlValidOut = await rpc('eth_call', [{ to: ml.precompile, data: mlValidInput }, 'latest']);
  assert.equal(mlValidOut.toLowerCase(), WORD_TRUE, 'Precompile 0x0100 must accept valid ML-DSA-65 vector');

  const mlTamperedInput = concatHex(ml.publicKeyHex, flipFirstSignatureByte(ml.signatureHex), ml.messageHex);
  const mlTamperedOut = await rpc('eth_call', [{ to: ml.precompile, data: mlTamperedInput }, 'latest']);
  assert.equal(mlTamperedOut.toLowerCase(), WORD_FALSE, 'Precompile 0x0100 must reject tampered ML-DSA-65 signature');
  console.log(`[PASS] Precompile 0x0100 (ML-DSA-65): valid -> 1, 1-bit tamper -> 0`);

  // 3. Precompile 0x0101 (NIST FIPS 205 SLH-DSA-SHA2-128s) positive + negative test
  const slh = vectors.slhDsaSha2128s;
  const slhValidInput = concatHex(slh.publicKeyHex, slh.signatureHex, slh.messageHex);
  const slhValidOut = await rpc('eth_call', [{ to: slh.precompile, data: slhValidInput }, 'latest']);
  assert.equal(slhValidOut.toLowerCase(), WORD_TRUE, 'Precompile 0x0101 must accept valid SLH-DSA-SHA2-128s vector');

  const slhTamperedInput = concatHex(slh.publicKeyHex, flipFirstSignatureByte(slh.signatureHex), slh.messageHex);
  const slhTamperedOut = await rpc('eth_call', [{ to: slh.precompile, data: slhTamperedInput }, 'latest']);
  assert.equal(slhTamperedOut.toLowerCase(), WORD_FALSE, 'Precompile 0x0101 must reject tampered SLH-DSA-SHA2-128s signature');
  console.log(`[PASS] Precompile 0x0101 (SLH-DSA-SHA2-128s): valid -> 1, 1-bit tamper -> 0`);

  // 4. Dynamic Validator Governance (0x0102) + live BFT quorum seal check
  const valInfo = await rpc('galdrion_validators');
  assert.equal(
    valInfo.validatorManager.toLowerCase(),
    '0x0000000000000000000000000000000000000102',
    'Unexpected validatorManager system address'
  );
  assert.equal(valInfo.maxValidators, 64, 'Expected maxValidators = 64');
  assert.ok(valInfo.activeCount >= 1, 'Expected at least 1 active validator');
  assert.ok(Array.isArray(valInfo.equivocations), 'galdrion_validators must expose equivocations array');
  const expectedQuorum = Math.floor((valInfo.activeCount * 2) / 3) + 1;
  assert.equal(valInfo.quorumThreshold, expectedQuorum, 'Quorum threshold must equal floor(2N/3)+1');
  console.log(
    `[PASS] galdrion_validators: active=${valInfo.activeCount}, quorum=${valInfo.quorumThreshold}, manager=0x0102, history=${valInfo.history.length}, equivocations=${valInfo.equivocations.length}`
  );

  // 4b. Protocol v2 parameters & cryptographic receiptsRoot check
  const nodeInfo = await rpc('galdrion_info');
  assert.equal(nodeInfo.maxTxGasLimit, 30_000_000, 'Protocol v2 maxTxGasLimit must be 30,000,000');
  const expectedV2Block = chainId === 641371 ? 600 : 1;
  assert.equal(nodeInfo.v2ActivationBlock, expectedV2Block, `Expected v2ActivationBlock = ${expectedV2Block}`);
  if (blockNum >= expectedV2Block) {
    assert.equal(nodeInfo.protocolVersion, 2, 'Expected protocolVersion = 2 at or above v2ActivationBlock');
    assert.ok(
      latestBlock.receiptsRoot && latestBlock.receiptsRoot !== WORD_FALSE,
      'Protocol v2 blocks must commit a non-zero cryptographic receiptsRoot'
    );
  }
  console.log(
    `[PASS] galdrion_info: protocolVersion=${nodeInfo.protocolVersion}, v2ActivationBlock=#${nodeInfo.v2ActivationBlock}, maxTxGasLimit=${nodeInfo.maxTxGasLimit}`
  );

  const latestSeal = await rpc('galdrion_getBlockSeal', ['latest']);
  assert.equal(latestSeal.valid, true, 'Latest block ML-DSA-65 seal must verify');
  assert.equal(latestSeal.quorumFinalized, true, 'Latest block must reach BFT quorum finality');
  console.log(
    `[PASS] galdrion_getBlockSeal(latest): valid=${latestSeal.valid}, attestations=${latestSeal.validAttestations}/${latestSeal.quorumThreshold}, finalized=${latestSeal.quorumFinalized}`
  );

  // 5. Testnet on-chain PQ transaction + deployed PQ vault factories
  if (chainId === 641371) {
    const sampleBlock = await rpc('eth_getBlockByNumber', ['0xd1', false]);
    assert.ok(sampleBlock && sampleBlock.galdrionPqTxCount >= 1, 'Block #209 must record native PQ tx');
    console.log(`[PASS] Testnet Block #209 contains ${sampleBlock.galdrionPqTxCount} native Type 0x7A ML-DSA-65 tx`);

    const contracts = [
      ['QuantumVaultFactory', '0x4db535865e2936a4b6254bc744d23f10c20064eb'],
      ['GaldrionShieldFactory', '0x6F87E53eb053db4174E6f5fd59E4D848e8f406d9'],
      ['GaldrionStaking', '0x732c2811d544972d0c9c9e8b1fdb2689a05c8ca4']
    ];
    for (const [label, addr] of contracts) {
      const code = await rpc('eth_getCode', [addr, 'latest']);
      assert.ok(code && code.length > 4, `${label} bytecode missing at ${addr}`);
      console.log(`[PASS] ${label} bytecode verified at ${addr} (${(code.length - 2) / 2} bytes)`);
    }
  }

  console.log('All live post-quantum checks passed.');
}

main().catch((err) => {
  console.error('[FAIL]', err.message || err);
  process.exit(1);
});
