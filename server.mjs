// Frame Scan: a standalone local block explorer with EIP-8141 (type 0x06) support.
// Decodes frame transactions from the node's raw bytes with its own RLP/EIP-8141 codec and checks the claims of their
// PROOF frames (secp256k1, leanSPHINCS, ML-DSA-65, SLH-DSA) independently. Also decodes the PQ transactions of the
// Base (EIP-8130, type 0x79) and Monad (type 0x40) devnets and verifies their sender signatures. Shares no code with the
// wallet.
//
// Usage: npm start   → http://127.0.0.1:8780   (env: RPC, PORT, PQ_DELEGATOR, PQ_MODE)
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';

import * as baseTx from './lib/base-tx.mjs';
import * as delegationFw from './lib/delegation.mjs';
import { decodeFrameTx, fromHex, hex, MODE_PROOF, MODES, reencode, sigHash, txHash, witnessHash } from './lib/frame-tx.mjs';
import * as monadTx from './lib/monad-tx.mjs';
import * as rlp from './lib/rlp.mjs';

const HOST = process.env.HOST ?? '127.0.0.1';
const PORT = Number(process.env.PORT ?? 8780);
// PQ Lean DeleGator (PQLeanDeleGator.sol): EIP-7702 delegations and deployed PQ accounts run it, with their lean-account
// signers (verifier, key) in their own storage.
const PQ_DELEGATOR = (process.env.PQ_DELEGATOR ?? '0xF6f5efD8D5926f82E3fB06bC51fdAF621B4A8746').toLowerCase();
// New PQ accounts are deployed by the deterministic CREATE2 deployer with salt 0 and init code
// PQ_ACCOUNT_INIT_TEMPLATE ‖ abi.encode(delegator, verifier, key length) ‖ key (PQLeanAccountInitCode.sol), which writes the
// signer into the account's own storage, emits SignerAdded from it, and returns an ERC-1167 proxy to the delegator.
const DETERMINISTIC_DEPLOYER = '0x4e59b44847b379578588920ca78fbf26c0b4956c';
const PQ_ACCOUNT_INIT_TEMPLATE =
  '0x6101716060815f395f519060018060a01b03602051169060405190606082820101381415602083101761014c5760017f5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b0055827f9f52c2353adb3437ca290773d52fb58f00869183c634f2e509f98adc3dc9db2055600182811b015f5160206101515f395f51905f52555f5160206101515f395f51905f525f5260205f2060205f5282602052601f83019260608460051c935f8019860160051b60400152016040395f5b828110610137575050507fd18aba3fddeecdc42561f261442590a5d090a047ee658eefe7ad6f52094db3c190601f19166040015fa269363d3d373d3d3d363d7360b01b5f90815260609190911b6001600160601b031916600a526e5af43d82803e903d91602b57fd5bf360881b601e52602d90f35b8060019160051b6040015181840155016100c2565b5f80fdfe9f52c2353adb3437ca290773d52fb58f00869183c634f2e509f98adc3dc9db21';
const DELEGATION_MANAGER = '0x78e141fd52ed37ebb239a3f75d1c3b14b05d2724';
// Known DelegationManagers: the PoC's (the same on every devnet and hegota-devnet-0), hegota-devnet-0's earlier one and
// the canonical deployment. Others are recognised by a successful getDomainHash() call.
const HEGOTA_DELEGATION_MANAGER = '0xad32d91b455c9a81ee0a21b443076d440ad20e5e';
// The EVM leanSPHINCS verifier, behind lean-account's LeanSphincsVerifier.
const LEAN_SPHINCS = '0x7d958f195d9198f6c7baed30e4b440afa33ac80e';
const CANONICAL_DELEGATION_MANAGER = '0xdb9b1e94b5b69df7e401ddbede43491141047db3';
const EXPIRY_VERIFIER = '0x81413f0cf12e9b6a49b1d0439e081c577d57ffff';
// The Base devnet's native secp256k1 sender_auth authenticator.
const K1_AUTHENTICATOR = '0x0000000000000000000000000000000000000001';
// EIP-8141 secp256k1 protocol verifier: an ECDSA delegation without signers proves (0x81a1, pad32(account), sig hash).
const SECP256K1_FRAME_VERIFIER = '0x00000000000000000000000000000000000081a1';
// ERC-1167 minimal proxy runtime, used as the code of deployed PQ accounts.
const PROXY_PREFIX = '0x363d3d373d3d3d363d73';
const PROXY_SUFFIX = '5af43d82803e903d91602b57fd5bf3';
// Public-mempool validation prefix limits (EIP-8141 policy, geth core/txpool/framepool/prefix.go): the declared
// execution and state gas of all frames up to the payment approval, together. The local devnet raises the execution
// cap from 100k to 200k for PQ verification.
const MAX_VERIFY_GAS = { 1337: 200_000 };
const DEFAULT_MAX_VERIFY_GAS = 100_000;
const MAX_VERIFY_STATE_GAS = 500_000;
const APPROVE_PAYMENT = 0x1;
const APPROVE_EXECUTION = 0x2;
const ATOMIC_BATCH_FLAG = 0x4;
const RPC = process.env.RPC ?? 'http://127.0.0.1:8545';
const SCAN_DEPTH = 20_000;
// How each devnet supports PQ accounts, by chain ID (override with PQ_MODE): EIP-8141 frame transactions, EIP-8130 Base
// transactions (type 0x79) authenticated by the sender's lean-account signers, or Monad type 0x40 transactions with
// FLEX_AUTH.
const PQ_MODES = { 1337: 'frame', 20143: 'monad', 84531337: 'base' };
const BASE_TX_TYPE = baseTx.BASE_TX_TYPE;
const MONAD_TX_TYPE = monadTx.MONAD_TX_TYPE;
// Intrinsic gas of the Base transaction subset (geth core/pq_base.go), without the sender_auth cost.
const BASE_TX_BASE_COST = 12000n;
const BASE_TX_FIRST_CALL_COST = 2600n;
const BASE_TX_VALUE_TRANSFER_COST = 6000n;
const BASE_TX_K1_AUTH_COST = 5100;
const BASE_TX_AUTH_OVERHEAD = 2100;
// EIP-7708 ETH transfer logs (Monad).
const TRANSFER_LOG_ADDRESS = '0xfffffffffffffffffffffffffffffffffffffffe';
const PQ_TX_TYPES = [6, BASE_TX_TYPE, MONAD_TX_TYPE];

// EIP-7702 delegation indicator, and the EIP-7851 variant marking a permanently disabled ECDSA authority.
const DELEGATION_PREFIX = '0xef0100';
const DELEGATION_PREFIX_ECDSA_DISABLED = '0xef0101';
const SECP256K1_HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
// Signed fields of the typed transactions (all but y_parity, r, s).
const TX_FIELDS = {
  1: 'chainId, nonce, gasPrice, gas, to, value, data, accessList',
  2: 'chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gas, to, value, data, accessList',
  3: 'chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gas, to, value, data, accessList, maxFeePerBlobGas, blobVersionedHashes',
  4: 'chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gas, to, value, data, accessList, authorizationList',
};
// Data of the protocol default code's set-delegate SENDER frame (EIP-7851): selector ‖ delegate.
const SET_DELEGATE_SELECTOR = '0xca5eb5e1';

// EIP-8141 protocol verifiers: a PROOF frame targeting one proves the claim (verifier, key, msg) with its proof.
// 0x81a4 and 0x81a5 are PoC additions, not part of EIP-8141.
export const VERIFIERS = {
  '0x00000000000000000000000000000000000081a1': {
    gas: 3000,
    keyText: 'signer address, left-padded',
    layout: () => [['v', 1], ['r', 32], ['s', 32]],
    name: 'secp256k1 (ECDSA)',
    verify: verifySecp256k1Claim,
    verifier: '@noble/curves secp256k1',
  },
  '0x00000000000000000000000000000000000081a3': {
    gas: 21200,
    keyText: 'keccak256(public key)',
    layout: (n) => [['public key', 36], ['signature', n - 36]],
    name: 'leanSPHINCS',
    verify: verifyLeanSphincsClaim,
    verifier: 'leanVM lean_sphincs at c61a17c4 (WebAssembly)',
  },
  '0x00000000000000000000000000000000000081a4': {
    gas: 6500,
    keyText: 'keccak256(public key)',
    layout: (n) => [['public key', 1952], ['signature', n - 1952]],
    name: 'ML-DSA-65 (FIPS 204)',
    poc: true,
    verify: verifyMlDsaClaim,
    verifier: '@noble/post-quantum',
  },
  '0x00000000000000000000000000000000000081a5': {
    gas: 30000,
    keyText: 'public key',
    layout: (n) => [['signature', n]],
    name: 'SLH-DSA-SHA2-128s (FIPS 205)',
    poc: true,
    verify: (key, msg, proof) => proof.length === 7856 && slh_dsa_sha2_128s.verify(proof, msg, key),
    verifier: '@noble/post-quantum',
  },
};

// ERC-7913 verifiers of lean-account signers, the same address on every chain. lean-account's LeanSphincsVerifier
// verifies leanSPHINCS in EVM code: its key is the 36-byte public key, its signature the raw signature, and
// frameClaim(key) = (0x81a3, keccak256(pk)). The PQPrecompileVerifiers of the devnets' callable precompiles take the
// 32-byte claim key of the matching EIP-8141 protocol verifier (keccak256(pk) for ML-DSA-65, the public key for
// SLH-DSA), that verifier's proof as signature, and frameClaim(key) = (protocol verifier, key).
const SIGNER_VERIFIERS = {
  '0x215876d757cfe1f6415564728ee64716ff1ac223': { frameVerifier: '0x00000000000000000000000000000000000081a4', name: 'ML-DSA-65 Verifier' },
  '0x67c3c9cd3bcebe23660b1cff2899e2b4557b6d87': { frameVerifier: '0x00000000000000000000000000000000000081a3', name: 'LeanSphincsVerifier', publicKeyLength: 36 },
  '0xfeefc0f0a11430372ad745f4c86c6fef97b98c08': { frameVerifier: '0x00000000000000000000000000000000000081a5', name: 'SLH-DSA-SHA2-128s Verifier' },
};
// Monad FLEX_AUTH schemes, verified with the claim verification of the matching protocol verifier.
const MONAD_SCHEME_VERIFIERS = {
  1: '0x00000000000000000000000000000000000081a4',
  2: '0x00000000000000000000000000000000000081a5',
};

// Known contract ABI fragments, matched by selector / topic computed locally.
const SIGNER_LIST_FUNCTIONS = [
  'initialize((address,bytes)[])',
  'setSigners((address,bytes)[])',
  'setSigners4337((address,bytes)[],bytes[])',
  'setSignersAndMigrate((address,bytes)[],address,bytes)',
];
// ERC-7579 batch mode of the DeleGator's execute(bytes32,bytes).
const BATCH_MODE = `0x01${'00'.repeat(31)}`;
const FUNCTIONS = Object.fromEntries(
  [
    ...SIGNER_LIST_FUNCTIONS,
    'disableECDSA()',
    'execute(bytes32,bytes)',
    'frameClaim(bytes)',
    'isECDSADisabled()',
    'migrate(address,bytes)',
    'redeemDelegations(bytes[],bytes32[],bytes[])',
    'signers()',
    'verifyFrame()',
  ].map((sig) => [selector(sig), sig]),
);
const EVENTS = Object.fromEntries(
  [
    'SignerAdded(address,bytes)',
    'SignerRemoved(address,bytes)',
    'ECDSADisabled()',
    'Migrated(address)',
    'RedeemedDelegation(address,address,(address,address,bytes32,(address,bytes,bytes)[],uint256,bytes))',
    'Transfer(address,address,uint256)',
  ].map((sig) => [topic(sig), sig]),
);
const VERIFY_FRAME_SELECTOR = selector('verifyFrame()');
const SIGNERS_SELECTOR = selector('signers()');
const IS_ECDSA_DISABLED_SELECTOR = selector('isECDSADisabled()');
const FRAME_CLAIM_SELECTOR = selector('frameClaim(bytes)');
const ECDSA_DISABLED_TOPIC = topic('ECDSADisabled()');
const SIGNER_ADDED_TOPIC = topic('SignerAdded(address,bytes)');
const SIGNER_REMOVED_TOPIC = topic('SignerRemoved(address,bytes)');
const MIGRATED_TOPIC = topic('Migrated(address)');

const KNOWN = {
  [K1_AUTHENTICATOR]: 'secp256k1 (ECDSA) authenticator',
  ...Object.fromEntries(Object.entries(VERIFIERS).map(([a, v]) => [a, `${v.name.replace(/ \(.*\)$/u, '')} verifier (0x${a.slice(-4)})`])),
  ...Object.fromEntries(Object.entries(SIGNER_VERIFIERS).map(([a, v]) => [a, v.name])),
  [EXPIRY_VERIFIER]: 'Expiry verifier',
  '0x000000000000000000000000000000000000dead': 'Burn (0xdEaD)',
  '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266': 'Faucet (dev key 0)',
  [DETERMINISTIC_DEPLOYER]: 'Deterministic deployer',
  [DELEGATION_MANAGER]: 'DelegationManager',
  [HEGOTA_DELEGATION_MANAGER]: 'DelegationManager',
  [LEAN_SPHINCS]: 'LeanSphincs (EVM verifier)',
  [CANONICAL_DELEGATION_MANAGER]: 'DelegationManager',
  '0x0000000000000000000000000000000000000a11': 'ANY_DELEGATE',
  ...delegationFw.ENFORCERS,
  [PQ_DELEGATOR]: 'PQ Lean DeleGator',
  [TRANSFER_LOG_ADDRESS]: 'EIP-7708 ETH transfer log',
};

const blockCache = new Map();
const decodedCache = new Map();
let pqMode = null;

createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://x');
  try {
    if (!url.pathname.startsWith('/api/')) {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(readFileSync(join(import.meta.dirname, 'index.html'), 'utf8'));
      return;
    }
    const [, , route, arg] = url.pathname.split('/');
    const body = await handle(route, decodeURIComponent(arg ?? ''));
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)));
  } catch (error) {
    res.writeHead(500, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: String(error?.message ?? error) }));
  }
}).listen(PORT, HOST, () => console.log(`Frame Scan on http://${HOST}:${PORT} (rpc ${RPC})`));

async function handle(route, arg) {
  pqMode ??= process.env.PQ_MODE ?? PQ_MODES[Number(await rpc('eth_chainId', []))] ?? 'frame';
  switch (route) {
    case 'home':
      return await getHome();
    case 'block':
      return await getBlock(arg);
    case 'tx':
      return await getTransaction(arg.toLowerCase());
    case 'address':
      return await getAddress(arg.toLowerCase());
    case 'search':
      return await search(arg.trim());
    default:
      throw new Error(`Unknown route ${route}`);
  }
}

async function getHome() {
  const [head, chainId] = await Promise.all([rpc('eth_blockNumber', []), rpc('eth_chainId', [])]);
  const latest = Number(head);
  const blocks = await getBlocks(Math.max(0, latest - SCAN_DEPTH), latest);
  const txs = blocks.flatMap((b) => b.transactions.map((t) => summarize(t, b))).reverse();
  return {
    chainId: Number(chainId),
    frameTxCount: txs.filter((t) => t.type === 6).length,
    latest,
    pqMode,
    pqTxCount: txs.filter((t) => PQ_TX_TYPES.includes(t.type)).length,
    recentBlocks: blocks.filter((b) => b.transactions.length).slice(-12).reverse().map(blockSummary),
    rpc: RPC,
    txCount: txs.length,
    txs: txs.slice(0, 50),
  };
}

async function getBlock(arg) {
  const number = /^0x[0-9a-f]{64}$/iu.test(arg) ? Number((await rpc('eth_getBlockByHash', [arg, false])).number) : Number(arg);
  const block = await getBlockByNumber(number);
  await decodeFrameTxs([block]);
  return {
    ...blockSummary(block),
    parentHash: block.parentHash,
    stateRoot: block.stateRoot,
    txs: block.transactions.map((t) => summarize(t, block)),
  };
}

async function getAddress(address) {
  const [balance, code, nonce, head] = await Promise.all([
    rpc('eth_getBalance', [address, 'latest']),
    rpc('eth_getCode', [address, 'latest']),
    rpc('eth_getTransactionCount', [address, 'latest']),
    rpc('eth_blockNumber', []),
  ]);
  const latest = Number(head);
  const blocks = await getBlocks(Math.max(0, latest - SCAN_DEPTH), latest);
  const txs = blocks
    .flatMap((b) => b.transactions.filter((t) => involves(t, address)).map((t) => summarize(t, b)))
    .reverse();
  const leanAccount = KNOWN[address] || code === '0x' ? null : await getLeanAccount(address, txs);
  const monadAccount = pqMode === 'monad' ? await getMonadAccount(address, txs) : null;
  return {
    address,
    balance: BigInt(balance),
    code,
    codeSize: (code.length - 2) / 2,
    delegation: await getDelegation(address, code),
    isPQAccount: txs.some((t) => t.type === 6 && t.from === address) || Boolean(leanAccount?.pqSigners && pqMode === 'base') || Boolean(monadAccount),
    leanAccount,
    label: KNOWN[address] ?? null,
    monadAccount,
    nonce: Number(nonce),
    pqMode,
    protocolVerifier: VERIFIERS[address] ? { gas: VERIFIERS[address].gas, keyText: VERIFIERS[address].keyText, name: VERIFIERS[address].name, poc: Boolean(VERIFIERS[address].poc) } : null,
    proxy: parseProxy(code),
    txs,
  };
}

// ERC-1167 minimal proxy (deployed PQ accounts): its implementation.
function parseProxy(code) {
  const c = (code ?? '').toLowerCase();
  if (c.length !== 2 + 90 || !c.startsWith(PROXY_PREFIX) || !c.endsWith(PROXY_SUFFIX)) return null;
  const implementation = `0x${c.slice(PROXY_PREFIX.length, PROXY_PREFIX.length + 40)}`;
  return { implementation, implementationLabel: KNOWN[implementation] ?? null };
}

// The account's lean-account signers (PQLeanDeleGator, current state), kept in its own storage on every chain, with
// their history from the SignerAdded / SignerRemoved / ECDSADisabled / Migrated events it emitted and its deploy frame.
// Monad has no signer registry.
async function getLeanAccount(account, txs) {
  if (pqMode === 'monad') return null;
  const [lean, logs] = await Promise.all([
    readLeanAccount(account),
    rpc('eth_getLogs', [{ address: account, fromBlock: '0x0', toBlock: 'latest', topics: [[SIGNER_ADDED_TOPIC, SIGNER_REMOVED_TOPIC, ECDSA_DISABLED_TOPIC, MIGRATED_TOPIC]] }]).catch(() => null),
  ]);
  const created = findDeployment(account, txs);
  if (!lean && !logs?.length && !created) return null;
  const history = (logs ?? []).map((l) => ({
    ...decodeLogData(EVENTS[l.topics[0].toLowerCase()], l),
    at: { blockNumber: Number(l.blockNumber), hash: l.transactionHash.toLowerCase() },
  }));
  if (lean?.ecdsaDisabled && !history.some((h) => h.kind === 'disable')) {
    const at = await findSelfDelegation(account);
    if (at?.hash) {
      history.push({ account, kind: 'disable', via: 'set-delegate', at });
      history.sort((a, b) => a.at.blockNumber - b.at.blockNumber);
    }
  }
  const signers = lean?.signers ?? [];
  return {
    created,
    ecdsaDisabled: lean?.ecdsaDisabled ?? null,
    history,
    // An ECDSA delegation without signers is verified by its ECDSA key alone (verifyFrame's secp256k1 claim).
    implicitEcdsaClaim: Boolean(lean && !signers.length && lean.ecdsaDisabled === false),
    pqSigners: signers.filter((x) => x.frameVerifier && x.frameVerifier !== SECP256K1_FRAME_VERIFIER).length,
    signers: signers.map((x) => ({ ...x, addedIn: [...history].reverse().find((h) => h.kind === 'add' && h.verifier === x.verifier && h.key === x.key)?.at ?? (created && created.signer.key === x.key ? { blockNumber: created.blockNumber, hash: created.hash } : null) })),
  };
}

// signers() and isECDSADisabled() of a lean account, and each signer's EIP-8141 claim from its verifier's
// frameClaim(key). Null when the address is not a lean account.
async function readLeanAccount(account) {
  const [signersResult, disabledResult] = await rpcBatch([
    ['eth_call', [{ data: SIGNERS_SELECTOR, to: account }, 'latest']],
    ['eth_call', [{ data: IS_ECDSA_DISABLED_SELECTOR, to: account }, 'latest']],
  ]).catch(() => [null, null]);
  let list;
  try {
    list = signersResult && signersResult.length >= 2 + 128 ? decodeSignerArray(signersResult.slice(2), abiReader(signersResult.slice(2)).uint(0)) : null;
  } catch {
    list = null;
  }
  if (!list) return null;
  const claims = list.length
    ? await rpcBatch(list.map((x) => ['eth_call', [{ data: frameClaimCalldata(x.key), to: x.verifier }, 'latest']])).catch(() => [])
    : [];
  return {
    ecdsaDisabled: /^0x[0-9a-f]{64}$/iu.test(disabledResult ?? '') ? BigInt(disabledResult) !== 0n : null,
    signers: list.map((x, i) => {
      const claim = /^0x[0-9a-f]{128}$/iu.test(claims[i] ?? '') ? { frameKey: `0x${claims[i].slice(66)}`, frameVerifier: `0x${claims[i].slice(26, 66)}` } : null;
      return { ...signerInfo(x.verifier, x.key), ...(claim ? claim : {}), claimSource: claim ? 'frameClaim' : 'known verifier' };
    }),
  };
}

// Display info of a signer (verifier, key), from the known verifiers (no state access): its algorithm and the claim
// it maps to.
function signerInfo(verifier, key) {
  const v = verifier.toLowerCase();
  const known = SIGNER_VERIFIERS[v] ?? null;
  const k = key.toLowerCase();
  return {
    algorithm: known ? VERIFIERS[known.frameVerifier].name : null,
    frameKey: !known ? null : known.publicKeyLength ? (k.length === 2 + known.publicKeyLength * 2 ? hex(keccak_256(fromHex(k))) : null) : k.length === 66 ? k : null,
    frameVerifier: known?.frameVerifier ?? null,
    frameVerifierLabel: known ? KNOWN[known.frameVerifier] : null,
    key: k,
    keySize: (k.length - 2) / 2,
    verifier: v,
    verifierLabel: KNOWN[v] ?? null,
  };
}

// The implicit claim of an ECDSA delegation without signers: (0x81a1, pad32(account)).
function implicitEcdsaClaim(account) {
  return {
    algorithm: VERIFIERS[SECP256K1_FRAME_VERIFIER].name,
    claimSource: 'ECDSA delegation without signers',
    frameKey: `0x${account.slice(2).padStart(64, '0')}`,
    frameVerifier: SECP256K1_FRAME_VERIFIER,
    frameVerifierLabel: KNOWN[SECP256K1_FRAME_VERIFIER],
    implicit: true,
    key: null,
    verifier: null,
    verifierLabel: null,
  };
}

function frameClaimCalldata(key) {
  const k = key.slice(2);
  return `${FRAME_CLAIM_SELECTOR}${'20'.padStart(64, '0')}${(k.length / 2).toString(16).padStart(64, '0')}${k.padEnd(Math.ceil(k.length / 64) * 64, '0')}`;
}

// ABI (address verifier, bytes key)[] at byte offset `at` (its length word) of the ABI body.
function decodeSignerArray(body, at) {
  const r = abiReader(body);
  return Array.from({ length: r.uint(at) }, (_, i) => {
    const t = at + 32 + r.uint(at + 32 + i * 32);
    return { key: r.bytes(t + r.uint(t + 32)), verifier: r.address(t) };
  });
}

// ABI bytes[] at byte offset `at` (its length word) of the ABI body.
function decodeBytesArray(body, at) {
  const r = abiReader(body);
  return Array.from({ length: r.uint(at) }, (_, i) => r.bytes(at + 32 + r.uint(at + 32 + i * 32)));
}

// Monad keeps no key registry: a FLEX_AUTH key controls keccak256(scheme_id ‖ pp)[12:], so the account's key comes
// from its latest FLEX_AUTH transaction.
async function getMonadAccount(address, txs) {
  const latest = txs.find((t) => t.type === MONAD_TX_TYPE && t.from === address && t.flexScheme);
  if (!latest) return null;
  const rawHex = await rpc('eth_getRawTransactionByHash', [latest.hash]).catch(() => null);
  if (!rawHex) return null;
  const { flex } = monadTx.decodeMonadTx(fromHex(rawHex));
  const derivedAddress = monadTx.flexAddress(flex.scheme, flex.publicKey);
  return {
    derivedAddress,
    derivedAddressMatches: derivedAddress === address,
    flexTxCount: txs.filter((t) => t.type === MONAD_TX_TYPE && t.from === address && t.flexScheme).length,
    hash: latest.hash,
    publicKey: hex(flex.publicKey),
    publicKeySize: flex.publicKey.length,
    scheme: flex.scheme,
    schemeName: monadTx.SCHEMES[flex.scheme]?.name ?? null,
  };
}

// The account's deploy frame among its transactions (already decoded), if it was deployed by one.
function findDeployment(account, txs) {
  for (const t of [...txs].reverse()) {
    const frame = decodedCache.get(t.hash)?.frames.find((f) => f.mode === 0 && f.target === DETERMINISTIC_DEPLOYER);
    const deploy = frame ? decodeDeployFrame(frame.data) : null;
    if (deploy?.account === account) return { ...deploy, blockNumber: t.blockNumber, hash: t.hash };
  }
  return null;
}

function create2Address(deployer, salt, initCode) {
  return hex(keccak_256(new Uint8Array([0xff, ...fromHex(deployer), ...fromHex(salt), ...keccak_256(fromHex(initCode))])).subarray(12));
}

// Address of the PQ account of a signer: CREATE2 by the deterministic deployer, salt 0, init code
// PQ_ACCOUNT_INIT_TEMPLATE ‖ abi.encode(delegator, verifier, key length) ‖ key.
function pqAccountAddress(delegator, verifier, key) {
  const length = ((key.length - 2) / 2).toString(16);
  const initCode = `${PQ_ACCOUNT_INIT_TEMPLATE}${delegator.slice(2).padStart(64, '0')}${verifier.slice(2).padStart(64, '0')}${length.padStart(64, '0')}${key.slice(2)}`;
  return create2Address(DETERMINISTIC_DEPLOYER, `0x${'00'.repeat(32)}`, initCode);
}

// Deploy frame of a new PQ account (target the deterministic deployer): data = salt (32) ‖ init code, the init code
// PQ_ACCOUNT_INIT_TEMPLATE ‖ abi.encode(delegator, verifier, key length) ‖ key. The account is the CREATE2 address of
// the init code.
function decodeDeployFrame(data) {
  const d = (data ?? '').toLowerCase();
  const template = PQ_ACCOUNT_INIT_TEMPLATE.slice(2);
  const salt = `0x${d.slice(2, 66)}`;
  const initCode = `0x${d.slice(66)}`;
  const tail = d.slice(66 + template.length);
  if (!d.slice(66).startsWith(template) || tail.length < 192) return null;
  const args = abiReader(tail.slice(0, 192));
  const keyLength = Number(BigInt(args.word(64)));
  if (tail.length !== 192 + keyLength * 2) return null;
  const delegator = args.address(0);
  return {
    account: create2Address(DETERMINISTIC_DEPLOYER, salt, initCode),
    delegator,
    delegatorLabel: KNOWN[delegator] ?? null,
    initCodeSize: (initCode.length - 2) / 2,
    salt,
    signer: signerInfo(args.address(32), `0x${tail.slice(192)}`),
    templateMatches: true,
  };
}

// Post-quantum authority of an EOA: an EIP-7702 delegation, or its EIP-7851 0xef0101 variant once ECDSA is disabled
// on a frame chain (migrate to the DeleGator itself → SETSELFDELEGATE). Chains without frames
// keep 0xef0100 and disable ECDSA with a storage flag instead, read through isECDSADisabled(). When it happened comes
// from the DeleGator's ECDSADisabled() event.
async function getDelegation(address, code) {
  const parsed = parseDelegation(code);
  if (!parsed) return null;
  const flagResult = parsed.ecdsaDisabled ? null : await rpc('eth_call', [{ data: IS_ECDSA_DISABLED_SELECTOR, to: address }, 'latest']).catch(() => null);
  const ecdsaDisabledFlag = /^0x[0-9a-f]{64}$/iu.test(flagResult ?? '') && BigInt(flagResult) !== 0n;
  const ecdsaDisabled = parsed.ecdsaDisabled || ecdsaDisabledFlag;
  const disabledLogs = ecdsaDisabled
    ? await rpc('eth_getLogs', [{ address, fromBlock: '0x0', toBlock: 'latest', topics: [ECDSA_DISABLED_TOPIC] }]).catch(() => [])
    : [];
  const disabledLog = disabledLogs?.[0];
  return {
    ...parsed,
    delegateLabel: KNOWN[parsed.delegate] ?? null,
    disabledAt: disabledLog ? { blockNumber: Number(disabledLog.blockNumber), hash: disabledLog.transactionHash.toLowerCase() } : parsed.ecdsaDisabled ? await findSelfDelegation(address) : null,
    ecdsaDisabled,
    ecdsaDisabledFlag,
  };
}

// The tx that first gave an account the EIP-7851 0xef0101 code, for disables without an ECDSADisabled() event: an EOA
// without code sets it through its default code's set-delegate operation. Binary search over the historical code.
async function findSelfDelegation(address) {
  const disabledAt = async (block) => ((await rpc('eth_getCode', [address, `0x${block.toString(16)}`]).catch(() => null)) ?? '').toLowerCase().startsWith(DELEGATION_PREFIX_ECDSA_DISABLED);
  let hi = Number(await rpc('eth_blockNumber', []));
  if (!(await disabledAt(hi))) return null;
  let lo = 0;
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    if (await disabledAt(mid)) hi = mid; else lo = mid + 1;
  }
  const block = await rpc('eth_getBlockByNumber', [`0x${lo.toString(16)}`, false]).catch(() => null);
  for (const hash of block?.transactions ?? []) {
    const tx = await rpc('eth_getTransactionByHash', [hash]).catch(() => null);
    const receipt = await rpc('eth_getTransactionReceipt', [hash]).catch(() => null);
    if (Number(receipt?.status) === 1 && [tx?.from, tx?.sender].some((x) => x?.toLowerCase() === address.toLowerCase())) {
      return { blockNumber: lo, hash: hash.toLowerCase() };
    }
  }
  return block?.transactions?.length === 1 ? { blockNumber: lo, hash: block.transactions[0].toLowerCase() } : { blockNumber: lo, hash: null };
}

function parseDelegation(code) {
  const c = (code ?? '').toLowerCase();
  if (c.length !== 48 || !(c.startsWith(DELEGATION_PREFIX) || c.startsWith(DELEGATION_PREFIX_ECDSA_DISABLED))) return null;
  const ecdsaDisabled = c.startsWith(DELEGATION_PREFIX_ECDSA_DISABLED);
  return { delegate: `0x${c.slice(8)}`, ecdsaDisabled, kind: ecdsaDisabled ? 'eip7851' : 'eip7702', prefix: c.slice(0, 8) };
}

// ECDSA signature of a regular (type 0-4) transaction: the signing hash recomputed from the raw bytes (the payload
// without v, r, s; EIP-155 for legacy), the signer recovered from it, and each EIP-7702 authorization's authority.
export function analyzeEcdsaTx(raw, from) {
  const type = raw[0] < 0x7f ? raw[0] : null;
  let fields = rlp.decode(type === null ? raw : raw.subarray(1));
  // EIP-4844 network form: [tx_payload, blobs, commitments, proofs].
  if (type === 3 && Array.isArray(fields[0])) fields = fields[0];
  const [vField, rField, sField] = fields.slice(-3);
  const unsigned = fields.slice(0, -3);
  const v = toBigInt(vField);
  let chainId = null;
  let yParity;
  let preimage;
  let payload;
  if (type === null) {
    if (v >= 35n) {
      chainId = (v - 35n) / 2n;
      yParity = Number((v - 35n) % 2n);
      preimage = rlp.encode([...unsigned, uintBytes(chainId), new Uint8Array(), new Uint8Array()]);
      payload = 'rlp([nonce, gasPrice, gas, to, value, data, chainId, 0, 0]) (EIP-155)';
    } else {
      yParity = Number(v - 27n);
      preimage = rlp.encode(unsigned);
      payload = 'rlp([nonce, gasPrice, gas, to, value, data]) (pre-EIP-155)';
    }
  } else {
    chainId = toBigInt(unsigned[0]);
    yParity = Number(v);
    preimage = new Uint8Array([type, ...rlp.encode(unsigned)]);
    payload = `0x0${type} ‖ rlp([${TX_FIELDS[type] ?? '…'}])`;
  }
  const signingHash = keccak_256(preimage);
  const r = toBigInt(rField);
  const s = toBigInt(sField);
  const recovered = recoverAddress(signingHash, r, s, yParity);
  const authorizations = type === 4 ? unsigned[9].map((a) => analyzeAuthorization(a)) : [];
  return {
    authorizations,
    chainId,
    lowS: s <= SECP256K1_HALF_N,
    payload,
    r: word32(r),
    recovered: recovered.address,
    recoveryError: recovered.error,
    s: word32(s),
    scheme: 'ECDSA secp256k1',
    signerMatchesFrom: recovered.address === from,
    signingHash: hex(signingHash),
    signingPreimageSize: preimage.length,
    txType: type ?? 0,
    v: type === null ? v : null,
    verifier: '@noble/curves secp256k1',
    yParity,
  };
}

// EIP-7702 authorization [chain_id, address, nonce, y_parity, r, s], signed over keccak256(0x05 ‖ rlp([chain_id, address, nonce])).
function analyzeAuthorization(item) {
  const [chainId, address, nonce, yParity, r, s] = item;
  const signingHash = keccak_256(new Uint8Array([0x05, ...rlp.encode([chainId, address, nonce])]));
  const recovered = recoverAddress(signingHash, toBigInt(r), toBigInt(s), Number(toBigInt(yParity)));
  return {
    address: hex(address),
    addressLabel: KNOWN[hex(address)] ?? null,
    authority: recovered.address,
    authorityLabel: recovered.address ? KNOWN[recovered.address] ?? null : null,
    chainId: Number(toBigInt(chainId)),
    lowS: toBigInt(s) <= SECP256K1_HALF_N,
    nonce: Number(toBigInt(nonce)),
    r: word32(toBigInt(r)),
    recoveryError: recovered.error,
    s: word32(toBigInt(s)),
    signingHash: hex(signingHash),
    yParity: Number(toBigInt(yParity)),
  };
}

function recoverAddress(hash, r, s, yParity) {
  try {
    const point = new secp256k1.Signature(r, s, yParity).recoverPublicKey(hash);
    return { address: hex(keccak_256(point.toBytes(false).subarray(1)).subarray(12)), error: null };
  } catch (error) {
    return { address: null, error: String(error?.message ?? error) };
  }
}

function toBigInt(b) {
  return b.length ? BigInt(hex(b)) : 0n;
}

function uintBytes(n) {
  return n === 0n ? new Uint8Array() : fromHex(n.toString(16).padStart(Math.ceil(n.toString(16).length / 2) * 2, '0'));
}

function word32(n) {
  return `0x${n.toString(16).padStart(64, '0')}`;
}

function decodeLogs(logs) {
  return (logs ?? []).map((l) => {
    const event = EVENTS[l.topics?.[0]?.toLowerCase()] ?? null;
    return { address: l.address.toLowerCase(), data: l.data, decoded: decodeLogData(event, l), event, topics: l.topics };
  });
}

// Structured lean-account event fields, for the UI to render as cards; the account emits them itself.
function decodeLogData(event, l) {
  const account = l.address.toLowerCase();
  if ((event === 'SignerAdded(address,bytes)' || event === 'SignerRemoved(address,bytes)') && l.topics[1]) {
    const w = l.data.slice(2);
    const length = Number(BigInt(`0x${w.slice(64, 128) || '0'}`));
    return { account, kind: event.startsWith('SignerAdded') ? 'add' : 'remove', ...signerInfo(`0x${l.topics[1].slice(-40)}`, `0x${w.slice(128, 128 + length * 2)}`) };
  }
  if (event === 'ECDSADisabled()') return { account, kind: 'disable' };
  if (event === 'Migrated(address)' && l.topics[1]) {
    const implementation = `0x${l.topics[1].slice(-40)}`.toLowerCase();
    return { account, implementation, implementationLabel: KNOWN[implementation] ?? null, kind: 'migrate' };
  }
  return null;
}

// Minimal ABI reader over the calldata body (hex without selector); offsets are in bytes.
function abiReader(body) {
  const word = (off) => body.slice(off * 2, off * 2 + 64);
  const uint = (off) => Number(BigInt(`0x${word(off) || '0'}`));
  return {
    address: (off) => `0x${word(off).slice(24)}`,
    bytes: (off) => `0x${body.slice((off + 32) * 2, (off + 32 + uint(off)) * 2)}`,
    uint,
    word: (off) => `0x${word(off)}`,
  };
}

// A lean-account signer update called by the account on itself (a SENDER frame or an ECDSA self-call): the new signer
// list, the proofs of setSigners4337 (each key's signature over setSignersHash, checked with its verifier), and whether
// it disables ECDSA (setSignersAndMigrate to the DeleGator SETSELFDELEGATEs to 0xef0101 on frame chains; disableECDSA
// sets the storage flag elsewhere, batched after setSigners4337 by execute).
function decodeSignerUpdate(sig, data) {
  const body = data.slice(10);
  const r = abiReader(body);
  const name = sig.replace(/\(.*$/u, '');
  const signers = sig.startsWith('disableECDSA') ? null : decodeSignerArray(body, r.uint(0)).map((x) => signerInfo(x.verifier, x.key));
  const proofs = sig.includes('bytes[]') ? decodeBytesArray(body, r.uint(32)).map((p, i) => ({ index: i, size: (p.length - 2) / 2 })) : null;
  return {
    disablesECDSA: name === 'disableECDSA' || name === 'setSignersAndMigrate',
    // setSigners4337 carries an ERC-7913 signature of setSignersHash per key; the others are authorised by the caller
    // alone.
    keyProof: proofs ? 'ERC-7913 signatures of setSignersHash' : null,
    name,
    proofs,
    replaces: name.startsWith('setSigners'),
    signers,
  };
}

function decodeInput(data) {
  const sig = FUNCTIONS[(data ?? '').slice(0, 10).toLowerCase()];
  if (!sig) return null;
  try {
    if (SIGNER_LIST_FUNCTIONS.includes(sig) || sig === 'disableECDSA()') return { args: [], signature: sig, signerUpdate: decodeSignerUpdate(sig, data) };
    if (sig === 'execute(bytes32,bytes)') return decodeBatch(data) ?? { args: ['(not a batch)'], signature: sig };
    // Decoded in full by analyzeRedemptions; its args are not shown as words.
    if (sig.startsWith('redeemDelegations(')) return { args: [], signature: sig };
  } catch {
    return { args: ['(could not decode)'], signature: sig };
  }
  const args = [];
  for (let i = 10; i + 64 <= data.length; i += 64) args.push(`0x${data.slice(i, i + 64)}`);
  return { args, signature: sig };
}

// The DeleGator's execute(bytes32,bytes) with a batch of calls, as Base chains disable ECDSA: setSigners4337 then
// disableECDSA, shown as one signer update.
function decodeBatch(data) {
  const body = data.slice(10);
  const r = abiReader(body);
  if (r.word(0).toLowerCase() !== BATCH_MODE) return null;
  const inner = r.bytes(r.uint(32)).slice(2);
  const ir = abiReader(inner);
  const base = ir.uint(0);
  const count = ir.uint(base);
  const calls = [];
  for (let i = 0; i < count; i++) {
    const off = base + 32 + ir.uint(base + 32 + i * 32);
    const callOff = off + ir.uint(off + 64);
    calls.push({ data: `0x${inner.slice((callOff + 32) * 2, (callOff + 32 + ir.uint(callOff)) * 2)}`, target: ir.address(off) });
  }
  const names = calls.map((c) => FUNCTIONS[c.data.slice(0, 10)] ?? c.data.slice(0, 10));
  const updates = calls.map((c, i) => (SIGNER_LIST_FUNCTIONS.includes(names[i]) || names[i] === 'disableECDSA()' ? decodeSignerUpdate(names[i], c.data) : null)).filter(Boolean);
  const signature = `execute(batch: ${names.map((n) => n.replace(/\(.*$/u, '')).join(', ')})`;
  if (!updates.length) return { args: calls.map((c, i) => `${names[i]} → ${c.target}`), signature };
  const list = updates.find((u) => u.signers);
  return {
    args: [],
    signature,
    signerUpdate: {
      ...(list ?? updates[0]),
      disablesECDSA: updates.some((u) => u.disablesECDSA),
      name: names.map((n) => n.replace(/\(.*$/u, '')).join(' + '),
    },
  };
}

// Deterministic deployer call (salt ‖ init code) deploying a known caveat enforcer, named by its CREATE2 address.
function decodeEnforcerDeploy(to, data) {
  const d = (data ?? '').toLowerCase();
  if (to !== DETERMINISTIC_DEPLOYER || d.length <= 2 + 64) return null;
  const address = create2Address(DETERMINISTIC_DEPLOYER, `0x${d.slice(2, 66)}`, `0x${d.slice(66)}`);
  const name = delegationFw.ENFORCERS[address];
  return name ? { args: [`${name} at ${address}`, `salt 0x${d.slice(2, 66)}`, `init code ${(d.length - 66) / 2} bytes`], signature: `deploy ${name}(salt, initCode)` } : null;
}

// PQ Lean DeleGator VERIFY frame: verifyFrame() targeting the sender, with no arguments.
function isVerifyFrame(f, sender) {
  return f.mode === 1 && (f.target ?? sender) === sender && (f.data ?? '').toLowerCase() === VERIFY_FRAME_SELECTOR;
}

function selector(sig) {
  return hex(keccak_256(new TextEncoder().encode(sig)).subarray(0, 4));
}

function topic(sig) {
  return hex(keccak_256(new TextEncoder().encode(sig)));
}

async function search(q) {
  if (/^0x[0-9a-f]{64}$/iu.test(q)) {
    if (await rpc('eth_getTransactionByHash', [q])) return { route: `tx/${q.toLowerCase()}` };
    return { route: `block/${q}` };
  }
  if (/^0x[0-9a-f]{40}$/iu.test(q)) return { route: `address/${q.toLowerCase()}` };
  if (/^\d+$/u.test(q)) return { route: `block/${q}` };
  throw new Error('Enter a tx hash, address or block number');
}

async function getTransaction(hash) {
  const [node, receipt, rawHex] = await Promise.all([
    rpc('eth_getTransactionByHash', [hash]),
    rpc('eth_getTransactionReceipt', [hash]),
    rpc('eth_getRawTransactionByHash', [hash]),
  ]);
  if (!node || !rawHex) throw new Error(`Transaction ${hash} not found`);
  const raw = fromHex(rawHex);
  const block = node.blockNumber ? await getBlockByNumber(Number(node.blockNumber)) : null;
  const type = raw[0] < 0x7f ? raw[0] : 0;
  if (type === 6) decodedCache.set(hash, decodeFrameTx(raw));

  const base = {
    ...summarize(node, block),
    blockHash: node.blockHash,
    effectiveGasPrice: BigInt(receipt?.effectiveGasPrice ?? 0),
    fee: BigInt(receipt?.gasUsed ?? 0) * BigInt(receipt?.effectiveGasPrice ?? 0),
    gasUsed: BigInt(receipt?.gasUsed ?? 0),
    payer: receipt?.payer?.toLowerCase() ?? node.from.toLowerCase(),
    pqMode,
    raw: rawHex,
    rawSize: raw.length,
    receiptStatus: receipt ? Number(receipt.status) : null,
  };
  const logs = decodeLogs(receipt?.logs);
  const from = node.from.toLowerCase();
  const fromCode = await rpc('eth_getCode', [from, 'latest']);
  // Frame tx receipts repeat the frame logs at the top level; fall back to the frame receipts if they don't.
  const allLogs = logs.length ? logs : (receipt?.frameReceipts ?? []).flatMap((r) => decodeLogs(r.logs));
  const ecdsa = {
    // Current state only: the node does not keep historical state.
    senderNow: parseDelegation(fromCode),
    disabledInTx: allLogs.some((l) => l.event === 'ECDSADisabled()'),
  };
  // A disable without the event: the sender's code turned into 0xef0101 in this tx's block (default-code set-delegate).
  if (!ecdsa.disabledInTx && ecdsa.senderNow?.ecdsaDisabled && receipt?.blockNumber && Number(receipt.status) === 1) {
    const block = Number(receipt.blockNumber);
    const [before, after] = await Promise.all([block - 1, block].map((b) => rpc('eth_getCode', [from, `0x${b.toString(16)}`]).catch(() => null)));
    if (before !== null && after?.toLowerCase().startsWith(DELEGATION_PREFIX_ECDSA_DISABLED) && !before.toLowerCase().startsWith(DELEGATION_PREFIX_ECDSA_DISABLED)) {
      ecdsa.disabledInTx = true;
      ecdsa.disabledVia = before === '0x' ? 'default-code' : 'code';
    }
  }
  if (type === BASE_TX_TYPE || type === MONAD_TX_TYPE) {
    const pqTx = type === BASE_TX_TYPE ? await analyzeBaseTx(raw, node, receipt) : analyzeMonadTx(raw, node, receipt);
    return { ...base, ecdsa, signerChanges: summarizeSignerLogs(allLogs), logs, ...pqTx };
  }
  if (type !== 6) {
    let signature = null;
    try {
      // Base EIP-8130 (0x79) and Monad (0x40) transactions are not decoded: their signatures differ from types 0-4.
      if (type !== BASE_TX_TYPE && type !== MONAD_TX_TYPE) signature = analyzeEcdsaTx(raw, from);
    } catch (error) {
      signature = { error: String(error?.message ?? error), scheme: 'ECDSA secp256k1' };
    }
    return {
      ...base,
      authorizations:
        signature?.authorizations ??
        (node.authorizationList ?? []).map((a) => ({
          address: a.address.toLowerCase(),
          addressLabel: KNOWN[a.address.toLowerCase()] ?? null,
          chainId: Number(a.chainId),
          nonce: Number(a.nonce),
        })),
      ecdsa,
      ecdsaSignature: signature,
      signerChanges: summarizeSignerLogs(allLogs),
      gasLimit: BigInt(node.gas),
      input: node.input,
      inputDecoded: decodeInput(node.input) ?? decodeEnforcerDeploy(node.to?.toLowerCase(), node.input),
      logs,
      maxFeePerGas: node.maxFeePerGas ? BigInt(node.maxFeePerGas) : null,
      maxPriorityFeePerGas: node.maxPriorityFeePerGas ? BigInt(node.maxPriorityFeePerGas) : null,
      redeem: await analyzeRedemptions(node.to?.toLowerCase(), node.input, from),
    };
  }
  const frameTx = await analyzeFrameTx(raw, node, receipt);
  return { ...base, ecdsa, signerChanges: summarizeSignerLogs(allLogs, frameTx.deployedAccount), ...frameTx };
}

// Lean-account effects of a transaction: the account its deploy frame created, signers added and removed, ECDSA
// disabled and migrations (events).
function summarizeSignerLogs(logs, deployedAccount = null) {
  const decoded = logs.map((l) => l.decoded).filter(Boolean);
  if (!decoded.length && !deployedAccount) return null;
  return {
    added: decoded.filter((d) => d.kind === 'add'),
    created: deployedAccount ? [deployedAccount] : [],
    disabled: decoded.filter((d) => d.kind === 'disable'),
    migrated: decoded.filter((d) => d.kind === 'migrate'),
    removed: decoded.filter((d) => d.kind === 'remove'),
  };
}

async function analyzeFrameTx(raw, node, receipt) {
  const tx = decodeFrameTx(raw);
  const sender = tx.sender;
  const signedHash = sigHash(tx);
  const frameReceipts = receipt?.frameReceipts ?? [];

  // Latest state: the node may not keep historical state.
  const accountCode = await rpc('eth_getCode', [sender, 'latest']);
  const delegation = await getDelegation(sender, accountCode);
  const senderProxy = parseProxy(accountCode);
  const deployFrame = tx.frames.find((f) => f.mode === 0 && f.target === DETERMINISTIC_DEPLOYER);
  const deployAccount = deployFrame ? decodeDeployFrame(deployFrame.data) : null;

  const proofs = await Promise.all(tx.frames.filter((f) => f.mode === MODE_PROOF).map((f) => analyzeProof(f, sender, signedHash)));
  // SENDER frames calling redeemDelegations: the sender is msg.sender at the DelegationManager, i.e. the redeemer.
  const redemptions = new Map();
  for (const f of tx.frames.filter((x) => x.mode === 2)) {
    const r = await analyzeRedemptions(f.target ?? sender, f.data, sender, proofs, f.index);
    if (r) redemptions.set(f.index, r);
  }
  const verifications = await Promise.all(
    tx.frames
      .filter((f) => isVerifyFrame(f, sender))
      .map((f) => analyzeVerifyFrame(f, sender, signedHash, proofs, { deployAccount, delegation, senderProxy })),
  );

  const frames = tx.frames.map((f) => {
    const r = frameReceipts[f.index];
    const target = f.target ?? sender;
    const redeem = redemptions.get(f.index) ?? null;
    const proof = proofs.find((p) => p.frameIndex === f.index) ?? null;
    const proves = proof?.proves?.length ? ` (${proof.proves.map((x) => `${x.label} signature`).join(', ')})` : '';
    return {
      approval: f.mode === 1 ? approvalName(f.flags) : null,
      atomicBatch: Boolean(f.flags & 0x4),
      data: f.data,
      dataSize: (f.data.length - 2) / 2,
      describe: redeem ? describeRedemptions(redeem) : `${describeFrame(f, target, sender)}${proves}`,
      executionGas: f.executionGas,
      flags: f.flags,
      index: f.index,
      dataDecoded: f.mode === MODE_PROOF ? null : f === deployFrame && deployAccount ? { args: [], deployAccount, signature: 'deploy(salt, initCode)' } : (decodeInput(f.data) ?? decodeEnforcerDeploy(target, f.data)),
      logs: decodeLogs(r?.logs),
      mode: f.mode,
      modeName: MODES[f.mode] ?? `MODE(${f.mode})`,
      proof,
      receipt: r
        ? {
            executionGasUsed: Number(r.executionGasUsed ?? r.gasUsed),
            gasUsed: Number(r.gasUsed),
            stateGasUsed: Number(r.stateGasUsed ?? 0),
            status: Number(r.status),
          }
        : null,
      redeem,
      stateGas: f.stateGas,
      target,
      targetIsSender: !f.target,
      targetLabel: target === sender ? 'sender' : (KNOWN[target] ?? null),
      value: f.value,
      verification: verifications.find((v) => v.frameIndex === f.index) ?? null,
    };
  });

  return {
    accountCodeSize: (accountCode.length - 2) / 2,
    blobVersionedHashes: tx.blobVersionedHashes,
    checks: {
      hashMatches: txHash(tx) === node.hash.toLowerCase(),
      nodeAgrees: nodeAgrees(tx, node),
      reencodeMatchesRaw: hex(reencode(tx)) === hex(raw),
    },
    delegation,
    // The account the deploy frame created, if it succeeded.
    deployedAccount: deployAccount && frameReceipts[deployFrame.index] && Number(frameReceipts[deployFrame.index].status) === 1 ? deployAccount : null,
    frames,
    gasLimit: BigInt(node.gas ?? 0),
    maxFee: tx.maxFee,
    maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
    nonceKeys: tx.nonceKeys,
    proofs,
    sigHash: hex(signedHash),
    validationPrefix: analyzeValidationPrefix(tx.frames, sender, Number(tx.chainId), frameReceipts),
    verifications,
    witnessHash: hex(witnessHash(tx)),
  };
}

// PROOF frame: data = key (32) ‖ msg (32, zero → the sig hash) ‖ proof, target = the verifier. A failing claim makes
// the whole transaction invalid, so an included transaction's claims were all accepted by the node; we check them
// again locally where we have a verifier, with a negative control over the message with one bit flipped.
async function analyzeProof(f, sender, signedHash) {
  const verifier = f.target ?? sender;
  const v = VERIFIERS[verifier];
  const { key, msg, proof } = f.claim;
  const msgIsSigHash = /^0x0{64}$/u.test(msg);
  const message = msgIsSigHash ? signedHash : fromHex(msg);
  const entry = {
    algorithm: v?.name ?? null,
    executionGas: f.executionGas,
    frameIndex: f.index,
    key,
    keyText: v?.keyText ?? null,
    layout: v ? v.layout(proof.length).map(([name, size]) => ({ name, size })) : [{ name: 'proof', size: proof.length }],
    msg,
    msgIsSigHash,
    poc: Boolean(v?.poc),
    proof: hex(proof),
    proofSize: proof.length,
    protocolVerifier: Boolean(v),
    resolvedMsg: hex(message),
    verifier,
    verifierGas: v?.gas ?? null,
    verifierLabel: KNOWN[verifier] ?? null,
  };
  // Public keys carried in the proof rather than in the key.
  if (v && verifier.endsWith('81a4') && proof.length > 1952) entry.publicKey = hex(proof.subarray(0, 1952));
  if (v && verifier.endsWith('81a3') && proof.length > 36) entry.publicKey = hex(proof.subarray(0, 36));
  if (!v?.verify) return { ...entry, tamperedVerifies: null, verificationError: null, localVerifier: v?.verifier ?? null, verifies: null };
  const tampered = Uint8Array.from(message);
  tampered[0] ^= 1;
  try {
    const keyBytes = fromHex(key);
    return {
      ...entry,
      tamperedVerifies: Boolean(v.verify(keyBytes, tampered, proof)),
      verificationError: null,
      localVerifier: v.verifier,
      verifies: Boolean(v.verify(keyBytes, message, proof)),
    };
  } catch (error) {
    return { ...entry, tamperedVerifies: null, verificationError: String(error?.message ?? error), localVerifier: v.verifier, verifies: false };
  }
}

// 0x81a1: key = signer address left-padded, proof = v (0/1) ‖ r ‖ s, low-s.
function verifySecp256k1Claim(key, msg, proof) {
  if (proof.length !== 65 || proof[0] > 1) return false;
  const r = toBigInt(proof.subarray(1, 33));
  const s = toBigInt(proof.subarray(33));
  if (s > SECP256K1_HALF_N) return false;
  const { address } = recoverAddress(msg, r, s, proof[0]);
  return address !== null && hex(key) === `0x${address.slice(2).padStart(64, '0')}`;
}

// 0x81a4 (PoC): key = keccak256(pk), proof = pk (1952) ‖ sig (3309), FIPS 204 ML-DSA-65 with an empty context.
function verifyMlDsaClaim(key, msg, proof) {
  if (proof.length !== 1952 + 3309) return false;
  const publicKey = proof.subarray(0, 1952);
  return hex(keccak_256(publicKey)) === hex(key) && ml_dsa65.verify(proof.subarray(1952), msg, publicKey);
}

// 0x81a3: key = keccak256(pk), proof = pk (PK.seed ‖ PK.root) ‖ signature, msg zero-padded to the scheme's message size,
// verified with the spec's reference crate built to WebAssembly (lean-sphincs-verifier/build.sh).
function verifyLeanSphincsClaim(key, msg, proof) {
  const { exports: e } = getLeanSphincs();
  const publicKeySize = e.public_key_size();
  if (msg.length !== 32 || proof.length !== publicKeySize + e.signature_size()) return false;
  const publicKey = proof.subarray(0, publicKeySize);
  if (hex(keccak_256(publicKey)) !== hex(key)) return false;
  const message = new Uint8Array(e.message_size());
  message.set(msg);
  const pointers = [publicKey, message, proof.subarray(publicKeySize)].map((bytes) => {
    const pointer = e.alloc(bytes.length);
    new Uint8Array(e.memory.buffer).set(bytes, pointer);
    return [pointer, bytes.length];
  });
  try {
    return e.verify_signature(...pointers.map(([pointer]) => pointer)) === 1;
  } finally {
    for (const [pointer, length] of pointers) e.dealloc(pointer, length);
  }
}

// The protocol verifier proof of a signer's ERC-7913 signature: the public key followed by the signature for a
// public-key signer (LeanSphincsVerifier), else the signature itself.
function signerProof(signer, signature) {
  return SIGNER_VERIFIERS[signer.verifier]?.publicKeyLength ? new Uint8Array([...fromHex(signer.key), ...signature]) : signature;
}

let chainIdPromise = null;
function getChainId() {
  chainIdPromise ??= rpc('eth_chainId', []).then(Number);
  return chainIdPromise;
}

let leanSphincs = null;
function getLeanSphincs() {
  leanSphincs ??= new WebAssembly.Instance(
    new WebAssembly.Module(readFileSync(join(import.meta.dirname, 'lib/lean-sphincs-verifier.wasm'))),
    {},
  );
  return leanSphincs;
}

// PQ Lean DeleGator VERIFY frame: verifyFrame() → for each signer in the sender's own storage, its verifier's
// frameClaim(key) = (protocol verifier, frame key) must be proven over the sig hash (HASCLAIM) by a PROOF frame of this
// transaction; an ECDSA delegation without signers needs the claim (0x81a1, pad32(sender)) instead. Then
// APPROVE(flags). We match each claim to its PROOF frame, read the signers (current state) and, for a deployed PQ
// account, check that the sender is the CREATE2 address of the deterministic deployer for its first signer.
async function analyzeVerifyFrame(f, sender, signedHash, proofs, { deployAccount, delegation, senderProxy }) {
  const lean = await readLeanAccount(sender);
  const signers = lean?.signers ?? [];
  const ecdsaDelegation = Boolean(delegation && !delegation.ecdsaDisabled);
  const claims = (signers.length ? signers : ecdsaDelegation && lean ? [implicitEcdsaClaim(sender)] : []).map((c) => {
    const proof = proofs.find((p) => p.verifier === c.frameVerifier && p.key === c.frameKey && p.resolvedMsg === hex(signedHash));
    return { ...c, proofFrame: proof?.frameIndex ?? null, proofVerifies: proof?.verifies ?? null };
  });
  const bound = deployAccount?.signer ?? signers[0] ?? null;
  const derivedAddress = delegation || !bound?.frameKey ? null : pqAccountAddress(deployAccount?.delegator ?? senderProxy?.implementation ?? PQ_DELEGATOR, bound.verifier, bound.key);
  return {
    allClaimsProven: claims.length > 0 && claims.every((c) => c.proofFrame !== null && c.proofVerifies !== false),
    approval: approvalName(f.flags),
    claims,
    delegation,
    deployFrame: deployAccount,
    deployFrameBindsKey: deployAccount ? deployAccount.account === sender && signers.some((x) => x.verifier === deployAccount.signer.verifier && x.key === deployAccount.signer.key) : null,
    derivedAddress,
    derivedAddressMatchesSender: derivedAddress === sender,
    ecdsaDisabled: lean?.ecdsaDisabled ?? null,
    frameIndex: f.index,
    isLeanAccount: Boolean(lean),
    senderProxy,
    signerCount: signers.length,
  };
}

// The transaction's public-mempool validation prefix, classified as geth's framepool ClassifyPrefix does: leading
// PROOF frames, an optional expiry VERIFY (zero flags, 8-byte deadline) right after them, an optional deploy (DEFAULT,
// zero flags), then the sender's VERIFY approving execution + payment, or execution followed by a payment VERIFY.
// Every frame up to that payment approval counts against the caps on declared execution and state gas, together; no
// frame of the prefix may be in an atomic batch and no VERIFY may follow it. Mempool policy only, not consensus: an
// included transaction may exceed it (e.g. sent to the block builder directly).
function analyzeValidationPrefix(frames, sender, chainId, frameReceipts) {
  const maxExecutionGas = MAX_VERIFY_GAS[chainId] ?? DEFAULT_MAX_VERIFY_GAS;
  const roles = new Map();
  const problems = [];
  let start = 0;
  while (start < frames.length && frames[start].mode === MODE_PROOF) roles.set(start, 'proof'), start++;
  const proofFrames = start;
  frames.forEach((f, i) => {
    if (f.mode !== 1 || f.target !== EXPIRY_VERIFIER) return;
    if (i !== proofFrames || f.flags !== 0 || (f.data.length - 2) / 2 !== 8) problems.push(`frame ${i}: expiry must follow the proof frames with zero flags and an 8-byte deadline`);
    roles.set(i, 'expiry');
    start = i + 1;
  });
  if (start < frames.length && frames[start].mode === 0 && frames[start].flags === 0) roles.set(start, 'deploy'), start++;
  let end = -1;
  if (start >= frames.length) problems.push('missing sender verification');
  else if (frames[start].mode !== 1 || (frames[start].target ?? sender) !== sender) problems.push(`frame ${start}: sender verification must be a VERIFY targeting the sender`);
  else if (frames[start].flags === (APPROVE_EXECUTION | APPROVE_PAYMENT)) roles.set(start, 'verify (execution + payment)'), end = start;
  else if (frames[start].flags === APPROVE_EXECUTION) {
    roles.set(start, 'verify (execution)');
    const pay = frames[start + 1];
    if (!pay || pay.mode !== 1 || pay.flags !== APPROVE_PAYMENT) problems.push(`frame ${start + 1}: missing payment verification`);
    else roles.set(start + 1, 'verify (payment)'), end = start + 1;
  } else problems.push(`frame ${start}: invalid sender verification flags 0x${frames[start].flags.toString(16)}`);
  // Without a recognised shape, show the frames up to where classification stopped.
  const last = end >= 0 ? end : Math.min(start, frames.length - 1);
  let executionGas = 0;
  let stateGas = 0;
  const rows = frames.slice(0, last + 1).map((f, i) => {
    executionGas += Number(f.executionGas);
    stateGas += Number(f.stateGas);
    const r = frameReceipts[i];
    if (f.flags & ATOMIC_BATCH_FLAG) problems.push(`frame ${i}: atomic batch in validation prefix`);
    return {
      cumulativeExecutionGas: executionGas,
      cumulativeStateGas: stateGas,
      executionGas: Number(f.executionGas),
      executionGasUsed: r ? Number(r.executionGasUsed ?? r.gasUsed) : null,
      index: i,
      modeName: MODES[f.mode] ?? `MODE(${f.mode})`,
      overExecution: executionGas > maxExecutionGas,
      overState: stateGas > MAX_VERIFY_STATE_GAS,
      role: roles.get(i) ?? null,
      stateGas: Number(f.stateGas),
      stateGasUsed: r ? Number(r.stateGasUsed ?? 0) : null,
    };
  });
  if (end >= 0) frames.slice(end + 1).forEach((f, j) => f.mode === 1 && problems.push(`frame ${end + 1 + j}: VERIFY after validation prefix`));
  const executionGasUsed = rows.every((r) => r.executionGasUsed !== null) ? rows.reduce((sum, r) => sum + r.executionGasUsed, 0) : null;
  const stateGasUsed = rows.every((r) => r.stateGasUsed !== null) ? rows.reduce((sum, r) => sum + r.stateGasUsed, 0) : null;
  return {
    end,
    executionGas,
    executionGasUsed,
    maxExecutionGas,
    maxStateGas: MAX_VERIFY_STATE_GAS,
    overExecution: executionGas > maxExecutionGas,
    overState: stateGas > MAX_VERIFY_STATE_GAS,
    payer: end >= 0 ? (frames[end].target ?? sender) : null,
    problems,
    recognised: end >= 0,
    rows,
    stateGas,
    stateGasUsed,
    valid: end >= 0 && !problems.length && executionGas <= maxExecutionGas && stateGas <= MAX_VERIFY_STATE_GAS,
  };
}

// redeemDelegations calldata (Delegation Framework), decoded in full: each delegation chain (leaf → root) with its
// caveats, its EIP-712 hash recomputed locally and cross-checked with the DelegationManager's getDelegationHash, and its
// signature: ECDSA recovered over the typed data hash, lean-account's claim signature 0x01 whose delegator signers'
// claims must all be proven over its message hash of the typed hash by PROOF frames of this tx, or lean-account signer
// signatures checked locally. Matching PROOF frames get a `proves` link back. Returns null when the data is not redeemDelegations or does not decode.
async function analyzeRedemptions(target, data, redeemer, proofs = [], frameIndex = null) {
  if (!target || !(data ?? '').toLowerCase().startsWith(delegationFw.REDEEM_DELEGATIONS_SELECTOR)) return null;
  let decoded;
  try {
    decoded = delegationFw.decodeRedeemDelegations(data);
  } catch (error) {
    console.warn(`Could not decode redeemDelegations: ${error?.message ?? error}`);
    return null;
  }
  const delegations = decoded.redemptions.flatMap((r) => r.delegations);
  const [domainResult, ...hashResults] = await rpcBatch([
    ['eth_call', [{ data: delegationFw.GET_DOMAIN_HASH_SELECTOR, to: target }, 'latest']],
    ...delegations.map((d) => ['eth_call', [{ data: delegationFw.getDelegationHashCalldata(d), to: target }, 'latest']]),
  ]).catch(() => []);
  const domainHash = /^0x[0-9a-f]{64}$/iu.test(domainResult ?? '') ? domainResult.toLowerCase() : null;
  const onChainHashes = new Map(delegations.map((d, i) => [d, /^0x[0-9a-f]{64}$/iu.test(hashResults[i] ?? '') ? hashResults[i].toLowerCase() : null]));

  const sigs = new Map(delegations.map((d) => [d, delegationFw.decodeDelegationSignature(d.signature)]));

  const multiple = decoded.redemptions.length > 1;
  const redemptions = await Promise.all(
    decoded.redemptions.map(async (r) => {
      const chain = await Promise.all(
        r.delegations.map(async (d, i) => {
          const parent = r.delegations[i + 1] ?? null;
          const typedHash = domainHash ? delegationFw.typedDataHash(domainHash, d.hash) : null;
          const messageHash = typedHash ? delegationFw.messageHash(d.delegator, await getChainId(), typedHash) : null;
          const label = `delegation #${i}${multiple ? ` of redemption ${r.index}` : ''}`;
          const signature = await analyzeDelegationSignature(sigs.get(d), d, typedHash, messageHash, proofs);
          for (const p of signature.proofs ?? []) {
            p.proves = [...(p.proves ?? []), { delegationIndex: i, delegator: d.delegator, delegatorLabel: KNOWN[d.delegator] ?? null, frameIndex, label, redemptionIndex: r.index }];
          }
          return {
            ...d,
            authorityMatchesParent: parent ? d.authority === parent.hash : null,
            caveats: d.caveats.map((c) => ({ ...c, enforcerLabel: c.enforcerName ?? KNOWN[c.enforcer] ?? null })),
            delegateAllowed: i === 0 ? d.delegate === redeemer || d.delegate === delegationFw.ANY_DELEGATE : d.delegate === r.delegations[i - 1].delegator || d.delegate === delegationFw.ANY_DELEGATE,
            delegateIsAny: d.delegate === delegationFw.ANY_DELEGATE,
            delegateLabel: d.delegate === redeemer ? 'redeemer' : (KNOWN[d.delegate] ?? null),
            delegatorLabel: KNOWN[d.delegator] ?? null,
            encoded: undefined,
            hashOnChain: onChainHashes.get(d) ?? null,
            index: i,
            isRoot: d.authority === delegationFw.ROOT_AUTHORITY,
            label,
            position: r.delegations.length === 1 ? 'leaf · root' : i === 0 ? 'leaf' : parent ? 'intermediate' : 'root',
            rootIsLast: parent ? d.authority !== delegationFw.ROOT_AUTHORITY : d.authority === delegationFw.ROOT_AUTHORITY,
            signature: { ...signature, proofs: undefined, raw: d.signature },
            messageHash,
            typedHash,
          };
        }),
      );
      // The DelegationManager has the root delegator (or, with no delegations, the redeemer) execute the calls.
      const executor = chain.length ? chain[chain.length - 1].delegator : redeemer;
      return {
        delegations: chain,
        executions: r.executions.map((e) => ({ ...e, targetLabel: KNOWN[e.target] ?? null })),
        executor,
        executorLabel: KNOWN[executor] ?? null,
        index: r.index,
        mode: r.mode,
      };
    }),
  );
  return {
    domainHash,
    isDelegationManager: Boolean(domainHash) || [DELEGATION_MANAGER, HEGOTA_DELEGATION_MANAGER, CANONICAL_DELEGATION_MANAGER].includes(target),
    redeemer,
    redeemerLabel: KNOWN[redeemer] ?? null,
    redemptions,
    target,
    targetLabel: KNOWN[target] ?? (domainHash ? 'DelegationManager' : null),
  };
}

// A delegation signature, checked against the delegator's lean signers (current state): an ECDSA signer recovered over
// the typed data hash; lean-account's claim signature 0x01 linked to the PROOF frames proving each signer's claim over
// the delegator's message hash of the typed hash; or per-signer ERC-7913 signatures of the message hash verified
// locally with the signer's protocol verifier.
async function analyzeDelegationSignature(sig, d, typedHash, messageHash, proofs) {
  if (sig.kind === 'ecdsa') {
    const v = sig.v >= 27 ? sig.v - 27 : sig.v;
    const recovered = typedHash && v <= 1 ? recoverAddress(fromHex(typedHash), BigInt(sig.r), BigInt(sig.s), v) : { address: null, error: typedHash ? `bad v ${sig.v}` : 'no domain hash' };
    const lean = await readLeanAccount(d.delegator);
    return { ...sig, algorithm: 'secp256k1 (ECDSA)', ecdsaDisabled: lean?.ecdsaDisabled ?? null, lowS: BigInt(sig.s) <= SECP256K1_HALF_N, recovered: recovered.address, recoveryError: recovered.error, signerMatchesDelegator: recovered.address === d.delegator };
  }
  if (sig.kind !== 'frameClaim' && sig.kind !== 'signers') return sig;
  const lean = await readLeanAccount(d.delegator);
  const signers = lean?.signers ?? [];
  if (sig.kind === 'frameClaim') {
    const matched = [];
    const claims = signers.map((c) => {
      const proof = messageHash ? proofs.find((p) => p.verifier === c.frameVerifier && p.key === c.frameKey && p.resolvedMsg === messageHash) : null;
      if (proof) matched.push(proof);
      return { ...c, proofFrame: proof?.frameIndex ?? null, proofVerifies: proof?.verifies ?? null };
    });
    return {
      ...sig,
      algorithm: claims.map((c) => c.algorithm).filter(Boolean).join(' + ') || null,
      allClaimsProven: claims.length > 0 && claims.every((c) => c.proofFrame !== null && c.proofVerifies !== false),
      claims,
      isLeanAccount: Boolean(lean),
      proofFrames: matched.map((p) => ({ frameIndex: p.frameIndex, verifies: p.verifies })),
      messageHash,
      proofs: matched,
    };
  }
  const checks = signers.map((c, i) => {
    const proof = sig.proofs[i] ? signerProof(c, fromHex(sig.proofs[i])) : null;
    const v = VERIFIERS[c.frameVerifier];
    if (!proof || !messageHash || !v?.verify || !c.frameKey) return { ...c, proofSize: proof?.length ?? 0, verificationError: proof ? (messageHash ? 'no local verifier' : 'no domain hash') : 'missing signature', verifies: false };
    try {
      return { ...c, localVerifier: v.verifier, proofSize: proof.length, verificationError: null, verifies: Boolean(v.verify(fromHex(c.frameKey), fromHex(messageHash), proof)) };
    } catch (error) {
      return { ...c, localVerifier: v.verifier, proofSize: proof.length, verificationError: String(error?.message ?? error), verifies: false };
    }
  });
  return {
    ...sig,
    algorithm: checks.map((c) => c.algorithm).filter(Boolean).join(' + ') || null,
    checks,
    countMatches: checks.length === sig.proofs.length,
    isLeanAccount: Boolean(lean),
    verifies: checks.length > 0 && checks.length === sig.proofs.length && checks.every((c) => c.verifies),
  };
}

function describeRedemptions(r) {
  const n = r.redemptions.reduce((sum, x) => sum + x.delegations.length, 0);
  const execs = r.redemptions.flatMap((x) => x.executions);
  const what = execs.length === 1 ? (execs[0].callData === '0x' ? `send ${formatEth(execs[0].value) || '0'} ETH` : execs[0].describe) : `${execs.length} executions`;
  return `Redeem ${n} delegation${n === 1 ? '' : 's'} → ${r.targetLabel ?? 'DelegationManager'}: ${what}`;
}

// Base transaction (EIP-8130, type 0x79). The node authenticates sender_auth = authenticator ‖ data (geth
// core/pq_base.go): the native secp256k1 authenticator (address 1) recovers the sender from data = r ‖ s ‖ v while its
// ECDSA key is enabled; the sender itself as authenticator takes uint16_be(length) ‖ ERC-7913 signature per signer of
// the sender's lean-account signers, each checked by a capped verify STATICCALL to the signer's verifier. We verify the
// signatures locally against the signers (current state).
async function analyzeBaseTx(raw, node, receipt) {
  const tx = baseTx.decodeBaseTx(raw);
  const from = node.from.toLowerCase();
  const sender = tx.sender ?? from;
  const signedHash = baseTx.signingHash(tx);
  const payloadBytes = new Uint8Array([9, 10, 11].flatMap((i) => [...rlp.encode(tx.payload[i])]));
  const calls = tx.calls.flat();
  const zeroBytes = payloadBytes.filter((b) => b === 0).length;
  const firstCallCost = calls[0]?.to && calls[0].to !== sender ? BASE_TX_FIRST_CALL_COST : 0n;
  const valueTransfers = calls.filter((c) => c.value > 0n && c.to !== sender).length;
  const auth = await analyzeBaseAuth(tx, sender, signedHash);
  const delegation = await getDelegation(sender, await rpc('eth_getCode', [sender, 'latest']));
  return {
    accountChanges: tx.accountChanges,
    baseTx: {
      calls: tx.calls.map((phase) => phase.map((c) => describeCall(c, sender))),
      chainId: tx.chainId,
      metadata: tx.metadata,
      nonceKey: tx.nonceKey,
      nonceSequence: tx.nonceSequence,
      payer: tx.payer,
      payerAuth: tx.payerAuth,
      payerAuthSize: (tx.payerAuth.length - 2) / 2,
      sender: tx.sender,
      senderAuth: hex(tx.senderAuth),
      senderAuthSize: tx.senderAuth.length,
      validAfter: tx.validAfter,
      validBefore: tx.validBefore,
    },
    checks: {
      hashMatches: baseTx.txHash(raw) === node.hash.toLowerCase(),
      nodeAgrees: baseNodeAgrees(tx, node),
      reencodeMatchesRaw: hex(baseTx.reencode(tx)) === hex(raw),
      senderAuthVerifies: auth.verifies,
      senderMatchesFrom: sender === from,
    },
    delegation,
    gasLimit: tx.gasLimit,
    intrinsicGas: {
      authCost: auth.kind === 'k1' ? BASE_TX_K1_AUTH_COST : null,
      authCostText: auth.kind === 'k1' ? 'native secp256k1 authenticator' : `signer verify STATICCALL gas + ${BASE_TX_AUTH_OVERHEAD}`,
      base: BASE_TX_BASE_COST,
      firstCall: firstCallCost,
      payload: BigInt(zeroBytes * 4 + (payloadBytes.length - zeroBytes) * 16),
      payloadSize: payloadBytes.length,
      static: BASE_TX_BASE_COST + BigInt(zeroBytes * 4 + (payloadBytes.length - zeroBytes) * 16) + firstCallCost + BigInt(valueTransfers) * BASE_TX_VALUE_TRANSFER_COST,
      valueTransfers: BigInt(valueTransfers) * BASE_TX_VALUE_TRANSFER_COST,
    },
    maxFeePerGas: tx.maxFeePerGas,
    maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
    receiptGasUsed: BigInt(receipt?.gasUsed ?? 0),
    senderAuth: auth,
    signingHash: hex(signedHash),
    signingPayload: '0x79 ‖ 0x00 ‖ rlp([chain_id … payer])',
    signingPayloadSize: baseTx.signingPayload(tx).length,
  };
}

async function analyzeBaseAuth(tx, sender, signedHash) {
  const split = baseTx.splitSenderAuth(tx.senderAuth);
  if (!split) return { error: 'sender_auth is shorter than an authenticator address', kind: 'invalid', size: tx.senderAuth.length, verifies: false };
  const { authenticator, data } = split;
  const lean = await readLeanAccount(sender);
  const entry = {
    authenticator,
    authenticatorLabel: authenticator === sender ? 'sender (lean-account signers)' : (KNOWN[authenticator] ?? null),
    dataSize: data.length,
    ecdsaDisabled: lean?.ecdsaDisabled ?? null,
    size: tx.senderAuth.length,
  };
  if (authenticator === K1_AUTHENTICATOR) {
    if (data.length !== 65) return { ...entry, algorithm: 'secp256k1 (ECDSA)', error: 'expected r ‖ s ‖ v (65 bytes)', kind: 'k1', verifies: false };
    const r = toBigInt(data.subarray(0, 32));
    const s = toBigInt(data.subarray(32, 64));
    const v = data[64];
    const recovered = v === 27 || v === 28 ? recoverAddress(signedHash, r, s, v - 27) : { address: null, error: `v must be 27 or 28, got ${v}` };
    return {
      ...entry,
      algorithm: 'secp256k1 (ECDSA)',
      kind: 'k1',
      layout: [{ name: 'r', size: 32 }, { name: 's', size: 32 }, { name: 'v', size: 1 }],
      localVerifier: '@noble/curves secp256k1',
      lowS: s <= SECP256K1_HALF_N,
      onChainPath: 'native secp256k1: ecrecover(signing hash, v, r, s) = sender, refused once the sender disabled ECDSA (PQLeanDeleGator storage flag)',
      r: word32(r),
      recovered: recovered.address,
      recoveryError: recovered.error,
      s: word32(s),
      v,
      verifies: recovered.address === sender && entry.ecdsaDisabled !== true,
    };
  }
  if (authenticator !== sender) return { ...entry, error: 'unknown authenticator (neither address 1 nor the sender)', kind: 'unknown', verifies: false };
  const signers = lean?.signers ?? [];
  const chunks = delegationFw.splitSignerSignatures(data) ?? [];
  const checks = signers.map((c, i) => {
    const proof = chunks[i] ? signerProof(c, chunks[i]) : null;
    const v = VERIFIERS[c.frameVerifier];
    const base = { ...c, proofSize: proof?.length ?? 0, publicKey: proof && c.frameVerifier?.endsWith('81a4') && proof.length > 1952 ? hex(proof.subarray(0, 1952)) : proof && c.frameVerifier?.endsWith('81a3') && proof.length > 36 ? hex(proof.subarray(0, 36)) : null };
    if (!proof || !v?.verify || !c.frameKey) return { ...base, localVerifier: v?.verifier ?? null, tamperedVerifies: null, verificationError: proof ? 'no local verifier' : 'missing signature', verifies: false };
    const tampered = Uint8Array.from(signedHash);
    tampered[0] ^= 1;
    try {
      const key = fromHex(c.frameKey);
      return { ...base, localVerifier: v.verifier, tamperedVerifies: Boolean(v.verify(key, tampered, proof)), verificationError: null, verifies: Boolean(v.verify(key, signedHash, proof)) };
    } catch (error) {
      return { ...base, localVerifier: v.verifier, tamperedVerifies: null, verificationError: String(error?.message ?? error), verifies: false };
    }
  });
  return {
    ...entry,
    algorithm: checks.map((c) => c.algorithm).filter(Boolean).join(' + ') || null,
    checks,
    countMatches: checks.length === chunks.length,
    kind: 'lean',
    layout: chunks.flatMap((p, i) => [{ name: `length ${i}`, size: 2 }, { name: `signature ${i}`, size: p.length }]),
    onChainPath: 'per signer in the sender’s storage: verifier.verify(key, signing hash, signature) STATICCALL → ERC-7913 magic value',
    tamperedVerifies: checks.some((c) => c.tamperedVerifies) || null,
    verifies: checks.length > 0 && checks.length === chunks.length && checks.every((c) => c.verifies),
  };
}

// Monad native transaction (type 0x40): an ECDSA SIGNATURE feature recovers the sender; a FLEX_AUTH feature carries a
// scheme ID, public key and signature over the signing payload, and the sender (SENDER feature) must be
// keccak256(scheme_id ‖ pk)[12:]. Both are checked locally.
function analyzeMonadTx(raw, node, receipt) {
  const tx = monadTx.decodeMonadTx(raw);
  const from = node.from.toLowerCase();
  const signedHash = monadTx.signingHash(tx);
  let auth;
  if (tx.flex) {
    const { authData, publicKey, scheme } = tx.flex;
    const expected = monadTx.SCHEMES[scheme] ?? null;
    const verifier = MONAD_SCHEME_VERIFIERS[scheme] ?? null;
    const derivedAddress = monadTx.flexAddress(scheme, publicKey);
    auth = {
      algorithm: expected?.name ?? null,
      derivedAddress,
      derivedMatchesFrom: derivedAddress === from,
      derivedMatchesSender: derivedAddress === tx.sender,
      expectedPublicKeySize: expected?.publicKeySize ?? null,
      expectedSignatureSize: expected?.signatureSize ?? null,
      kind: 'flex',
      layout: [{ name: 'scheme', size: 1 }, { name: 'public key', size: publicKey.length }, { name: 'signature', size: authData.length }],
      publicKey: hex(publicKey),
      publicKeySize: publicKey.length,
      scheme,
      signature: hex(authData),
      signatureSize: authData.length,
      sizesMatch: Boolean(expected && publicKey.length === expected.publicKeySize && authData.length === expected.signatureSize),
      ...(verifier ? verifyPqSignature(verifier, publicKey, authData, signedHash) : { localVerifier: null, tamperedVerifies: null, verificationError: 'unknown scheme', verifies: null }),
    };
  } else if (tx.ecdsa) {
    const { r, s, yParity } = tx.ecdsa;
    const recovered = recoverAddress(signedHash, r, s, yParity);
    auth = {
      algorithm: 'secp256k1 (ECDSA)',
      kind: 'ecdsa',
      localVerifier: '@noble/curves secp256k1',
      lowS: s <= SECP256K1_HALF_N,
      r: word32(r),
      recovered: recovered.address,
      recoveryError: recovered.error,
      s: word32(s),
      verifies: recovered.address === from,
      yParity,
    };
  } else {
    auth = { kind: 'none', verifies: false };
  }
  const sender = tx.sender ?? (auth.kind === 'ecdsa' ? auth.recovered : null);
  return {
    checks: {
      canonicalMatchesRaw: hex(monadTx.canonical(tx)) === hex(raw),
      hashMatches: monadTx.txHash(tx) === node.hash.toLowerCase(),
      nodeAgrees: monadNodeAgrees(tx, node),
      senderAuthVerifies: auth.verifies,
      senderMatchesFrom: sender === from,
    },
    gasLimit: tx.gasLimit,
    maxFeePerGas: tx.maxFeePerGas,
    maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
    monadTx: {
      accessList: tx.accessList,
      call: tx.call ? describeCall(tx.call, sender) : null,
      chainId: tx.chainId,
      features: tx.features.map((f) => ({ ...f, keyHex: `0x${f.key.toString(16).padStart(2, '0')}` })),
      hasAux: tx.hasAux,
      nonce: tx.nonce,
      sender: tx.sender,
      unknownFeatures: tx.unknownFeatures,
    },
    receiptGasUsed: BigInt(receipt?.gasUsed ?? 0),
    senderAuth: auth,
    signingHash: hex(signedHash),
    signingPayload: tx.flex ? '0x40 ‖ rlp([chain_id, features]) with FLEX_AUTH auth_data emptied' : '0x40 ‖ rlp([chain_id, features]) with SIGNATURE = []',
    signingPayloadSize: monadTx.signingPayload(tx).length,
  };
}

// A PQ signature over the signing hash, checked with the claim verification of the protocol verifier (key = keccak256(pk)
// and proof = pk ‖ signature for 0x81a3 / 0x81a4, key = pk and proof = signature for 0x81a5), with a negative control
// over the message with one bit flipped.
function verifyPqSignature(verifier, publicKey, signature, message) {
  const v = VERIFIERS[verifier];
  const [key, proof] = verifier.endsWith('81a5') ? [publicKey, signature] : [keccak_256(publicKey), new Uint8Array([...publicKey, ...signature])];
  const tampered = Uint8Array.from(message);
  tampered[0] ^= 1;
  try {
    return { localVerifier: v.verifier, tamperedVerifies: Boolean(v.verify(key, tampered, proof)), verificationError: null, verifies: Boolean(v.verify(key, message, proof)) };
  } catch (error) {
    return { localVerifier: v.verifier, tamperedVerifies: null, verificationError: String(error?.message ?? error), verifies: false };
  }
}

function describeCall(c, sender) {
  const to = c.to ?? null;
  const data = c.data ?? '0x';
  const value = c.value ?? 0n;
  const call = FUNCTIONS[data.slice(0, 10)] ?? '';
  let describe = to ? 'Contract call' : 'Create';
  if (data === '0x' && value > 0n) describe = `Transfer ${formatEth(value)} ETH`;
  else if (to === sender && (SIGNER_LIST_FUNCTIONS.includes(call) || call === 'disableECDSA()')) describe = `Update signers: ${call.replace(/\(.*$/u, '')}`;
  else if (to === sender) describe = 'Self call';
  return {
    ...c,
    data,
    dataDecoded: decodeInput(data),
    dataSize: (data.length - 2) / 2,
    describe,
    to,
    toLabel: to === sender ? 'sender' : (KNOWN[to] ?? null),
    value,
  };
}

function baseNodeAgrees(tx, node) {
  const eq = (a, b) => String(a ?? '').toLowerCase() === String(b ?? '').toLowerCase();
  const n = (v) => BigInt(v ?? 0);
  const calls = node.calls ?? [];
  return (
    eq(tx.sender, node.sender) &&
    tx.chainId === n(node.chainId) &&
    tx.nonceKey === n(node.nonceKey) &&
    tx.nonceSequence === n(node.nonce) &&
    tx.validAfter === n(node.validAfter) &&
    tx.validBefore === n(node.validBefore) &&
    tx.maxFeePerGas === n(node.maxFeePerGas) &&
    tx.maxPriorityFeePerGas === n(node.maxPriorityFeePerGas) &&
    tx.gasLimit === n(node.gas) &&
    eq(tx.metadata, node.metadata) &&
    eq(tx.payer, node.payer) &&
    eq(hex(tx.senderAuth), node.senderAuth) &&
    eq(tx.payerAuth, node.payerAuth) &&
    tx.calls.length === calls.length &&
    tx.calls.every((phase, p) => phase.length === calls[p].length && phase.every((c, i) => eq(c.to, calls[p][i].to) && c.value === n(calls[p][i].value) && eq(c.data, calls[p][i].data)))
  );
}

function monadNodeAgrees(tx, node) {
  const eq = (a, b) => String(a ?? '').toLowerCase() === String(b ?? '').toLowerCase();
  const n = (v) => BigInt(v ?? 0);
  return (
    tx.chainId === n(node.chainId) &&
    (tx.nonce ?? 0n) === n(node.nonce) &&
    (tx.gasLimit ?? 0n) === n(node.gas) &&
    (tx.maxFeePerGas ?? 0n) === n(node.maxFeePerGas) &&
    (tx.maxPriorityFeePerGas ?? 0n) === n(node.maxPriorityFeePerGas) &&
    eq(tx.call?.to, node.to) &&
    (tx.call?.value ?? 0n) === n(node.value) &&
    eq(tx.call?.data ?? '0x', node.input) &&
    (tx.flex ? tx.flex.scheme === Number(node.scheme) && eq(tx.sender, node.from) : node.scheme == null)
  );
}

// Cross-check our decoding against the node's own JSON view of the transaction.
function nodeAgrees(tx, node) {
  const eq = (a, b) => String(a ?? '').toLowerCase() === String(b ?? '').toLowerCase();
  const n = (v) => BigInt(v ?? 0);
  return (
    eq(tx.sender, node.from) &&
    tx.chainId === n(node.chainId) &&
    tx.nonce === n(node.nonce) &&
    tx.maxFee === n(node.maxFee) &&
    tx.maxPriorityFeePerGas === n(node.maxPriorityFeePerGas) &&
    tx.frames.length === (node.frames ?? []).length &&
    tx.frames.every((f, i) => {
      const o = node.frames[i];
      return f.mode === Number(o.mode) && f.flags === Number(o.flags) && eq(f.target, o.target) && f.value === n(o.value) && eq(f.data, o.data) && f.executionGas === n(o.executionGas) && f.stateGas === n(o.stateGas);
    })
  );
}

function describeFrame(f, target, sender) {
  const call = FUNCTIONS[f.data.slice(0, 10)] ?? '';
  if (f.mode === MODE_PROOF) {
    const v = VERIFIERS[target];
    return v ? `Prove ${v.name.replace(/ \(.*\)$/u, '')} claim → verifier 0x${target.slice(-4)}` : 'Prove claim (unknown verifier)';
  }
  if (f.mode === 0 && target === DETERMINISTIC_DEPLOYER) return 'Deploy the account: deterministic deployer CREATE2 (PQ signer in its own storage, ERC-1167 proxy → DeleGator)';
  if (f.mode === 1 && target === EXPIRY_VERIFIER) return 'Expiry check';
  if (isVerifyFrame(f, sender)) return `verifyFrame() → each signer’s frameClaim → HASCLAIM over the sig hash → APPROVE(${approvalName(f.flags)})`;
  if (f.mode === 1) return `Verify in account code → APPROVE(${approvalName(f.flags)})`;
  if (f.mode === 2) {
    if (target === sender && f.data.startsWith(SET_DELEGATE_SELECTOR)) return 'Set delegate (EIP-7851 default code)';
    if (target === sender && (SIGNER_LIST_FUNCTIONS.includes(call) || call === 'disableECDSA()')) return `Update signers: ${call.replace(/\(.*$/u, '')}`;
    if (f.data === '0x' && f.value > 0n) return `Transfer ${formatEth(f.value)} ETH`;
    return target === sender ? 'Self call' : 'Contract call as sender';
  }
  return MODES[f.mode] ?? 'Frame';
}

function approvalName(flags) {
  return ['none', 'payment', 'execution', 'execution + payment'][flags & 0x3];
}

function summarize(t, block) {
  const hash = t.hash.toLowerCase();
  const decoded = decodedCache.get(hash);
  const base = {
    blockNumber: t.blockNumber ? Number(t.blockNumber) : null,
    hash,
    nonce: Number(t.nonce),
    timestamp: block ? Number(block.timestamp) : null,
  };
  if (decoded) {
    const from = decoded.sender;
    const sendFrame = decoded.frames.find((f) => f.mode === 2);
    const to = sendFrame ? (sendFrame.target ?? from) : null;
    return {
      ...base,
      frameCount: decoded.frames.length,
      frameModes: decoded.frames.map((f) => MODES[f.mode] ?? '?'),
      from,
      fromLabel: KNOWN[from] ?? null,
      to,
      toLabel: KNOWN[to] ?? null,
      type: 6,
      value: decoded.frames.reduce((sum, f) => sum + f.value, 0n),
    };
  }
  const from = t.from?.toLowerCase();
  const to = t.to?.toLowerCase() ?? null;
  const type = Number(t.type ?? 0);
  return {
    ...base,
    ...pqAuthSummary(t, type),
    frameCount: 0,
    frameModes: [],
    from,
    fromLabel: KNOWN[from] ?? null,
    to,
    toLabel: KNOWN[to] ?? null,
    type,
    value: BigInt(t.value ?? 0),
  };
}

// Sender auth of a Base or Monad transaction, from the node's JSON: the authenticator (first 20 bytes of senderAuth) or
// the FLEX_AUTH scheme.
function pqAuthSummary(t, type) {
  if (type === BASE_TX_TYPE) {
    const authenticator = (t.senderAuth ?? '').slice(0, 42).toLowerCase();
    const callCount = (t.calls ?? []).flat().length;
    return { authName: authenticator === K1_AUTHENTICATOR ? 'ECDSA' : authenticator === t.from?.toLowerCase() ? 'lean signers' : 'unknown', callCount };
  }
  if (type === MONAD_TX_TYPE) {
    const flexScheme = t.scheme == null ? null : Number(t.scheme);
    return { authName: flexScheme ? (monadTx.SCHEMES[flexScheme]?.name.replace(/ \(.*\)$/u, '') ?? `scheme ${flexScheme}`) : 'ECDSA', flexScheme };
  }
  return {};
}

function blockSummary(b) {
  return {
    baseFee: BigInt(b.baseFeePerGas ?? 0),
    frameTxCount: b.transactions.filter((t) => Number(t.type) === 6).length,
    gasLimit: BigInt(b.gasLimit),
    pqTxCount: b.transactions.filter((t) => PQ_TX_TYPES.includes(Number(t.type))).length,
    gasUsed: BigInt(b.gasUsed),
    hash: b.hash,
    miner: b.miner,
    number: Number(b.number),
    timestamp: Number(b.timestamp),
    txCount: b.transactions.length,
  };
}

function involves(t, address) {
  const s = summarize(t, null);
  if (s.from === address || s.to === address) return true;
  if ((t.calls ?? []).flat().some((c) => c.to?.toLowerCase() === address)) return true;
  return (decodedCache.get(s.hash)?.frames ?? []).some((f) => f.target === address);
}

async function getBlockByNumber(n) {
  const cached = blockCache.get(n);
  if (cached) return cached;
  const block = await rpc('eth_getBlockByNumber', [`0x${n.toString(16)}`, true]);
  if (!block) throw new Error(`Block ${n} not found`);
  blockCache.set(n, block);
  return block;
}

async function getBlocks(from, to) {
  const missing = [];
  for (let n = from; n <= to; n++) if (!blockCache.has(n)) missing.push(n);
  for (let i = 0; i < missing.length; i += 500) {
    const results = await rpcBatch(missing.slice(i, i + 500).map((n) => ['eth_getBlockByNumber', [`0x${n.toString(16)}`, true]]));
    for (const block of results) if (block) blockCache.set(Number(block.number), block);
  }
  const blocks = [];
  for (let n = from; n <= to; n++) if (blockCache.has(n)) blocks.push(blockCache.get(n));
  await decodeFrameTxs(blocks);
  return blocks;
}

// Fetch raw bytes for frame txs and decode them ourselves (type taken from the raw bytes).
async function decodeFrameTxs(blocks) {
  const hashes = blocks
    .flatMap((b) => b.transactions)
    .filter((t) => Number(t.type) === 6 && !decodedCache.has(t.hash.toLowerCase()))
    .map((t) => t.hash.toLowerCase());
  if (!hashes.length) return;
  const raws = await rpcBatch(hashes.map((h) => ['eth_getRawTransactionByHash', [h]]));
  hashes.forEach((h, i) => {
    if (!raws[i]) return;
    try {
      decodedCache.set(h, decodeFrameTx(fromHex(raws[i])));
    } catch (error) {
      console.warn(`Could not decode frame tx ${h}: ${error?.message ?? error}`);
    }
  });
}

async function rpc(method, params) {
  const [result] = await rpcBatch([[method, params]], true);
  return result;
}

async function rpcBatch(calls, throwOnError = false) {
  const res = await fetch(RPC, {
    body: JSON.stringify(calls.map(([method, params], id) => ({ id, jsonrpc: '2.0', method, params }))),
    headers: { 'content-type': 'application/json' },
    method: 'POST',
  });
  const json = await res.json();
  const byId = new Map(json.map((r) => [r.id, r]));
  return calls.map(([method], id) => {
    const r = byId.get(id);
    if (r?.error && throwOnError) throw new Error(`${method}: ${r.error.message}`);
    return r?.result ?? null;
  });
}

function formatEth(wei) {
  const s = wei.toString().padStart(19, '0');
  return `${s.slice(0, -18)}.${s.slice(-18)}`.replace(/\.?0+$/u, '');
}
