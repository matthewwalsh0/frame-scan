// Frame Scan: a standalone local block explorer with EIP-8141 (type 0x06) support.
// Decodes frame transactions from the node's raw bytes with its own RLP/EIP-8141
// codec and verifies ML-DSA-44, leanSPHINCS, SLH-DSA and ECDSA signatures independently. Shares no code with the wallet.
//
// Usage: npm start   → http://127.0.0.1:8780   (env: RPC, PORT, KEYSTORE, PQ_DELEGATOR)
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';

import { decodeFrameTx, fromHex, hex, MODES, reencode, SCHEMES, sigHash, txHash } from './lib/frame-tx.mjs';
import * as rlp from './lib/rlp.mjs';

const HOST = process.env.HOST ?? '127.0.0.1';
const PORT = Number(process.env.PORT ?? 8780);
// Canonical EIP-8130 Keystore: holds every account's actors (keys) and authenticates them.
const KEYSTORE = (process.env.KEYSTORE ?? '0x813012Bd8D971928475235BBac6F0488c4A100AC').toLowerCase();
const PQ_DELEGATOR = (process.env.PQ_DELEGATOR ?? '0xF270A40e88cc774D18eCFce416621E37c4cBfB1D').toLowerCase();
// Earlier DeleGators, whose code accounts that disabled ECDSA may have adopted.
const LEGACY_PQ_DELEGATORS = ['0xcc3fb3758e089da2ce58080a427981bd4ff8d2c7', '0x45345e00ece66551c48fe9e965f4783f3dadc50a'];
// Pre-Keystore account factory (accounts committing their key in their own code).
const PQ_FACTORY = (process.env.PQ_FACTORY ?? '0x57Be249256bEC2F121007744fF64D139975f5E0c').toLowerCase();
// Keystore authenticator sentinel of secp256k1 (ECDSA) actors.
const K1_AUTHENTICATOR = '0x0000000000000000000000000000000000000001';
// ERC-1167 minimal proxy runtime, used as the code of Keystore-created PQ accounts.
const PROXY_PREFIX = '0x363d3d373d3d3d363d73';
const PROXY_SUFFIX = '5af43d82803e903d91602b57fd5bf3';
const RPC = process.env.RPC ?? 'http://127.0.0.1:8545';
const SCAN_DEPTH = 20_000;

// EIP-7702 delegation indicator, and the legacy EIP-7851 variant marking a permanently disabled ECDSA authority.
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
const PQ_KEY_SELECTOR = selector('pqKey()');
const PQ_KEY_HASH_SELECTOR = selector('pqKeyHash()');

// leanSPHINCS reference EVM verifier (github.com/ethereum/lean-sphincs, see the file header for provenance). We run our
// own copy of its runtime code with an eth_call state override at a scratch address, so the result does not depend on
// the code deployed on-chain; separately we report whether the deployed verifier's code is the same.
const LEAN_SPHINCS_RUNTIME = `0x${readFileSync(join(import.meta.dirname, 'lib/lean-sphincs-verifier.hex'), 'utf8')
  .split('\n')
  .filter((l) => l.trim() && !l.startsWith('#'))
  .join('')
  .trim()}`.toLowerCase();
const LEAN_SPHINCS_VERIFIER = '0x9dc12f1031768281e43d0f113b271aa8abf7394e';
const LEAN_SPHINCS_VERIFY_SELECTOR = selector('verify(bytes32,bytes32,bytes32,bytes32,bytes)');
const SCRATCH_VERIFIER = '0x00000000000000000000000000000000f5ca7c11';
// Authenticator of the removed leanSPHINCS precompile (0x13) and its parameter set (32 B key, 7740 B signature).
const LEGACY_LEAN_SPHINCS = {
  authenticator: '0x345aaf9d8b1c9b747865b12c33ae7f011039e5db',
  name: 'leanSPHINCS (legacy parameter set)',
  precompile: '0x0000000000000000000000000000000000000013',
  publicKeySize: 32,
  signatureSize: 7740,
};

// Post-quantum algorithms: legacy on-chain IDs (pqKey() / factory account code) and EIP-8130 authenticators.
export const PQ_ALGORITHMS = {
  1: {
    authenticator: '0x644fad4b11768342cda03a9ae42cef49e3a4bd5f',
    name: 'ML-DSA-44 (FIPS 204)',
    precompile: '0x0000000000000000000000000000000000000012',
    publicKeySize: 1312,
    signatureSize: 2420,
    verify: (signature, message, publicKey) => ml_dsa44.verify(signature, message, publicKey),
    verifier: '@noble/post-quantum',
  },
  2: {
    authenticator: '0x918df38365496d7f930650869494edc5594771b7',
    name: 'leanSPHINCS',
    precompile: null,
    publicKeySize: 36,
    signatureSize: 5646,
    verify: verifyLeanSphincs,
    verifier: 'bundled lean-sphincs reference verifier (eth_call with state override)',
    verifierContract: LEAN_SPHINCS_VERIFIER,
  },
  3: {
    authenticator: '0x3e0829019e87dee11c77d4622bca9a9dccbae49c',
    name: 'SLH-DSA-SHA2-128s (FIPS 205)',
    precompile: '0x0000000000000000000000000000000000000014',
    publicKeySize: 32,
    signatureSize: 7856,
    verify: (signature, message, publicKey) => slh_dsa_sha2_128s.verify(signature, message, publicKey),
    verifier: '@noble/post-quantum',
  },
};

// Known contract ABI fragments, matched by selector / topic computed locally. Legacy (pre-v0.4.0) entries kept.
const FUNCTIONS = Object.fromEntries(
  [
    'applySignedAccountChanges(address,(uint8,uint64,(uint8,bytes)[],bytes))',
    'createAccount(bytes32,bytes,(bytes32,address,uint16,bytes)[])',
    'authenticateActor(address,bytes32,bytes)',
    'validateSignature(address,bytes32,bytes)',
    'getActorConfig(address,bytes32)',
    'registerPQKey(uint8,bytes,bytes)',
    'registerPQKeyAndDisableECDSA(uint8,bytes,bytes)',
    'getPQKeyRegistrationHash(uint8,bytes32)',
    'registerPQKey(uint8,bytes32)',
    'registerPQKeyAndDisableECDSA(uint8,bytes32)',
    'validateFrame()',
    'pqKey()',
    'isECDSADisabled()',
    'registerPQKey(bytes32)',
    'registerPQKeyAndDisableECDSA(bytes32)',
    'disableECDSA()',
    'pqKeyHash()',
  ].map((sig) => [selector(sig), sig]),
);
const EVENTS = Object.fromEntries(
  [
    'ActorAuthorized(address,bytes32,bytes)',
    'ActorRevoked(address,bytes32)',
    'AccountCreated(address,bytes32,bytes32)',
    'PQKeyRegistered(uint8,bytes32)',
    'PQKeyRegistered(bytes32)',
    'ECDSADisabled()',
  ].map((sig) => [topic(sig), sig]),
);
const ECDSA_DISABLED_TOPIC = topic('ECDSADisabled()');
const ACTOR_AUTHORIZED_TOPIC = topic('ActorAuthorized(address,bytes32,bytes)');
const ACTOR_REVOKED_TOPIC = topic('ActorRevoked(address,bytes32)');
const ACCOUNT_CREATED_TOPIC = topic('AccountCreated(address,bytes32,bytes32)');
const GET_ACTOR_CONFIG_SELECTOR = selector('getActorConfig(address,bytes32)');
const IS_LOCKED_SELECTOR = selector('isLocked(address)');
const CHANGE_TYPES = ['AuthorizeActor', 'RevokeActor', 'IncrementLocalEpoch', 'Lock', 'Unlock'];
const CHANNELS = ['Local', 'Multichain'];

const KNOWN = {
  '0x0000000000000000000000000000000000000001': 'secp256k1 (ECDSA) authenticator',
  '0x0000000000000000000000000000000000000012': 'ML-DSA-44 precompile',
  '0x0000000000000000000000000000000000000013': 'leanSPHINCS precompile (removed)',
  '0x0000000000000000000000000000000000000014': 'SLH-DSA-SHA2-128s precompile',
  '0x000000000000000000000000000000000000dead': 'Burn (0xdEaD)',
  '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266': 'Faucet (dev key 0)',
  [KEYSTORE]: 'EIP-8130 Keystore',
  [PQ_ALGORITHMS[1].authenticator]: 'ML-DSA-44 Authenticator',
  [PQ_ALGORITHMS[2].authenticator]: 'leanSPHINCS Authenticator',
  [PQ_ALGORITHMS[3].authenticator]: 'SLH-DSA-SHA2-128s Authenticator',
  [LEGACY_LEAN_SPHINCS.authenticator]: 'leanSPHINCS Authenticator (legacy precompile)',
  [LEAN_SPHINCS_VERIFIER]: 'leanSPHINCS reference verifier',
  '0x3ab56364c71ac5a233846620f75f62e033edd914': 'PQ Frame Validator',
  '0x86eb57b4ad5cd268a2ea9bbc98119c7c0f3e88df': 'PQ ECDSA Migrator (Keystore + SETCODEFROM)',
  '0x05aa04330df0b7ef683e272388c20c85d5c9b51e': 'PQ Frame Validator v0.4.0',
  '0x0960545324b1b5c1d89581adfd405a5c7b573e8f': 'PQ ECDSA Migrator v0.4.0 (SETCODEFROM)',
  '0x55932d1326b58fd244b940c1179b42397f219242': 'PQ ECDSA Migrator v0.3.0 (SETCODEFROM)',
  '0x78e141fd52ed37ebb239a3f75d1c3b14b05d2724': 'DelegationManager',
  [PQ_FACTORY]: 'PQ Account Factory (legacy)',
  [PQ_DELEGATOR]: 'PQ EIP-7702 DeleGator (Keystore)',
  '0xcc3fb3758e089da2ce58080a427981bd4ff8d2c7': 'PQ EIP-7702 DeleGator v0.4.0',
  '0x45345e00ece66551c48fe9e965f4783f3dadc50a': 'PQ EIP-7702 DeleGator v0.3.0',
  '0xb1f6b2e6b6e28bfce0b670f284b4d3d9056fd2c7': 'PQ EIP-7702 DeleGator v0.2.0',
  '0x03315d269b530facbbfc43db07dd673e2eb2892a': 'PQ EIP-7702 DeleGator v0.1.0',
};

const blockCache = new Map();
const decodedCache = new Map();
const delegatorCodes = new Map();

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
  return {
    address,
    balance: BigInt(balance),
    code,
    codeSize: (code.length - 2) / 2,
    delegation: await getDelegation(address, code),
    factoryAccount: await getFactoryAccount(code),
    isPQAccount: txs.some((t) => t.type === 6 && t.from === address),
    keystore: KNOWN[address] ? null : await getKeystoreAccount(address),
    label: KNOWN[address] ?? null,
    nonce: Number(nonce),
    proxy: parseProxy(code),
    referenceVerifier: address === LEAN_SPHINCS_VERIFIER ? await getLeanVerifierCodeMatch() : null,
    txs,
  };
}

// ERC-1167 minimal proxy (Keystore-created PQ accounts): its implementation.
function parseProxy(code) {
  const c = (code ?? '').toLowerCase();
  if (c.length !== 2 + 90 || !c.startsWith(PROXY_PREFIX) || !c.endsWith(PROXY_SUFFIX)) return null;
  const implementation = `0x${c.slice(PROXY_PREFIX.length, PROXY_PREFIX.length + 40)}`;
  return { implementation, implementationLabel: KNOWN[implementation] ?? null };
}

function proxyCode(implementation) {
  return `${PROXY_PREFIX}${implementation.slice(2)}${PROXY_SUFFIX}`;
}

// The account's EIP-8130 Keystore record: actors from its ActorAuthorized / ActorRevoked / AccountCreated events,
// each resolved to its current config with getActorConfig, plus the implicit ECDSA (self) actor every EOA has.
async function getKeystoreAccount(account) {
  const accountTopic = `0x${account.slice(2).padStart(64, '0')}`;
  const logs =
    (await rpc('eth_getLogs', [
      { address: KEYSTORE, fromBlock: '0x0', toBlock: 'latest', topics: [[ACTOR_AUTHORIZED_TOPIC, ACTOR_REVOKED_TOPIC, ACCOUNT_CREATED_TOPIC], accountTopic] },
    ]).catch(() => null)) ?? [];
  const selfId = `0x${account.slice(2).padStart(64, '0')}`;
  const actors = new Map([[selfId, { actorId: selfId, authorizedIn: null, revokedIn: null }]]);
  let created = null;
  for (const l of logs) {
    const at = { blockNumber: Number(l.blockNumber), hash: l.transactionHash.toLowerCase() };
    if (l.topics[0] === ACCOUNT_CREATED_TOPIC) {
      created = { ...at, codeHash: `0x${l.data.slice(-64)}` };
      continue;
    }
    const actorId = l.topics[2];
    const actor = actors.get(actorId) ?? { actorId, authorizedIn: null, revokedIn: null };
    if (l.topics[0] === ACTOR_AUTHORIZED_TOPIC) {
      actor.authorizedIn = at;
      actor.lastAuthenticator = `0x${l.data.slice(2 + 128, 2 + 168)}`;
      actor.revokedIn = null;
    } else {
      actor.revokedIn = at;
    }
    actors.set(actorId, actor);
  }
  const [locked, ...configs] = await Promise.all([
    rpc('eth_call', [{ data: `${IS_LOCKED_SELECTOR}${accountTopic.slice(2)}`, to: KEYSTORE }, 'latest']).catch(() => null),
    ...[...actors.keys()].map((id) => readActorConfig(account, id)),
  ]);
  const list = [...actors.values()].map((a, i) => {
    const d = describeActor(account, a.actorId, configs[i]);
    // Revoked actors have no config left; name them after the authenticator they were authorized with.
    if (!d.live && !d.isSelf && a.lastAuthenticator) {
      const k = keyInfo(account, a.actorId, a.lastAuthenticator);
      Object.assign(d, { algorithmId: k.algorithmId, algorithmName: k.algorithmName, label: k.algorithmName ? `${k.algorithmName} key` : d.label });
    }
    return { ...a, ...d };
  });
  const ecdsa = list.find((a) => a.actorId === selfId);
  // Contracts (and accounts the Keystore never touched) are left out.
  if (!logs.length && !ecdsa.live) return null;
  return {
    actors: list.filter((a) => a.live || a.authorizedIn || a.revokedIn),
    created,
    ecdsaActorLive: ecdsa.live,
    locked: locked ? BigInt(locked) === 1n : null,
    pqActors: list.filter((a) => a.live && a.algorithmId).length,
  };
}

async function readActorConfig(account, actorId) {
  const data = `${GET_ACTOR_CONFIG_SELECTOR}${account.slice(2).padStart(64, '0')}${actorId.slice(2)}`;
  const r = await rpc('eth_call', [{ data, to: KEYSTORE }, 'latest']).catch(() => null);
  if (!r || r.length < 2 + 192) return null;
  const w = (i) => r.slice(2 + i * 64, 2 + i * 64 + 64);
  return { authenticator: `0x${w(0).slice(24)}`, expiry: Number(BigInt(`0x${w(1)}`)), scope: Number(BigInt(`0x${w(2)}`)) };
}

function describeActor(account, actorId, config) {
  const isSelf = actorId === `0x${account.slice(2).padStart(64, '0')}`;
  const live = Boolean(config && !/^0x0{40}$/u.test(config.authenticator));
  const authenticator = config && live ? config.authenticator : null;
  const algorithmId = authenticatorAlgorithm(authenticator);
  return {
    algorithmId,
    algorithmName: algorithmId ? authenticatorAlgo(authenticator).name : authenticator === K1_AUTHENTICATOR ? 'secp256k1 (ECDSA)' : null,
    authenticator,
    authenticatorLabel: KNOWN[authenticator] ?? null,
    expiry: config?.expiry ?? 0,
    isSelf,
    label: isSelf ? 'ECDSA (account key)' : algorithmId ? `${authenticatorAlgo(authenticator).name} key` : 'actor',
    live,
    scope: config?.scope ?? null,
    scopeName: config && live ? scopeName(config.scope) : null,
  };
}

// Algorithm ID of an authenticator; the legacy leanSPHINCS authenticator keeps ID 2 (same algorithm, old parameters).
function authenticatorAlgorithm(authenticator) {
  if (authenticator?.toLowerCase() === LEGACY_LEAN_SPHINCS.authenticator) return 2;
  const id = Object.keys(PQ_ALGORITHMS).find((k) => PQ_ALGORITHMS[k].authenticator === authenticator?.toLowerCase());
  return id ? Number(id) : null;
}

// The algorithm parameters an authenticator verifies with: the current set, or the removed precompile's.
function authenticatorAlgo(authenticator) {
  if (authenticator?.toLowerCase() === LEGACY_LEAN_SPHINCS.authenticator) return LEGACY_LEAN_SPHINCS;
  return PQ_ALGORITHMS[authenticatorAlgorithm(authenticator)] ?? null;
}

function scopeName(scope) {
  if (scope === 0) return 'admin (unrestricted)';
  const bits = [[1, 'OPERATOR'], [2, 'SELF_PAYER'], [4, 'POLICY'], [8, 'NONCE']].filter(([b]) => scope & b).map(([, n]) => n);
  return `0x${scope.toString(16)} ${bits.join(' | ')}`;
}

// Keystore createAccount address: CREATE2 by the Keystore with salt keccak256(userSalt ‖ actorsCommitment), where
// actorsCommitment = keccak256(leaves), leaf = keccak256(actorId ‖ authenticator ‖ scope(2) ‖ policyData), and the
// deployment code is a fixed 14-byte prefix that returns the runtime bytecode.
function keystoreAddress(userSalt, bytecode, actors) {
  const code = fromHex(bytecode);
  const len = [code.length >> 8, code.length & 0xff];
  const deploymentCode = new Uint8Array([0x61, ...len, 0x60, 0x0e, 0x60, 0x00, 0x39, 0x61, ...len, 0x60, 0x00, 0xf3, ...code]);
  const leaves = actors.flatMap((a) => [
    ...keccak_256(new Uint8Array([...fromHex(a.actorId), ...fromHex(a.authenticator), a.scope >> 8, a.scope & 0xff, ...fromHex(a.policyData)])),
  ]);
  const salt = keccak_256(new Uint8Array([...fromHex(userSalt), ...keccak_256(new Uint8Array(leaves))]));
  const digest = keccak_256(new Uint8Array([0xff, ...fromHex(KEYSTORE), ...salt, ...keccak_256(deploymentCode)]));
  return hex(digest.subarray(12));
}

// Post-quantum authority of an EOA: an EIP-7702 delegation, the DeleGator's code adopted with EIP-8298
// SETCODEFROM (ECDSA disabled), or the legacy EIP-7851 0xef0101 prefix. Neither ECDSA disable leaves
// anything in receipts beyond the code change, so when it happened comes from the ECDSADisabled() event.
async function getDelegation(address, code) {
  const parsed = await parseDelegation(code);
  if (!parsed) return null;
  const [pqKey, disabledLogs] = await Promise.all([
    readPQKey(address),
    parsed.ecdsaDisabled
      ? rpc('eth_getLogs', [{ address, fromBlock: '0x0', toBlock: 'latest', topics: [ECDSA_DISABLED_TOPIC] }]).catch(() => [])
      : [],
  ]);
  const disabledLog = disabledLogs?.[0];
  return {
    ...parsed,
    delegateLabel: KNOWN[parsed.delegate] ?? null,
    disabledAt: disabledLog ? { blockNumber: Number(disabledLog.blockNumber), hash: disabledLog.transactionHash.toLowerCase() } : null,
    pqAlgorithm: pqKey?.algorithm ?? null,
    pqAlgorithmName: pqKey ? algorithmName(pqKey.algorithm) : null,
    pqKeyHash: pqKey?.keyHash ?? null,
    pqKeySource: pqKey?.source ?? null,
  };
}

async function parseDelegation(code) {
  const c = (code ?? '').toLowerCase();
  if (c.length === 48 && (c.startsWith(DELEGATION_PREFIX) || c.startsWith(DELEGATION_PREFIX_ECDSA_DISABLED))) {
    const ecdsaDisabled = c.startsWith(DELEGATION_PREFIX_ECDSA_DISABLED);
    return { delegate: `0x${c.slice(8)}`, ecdsaDisabled, kind: ecdsaDisabled ? 'eip7851' : 'eip7702', prefix: c.slice(0, 8) };
  }
  if (c.length > 2) {
    for (const delegate of [PQ_DELEGATOR, ...LEGACY_PQ_DELEGATORS]) {
      if (c === (await getDelegatorCode(delegate))) {
        return { delegate, ecdsaDisabled: true, kind: 'setcodefrom', prefix: null };
      }
    }
  }
  return null;
}

async function getDelegatorCode(address) {
  if (!delegatorCodes.has(address)) {
    const code = (await rpc('eth_getCode', [address, 'latest']).catch(() => null))?.toLowerCase();
    if (code && code.length > 2) delegatorCodes.set(address, code);
  }
  return delegatorCodes.get(address);
}

// pqKey() of DeleGator v0.3.0, falling back to the legacy ML-DSA-only pqKeyHash().
async function readPQKey(address) {
  const isZero = (w) => /^0x0*$/u.test(w);
  const result = await rpc('eth_call', [{ data: PQ_KEY_SELECTOR, to: address }, 'latest']).catch(() => null);
  if (result?.length === 130) {
    const keyHash = `0x${result.slice(66)}`;
    return isZero(keyHash) ? null : { algorithm: Number(BigInt(result.slice(0, 66))), keyHash, source: 'pqKey()' };
  }
  const legacy = await rpc('eth_call', [{ data: PQ_KEY_HASH_SELECTOR, to: address }, 'latest']).catch(() => null);
  return legacy?.length === 66 && !isZero(legacy) ? { algorithm: 1, keyHash: legacy, source: 'pqKeyHash() (legacy)' } : null;
}

// Factory accounts are the account runtime followed by algorithm (32 bytes) || keccak256(publicKey).
async function getFactoryAccount(code) {
  const c = (code ?? '').toLowerCase();
  if (c.length <= 2 + 128) return null;
  const initCode = await getAccountInitCode();
  if (!initCode || !hex(initCode).includes(c.slice(2, -128))) return null;
  const algorithm = Number(BigInt(`0x${c.slice(-128, -64)}`));
  return { algorithm, algorithmName: algorithmName(algorithm), keyHash: `0x${c.slice(-64)}` };
}

async function getAccountInitCode() {
  return extractTrailingData(fromHex(await rpc('eth_getCode', [PQ_FACTORY, 'latest'])));
}

function algorithmName(id) {
  return PQ_ALGORITHMS[id]?.name ?? `UNKNOWN(${id})`;
}

function algorithmWord(id) {
  const word = new Uint8Array(32);
  word[31] = id;
  return word;
}

// The leanSPHINCS authenticator signs the 36-byte message hash ‖ 0x00000000.
function verifyLeanSphincs(signature, hash, publicKey) {
  if (hash.length !== 32) return false;
  return verifyLeanSphincsMessage(signature, new Uint8Array([...hash, 0, 0, 0, 0]), publicKey);
}

// verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes sig) of our bundled copy of the reference verifier,
// run with eth_call at a scratch address: P and root are the 18-byte halves of the key and m1 the message's bytes 32 to
// 35, each at the start of its word. The verifier returns false (it does not revert) for any invalid input.
export async function verifyLeanSphincsMessage(signature, message, publicKey) {
  if (publicKey.length !== 36 || message.length !== 36) return false;
  const word = (b) => Buffer.from(b).toString('hex').padEnd(64, '0');
  const length = signature.length.toString(16).padStart(64, '0');
  const sig = Buffer.from(signature).toString('hex').padEnd(Math.ceil(signature.length / 32) * 64, '0');
  const data = `${LEAN_SPHINCS_VERIFY_SELECTOR}${word(publicKey.subarray(0, 18))}${word(publicKey.subarray(18))}${word(message.subarray(0, 32))}${word(message.subarray(32))}${(160).toString(16).padStart(64, '0')}${length}${sig}`;
  const result = await rpc('eth_call', [{ data, gas: '0x2faf080', to: SCRATCH_VERIFIER }, 'latest', { [SCRATCH_VERIFIER]: { code: LEAN_SPHINCS_RUNTIME } }]);
  return /^0x0{63}1$/u.test(result ?? '');
}

// Whether the deployed reference verifier runs the same code as our bundled copy: byte for byte, and with the trailing
// CBOR metadata (a hash of the compiler metadata, which depends on source paths) stripped from both.
let leanVerifierCodeMatch = null;
async function getLeanVerifierCodeMatch() {
  if (leanVerifierCodeMatch) return leanVerifierCodeMatch;
  const code = (await rpc('eth_getCode', [LEAN_SPHINCS_VERIFIER, 'latest']).catch(() => null))?.toLowerCase() ?? '0x';
  const result = {
    address: LEAN_SPHINCS_VERIFIER,
    bundledSize: (LEAN_SPHINCS_RUNTIME.length - 2) / 2,
    deployedSize: (code.length - 2) / 2,
    executableMatches: code.length > 2 && stripMetadata(code) === stripMetadata(LEAN_SPHINCS_RUNTIME),
    exactMatch: code === LEAN_SPHINCS_RUNTIME,
  };
  if (result.deployedSize) leanVerifierCodeMatch = result;
  return result;
}

// Solidity appends CBOR metadata followed by its 2-byte length.
function stripMetadata(code) {
  const length = parseInt(code.slice(-4), 16);
  return Number.isFinite(length) && length * 2 + 4 < code.length - 2 ? code.slice(0, -(length * 2 + 4)) : code;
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

// Structured Keystore event fields, for the UI to render as cards.
function decodeLogData(event, l) {
  if (l.address.toLowerCase() !== KEYSTORE || !l.topics[1]) return null;
  const account = `0x${l.topics[1].slice(-40)}`.toLowerCase();
  if (event === 'ActorAuthorized(address,bytes32,bytes)') {
    const w = l.data.slice(2);
    const length = Number(BigInt(`0x${w.slice(64, 128)}`));
    const actorData = w.slice(128, 128 + length * 2);
    const authenticator = `0x${actorData.slice(0, 40)}`;
    const expiry = Number(BigInt(`0x${actorData.slice(40, 52)}`));
    const scope = Number(BigInt(`0x${actorData.slice(52, 56)}`));
    return { account, kind: 'authorize', ...keyInfo(account, l.topics[2], authenticator, scope), expiry };
  }
  if (event === 'ActorRevoked(address,bytes32)') return { account, kind: 'revoke', ...keyInfo(account, l.topics[2]) };
  if (event === 'AccountCreated(address,bytes32,bytes32)') return { account, codeHash: `0x${l.data.slice(66, 130)}`, kind: 'created', userSalt: `0x${l.data.slice(2, 66)}` };
  return null;
}

// Display info of an actor (key) of an account: algorithm, authenticator and scope.
function keyInfo(account, actorId, authenticator = null, scope = null) {
  const isSelf = actorId?.toLowerCase() === `0x${account.slice(2).padStart(64, '0')}`;
  const auth = authenticator?.toLowerCase() ?? (isSelf ? K1_AUTHENTICATOR : null);
  const algorithmId = authenticatorAlgorithm(auth);
  return {
    actorId: actorId.toLowerCase(),
    algorithmId,
    algorithmName: algorithmId ? authenticatorAlgo(auth).name : auth === K1_AUTHENTICATOR ? 'ECDSA' : null,
    authenticator: auth,
    authenticatorLabel: KNOWN[auth] ?? null,
    isSelf,
    scope,
    scopeName: scope === null ? null : scopeName(scope),
  };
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

// applySignedAccountChanges(address account, (uint8 channel, uint64 sequence, (uint8,bytes)[] changes, bytes signature)).
function decodeAccountChanges(data) {
  const r = abiReader(data.slice(10));
  const account = r.address(0);
  const t = r.uint(32);
  const c = t + r.uint(t + 64);
  const changes = Array.from({ length: r.uint(c) }, (_, i) => {
    const e = c + 32 + r.uint(c + 32 + i * 32);
    const changeType = r.uint(e);
    const payload = r.bytes(e + r.uint(e + 32));
    const p = abiReader(payload.slice(2));
    if (changeType === 0) return { changeType: CHANGE_TYPES[0], ...keyInfo(account, p.word(0), p.address(32), p.uint(96)), expiry: p.uint(64) };
    if (changeType === 1) return { changeType: CHANGE_TYPES[1], ...keyInfo(account, p.word(0)) };
    return { changeType: CHANGE_TYPES[changeType] ?? `ChangeType(${changeType})` };
  });
  const signature = r.bytes(t + r.uint(t + 96));
  const signer = `0x${signature.slice(2, 42)}`;
  return {
    account,
    changes,
    channel: CHANNELS[r.uint(t)] ?? r.uint(t),
    sequence: BigInt(r.word(t + 32)),
    signatureSize: (signature.length - 2) / 2 - 20,
    signer,
    signerLabel: KNOWN[signer] ?? null,
    signerName: signer === K1_AUTHENTICATOR ? 'ECDSA' : (authenticatorAlgo(signer)?.name ?? KNOWN[signer] ?? signer),
  };
}

// createAccount(bytes32 userSalt, bytes bytecode, (bytes32 actorId, address authenticator, uint16 scope, bytes policyData)[]).
function decodeCreateAccount(data) {
  const r = abiReader(data.slice(10));
  const a = r.uint(64);
  const actors = Array.from({ length: r.uint(a) }, (_, i) => {
    const e = a + 32 + r.uint(a + 32 + i * 32);
    return { actorId: r.word(e), authenticator: r.address(e + 32), policyData: r.bytes(e + r.uint(e + 96)), scope: r.uint(e + 64) };
  });
  const bytecode = r.bytes(r.uint(32));
  const proxy = parseProxy(bytecode);
  const userSalt = r.word(0);
  const account = keystoreAddress(userSalt, bytecode, actors);
  return { account, actors: actors.map((x) => ({ ...x, ...keyInfo(account, x.actorId, x.authenticator, x.scope) })), bytecode, proxy, userSalt };
}

function decodeInput(data) {
  const sig = FUNCTIONS[(data ?? '').slice(0, 10).toLowerCase()];
  if (!sig) return null;
  try {
    if (sig.startsWith('applySignedAccountChanges(')) {
      return { args: [], keystoreChanges: decodeAccountChanges(data), signature: sig };
    }
    if (sig.startsWith('createAccount(')) {
      return { args: [], createAccount: decodeCreateAccount(data), signature: sig };
    }
  } catch {
    return { args: ['(could not decode)'], signature: sig };
  }
  if (sig.endsWith('(uint8,bytes,bytes)')) return { args: decodeRegisterArgs(data), signature: sig };
  const args = [];
  for (let i = 10; i + 64 <= data.length; i += 64) args.push(`0x${data.slice(i, i + 64)}`);
  if (sig.includes('(uint8,') && args[0]) args[0] = `${Number(BigInt(args[0]))} (${algorithmName(Number(BigInt(args[0])))})`;
  return { args, signature: sig };
}

// (uint8 algorithm, bytes publicKey, bytes signature), summarising the dynamic bytes.
function decodeRegisterArgs(data) {
  const body = data.slice(10);
  const word = (i) => BigInt(`0x${body.slice(i * 64, i * 64 + 64) || '0'}`);
  const bytesAt = (offset) => {
    const start = Number(offset) * 2;
    const length = Number(BigInt(`0x${body.slice(start, start + 64) || '0'}`));
    return `0x${body.slice(start + 64, start + 64 + length * 2)}`;
  };
  const algorithm = Number(word(0));
  const publicKey = bytesAt(word(1));
  const signature = bytesAt(word(2));
  return [
    `${algorithm} (${algorithmName(algorithm)})`,
    `publicKey ${(publicKey.length - 2) / 2} bytes, keccak ${hex(keccak_256(fromHex(publicKey)))}`,
    `signature ${(signature.length - 2) / 2} bytes (proof of possession)`,
  ];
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
    senderNow: await parseDelegation(fromCode),
    disabledInTx: allLogs.some((l) => l.event === 'ECDSADisabled()'),
  };
  const keystoreChanges = summarizeKeystoreLogs(allLogs);
  if (type !== 6) {
    let signature = null;
    try {
      signature = analyzeEcdsaTx(raw, from);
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
      keystoreChanges,
      gasLimit: BigInt(node.gas),
      input: node.input,
      inputDecoded: decodeInput(node.input),
      logs,
      maxFeePerGas: node.maxFeePerGas ? BigInt(node.maxFeePerGas) : null,
      maxPriorityFeePerGas: node.maxPriorityFeePerGas ? BigInt(node.maxPriorityFeePerGas) : null,
    };
  }
  return { ...base, ecdsa, keystoreChanges, ...(await analyzeFrameTx(raw, node, receipt)) };
}

// Keystore effects of a transaction, from its events: accounts created, actors authorized and revoked.
function summarizeKeystoreLogs(logs) {
  const decoded = logs.map((l) => l.decoded).filter(Boolean);
  if (!decoded.length) return null;
  return {
    authorized: decoded.filter((d) => d.kind === 'authorize'),
    created: decoded.filter((d) => d.kind === 'created'),
    revoked: decoded.filter((d) => d.kind === 'revoke'),
  };
}

async function analyzeFrameTx(raw, node, receipt) {
  const tx = decodeFrameTx(raw);
  const sender = tx.sender;
  const signedHash = sigHash(tx);
  const frameReceipts = receipt?.frameReceipts ?? [];

  const deployFrame = tx.frames.find((f) => f.mode === 0 && f.target === PQ_FACTORY);
  const [accountCode, factoryCode] = await Promise.all([
    // Latest state: the node may not keep historical state; both codes are immutable.
    rpc('eth_getCode', [sender, 'latest']),
    rpc('eth_getCode', [PQ_FACTORY, 'latest']),
  ]);
  const accountInitCode = extractTrailingData(fromHex(factoryCode));
  // EIP-7702 / SETCODEFROM EOAs commit their key in DeleGator storage (pqKey()), not in their code.
  const delegation = await getDelegation(sender, accountCode);
  // Factory accounts end with algorithm || keyHash; legacy (ML-DSA-only) factory accounts end with keyHash.
  const factoryAccount = delegation ? null : await getFactoryAccount(accountCode);
  const committed = delegation
    ? { algorithm: delegation.pqAlgorithm, keyHash: delegation.pqKeyHash }
    : factoryAccount ?? (accountCode.length >= 66 ? { algorithm: 1, keyHash: `0x${accountCode.slice(-64)}` } : null);

  const keystoreDeployFrame = tx.frames.find((f) => f.mode === 0 && f.target === KEYSTORE && f.data.startsWith(selector('createAccount(bytes32,bytes,(bytes32,address,uint16,bytes)[])')));
  const createAccount = keystoreDeployFrame ? decodeInput(keystoreDeployFrame.data)?.createAccount ?? null : null;
  const senderProxy = parseProxy(accountCode);

  const signatures = await Promise.all(tx.signatures.map(async (s) => {
    const entry = {
      index: s.index,
      message: s.message,
      messageIsSigHash: s.message === '0x',
      scheme: s.scheme,
      schemeName: SCHEMES[s.scheme] ?? `UNKNOWN(${s.scheme})`,
      signer: s.signer,
      size: s.signature.length,
    };
    const keystoreEntry = s.scheme === 0 ? await analyzeKeystoreEntry(s, sender, signedHash, { createAccount, delegation, senderProxy }) : null;
    if (keystoreEntry) return Object.assign(entry, keystoreEntry);
    // Legacy entries hold publicKey || signature; the algorithm is identified by the total length.
    const isLegacyLean = s.signature.length === LEGACY_LEAN_SPHINCS.publicKeySize + LEGACY_LEAN_SPHINCS.signatureSize;
    const algorithmId = isLegacyLean
      ? 2
      : Number(Object.keys(PQ_ALGORITHMS).find((id) => PQ_ALGORITHMS[id].publicKeySize + PQ_ALGORITHMS[id].signatureSize === s.signature.length));
    const algo = isLegacyLean ? LEGACY_LEAN_SPHINCS : PQ_ALGORITHMS[algorithmId];
    if (s.scheme !== 0 || !algo) return entry;

    const publicKey = s.signature.subarray(0, algo.publicKeySize);
    const signature = s.signature.subarray(algo.publicKeySize);
    const message = s.message === '0x' ? signedHash : fromHex(s.message);
    const keyHash = hex(keccak_256(publicKey));
    const keyData = hex(new Uint8Array([...algorithmWord(algorithmId), ...fromHex(keyHash)]));
    const committedKeyHash = committed?.keyHash ?? null;
    const committedAlgorithm = committed?.algorithm ?? null;
    const derivedAddress = !delegation && accountInitCode ? create2(PQ_FACTORY, algorithmId, keyHash, accountInitCode) : null;

    return Object.assign(entry, {
      accountInitCodeSize: accountInitCode?.length ?? 0,
      algorithm: algo.name,
      algorithmId,
      committedAlgorithm,
      committedAlgorithmMatches: committedAlgorithm === algorithmId,
      committedAlgorithmName: committedAlgorithm == null ? null : algorithmName(committedAlgorithm),
      committedKeyHash,
      committedKeyHashMatches: committedKeyHash === keyHash,
      delegation,
      deployFrameKeyHashMatches: deployFrame ? deployFrame.data === keyData : null,
      derivedAddress,
      derivedAddressMatchesSender: derivedAddress === sender,
      keyData,
      keyHash,
      publicKey: hex(publicKey),
      publicKeySize: publicKey.length,
      signature: hex(signature),
      signatureSize: signature.length,
      format: 'legacy',
      ...(await verifyEntry(algo, signature, message, publicKey)),
    });
  }));

  const keyData = signatures.find((s) => s.keyData)?.keyData;
  const frames = tx.frames.map((f) => {
    const r = frameReceipts[f.index];
    const target = f.target ?? sender;
    return {
      approval: f.mode === 1 ? approvalName(f.flags) : null,
      atomicBatch: Boolean(f.flags & 0x4),
      data: f.data,
      dataSize: (f.data.length - 2) / 2,
      describe: describeFrame(f, target, sender, keyData),
      executionGas: f.executionGas,
      flags: f.flags,
      index: f.index,
      dataDecoded: decodeInput(f.data),
      logs: decodeLogs(r?.logs),
      mode: f.mode,
      modeName: MODES[f.mode] ?? `MODE(${f.mode})`,
      receipt: r
        ? {
            executionGasUsed: Number(r.executionGasUsed ?? r.gasUsed),
            gasUsed: Number(r.gasUsed),
            stateGasUsed: Number(r.stateGasUsed ?? 0),
            status: Number(r.status),
          }
        : null,
      stateGas: f.stateGas,
      target,
      targetIsSender: !f.target,
      targetLabel: target === sender ? 'sender' : (KNOWN[target] ?? null),
      value: f.value,
    };
  });

  const gasLimit = tx.frames.reduce((n, f) => n + f.executionGas + f.stateGas, 0n);
  return {
    accountCodeSize: (accountCode.length - 2) / 2,
    checks: {
      hashMatches: txHash(raw) === node.hash.toLowerCase(),
      nodeAgrees: nodeAgrees(tx, node),
      reencodeMatchesRaw: hex(reencode(tx)) === hex(raw),
    },
    frames,
    gasLimit,
    maxFeePerGas: tx.maxFeePerGas,
    maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
    nonceKeys: tx.nonceKeys,
    sigHash: hex(signedHash),
    signatures,
  };
}

// EIP-8130 entry: authenticator (20 B) ‖ publicKey ‖ signature, validated on-chain by validateFrame() →
// Keystore.authenticateActor(sender, sigHash, entry) → the authenticator. We verify the signature locally, then check
// the key is a live actor of the sender in the Keystore (current state) and, for a Keystore-created account, that the
// sender is the createAccount address of that key.
async function analyzeKeystoreEntry(s, sender, signedHash, { createAccount, delegation, senderProxy }) {
  if (s.signature.length < 20) return null;
  const authenticator = hex(s.signature.subarray(0, 20));
  const algorithmId = authenticatorAlgorithm(authenticator);
  const algo = authenticatorAlgo(authenticator);
  if (!algo || s.signature.length !== 20 + algo.publicKeySize + algo.signatureSize) return null;

  const publicKey = s.signature.subarray(20, 20 + algo.publicKeySize);
  const signature = s.signature.subarray(20 + algo.publicKeySize);
  const message = s.message === '0x' ? signedHash : fromHex(s.message);
  const actorId = hex(keccak_256(publicKey));
  const [config, ecdsaConfig] = await Promise.all([
    readActorConfig(sender, actorId),
    readActorConfig(sender, `0x${sender.slice(2).padStart(64, '0')}`),
  ]);
  const actor = describeActor(sender, actorId, config);

  // Keystore-created accounts: recompute the CREATE2 address of a single admin actor with a proxy to the DeleGator.
  const deployActors = createAccount?.actors ?? null;
  const derivedAddress = delegation
    ? null
    : keystoreAddress(createAccount?.userSalt ?? `0x${'00'.repeat(32)}`, createAccount?.bytecode ?? proxyCode(senderProxy?.implementation ?? PQ_DELEGATOR), deployActors ?? [{ actorId, authenticator, policyData: '0x', scope: actor.scope ?? 0 }]);

  return {
    actor,
    actorAuthenticatorMatches: actor.live && actor.authenticator === authenticator,
    actorId,
    algorithm: algo.name,
    algorithmId,
    authenticator,
    authenticatorLabel: KNOWN[authenticator] ?? null,
    delegation,
    deployFrameBindsKey: deployActors ? deployActors.length === 1 && deployActors[0].actorId === actorId && deployActors[0].authenticator === authenticator : null,
    deployFrameCode: createAccount?.proxy ?? null,
    derivedAddress,
    derivedAddressMatchesSender: derivedAddress === sender,
    ecdsaActorLive: Boolean(ecdsaConfig && !/^0x0{40}$/u.test(ecdsaConfig.authenticator)),
    format: 'keystore',
    keyHash: actorId,
    publicKey: hex(publicKey),
    publicKeySize: publicKey.length,
    senderProxy,
    signature: hex(signature),
    signatureSize: signature.length,
    ...(await verifyEntry(algo, signature, message, publicKey)),
  };
}

// Verify a PQ signature locally, with a negative control over the message with one bit flipped. Signatures of the
// legacy leanSPHINCS parameter set (its precompile is gone) are reported as not verified.
async function verifyEntry(algo, signature, message, publicKey) {
  const tampered = Uint8Array.from(message);
  tampered[0] ^= 1;
  const common = {
    legacyParameters: algo === LEGACY_LEAN_SPHINCS,
    onChainVerifier: algo.verifierContract
      ? { address: algo.verifierContract, kind: 'contract', label: KNOWN[algo.verifierContract] }
      : { address: algo.precompile, kind: 'precompile', label: KNOWN[algo.precompile] },
    precompile: algo.precompile,
    referenceVerifierCode: algo.verifierContract ? await getLeanVerifierCodeMatch() : null,
    verifier: algo.verifier ?? 'none (legacy parameter set)',
  };
  if (!algo.verify) return { ...common, tamperedVerifies: null, verificationError: null, verifies: null };
  try {
    const [verifies, tamperedVerifies] = await Promise.all([algo.verify(signature, message, publicKey), algo.verify(signature, tampered, publicKey)]);
    return { ...common, tamperedVerifies, verificationError: null, verifies };
  } catch (error) {
    return { ...common, tamperedVerifies: null, verificationError: String(error?.message ?? error), verifies: false };
  }
}

// Cross-check our decoding against the node's own JSON view of the transaction.
function nodeAgrees(tx, node) {
  const eq = (a, b) => String(a ?? '').toLowerCase() === String(b ?? '').toLowerCase();
  const n = (v) => BigInt(v ?? 0);
  return (
    eq(tx.sender, node.from) &&
    tx.chainId === n(node.chainId) &&
    tx.nonceSeq === n(node.nonce) &&
    tx.maxFeePerGas === n(node.maxFeePerGas) &&
    tx.frames.length === (node.frames ?? []).length &&
    tx.frames.every((f, i) => {
      const o = node.frames[i];
      return f.mode === Number(o.mode) && f.flags === Number(o.flags) && eq(f.target, o.target) && f.value === n(o.value) && eq(f.data, o.data) && f.executionGas === n(o.executionGas) && f.stateGas === n(o.stateGas);
    }) &&
    tx.signatures.length === (node.signatures ?? []).length &&
    tx.signatures.every((s, i) => eq(hex(s.signature), node.signatures[i].signature) && s.scheme === Number(node.signatures[i].scheme))
  );
}

// CREATE2 address: keccak256(0xff ++ deployer ++ salt ++ keccak256(initCode ++ key))[12:], where
// key = algorithm (32 bytes) ++ keccak256(publicKey) is the factory calldata and salt = keccak256(key).
function create2(factory, algorithmId, keyHash, initCode) {
  const key = new Uint8Array([...algorithmWord(algorithmId), ...fromHex(keyHash)]);
  const initCodeHash = keccak_256(new Uint8Array([...initCode, ...key]));
  const digest = keccak_256(new Uint8Array([0xff, ...fromHex(factory), ...keccak_256(key), ...initCodeHash]));
  return hex(digest.subarray(12));
}

// Return the data section after the first INVALID (0xfe) opcode, skipping PUSH immediates.
function extractTrailingData(code) {
  for (let i = 0; i < code.length; i++) {
    const op = code[i];
    if (op === 0xfe) return code.length > i + 1 ? code.subarray(i + 1) : null;
    if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
  }
  return null;
}

function describeFrame(f, target, sender, keyData) {
  const call = FUNCTIONS[f.data.slice(0, 10)] ?? '';
  if (target === KEYSTORE && call.startsWith('createAccount(')) return 'Create the account: Keystore.createAccount (ERC-1167 proxy → DeleGator, PQ key as admin actor)';
  if (target === KEYSTORE && call.startsWith('applySignedAccountChanges(')) return 'Apply signed Keystore account changes';
  if (f.mode === 1 && call === 'validateFrame()') return `validateFrame() → Keystore.authenticateActor → authenticator → APPROVE(${approvalName(f.flags)})`;
  if (f.mode === 0 && target === PQ_FACTORY) {
    return f.data === keyData
      ? 'Deploy PQ account via factory (CREATE2 salt = keccak256(algorithm ‖ keccak256(publicKey)))'
      : 'Call PQ account factory';
  }
  if (f.mode === 1) return `Verify signature in account code → APPROVE(${approvalName(f.flags)})`;
  if (f.mode === 2) {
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
    const to = decoded.frames.find((f) => f.mode === 2)?.target ?? null;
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
  return { ...base, frameCount: 0, frameModes: [], from, fromLabel: KNOWN[from] ?? null, to, toLabel: KNOWN[to] ?? null, type: Number(t.type ?? 0), value: BigInt(t.value ?? 0) };
}

function blockSummary(b) {
  return {
    baseFee: BigInt(b.baseFeePerGas ?? 0),
    frameTxCount: b.transactions.filter((t) => Number(t.type) === 6).length,
    gasLimit: BigInt(b.gasLimit),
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
    if (raws[i]) decodedCache.set(h, decodeFrameTx(fromHex(raws[i])));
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
