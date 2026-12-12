// Frame Scan: a standalone local block explorer with EIP-8141 (type 0x06) support.
// Decodes frame transactions from the node's raw bytes with its own RLP/EIP-8141 codec and checks the claims of their
// PROOF frames (secp256k1, P-256, ML-DSA-44, SLH-DSA) independently. Shares no code with the wallet.
//
// Usage: npm start   → http://127.0.0.1:8780   (env: RPC, PORT, KEYSTORE, PQ_DELEGATOR)
import { p256 } from '@noble/curves/nist.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';

import { decodeFrameTx, fromHex, hex, MODE_PROOF, MODES, reencode, sigHash, txHash, witnessHash } from './lib/frame-tx.mjs';
import * as rlp from './lib/rlp.mjs';

const HOST = process.env.HOST ?? '127.0.0.1';
const PORT = Number(process.env.PORT ?? 8780);
// Canonical EIP-8130 Keystore code: each account DELEGATECALLs it, so its actors (keys) live in its own storage.
const KEYSTORE = (process.env.KEYSTORE ?? '0x813012Bd8D971928475235BBac6F0488c4A100AC').toLowerCase();
const PQ_DELEGATOR = (process.env.PQ_DELEGATOR ?? '0xfC06B0682304F296Ae04C1c255C3a734d55c1a45').toLowerCase();
const PQ_FRAME_VALIDATOR = '0x47070c322fdcb0288f0ec49d5269a18cf0db6483';
const PQ_SET_SELF_DELEGATE = '0xcaa7a6664ce7d49e5ade634bd087d84fd6a878f8';
// New PQ accounts are deployed by the deterministic CREATE2 deployer with salt 0 and init code
// PQ_ACCOUNT_INIT_TEMPLATE ‖ pad32(delegator) ‖ pad32(authenticator) ‖ actorId (PQAccountInitCode.sol), which writes the
// actor and account state into the account's own storage, emits ActorAuthorized from it, and returns an ERC-1167 proxy.
const DETERMINISTIC_DEPLOYER = '0x4e59b44847b379578588920ca78fbf26c0b4956c';
const PQ_ACCOUNT_INIT_TEMPLATE =
  '0x606038605f19015f395f805160208051604080518086528584528186208452308087528287206001600160a01b0385169055600185528287207001000000000000000100000000000000009055848752938052606092831b6001600160601b03191690915292937f7427678b205ea26cd22254b5ebdc924c4bf6f9bb78e436872e49599e979635599190a369363d3d373d3d3d363d7360b01b5f90815260609190911b6001600160601b031916600a526e5af43d82803e903d91602b57fd5bf360881b601e52602d90f3';
// Keystore storage, kept by each account: _actors (slot 0) is mapping(actorId => mapping(account => record)) with the
// config word first, _accountState (slot 1) mapping(account => state).
const FLAG_REVOKE_DEFAULT_EOA = 0x01;
const FLAG_LOCKED = 0x02;
const DELEGATION_MANAGER = '0x78e141fd52ed37ebb239a3f75d1c3b14b05d2724';
const EXPIRY_VERIFIER = '0x81413f0cf12e9b6a49b1d0439e081c577d57ffff';
// Keystore authenticator sentinel of secp256k1 (ECDSA) actors.
const K1_AUTHENTICATOR = '0x0000000000000000000000000000000000000001';
// ERC-1167 minimal proxy runtime, used as the code of deployed PQ accounts.
const PROXY_PREFIX = '0x363d3d373d3d3d363d73';
const PROXY_SUFFIX = '5af43d82803e903d91602b57fd5bf3';
const RPC = process.env.RPC ?? 'http://127.0.0.1:8545';
const SCAN_DEPTH = 20_000;

// EIP-7702 delegation indicator, and the EIP-7851 variant marking a permanently disabled ECDSA authority.
const DELEGATION_PREFIX = '0xef0100';
const DELEGATION_PREFIX_ECDSA_DISABLED = '0xef0101';
const SECP256K1_HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
const P256_HALF_N = p256.Point.CURVE().n >> 1n;
// Signed fields of the typed transactions (all but y_parity, r, s).
const TX_FIELDS = {
  1: 'chainId, nonce, gasPrice, gas, to, value, data, accessList',
  2: 'chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gas, to, value, data, accessList',
  3: 'chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gas, to, value, data, accessList, maxFeePerBlobGas, blobVersionedHashes',
  4: 'chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gas, to, value, data, accessList, authorizationList',
};
// Data of the protocol default code's set-delegate SENDER frame (EIP-7851): selector ‖ delegate ‖ 12 zero bytes.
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
  '0x00000000000000000000000000000000000081a2': {
    gas: 6900,
    keyText: 'keccak256(qx ‖ qy)[12:], left-padded',
    layout: () => [['r', 32], ['s', 32], ['qx', 32], ['qy', 32]],
    name: 'P-256',
    verify: verifyP256Claim,
    verifier: '@noble/curves p256',
  },
  '0x00000000000000000000000000000000000081a3': {
    gas: 13200,
    keyText: 'public key (PK.seed ‖ PK.root)',
    layout: (n) => [['signature', n]],
    name: 'leanSPHINCS',
    verify: verifyLeanSphincsClaim,
    verifier: 'leanVM lean_sphincs at f26be5b1 (WebAssembly)',
  },
  '0x00000000000000000000000000000000000081a4': {
    gas: 4500,
    keyText: 'keccak256(public key)',
    layout: (n) => [['public key', 1312], ['signature', n - 1312]],
    name: 'ML-DSA-44 (FIPS 204)',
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

// EIP-8130 authenticators of PQ keys (PQClaimAuthenticator): each checks HASCLAIM(verifier, key, hash) for the 32-byte
// claim key it is given and returns the actor ID, keccak256(key) or the key itself (ML-DSA, whose key is keccak256(pk)).
const AUTHENTICATORS = {
  '0xf891819cedf11cdeddaacb18651289e9a2e28739': { actorId: (key) => key, id: 1, verifier: '0x00000000000000000000000000000000000081a4' },
  '0x5f18cfd4f8b334e606a4d537d91aa2631aa7ec0f': { actorId: (key) => hex(keccak_256(fromHex(key))), id: 2, verifier: '0x00000000000000000000000000000000000081a3' },
  '0xc1b68904f30dfe493dc12ba660151eb08f7c833d': { actorId: (key) => hex(keccak_256(fromHex(key))), id: 3, verifier: '0x00000000000000000000000000000000000081a5' },
};

// Known contract ABI fragments, matched by selector / topic computed locally.
const FUNCTIONS = Object.fromEntries(
  [
    'applySignedAccountChanges(address,(uint8,uint64,(uint8,bytes)[],bytes))',
    'applyKeystoreChanges(bytes)',
    'authenticateActor(address,bytes32,bytes)',
    'authenticate(bytes32,bytes)',
    'getKeystoreAccountState()',
    'getKeystoreActorConfig(bytes32)',
    'registerAndDisableECDSA(bytes)',
    'validateFrame()',
    'isECDSADisabled()',
  ].map((sig) => [selector(sig), sig]),
);
const EVENTS = Object.fromEntries(
  [
    'ActorAuthorized(address,bytes32,bytes)',
    'ActorRevoked(address,bytes32)',
    'ECDSADisabled()',
  ].map((sig) => [topic(sig), sig]),
);
const VALIDATE_FRAME_SELECTOR = selector('validateFrame()');
const APPLY_CHANGES_SELECTOR = selector('applySignedAccountChanges(address,(uint8,uint64,(uint8,bytes)[],bytes))');
const ECDSA_DISABLED_TOPIC = topic('ECDSADisabled()');
const ACTOR_AUTHORIZED_TOPIC = topic('ActorAuthorized(address,bytes32,bytes)');
const ACTOR_REVOKED_TOPIC = topic('ActorRevoked(address,bytes32)');
const CHANGE_TYPES = ['AuthorizeActor', 'RevokeActor', 'IncrementLocalEpoch', 'Lock', 'Unlock'];
const CHANNELS = ['Local', 'Multichain'];

const KNOWN = {
  '0x0000000000000000000000000000000000000001': 'secp256k1 (ECDSA) authenticator',
  ...Object.fromEntries(Object.entries(VERIFIERS).map(([a, v]) => [a, `${v.name.replace(/ \(.*\)$/u, '')} verifier (0x${a.slice(-4)})`])),
  [EXPIRY_VERIFIER]: 'Expiry verifier',
  '0x000000000000000000000000000000000000dead': 'Burn (0xdEaD)',
  '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266': 'Faucet (dev key 0)',
  [KEYSTORE]: 'EIP-8130 Keystore',
  [DETERMINISTIC_DEPLOYER]: 'Deterministic deployer',
  '0xf891819cedf11cdeddaacb18651289e9a2e28739': 'ML-DSA-44 Authenticator',
  '0x5f18cfd4f8b334e606a4d537d91aa2631aa7ec0f': 'leanSPHINCS Authenticator',
  '0xc1b68904f30dfe493dc12ba660151eb08f7c833d': 'SLH-DSA-SHA2-128s Authenticator',
  [PQ_FRAME_VALIDATOR]: 'PQ Frame Validator',
  [PQ_SET_SELF_DELEGATE]: 'PQ SetSelfDelegate',
  [DELEGATION_MANAGER]: 'DelegationManager',
  [PQ_DELEGATOR]: 'PQ EIP-7702 DeleGator',
};

const blockCache = new Map();
const decodedCache = new Map();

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
    isPQAccount: txs.some((t) => t.type === 6 && t.from === address),
    keystore: KNOWN[address] ? null : await getKeystoreAccount(address, txs),
    label: KNOWN[address] ?? null,
    nonce: Number(nonce),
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

// The account's EIP-8130 Keystore record, kept in its own storage: actors from the ActorAuthorized / ActorRevoked
// events it emits and from its deploy frame, each resolved to its current config from storage, plus the implicit
// ECDSA (self) actor every EOA has.
async function getKeystoreAccount(account, txs) {
  const accountTopic = `0x${account.slice(2).padStart(64, '0')}`;
  const logs =
    (await rpc('eth_getLogs', [
      { address: account, fromBlock: '0x0', toBlock: 'latest', topics: [[ACTOR_AUTHORIZED_TOPIC, ACTOR_REVOKED_TOPIC], accountTopic] },
    ]).catch(() => null)) ?? [];
  const selfId = accountTopic;
  const actors = new Map([[selfId, { actorId: selfId, authorizedIn: null, revokedIn: null }]]);
  const created = findDeployment(account, txs);
  if (created) actors.set(created.actorId, { actorId: created.actorId, authorizedIn: { blockNumber: created.blockNumber, hash: created.hash }, lastAuthenticator: created.authenticator, revokedIn: null });
  for (const l of logs) {
    const at = { blockNumber: Number(l.blockNumber), hash: l.transactionHash.toLowerCase() };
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
  const state = await readAccountState(account);
  const configs = await Promise.all([...actors.keys()].map((id) => readActorConfig(account, id, state)));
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
  if (!logs.length && !created && !ecdsa.live) return null;
  return {
    actors: list.filter((a) => a.live || a.authorizedIn || a.revokedIn),
    created,
    ecdsaActorLive: ecdsa.live,
    locked: state ? Boolean(state.flags & FLAG_LOCKED) : null,
    pqActors: list.filter((a) => a.live && a.algorithmId).length,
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

// AccountState word of the account (slot keccak256(account ‖ 1) in its own storage): flags at bits 128-135 and the
// inline self (k1) actor's expiry and scope at bits 184-231 and 232-247. Storage reads work for any account.
async function readAccountState(account) {
  const slot = hex(keccak_256(fromHex(`${account.slice(2).padStart(64, '0')}${'0'.repeat(63)}1`)));
  const r = await rpc('eth_getStorageAt', [account, slot, 'latest']).catch(() => null);
  if (!r) return null;
  const w = BigInt(r);
  return { defaultEOAExpiry: Number((w >> 184n) & 0xffffffffffffn), defaultEOAScope: Number((w >> 232n) & 0xffffn), flags: Number((w >> 128n) & 0xffn) };
}

// Current config of an actor of the account, as the Keystore's _resolveActorConfig resolves it: the self actor from
// the account state while FLAG_REVOKE_DEFAULT_EOA is clear, otherwise the config word at
// keccak256(account ‖ keccak256(actorId ‖ 0)) in the account's own storage (authenticator bits 0-159, expiry 160-207,
// scope 208-223). Expired actors read as empty.
async function readActorConfig(account, actorId, state) {
  const now = Math.floor(Date.now() / 1000);
  const isSelf = actorId === `0x${account.slice(2).padStart(64, '0')}`;
  if (isSelf && state && !(state.flags & FLAG_REVOKE_DEFAULT_EOA)) {
    if (state.defaultEOAExpiry && state.defaultEOAExpiry <= now) return null;
    return { authenticator: K1_AUTHENTICATOR, expiry: state.defaultEOAExpiry, scope: state.defaultEOAScope };
  }
  const inner = keccak_256(fromHex(`${actorId.slice(2)}${'0'.repeat(64)}`));
  const slot = hex(keccak_256(fromHex(`${account.slice(2).padStart(64, '0')}${hex(inner).slice(2)}`)));
  const r = await rpc('eth_getStorageAt', [account, slot, 'latest']).catch(() => null);
  if (!r) return null;
  const w = BigInt(r);
  const config = { authenticator: `0x${(w & ((1n << 160n) - 1n)).toString(16).padStart(40, '0')}`, expiry: Number((w >> 160n) & 0xffffffffffffn), scope: Number((w >> 208n) & 0xffffn) };
  return config.expiry && config.expiry <= now ? null : config;
}

function describeActor(account, actorId, config) {
  const isSelf = actorId === `0x${account.slice(2).padStart(64, '0')}`;
  const live = Boolean(config && !/^0x0{40}$/u.test(config.authenticator));
  const authenticator = config && live ? config.authenticator : null;
  const algorithmId = authenticatorAlgorithm(authenticator);
  return {
    algorithmId,
    algorithmName: algorithmId ? authenticatorName(authenticator) : authenticator === K1_AUTHENTICATOR ? 'secp256k1 (ECDSA)' : null,
    authenticator,
    authenticatorLabel: KNOWN[authenticator] ?? null,
    expiry: config?.expiry ?? 0,
    isSelf,
    label: isSelf ? 'ECDSA (account key)' : algorithmId ? `${authenticatorName(authenticator)} key` : 'actor',
    live,
    scope: config?.scope ?? null,
    scopeName: config && live ? scopeName(config.scope) : null,
  };
}

// Algorithm ID of an authenticator (1 ML-DSA-44, 2 leanSPHINCS, 3 SLH-DSA), or null.
function authenticatorAlgorithm(authenticator) {
  return AUTHENTICATORS[authenticator?.toLowerCase()]?.id ?? null;
}

function authenticatorName(authenticator) {
  return VERIFIERS[AUTHENTICATORS[authenticator?.toLowerCase()]?.verifier]?.name ?? null;
}

function scopeName(scope) {
  if (scope === 0) return 'admin (unrestricted)';
  const bits = [[1, 'OPERATOR'], [2, 'SELF_PAYER'], [4, 'POLICY'], [8, 'NONCE']].filter(([b]) => scope & b).map(([, n]) => n);
  return `0x${scope.toString(16)} ${bits.join(' | ')}`;
}

function create2Address(deployer, salt, initCode) {
  return hex(keccak_256(new Uint8Array([0xff, ...fromHex(deployer), ...fromHex(salt), ...keccak_256(fromHex(initCode))])).subarray(12));
}

// Address of the PQ account of an actor: CREATE2 by the deterministic deployer, salt 0, init code
// PQ_ACCOUNT_INIT_TEMPLATE ‖ pad32(delegator) ‖ pad32(authenticator) ‖ actorId.
function pqAccountAddress(delegator, authenticator, actorId) {
  const initCode = `${PQ_ACCOUNT_INIT_TEMPLATE}${delegator.slice(2).padStart(64, '0')}${authenticator.slice(2).padStart(64, '0')}${actorId.slice(2)}`;
  return create2Address(DETERMINISTIC_DEPLOYER, `0x${'00'.repeat(32)}`, initCode);
}

// Deploy frame of a new PQ account (target the deterministic deployer): data = salt (32) ‖ init code, the init code
// ending in pad32(delegator) ‖ pad32(authenticator) ‖ actorId. The account is the CREATE2 address of the init code.
function decodeDeployFrame(data) {
  const d = (data ?? '').toLowerCase();
  if (d.length < 2 + 64 + 192) return null;
  const salt = `0x${d.slice(2, 66)}`;
  const initCode = `0x${d.slice(66)}`;
  const args = abiReader(d.slice(-192));
  const delegator = args.address(0);
  const account = create2Address(DETERMINISTIC_DEPLOYER, salt, initCode);
  const templateMatches = initCode.slice(0, -192) === PQ_ACCOUNT_INIT_TEMPLATE;
  return {
    account,
    ...keyInfo(account, args.word(64), args.address(32), templateMatches ? 0 : null),
    delegator,
    delegatorLabel: KNOWN[delegator] ?? null,
    initCodeSize: (initCode.length - 2) / 2,
    salt,
    templateMatches,
  };
}

// Post-quantum authority of an EOA: an EIP-7702 delegation, or its EIP-7851 0xef0101 variant once ECDSA is disabled
// (registerAndDisableECDSA → SETSELFDELEGATE). The disable leaves nothing in receipts beyond the code change, so when
// it happened comes from the DeleGator's ECDSADisabled() event.
async function getDelegation(address, code) {
  const parsed = parseDelegation(code);
  if (!parsed) return null;
  const disabledLogs = parsed.ecdsaDisabled
    ? await rpc('eth_getLogs', [{ address, fromBlock: '0x0', toBlock: 'latest', topics: [ECDSA_DISABLED_TOPIC] }]).catch(() => [])
    : [];
  const disabledLog = disabledLogs?.[0];
  return {
    ...parsed,
    delegateLabel: KNOWN[parsed.delegate] ?? null,
    disabledAt: disabledLog ? { blockNumber: Number(disabledLog.blockNumber), hash: disabledLog.transactionHash.toLowerCase() } : null,
  };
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

// Structured Keystore event fields, for the UI to render as cards. The account emits them itself, as it DELEGATECALLs
// the Keystore code.
function decodeLogData(event, l) {
  if (!l.topics[1]) return null;
  const account = `0x${l.topics[1].slice(-40)}`.toLowerCase();
  if (l.address.toLowerCase() !== account) return null;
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
    algorithmName: algorithmId ? authenticatorName(auth) : auth === K1_AUTHENTICATOR ? 'ECDSA' : null,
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
    signerName: signer === K1_AUTHENTICATOR ? 'ECDSA' : (authenticatorName(signer) ?? KNOWN[signer] ?? signer),
  };
}

function decodeInput(data) {
  const sig = FUNCTIONS[(data ?? '').slice(0, 10).toLowerCase()];
  if (!sig) return null;
  try {
    if (sig.startsWith('applySignedAccountChanges(')) {
      return { args: [], keystoreChanges: decodeAccountChanges(data), signature: sig };
    }
    // applyKeystoreChanges / registerAndDisableECDSA(bytes keystoreCalldata), called by the account on itself: the
    // DeleGator DELEGATECALLs the Keystore code with the applySignedAccountChanges calldata (optional for
    // registerAndDisableECDSA), so the changes land in the account's own storage. registerAndDisableECDSA then
    // SETSELFDELEGATEs to its implementation (code becomes 0xef0101‖DeleGator).
    if (sig.startsWith('applyKeystoreChanges(') || sig.startsWith('registerAndDisableECDSA(')) {
      const inner = abiReader(data.slice(10)).bytes(32);
      const keystoreChanges = inner.slice(0, 10).toLowerCase() === APPLY_CHANGES_SELECTOR ? decodeAccountChanges(inner) : null;
      return { args: keystoreChanges ? [] : [`keystoreCalldata ${(inner.length - 2) / 2} bytes`], disablesECDSA: sig.startsWith('registerAndDisableECDSA('), keystoreChanges, signature: sig };
    }
    if (sig === 'validateFrame()' && data.length > 10) {
      const v = parseVerifyData(data);
      if (v) return { args: [`authenticator ${v.authenticator}${KNOWN[v.authenticator] ? ` (${KNOWN[v.authenticator]})` : ''}`, `claim key ${v.claimKey}`], signature: sig };
    }
  } catch {
    return { args: ['(could not decode)'], signature: sig };
  }
  const args = [];
  for (let i = 10; i + 64 <= data.length; i += 64) args.push(`0x${data.slice(i, i + 64)}`);
  return { args, signature: sig };
}

// DeleGator VERIFY frame data: validateFrame() selector ‖ authenticator (20 B) ‖ claim key (32 B).
function parseVerifyData(data) {
  const d = (data ?? '').toLowerCase();
  if (!d.startsWith(VALIDATE_FRAME_SELECTOR) || d.length !== 2 + 112) return null;
  return { authenticator: `0x${d.slice(10, 50)}`, claimKey: `0x${d.slice(50)}` };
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
    senderNow: parseDelegation(fromCode),
    disabledInTx: allLogs.some((l) => l.event === 'ECDSADisabled()'),
  };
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
      keystoreChanges: summarizeKeystoreLogs(allLogs),
      gasLimit: BigInt(node.gas),
      input: node.input,
      inputDecoded: decodeInput(node.input),
      logs,
      maxFeePerGas: node.maxFeePerGas ? BigInt(node.maxFeePerGas) : null,
      maxPriorityFeePerGas: node.maxPriorityFeePerGas ? BigInt(node.maxPriorityFeePerGas) : null,
    };
  }
  const frameTx = await analyzeFrameTx(raw, node, receipt);
  return { ...base, ecdsa, keystoreChanges: summarizeKeystoreLogs(allLogs, frameTx.deployedAccount), ...frameTx };
}

// Keystore effects of a transaction: the account its deploy frame created, and actors authorized and revoked (events).
function summarizeKeystoreLogs(logs, deployedAccount = null) {
  const decoded = logs.map((l) => l.decoded).filter(Boolean);
  if (!decoded.length && !deployedAccount) return null;
  return {
    authorized: decoded.filter((d) => d.kind === 'authorize'),
    created: deployedAccount ? [deployedAccount] : [],
    revoked: decoded.filter((d) => d.kind === 'revoke'),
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
  const verifications = await Promise.all(
    tx.frames
      .filter((f) => f.mode === 1 && parseVerifyData(f.data))
      .map((f) => analyzeVerifyFrame(f, sender, signedHash, proofs, { deployAccount, delegation, senderProxy })),
  );

  const frames = tx.frames.map((f) => {
    const r = frameReceipts[f.index];
    const target = f.target ?? sender;
    return {
      approval: f.mode === 1 ? approvalName(f.flags) : null,
      atomicBatch: Boolean(f.flags & 0x4),
      data: f.data,
      dataSize: (f.data.length - 2) / 2,
      describe: describeFrame(f, target, sender),
      executionGas: f.executionGas,
      flags: f.flags,
      index: f.index,
      dataDecoded: f.mode === MODE_PROOF ? null : f === deployFrame && deployAccount ? { args: [], deployAccount, signature: 'deploy(salt, initCode)' } : decodeInput(f.data),
      logs: decodeLogs(r?.logs),
      mode: f.mode,
      modeName: MODES[f.mode] ?? `MODE(${f.mode})`,
      proof: proofs.find((p) => p.frameIndex === f.index) ?? null,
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
  if (v && verifier.endsWith('81a4') && proof.length > 1312) entry.publicKey = hex(proof.subarray(0, 1312));
  if (v && verifier.endsWith('81a2') && proof.length === 128) entry.publicKey = hex(proof.subarray(64));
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

// 0x81a2: key = keccak256(qx ‖ qy)[12:] left-padded, proof = r ‖ s ‖ qx ‖ qy, low-s.
function verifyP256Claim(key, msg, proof) {
  if (proof.length !== 128) return false;
  const s = toBigInt(proof.subarray(32, 64));
  if (s > P256_HALF_N) return false;
  const q = proof.subarray(64);
  if (hex(key) !== `0x${'00'.repeat(12)}${hex(keccak_256(q).subarray(12)).slice(2)}`) return false;
  return p256.verify(proof.subarray(0, 64), msg, new Uint8Array([4, ...q]), { lowS: true, prehash: false });
}

// 0x81a4 (PoC): key = keccak256(pk), proof = pk (1312) ‖ sig (2420), FIPS 204 with an empty context.
function verifyMlDsaClaim(key, msg, proof) {
  if (proof.length !== 1312 + 2420) return false;
  const publicKey = proof.subarray(0, 1312);
  return hex(keccak_256(publicKey)) === hex(key) && ml_dsa44.verify(proof.subarray(1312), msg, publicKey);
}

// 0x81a3: key = pk (PK.seed ‖ PK.root), proof = signature, verified with the spec's reference crate built to WebAssembly
// (lean-sphincs-verifier/build.sh).
function verifyLeanSphincsClaim(key, msg, proof) {
  const { exports: e } = getLeanSphincs();
  if (key.length !== e.public_key_size() || msg.length !== 32 || proof.length !== e.signature_size()) return false;
  const pointers = [key, msg, proof].map((bytes) => {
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

let leanSphincs = null;
function getLeanSphincs() {
  leanSphincs ??= new WebAssembly.Instance(
    new WebAssembly.Module(readFileSync(join(import.meta.dirname, 'lib/lean-sphincs-verifier.wasm'))),
    {},
  );
  return leanSphincs;
}

// DeleGator VERIFY frame: validateFrame() → PQFrameValidator → DELEGATECALL Keystore.authenticateActor(self, sigHash,
// authenticator ‖ claimKey) → the authenticator checks HASCLAIM(verifier, claimKey, sigHash) and returns the actor ID,
// which must be a live non-self actor in the sender's own storage. We find the PROOF frame proving that claim, check
// the actor in the sender's storage (current state) and, for a deployed PQ account, that the sender is the CREATE2
// address of the deterministic deployer for this key.
async function analyzeVerifyFrame(f, sender, signedHash, proofs, { deployAccount, delegation, senderProxy }) {
  const { authenticator, claimKey } = parseVerifyData(f.data);
  const auth = AUTHENTICATORS[authenticator];
  const proof = auth ? proofs.find((p) => p.verifier === auth.verifier && p.key === claimKey && p.resolvedMsg === hex(signedHash)) : null;
  const actorId = auth ? auth.actorId(claimKey) : null;
  const state = await readAccountState(sender);
  const [config, ecdsaConfig] = await Promise.all([
    actorId ? readActorConfig(sender, actorId, state) : null,
    readActorConfig(sender, `0x${sender.slice(2).padStart(64, '0')}`, state),
  ]);
  const actor = actorId ? describeActor(sender, actorId, config) : null;

  // Deployed PQ accounts: recompute the deterministic deployer's CREATE2 address for this key and DeleGator.
  const derivedAddress =
    delegation || !actorId ? null : pqAccountAddress(deployAccount?.delegator ?? senderProxy?.implementation ?? PQ_DELEGATOR, authenticator, actorId);

  return {
    actor,
    actorAuthenticatorMatches: Boolean(actor?.live && actor.authenticator === authenticator),
    actorId,
    algorithm: auth ? VERIFIERS[auth.verifier].name : null,
    approval: approvalName(f.flags),
    authenticator,
    authenticatorLabel: KNOWN[authenticator] ?? null,
    claimKey,
    delegation,
    deployFrame: deployAccount,
    deployFrameBindsKey: deployAccount && actorId ? deployAccount.account === sender && deployAccount.actorId === actorId && deployAccount.authenticator === authenticator : null,
    derivedAddress,
    derivedAddressMatchesSender: derivedAddress === sender,
    ecdsaActorLive: Boolean(ecdsaConfig && !/^0x0{40}$/u.test(ecdsaConfig.authenticator)),
    frameIndex: f.index,
    proofFrame: proof?.frameIndex ?? null,
    senderProxy,
    verifier: auth?.verifier ?? null,
    verifierLabel: auth ? KNOWN[auth.verifier] : null,
  };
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
  if (f.mode === 0 && target === DETERMINISTIC_DEPLOYER) return 'Deploy the account: deterministic deployer CREATE2 (PQ key as admin actor in its own storage, ERC-1167 proxy → DeleGator)';
  if (target === KEYSTORE && call.startsWith('applySignedAccountChanges(')) return 'Apply signed Keystore account changes';
  if (f.mode === 1 && target === EXPIRY_VERIFIER) return 'Expiry check';
  if (f.mode === 1 && call === 'validateFrame()') {
    const v = parseVerifyData(f.data);
    const name = v ? authenticatorName(v.authenticator) : null;
    return `validateFrame() → PQ Frame Validator → DELEGATECALL Keystore.authenticateActor → ${name ? `${name.replace(/ \(.*\)$/u, '')} authenticator` : 'authenticator'} → HASCLAIM → APPROVE(${approvalName(f.flags)})`;
  }
  if (f.mode === 1) return `Verify in account code → APPROVE(${approvalName(f.flags)})`;
  if (f.mode === 2) {
    if (target === sender && f.data.startsWith(SET_DELEGATE_SELECTOR)) return 'Set delegate (EIP-7851 default code)';
    if (target === sender && call.startsWith('applyKeystoreChanges(')) return 'Apply signed Keystore account changes to the account’s storage';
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
