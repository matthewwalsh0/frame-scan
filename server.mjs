// Frame Scan: a standalone local block explorer with EIP-8141 (type 0x06) support.
// Decodes frame transactions from the node's raw bytes with its own RLP/EIP-8141
// codec and verifies ML-DSA-44 and leanSPHINCS signatures independently. Shares no code with the wallet.
//
// Usage: npm start   → http://127.0.0.1:8780   (env: RPC, PORT, PQ_FACTORY, PQ_DELEGATOR)
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';

import { decodeFrameTx, fromHex, hex, MODES, reencode, SCHEMES, sigHash, txHash } from './lib/frame-tx.mjs';

const PORT = Number(process.env.PORT ?? 8780);
const PQ_DELEGATOR = (process.env.PQ_DELEGATOR ?? '0xCC3FB3758e089da2cE58080A427981bd4fF8d2c7').toLowerCase();
// Earlier DeleGators, whose code accounts that disabled ECDSA may have adopted.
const LEGACY_PQ_DELEGATORS = ['0x45345e00ece66551c48fe9e965f4783f3dadc50a'];
const PQ_FACTORY = (process.env.PQ_FACTORY ?? '0x57Be249256bEC2F121007744fF64D139975f5E0c').toLowerCase();
const RPC = process.env.RPC ?? 'http://127.0.0.1:8545';
const SCAN_DEPTH = 20_000;

// EIP-7702 delegation indicator, and the legacy EIP-7851 variant marking a permanently disabled ECDSA authority.
const DELEGATION_PREFIX = '0xef0100';
const DELEGATION_PREFIX_ECDSA_DISABLED = '0xef0101';
const PQ_KEY_SELECTOR = selector('pqKey()');
const PQ_KEY_HASH_SELECTOR = selector('pqKeyHash()');

// leanSPHINCS verifier compiled to WebAssembly (no imports), from the lean-sphincs-wasm crate.
const leanSphincs = new WebAssembly.Instance(new WebAssembly.Module(readFileSync(join(import.meta.dirname, 'lib/lean-sphincs.wasm')))).exports;

// On-chain post-quantum algorithm IDs, as registered with pqKey() and in factory account code.
const PQ_ALGORITHMS = {
  1: {
    name: 'ML-DSA-44 (FIPS 204)',
    precompile: '0x0000000000000000000000000000000000000012',
    publicKeySize: 1312,
    signatureSize: 2420,
    verify: (signature, message, publicKey) => ml_dsa44.verify(signature, message, publicKey),
    verifier: '@noble/post-quantum',
  },
  2: {
    name: 'leanSPHINCS',
    precompile: '0x0000000000000000000000000000000000000013',
    publicKeySize: Number(leanSphincs.public_key_size()),
    signatureSize: Number(leanSphincs.signature_size()),
    verify: verifyLeanSphincs,
    verifier: 'lean-sphincs WASM',
  },
};

// Known contract ABI fragments, matched by selector / topic computed locally. Legacy (pre-v0.4.0) entries kept.
const FUNCTIONS = Object.fromEntries(
  [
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
  ['PQKeyRegistered(uint8,bytes32)', 'PQKeyRegistered(bytes32)', 'ECDSADisabled()'].map((sig) => [hex(keccak_256(new TextEncoder().encode(sig))), sig]),
);
const ECDSA_DISABLED_TOPIC = Object.keys(EVENTS).find((t) => EVENTS[t] === 'ECDSADisabled()');

const KNOWN = {
  '0x0000000000000000000000000000000000000012': 'ML-DSA-44 precompile',
  '0x0000000000000000000000000000000000000013': 'leanSPHINCS precompile',
  '0x000000000000000000000000000000000000dead': 'Burn (0xdEaD)',
  '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266': 'Faucet (dev key 0)',
  '0x05aa04330df0b7ef683e272388c20c85d5c9b51e': 'PQ Frame Validator',
  '0x0960545324b1b5c1d89581adfd405a5c7b573e8f': 'PQ ECDSA Migrator (SETCODEFROM)',
  '0x55932d1326b58fd244b940c1179b42397f219242': 'PQ ECDSA Migrator v0.3.0 (SETCODEFROM)',
  '0x78e141fd52ed37ebb239a3f75d1c3b14b05d2724': 'DelegationManager',
  [PQ_FACTORY]: 'PQ Account Factory',
  [PQ_DELEGATOR]: 'PQ EIP-7702 DeleGator v0.4.0',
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
}).listen(PORT, '127.0.0.1', () => console.log(`Frame Scan on http://127.0.0.1:${PORT} (rpc ${RPC})`));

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
    label: KNOWN[address] ?? null,
    nonce: Number(nonce),
    txs,
  };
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

function verifyLeanSphincs(signature, message, publicKey) {
  if (message.length !== 32) return false;
  const { alloc, dealloc, memory, verify_signature } = leanSphincs;
  const sizes = [publicKey.length, 32, signature.length];
  const ptrs = sizes.map((n) => alloc(n));
  try {
    [publicKey, message, signature].forEach((bytes, i) => new Uint8Array(memory.buffer, ptrs[i], bytes.length).set(bytes));
    return verify_signature(...ptrs) === 1;
  } finally {
    ptrs.forEach((p, i) => dealloc(p, sizes[i]));
  }
}

function decodeLogs(logs) {
  return (logs ?? []).map((l) => {
    const event = EVENTS[l.topics?.[0]?.toLowerCase()] ?? null;
    return { address: l.address.toLowerCase(), data: l.data, event, topics: l.topics };
  });
}

function decodeInput(data) {
  const sig = FUNCTIONS[(data ?? '').slice(0, 10).toLowerCase()];
  if (!sig) return null;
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
  const ecdsa = {
    // Current state only: the node does not keep historical state.
    senderNow: await parseDelegation(fromCode),
    disabledInTx: logs.some((l) => l.event === 'ECDSADisabled()'),
  };
  if (type !== 6) {
    return {
      ...base,
      authorizations: (node.authorizationList ?? []).map((a) => ({
        address: a.address.toLowerCase(),
        addressLabel: KNOWN[a.address.toLowerCase()] ?? null,
        chainId: Number(a.chainId),
        nonce: Number(a.nonce),
      })),
      ecdsa,
      gasLimit: BigInt(node.gas),
      input: node.input,
      inputDecoded: decodeInput(node.input),
      logs,
      maxFeePerGas: node.maxFeePerGas ? BigInt(node.maxFeePerGas) : null,
      maxPriorityFeePerGas: node.maxPriorityFeePerGas ? BigInt(node.maxPriorityFeePerGas) : null,
    };
  }
  return { ...base, ecdsa, ...(await analyzeFrameTx(raw, node, receipt)) };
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

  const signatures = tx.signatures.map((s) => {
    const entry = {
      index: s.index,
      message: s.message,
      messageIsSigHash: s.message === '0x',
      scheme: s.scheme,
      schemeName: SCHEMES[s.scheme] ?? `UNKNOWN(${s.scheme})`,
      signer: s.signer,
      size: s.signature.length,
    };
    // The entry holds publicKey || signature; the algorithm is identified by the total length.
    const algorithmId = Number(
      Object.keys(PQ_ALGORITHMS).find((id) => PQ_ALGORITHMS[id].publicKeySize + PQ_ALGORITHMS[id].signatureSize === s.signature.length),
    );
    const algo = PQ_ALGORITHMS[algorithmId];
    if (s.scheme !== 0 || !algo) return entry;

    const publicKey = s.signature.subarray(0, algo.publicKeySize);
    const signature = s.signature.subarray(algo.publicKeySize);
    const message = s.message === '0x' ? signedHash : fromHex(s.message);
    const tampered = message.slice();
    tampered[0] ^= 1;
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
      precompile: algo.precompile,
      publicKey: hex(publicKey),
      publicKeySize: publicKey.length,
      signature: hex(signature),
      signatureSize: signature.length,
      tamperedVerifies: algo.verify(signature, tampered, publicKey),
      verifier: algo.verifier,
      verifies: algo.verify(signature, message, publicKey),
    });
  });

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
