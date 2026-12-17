// Independent decoder of MetaMask Delegation Framework redemptions, written from its source (DelegationManager.sol,
// utils/Types.sol, utils/Constants.sol, libraries/EncoderLib.sol, enforcers/*).
//
// redeemDelegations(bytes[] permissionContexts, bytes32[] modes, bytes[] executionCallDatas)
// permission context = abi.encode(Delegation[]), leaf first, root last (empty: the redeemer executes on itself)
// Delegation = (address delegate, address delegator, bytes32 authority, Caveat[] caveats, uint256 salt, bytes signature)
// Caveat     = (address enforcer, bytes terms, bytes args)
// mode       = ERC-7579 ModeCode: call type (byte 0), exec type (byte 1), …
// execution  = target (20) || value (32) || callData (single), abi.encode((address,uint256,bytes)[]) (batch)
//
// Delegation hash: EIP-712 struct hash keccak256(abi.encode(DELEGATION_TYPEHASH, delegate, delegator, authority,
// keccak256(caveat hashes), salt)), caveat hash keccak256(abi.encode(CAVEAT_TYPEHASH, enforcer, keccak256(terms))); the
// signature and the caveat args are not signed. The delegator signs keccak256(0x1901 || domain hash || delegation hash).
import { keccak_256 } from '@noble/hashes/sha3.js';

import { fromHex, hex } from './frame-tx.mjs';

export const ANY_DELEGATE = '0x0000000000000000000000000000000000000a11';
export const ROOT_AUTHORITY = `0x${'f'.repeat(64)}`;
export const REDEEM_DELEGATIONS_SELECTOR = selector('redeemDelegations(bytes[],bytes32[],bytes[])');
export const GET_DOMAIN_HASH_SELECTOR = selector('getDomainHash()');
export const GET_DELEGATION_HASH_SELECTOR = selector('getDelegationHash((address,address,bytes32,(address,bytes,bytes)[],uint256,bytes))');
// PQ Lean DeleGator frame claim signature: 0x01 || ERC-7913 verifier (20) || frame key (32).
export const FRAME_CLAIM_SIG_TYPE = 1;
const CAVEAT_TYPEHASH = keccak_256(new TextEncoder().encode('Caveat(address enforcer,bytes terms)'));
const DELEGATION_TYPEHASH = keccak_256(
  new TextEncoder().encode('Delegation(address delegate,address delegator,bytes32 authority,Caveat[] caveats,uint256 salt)Caveat(address enforcer,bytes terms)'),
);
const CALL_TYPES = { 0x00: 'single', 0x01: 'batch', 0xfe: 'static', 0xff: 'delegatecall' };
const EXEC_TYPES = { 0x00: 'default (revert on failure)', 0x01: 'try (continue on failure)' };

// Caveat enforcers deployed by the PoC test dApp through the deterministic CREATE2 deployer with salt 0 (the same address
// on every chain), then those of the canonical Delegation Framework deployments (broadcast/DeployCaveatEnforcers.s.sol).
export const ENFORCERS = {
  '0x36b2b5debe6b6d33376f41a6fa570ef2a6dd1459': 'NativeTokenTransferAmountEnforcer',
  '0xfc9ffb3c8f89610072b7d6feb0374529e2134cf9': 'AllowedTargetsEnforcer',
  '0x12dcaa87434252fae6ef5cb0ae2c48ae99718a1f': 'TimestampEnforcer',
  '0x2491c2ec27569d5a8597c8e97eb6c775eca2b3be': 'LimitedCallsEnforcer',
  '0xc2b0d624c1c4319760c96503ba27c347f3260f55': 'AllowedCalldataEnforcer',
  '0x2c21fd0cb9dc8445cb3fb0dc5e7bb0aca01842b5': 'AllowedMethodsEnforcer',
  '0x7f20f61b1f09b08d970938f6fa563634d65c4eeb': 'AllowedTargetsEnforcer',
  '0xe264f1f09a19505a1ca1a86d5b01e8bfdb64324a': 'ApprovalRevocationEnforcer',
  '0x44b8c6ae3c304213c3e298495e12497ed3e56e41': 'ArgsEqualityCheckEnforcer',
  '0x5d9818df0ae3f66e9c3d0c5029daf99d1823ca6c': 'BlockNumberEnforcer',
  '0x24ff2aa430d53a8cd6788018e902e098083dccd2': 'DeployedEnforcer',
  '0x63c322732695cafbbd488fc6937a0a7b66fc001a': 'ERC1155BalanceChangeEnforcer',
  '0x9eb86bbdaa71d4d8d5fb1b8a9457f04d3344797b': 'ERC1155MultiOperationIncreaseBalanceEnforcer',
  '0xcdf6ab796408598cea671d79506d7d48e97a5437': 'ERC20BalanceChangeEnforcer',
  '0xeaa1be91f0ea417820a765df9c5be542286bffdc': 'ERC20MultiOperationIncreaseBalanceEnforcer',
  '0x474e3ae7e169e940607cc624da8a15eb120139ab': 'ERC20PeriodTransferEnforcer',
  '0x56c97ae02f233b29fa03502ecc0457266d9be00e': 'ERC20StreamingEnforcer',
  '0xf100b0819427117ecf76ed94b358b1a5b5c6d2fc': 'ERC20TransferAmountEnforcer',
  '0x8afdf96edbbe7e1ed3f5cd89c7e084841e12a09e': 'ERC721BalanceChangeEnforcer',
  '0x44877cdafc0d529ab144bb6b0e202ee377c90229': 'ERC721MultiOperationIncreaseBalanceEnforcer',
  '0x3790e6b7233f779b09da74c72b6e94813925b9af': 'ERC721TransferEnforcer',
  '0x982fd5c86bbf425d7d1451f974192d4525113dfd': 'ExactCalldataBatchEnforcer',
  '0x99f2e9bf15ce5ec84685604836f71ab835dbbded': 'ExactCalldataEnforcer',
  '0x1e141e455d08721dd5bcda1baa6ea5633afd5017': 'ExactExecutionBatchEnforcer',
  '0x146713078d39ecc1f5338309c28405ccf85abfbb': 'ExactExecutionEnforcer',
  '0xc8b5d93463c893401094cc70e66a206fb5987997': 'IdEnforcer',
  '0x04658b29f6b82ed55274221a06fc97d318e25416': 'LimitedCallsEnforcer',
  '0xe1302607a3251af54c3a6e69318d6aa07f5eb46c': 'LogicalOrWrapperEnforcer',
  '0xfb2f1a9bd76d3701b730e5d69c3219d42d80ebb7': 'MultiTokenPeriodEnforcer',
  '0xbd7b277507723490cd50b12eaafe87c616be6880': 'NativeBalanceChangeEnforcer',
  '0xad551e9b971c1b0c02c577bffcfaa20b81777276': 'NativeTokenMultiOperationIncreaseBalanceEnforcer',
  '0x4803a326dded6ddbc60e659e5ed12d85c7582811': 'NativeTokenPaymentEnforcer',
  '0x9bc0faf4aca5ae429f4c06aeeac517520cb16bd9': 'NativeTokenPeriodTransferEnforcer',
  '0xd10b97905a320b13a0608f7e9cc506b56747df19': 'NativeTokenStreamingEnforcer',
  '0xf71af580b9c3078fbc2bbf16fbb8eed82b330320': 'NativeTokenTransferAmountEnforcer',
  '0xde4f2fac4b3d87a1d9953ca5fc09fca7f366254f': 'NonceEnforcer',
  '0x7eef9734e7092032b5c56310eb9bbd1f4a524681': 'OwnershipTransferEnforcer',
  '0xe144b0b2618071b4e56f746313528a669c7e65c5': 'RedeemerEnforcer',
  '0x00e0251aaa263dfe3b3541b758a82d1cba1c3b6d': 'SpecificActionERC20TransferBatchEnforcer',
  '0x6649b61c873f6f9686a1e1ae9ee98ac380c7ba13': 'SpecificActionERC20TransferBatchEnforcer',
  '0x1046bb45c8d673d4ea75321280db34899413c069': 'TimestampEnforcer',
  '0x92bf12322527caa612fd31a0e810472bbb106a8f': 'ValueLteEnforcer',
};

// Terms of the enforcers we decode (getTermsInfo of each): a list of { name, type, value }, type address, addresses,
// selectors, uint, wei, time or hex.
const TERMS = {
  AllowedMethodsEnforcer: (t) => [{ name: 'allowed methods', type: 'selectors', value: chunks(t, 4) }],
  AllowedTargetsEnforcer: (t) => [{ name: 'allowed targets', type: 'addresses', value: chunks(t, 20) }],
  BlockNumberEnforcer: (t) => fixed(t, 32) && [{ name: 'after block', type: 'uint', value: uint(t.subarray(0, 16)) }, { name: 'before block', type: 'uint', value: uint(t.subarray(16)) }],
  ERC20TransferAmountEnforcer: (t) => fixed(t, 52) && [{ name: 'token', type: 'address', value: hex(t.subarray(0, 20)) }, { name: 'max amount', type: 'uint', value: uint(t.subarray(20)) }],
  ExactCalldataEnforcer: (t) => [{ name: 'calldata', type: 'hex', value: hex(t) }],
  ExactExecutionEnforcer: (t) => t.length >= 52 && [{ name: 'target', type: 'address', value: hex(t.subarray(0, 20)) }, { name: 'value', type: 'wei', value: uint(t.subarray(20, 52)) }, { name: 'calldata', type: 'hex', value: hex(t.subarray(52)) }],
  IdEnforcer: (t) => fixed(t, 32) && [{ name: 'id', type: 'uint', value: uint(t) }],
  LimitedCallsEnforcer: (t) => fixed(t, 32) && [{ name: 'max calls', type: 'uint', value: uint(t) }],
  NativeTokenTransferAmountEnforcer: (t) => fixed(t, 32) && [{ name: 'allowance', type: 'wei', value: uint(t) }],
  NonceEnforcer: (t) => fixed(t, 32) && [{ name: 'nonce', type: 'uint', value: uint(t) }],
  RedeemerEnforcer: (t) => [{ name: 'allowed redeemers', type: 'addresses', value: chunks(t, 20) }],
  TimestampEnforcer: (t) => fixed(t, 32) && [{ name: 'valid after', type: 'time', value: uint(t.subarray(0, 16)) }, { name: 'valid before', type: 'time', value: uint(t.subarray(16)) }],
  ValueLteEnforcer: (t) => fixed(t, 32) && [{ name: 'max value', type: 'wei', value: uint(t) }],
};

// Inner execution calls decoded where obvious.
const CALLS = {
  [selector('approve(address,uint256)')]: { name: 'ERC-20 approve', args: [['spender', 'address'], ['amount', 'uint']], signature: 'approve(address,uint256)' },
  [selector('transfer(address,uint256)')]: { name: 'ERC-20 transfer', args: [['to', 'address'], ['amount', 'uint']], signature: 'transfer(address,uint256)' },
  [selector('transferFrom(address,address,uint256)')]: { name: 'ERC-20 transferFrom', args: [['from', 'address'], ['to', 'address'], ['amount', 'uint']], signature: 'transferFrom(address,address,uint256)' },
};

export function decodeRedeemDelegations(data) {
  const d = fromHex(data);
  if (hex(d.subarray(0, 4)) !== REDEEM_DELEGATIONS_SELECTOR) throw new Error('not redeemDelegations');
  const r = reader(d.subarray(4));
  const contexts = r.dynArray(r.offset(0), (o) => r.bytesAt(o));
  const modes = r.array(r.offset(32), (o) => hex(r.word(o)));
  const executionCallDatas = r.dynArray(r.offset(64), (o) => r.bytesAt(o));
  if (contexts.length !== modes.length || modes.length !== executionCallDatas.length) throw new Error('batch lengths differ');
  return {
    redemptions: contexts.map((context, i) => {
      const mode = decodeMode(modes[i]);
      return {
        delegations: decodeDelegations(context),
        executions: decodeExecutions(mode, executionCallDatas[i]),
        index: i,
        mode,
      };
    }),
  };
}

export function delegationHash(d) {
  const caveatHashes = d.caveats.map((c) => keccak_256(concat(CAVEAT_TYPEHASH, pad(c.enforcer), keccak_256(fromHex(c.terms)))));
  return hex(keccak_256(concat(DELEGATION_TYPEHASH, pad(d.delegate), pad(d.delegator), fromHex(d.authority), keccak_256(concat(...caveatHashes)), pad(`0x${BigInt(d.salt).toString(16)}`))));
}

// lean-account's messageHash: the EIP-712 AccountMessage(bytes32 hash) at the account, which its signers sign for an
// ERC-1271 hash.
export function messageHash(account, chainId, hash) {
  const text = (t) => keccak_256(new TextEncoder().encode(t));
  const domain = keccak_256(
    concat(
      text('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'),
      text('LeanAccount'),
      text('1'),
      pad(`0x${BigInt(chainId).toString(16)}`),
      pad(account),
    ),
  );
  const struct = keccak_256(concat(text('AccountMessage(bytes32 hash)'), fromHex(hash)));
  return hex(keccak_256(concat(new Uint8Array([0x19, 0x01]), domain, struct)));
}

// EIP-712 typed data hash the delegator signs: keccak256(0x1901 || domain hash || delegation hash).
export function typedDataHash(domainHash, hash) {
  return hex(keccak_256(concat(new Uint8Array([0x19, 0x01]), fromHex(domainHash), fromHex(hash))));
}

// Delegation signature as the PQ Lean DeleGator's isValidSignature reads it: 65 bytes r || s || v (ECDSA, refused once
// ECDSA is disabled), lean-account's claim signature 0x01 (every signer's claim proven over the account's message hash
// of the typed hash by PROOF frames), or lean-account signer validation data, uint16_be(length) || ERC-7913 signature
// of the message hash per signer; anything else is shown raw.
export function decodeDelegationSignature(signature) {
  const s = fromHex(signature);
  if (s.length === 65) {
    return { kind: 'ecdsa', layout: [{ name: 'r', size: 32 }, { name: 's', size: 32 }, { name: 'v', size: 1 }], r: hex(s.subarray(0, 32)), s: hex(s.subarray(32, 64)), size: 65, v: s[64] };
  }
  if (s.length === 1 && s[0] === FRAME_CLAIM_SIG_TYPE) {
    return { kind: 'frameClaim', layout: [{ name: 'claims', size: 1 }], sigType: s[0], size: 1 };
  }
  const proofs = splitSignerSignatures(s);
  if (proofs) {
    return {
      kind: 'signers',
      layout: proofs.flatMap((p, i) => [{ name: `length ${i}`, size: 2 }, { name: `signature ${i}`, size: p.length }]),
      proofs: proofs.map((p) => hex(p)),
      size: s.length,
    };
  }
  return { kind: s.length ? 'raw' : 'none', layout: s.length ? [{ name: 'signature', size: s.length }] : [], size: s.length };
}

// uint16_be(length) || signature chunks covering the bytes exactly, or null.
export function splitSignerSignatures(bytes) {
  const out = [];
  let offset = 0;
  while (offset < bytes.length) {
    if (bytes.length < offset + 2) return null;
    const end = offset + 2 + ((bytes[offset] << 8) | bytes[offset + 1]);
    if (end > bytes.length || end === offset + 2) return null;
    out.push(bytes.subarray(offset + 2, end));
    offset = end;
  }
  return out.length ? out : null;
}

// Calldata of getDelegationHash(Delegation) for a delegation, reusing its ABI tuple from the permission context
// (offsets inside a tuple are relative to its start, and trailing bytes are ignored).
export function getDelegationHashCalldata(d) {
  return `${GET_DELEGATION_HASH_SELECTOR}${'20'.padStart(64, '0')}${d.encoded.slice(2)}`;
}

function decodeDelegations(context) {
  if (!context.length) return [];
  const r = reader(context);
  return r.dynArray(r.offset(0), (t) => {
    const caveats = r.dynArray(t + r.offset(t + 96), (c) => {
      const enforcer = r.address(c);
      const terms = r.bytesAt(c + r.offset(c + 32));
      const name = ENFORCERS[enforcer] ?? null;
      let decoded = null;
      try {
        decoded = (name && TERMS[name]?.(terms)) || null;
      } catch {
        decoded = null;
      }
      return { args: hex(r.bytesAt(c + r.offset(c + 64))), enforcer, enforcerName: name, terms: hex(terms), termsDecoded: decoded };
    });
    const d = {
      authority: hex(r.word(t + 64)),
      caveats,
      delegate: r.address(t),
      delegator: r.address(t + 32),
      encoded: hex(context.subarray(t)),
      salt: uint(r.word(t + 128)),
      signature: hex(r.bytesAt(t + r.offset(t + 160))),
    };
    return { ...d, hash: delegationHash(d) };
  });
}

function decodeMode(mode) {
  const b = fromHex(mode);
  return {
    callType: b[0],
    callTypeName: CALL_TYPES[b[0]] ?? `0x${b[0].toString(16).padStart(2, '0')}`,
    execType: b[1],
    execTypeName: EXEC_TYPES[b[1]] ?? `0x${b[1].toString(16).padStart(2, '0')}`,
    modeSelector: hex(b.subarray(6, 10)),
    raw: mode,
  };
}

function decodeExecutions(mode, data) {
  if (mode.callType === 0x00 || mode.callType === 0xff) {
    if (data.length < 52) throw new Error('single execution shorter than 52 bytes');
    return [describeExecution(hex(data.subarray(0, 20)), uint(data.subarray(20, 52)), hex(data.subarray(52)))];
  }
  if (mode.callType === 0x01) {
    const r = reader(data);
    return r.dynArray(r.offset(0), (t) => describeExecution(r.address(t), uint(r.word(t + 32)), hex(r.bytesAt(t + r.offset(t + 64)))));
  }
  return [];
}

function describeExecution(target, value, callData) {
  const call = CALLS[callData.slice(0, 10)];
  let decoded = null;
  if (call && callData.length === 10 + 64 * call.args.length) {
    const r = reader(fromHex(callData).subarray(4));
    decoded = { args: call.args.map(([name, type], i) => ({ name, type, value: type === 'address' ? r.address(i * 32) : uint(r.word(i * 32)) })), name: call.name, signature: call.signature };
  }
  return {
    callData,
    callDataSize: (callData.length - 2) / 2,
    decoded,
    describe: callData === '0x' ? (value > 0n ? 'ETH transfer' : 'Empty call') : (decoded?.name ?? 'Contract call'),
    target,
    value,
  };
}

// Bounds-checked ABI reader over bytes; offsets in bytes.
function reader(b) {
  const word = (o) => {
    if (o < 0 || o + 32 > b.length) throw new Error(`ABI read out of bounds at ${o}`);
    return b.subarray(o, o + 32);
  };
  const offset = (o) => {
    const n = uint(word(o));
    if (n > BigInt(b.length)) throw new Error(`ABI offset out of bounds at ${o}`);
    return Number(n);
  };
  const bytesAt = (o) => {
    const n = offset(o);
    if (o + 32 + n > b.length) throw new Error(`ABI bytes out of bounds at ${o}`);
    return b.subarray(o + 32, o + 32 + n);
  };
  // Array of static elements (one word each) at o: length, then the elements.
  const array = (o, read) => Array.from({ length: offset(o) }, (_, i) => read(o + 32 + i * 32));
  // Array of dynamic elements at o: length, then offsets relative to the start of the offsets.
  const dynArray = (o, read) => Array.from({ length: offset(o) }, (_, i) => read(o + 32 + offset(o + 32 + i * 32)));
  return { address: (o) => hex(word(o).subarray(12)), array, bytesAt, dynArray, offset, word };
}

function chunks(b, size) {
  if (!b.length || b.length % size) throw new Error('bad terms length');
  return Array.from({ length: b.length / size }, (_, i) => hex(b.subarray(i * size, (i + 1) * size)));
}

function fixed(b, size) {
  if (b.length !== size) throw new Error('bad terms length');
  return true;
}

function uint(b) {
  return b.length ? BigInt(hex(b)) : 0n;
}

function pad(h) {
  return fromHex(h.slice(2).padStart(64, '0'));
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function selector(sig) {
  return hex(keccak_256(new TextEncoder().encode(sig)).subarray(0, 4));
}
