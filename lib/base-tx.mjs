// Independent Base Transaction (EIP-8130, type 0x79) decoder, written from the spec subset of the PoC geth ("base" PQ
// mode, core/types/tx_base.go).
//
// tx   = 0x79 || rlp([chain_id, sender, nonce_key, nonce_sequence, valid_after, valid_before,
//                     max_priority_fee_per_gas, max_fee_per_gas, gas_limit, account_changes, calls, metadata, payer,
//                     sender_auth, payer_auth])
// calls = [[call, ...], ...] (phases), call = [to, value, data]
// sender_auth = authenticator (20) || data, data = r || s || v for the native secp256k1 authenticator (address 1),
//               otherwise public key || signature for the PQ authenticators.
//
// Sender signing hash: keccak256(0x7900 || rlp(the first 13 fields, through payer)). Tx hash: keccak256 of the raw tx.
import { keccak_256 } from '@noble/hashes/sha3.js';

import { hex } from './frame-tx.mjs';
import * as rlp from './rlp.mjs';

export const BASE_TX_TYPE = 0x79;
export const SENDER_DOMAIN = 0x00;
export const FIELDS = [
  'chain_id',
  'sender',
  'nonce_key',
  'nonce_sequence',
  'valid_after',
  'valid_before',
  'max_priority_fee_per_gas',
  'max_fee_per_gas',
  'gas_limit',
  'account_changes',
  'calls',
  'metadata',
  'payer',
  'sender_auth',
  'payer_auth',
];
const SIGNED_FIELDS = 13;

export function decodeBaseTx(raw) {
  if (raw[0] !== BASE_TX_TYPE) throw new Error(`Not a Base tx (type ${raw[0]})`);
  const payload = rlp.decode(raw.subarray(1));
  if (!Array.isArray(payload) || payload.length !== FIELDS.length) throw new Error(`Base tx payload must have ${FIELDS.length} fields`);
  const [chainId, sender, nonceKey, nonceSequence, validAfter, validBefore, tip, feeCap, gasLimit, accountChanges, calls, metadata, payer, senderAuth, payerAuth] = payload;
  const s = bytes(sender);
  if (s.length !== 0 && s.length !== 20) throw new Error('sender: bad address');

  return {
    accountChanges: list(accountChanges, undefined, 'account_changes').map((c) => hex(rlp.encode(c))),
    calls: list(calls, undefined, 'calls').map((phase, p) =>
      list(phase, undefined, `phase ${p}`).map((call, index) => {
        const [to, value, data] = list(call, 3, `phase ${p} call ${index}`);
        const t = bytes(to);
        if (t.length !== 0 && t.length !== 20) throw new Error(`phase ${p} call ${index}: bad target`);
        return { data: hex(bytes(data)), index, phase: p, to: t.length ? hex(t) : null, value: uint(value) };
      }),
    ),
    chainId: uint(chainId),
    gasLimit: uint(gasLimit),
    maxFeePerGas: uint(feeCap),
    maxPriorityFeePerGas: uint(tip),
    metadata: hex(bytes(metadata)),
    nonceKey: uint(nonceKey),
    nonceSequence: uint(nonceSequence),
    payer: hex(bytes(payer)),
    payerAuth: hex(bytes(payerAuth)),
    payload,
    sender: s.length ? hex(s) : null,
    senderAuth: bytes(senderAuth),
    validAfter: uint(validAfter),
    validBefore: uint(validBefore),
  };
}

export function reencode(tx) {
  return new Uint8Array([BASE_TX_TYPE, ...rlp.encode(tx.payload)]);
}

export function signingPayload(tx) {
  return new Uint8Array([BASE_TX_TYPE, SENDER_DOMAIN, ...rlp.encode(tx.payload.slice(0, SIGNED_FIELDS))]);
}

export function signingHash(tx) {
  return keccak_256(signingPayload(tx));
}

export function txHash(raw) {
  return hex(keccak_256(raw));
}

// Split sender_auth into the authenticator and the data it authenticates.
export function splitSenderAuth(senderAuth) {
  if (senderAuth.length < 20) return null;
  return { authenticator: hex(senderAuth.subarray(0, 20)), data: senderAuth.subarray(20) };
}

function list(item, length, name = 'field') {
  if (!Array.isArray(item)) throw new Error(`${name}: expected list`);
  if (length !== undefined && item.length !== length) throw new Error(`${name}: expected ${length} items`);
  return item;
}

function bytes(item) {
  if (!(item instanceof Uint8Array)) throw new Error('expected bytes');
  return item;
}

function uint(item) {
  const b = bytes(item);
  if (b.length > 32 || b[0] === 0) throw new Error('non-canonical integer');
  return b.length ? BigInt(hex(b)) : 0n;
}
