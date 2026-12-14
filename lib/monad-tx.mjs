// Independent Monad native transaction (type 0x40) decoder, written from the spec subset of the PoC geth ("monad" PQ
// mode, core/types/tx_monad.go).
//
// tx = 0x40 || rlp([chain_id, [[key, value], ...]]), feature keys unique, single-byte and strictly ascending. The RPC
// submission form appends an empty auxiliary list as a third item.
// Features: 0x01 NONCE, 0x02 GAS_LIMIT, 0x03 CALL [[0x08 destination], [0x09 value], [0x0a data]], 0x04 ACCESS_LIST,
// 0x06 SIGNATURE [y_parity, r, s] (ECDSA), 0x07 FEES [max_priority_fee_per_gas, max_fee_per_gas],
// 0x0b FLEX_AUTH [scheme_id, pp, auth_data], 0x0c SENDER (required with FLEX_AUTH).
//
// Signing payload: the canonical encoding with SIGNATURE's value replaced by an empty list, or FLEX_AUTH's auth_data
// emptied. Tx hash: keccak256(0x40 || canonical body), without the auxiliary list. A FLEX_AUTH key controls the
// address keccak256(scheme_id || pp)[12:].
import { keccak_256 } from '@noble/hashes/sha3.js';

import { hex } from './frame-tx.mjs';
import * as rlp from './rlp.mjs';

export const MONAD_TX_TYPE = 0x40;
export const FEATURES = {
  0x01: 'NONCE',
  0x02: 'GAS_LIMIT',
  0x03: 'CALL',
  0x04: 'ACCESS_LIST',
  0x06: 'SIGNATURE',
  0x07: 'FEES',
  0x0b: 'FLEX_AUTH',
  0x0c: 'SENDER',
};
export const CALL_FIELDS = { 0x08: 'DESTINATION', 0x09: 'VALUE', 0x0a: 'DATA' };
// FLEX_AUTH schemes: public key and signature sizes.
export const SCHEMES = {
  1: { name: 'ML-DSA-65 (FIPS 204)', publicKeySize: 1952, signatureSize: 3309 },
  2: { name: 'SLH-DSA-SHA2-128s (FIPS 205)', publicKeySize: 32, signatureSize: 7856 },
};
const FEATURE_SIGNATURE = 0x06;
const FEATURE_FLEX_AUTH = 0x0b;

export function decodeMonadTx(raw) {
  if (raw[0] !== MONAD_TX_TYPE) throw new Error(`Not a Monad tx (type ${raw[0]})`);
  const body = rlp.decode(raw.subarray(1));
  if (!Array.isArray(body) || body.length < 2 || body.length > 3) throw new Error('Monad tx body must have 2 or 3 items');
  const [chainId, features, aux] = body;
  if (aux !== undefined && (!Array.isArray(aux) || aux.length)) throw new Error('auxiliary data must be an empty list');

  const tx = {
    accessList: null,
    call: null,
    chainId: uint(chainId),
    ecdsa: null,
    features: [],
    flex: null,
    gasLimit: null,
    hasAux: aux !== undefined,
    maxFeePerGas: null,
    maxPriorityFeePerGas: null,
    nonce: null,
    payload: [chainId, features],
    sender: null,
    unknownFeatures: [],
  };
  entries(features, 'feature').forEach(({ key, value }) => {
    const name = FEATURES[key] ?? null;
    tx.features.push({ key, name, size: rlp.encode(value).length });
    switch (key) {
      case 0x01:
        tx.nonce = uint(value);
        break;
      case 0x02:
        tx.gasLimit = uint(value);
        break;
      case 0x03: {
        const call = { data: null, to: null, value: null };
        for (const f of entries(value, 'call field')) {
          if (f.key === 0x08) {
            const to = bytes(f.value);
            if (to.length !== 0 && to.length !== 20) throw new Error('CALL: bad destination');
            call.to = to.length ? hex(to) : null;
          } else if (f.key === 0x09) call.value = uint(f.value);
          else if (f.key === 0x0a) call.data = hex(bytes(f.value));
          else throw new Error(`CALL: unknown field 0x${f.key.toString(16)}`);
        }
        tx.call = call;
        break;
      }
      case 0x04:
        tx.accessList = list(value).map((entry) => {
          const [address, keys] = list(entry, 2);
          return { address: hex(bytes(address)), storageKeys: list(keys).map((k) => hex(bytes(k))) };
        });
        break;
      case FEATURE_SIGNATURE: {
        const [yParity, r, s] = list(value, 3, 'SIGNATURE');
        tx.ecdsa = { r: uint(r), s: uint(s), yParity: Number(uint(yParity)) };
        break;
      }
      case 0x07: {
        const [tip, feeCap] = list(value, 2, 'FEES');
        tx.maxPriorityFeePerGas = uint(tip);
        tx.maxFeePerGas = uint(feeCap);
        break;
      }
      case FEATURE_FLEX_AUTH: {
        const [scheme, pp, authData] = list(value, 3, 'FLEX_AUTH');
        tx.flex = { authData: bytes(authData), publicKey: bytes(pp), scheme: Number(uint(scheme)) };
        break;
      }
      case 0x0c: {
        const sender = bytes(value);
        if (sender.length !== 20) throw new Error('SENDER: bad address');
        tx.sender = hex(sender);
        break;
      }
      default:
        tx.unknownFeatures.push({ key, value: hex(rlp.encode(value)) });
    }
  });
  return tx;
}

export function canonical(tx) {
  return new Uint8Array([MONAD_TX_TYPE, ...rlp.encode(tx.payload)]);
}

export function signingPayload(tx) {
  const [chainId, features] = tx.payload;
  const signed = features.map(([key, value]) => {
    if (key[0] === FEATURE_SIGNATURE) return [key, []];
    if (key[0] === FEATURE_FLEX_AUTH) return [key, [value[0], value[1], new Uint8Array()]];
    return [key, value];
  });
  return new Uint8Array([MONAD_TX_TYPE, ...rlp.encode([chainId, signed])]);
}

export function signingHash(tx) {
  return keccak_256(signingPayload(tx));
}

export function txHash(tx) {
  return hex(keccak_256(canonical(tx)));
}

// Address a FLEX_AUTH key controls: keccak256(scheme_id || pp)[12:].
export function flexAddress(scheme, publicKey) {
  return hex(keccak_256(new Uint8Array([scheme, ...publicKey])).subarray(12));
}

// [key, value] entries with unique, strictly ascending single-byte keys.
function entries(item, name) {
  let previous = 0;
  return list(item, undefined, name).map((entry) => {
    const [key, value] = list(entry, 2, name);
    const k = bytes(key);
    if (k.length !== 1 || k[0] <= previous) throw new Error(`${name} keys must be unique ascending single bytes`);
    previous = k[0];
    return { key: k[0], value };
  });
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
