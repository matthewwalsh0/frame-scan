// Independent EIP-8141 frame transaction (type 0x06) decoder, written from the spec.
//
// tx = 0x06 || rlp([chain_id, nonce_keys, nonce_seq, sender, frames, signatures,
//                   [max_priority_fee, max_fee, max_fee_per_blob_gas], blob_hashes])
// frame     = [mode, flags, target, [execution_gas, state_gas], value, data]
// signature = [scheme, signer, msg, signature]
//
// Signature hash: keccak256 of the tx with the signature bytes of every entry whose
// msg is empty elided (those entries sign the canonical signature hash itself).
import { keccak_256 } from '@noble/hashes/sha3.js';

import * as rlp from './rlp.mjs';

export const FRAME_TX_TYPE = 0x06;
export const MODES = ['DEFAULT', 'VERIFY', 'SENDER', 'POST_TX'];
export const SCHEMES = ['ARBITRARY', 'SECP256K1', 'P256'];

export function decodeFrameTx(raw) {
  if (raw[0] !== FRAME_TX_TYPE) throw new Error(`Not a frame tx (type ${raw[0]})`);
  const payload = rlp.decode(raw.subarray(1));
  if (!Array.isArray(payload) || payload.length !== 8) throw new Error('Frame tx payload must have 8 fields');
  const [chainId, nonceKeys, nonceSeq, sender, frames, signatures, fees, blobHashes] = payload;
  const [maxPriorityFeePerGas, maxFeePerGas, maxFeePerBlobGas] = list(fees, 3, 'fees');

  return {
    blobVersionedHashes: list(blobHashes).map((h) => hex(bytes(h, 32))),
    chainId: uint(chainId),
    frames: list(frames).map((f, index) => {
      const [mode, flags, target, gas, value, data] = list(f, 6, `frame ${index}`);
      const [executionGas, stateGas] = list(gas, 2, `frame ${index} gas`);
      const t = bytes(target);
      if (t.length !== 0 && t.length !== 20) throw new Error(`frame ${index}: bad target`);
      return {
        data: hex(bytes(data)),
        executionGas: uint(executionGas),
        flags: Number(uint(flags)),
        index,
        mode: Number(uint(mode)),
        stateGas: uint(stateGas),
        target: t.length ? hex(t) : null,
        value: uint(value),
      };
    }),
    maxFeePerBlobGas: uint(maxFeePerBlobGas),
    maxFeePerGas: uint(maxFeePerGas),
    maxPriorityFeePerGas: uint(maxPriorityFeePerGas),
    nonceKeys: list(nonceKeys).map(uint),
    nonceSeq: uint(nonceSeq),
    payload,
    sender: hex(bytes(sender, 20)),
    signatures: list(signatures).map((s, index) => {
      const [scheme, signer, msg, signature] = list(s, 4, `signature ${index}`);
      return {
        index,
        message: hex(bytes(msg)),
        scheme: Number(uint(scheme)),
        signature: bytes(signature),
        signer: hex(bytes(signer)),
      };
    }),
  };
}

export function reencode(tx) {
  return withType(rlp.encode(tx.payload));
}

export function txHash(raw) {
  return hex(keccak_256(raw));
}

export function sigHash(tx) {
  const payload = [...tx.payload];
  payload[5] = payload[5].map(([scheme, signer, msg, signature]) => [
    scheme,
    signer,
    msg,
    msg.length === 0 ? new Uint8Array() : signature,
  ]);
  return keccak_256(withType(rlp.encode(payload)));
}

export function hex(b) {
  return `0x${Buffer.from(b).toString('hex')}`;
}

export function fromHex(h) {
  return Uint8Array.from(Buffer.from(h.replace(/^0x/u, ''), 'hex'));
}

function withType(body) {
  const out = new Uint8Array(body.length + 1);
  out[0] = FRAME_TX_TYPE;
  out.set(body, 1);
  return out;
}

function list(item, length, name = 'field') {
  if (!Array.isArray(item)) throw new Error(`${name}: expected list`);
  if (length !== undefined && item.length !== length) throw new Error(`${name}: expected ${length} items`);
  return item;
}

function bytes(item, length) {
  if (!(item instanceof Uint8Array)) throw new Error('expected bytes');
  if (length !== undefined && item.length !== length) throw new Error(`expected ${length} bytes`);
  return item;
}

function uint(item) {
  const b = bytes(item);
  if (b.length > 32 || b[0] === 0) throw new Error('non-canonical integer');
  return b.length ? BigInt(hex(b)) : 0n;
}
