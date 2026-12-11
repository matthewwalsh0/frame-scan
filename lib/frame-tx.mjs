// Independent EIP-8141 frame transaction (type 0x06) decoder, written from the spec (geth hegota-devnet-0).
//
// tx    = 0x06 || rlp([chain_id, nonce_keys, nonce, sender, frames, [max_fee, max_priority_fee_per_gas], blob_hashes])
// frame = [mode, flags, target, [execution_gas, state_gas], value, data]
// PROOF frame data = key (32) || msg (32, zero => sig hash) || proof
//
// Signature hash: keccak256 of the tx with the data of every PROOF frame replaced by [claim, len(proof)].
// Tx hash: keccak256(0x06 || rlp([sig_hash, witness_hash])), where witness_hash = keccak256 of the concatenated
// keccak256 digests of the PROOF frames' proofs, in frame order.
import { keccak_256 } from '@noble/hashes/sha3.js';

import * as rlp from './rlp.mjs';

export const FRAME_TX_TYPE = 0x06;
export const MODES = ['DEFAULT', 'VERIFY', 'SENDER', 'PROOF'];
export const MODE_PROOF = 3;
export const CLAIM_LENGTH = 64;

export function decodeFrameTx(raw) {
  if (raw[0] !== FRAME_TX_TYPE) throw new Error(`Not a frame tx (type ${raw[0]})`);
  const payload = rlp.decode(raw.subarray(1));
  if (!Array.isArray(payload) || payload.length !== 7) throw new Error('Frame tx payload must have 7 fields');
  const [chainId, nonceKeys, nonce, sender, frames, fees, blobHashes] = payload;
  const [maxFee, maxPriorityFeePerGas] = list(fees, 2, 'fees');

  return {
    blobVersionedHashes: list(blobHashes).map((h) => hex(bytes(h, 32))),
    chainId: uint(chainId),
    frames: list(frames).map((f, index) => {
      const [mode, flags, target, gas, value, data] = list(f, 6, `frame ${index}`);
      const [executionGas, stateGas] = list(gas, 2, `frame ${index} gas`);
      const t = bytes(target);
      if (t.length !== 0 && t.length !== 20) throw new Error(`frame ${index}: bad target`);
      const d = bytes(data);
      const m = Number(uint(mode));
      return {
        claim: m === MODE_PROOF ? splitProofData(d) : null,
        data: hex(d),
        executionGas: uint(executionGas),
        flags: Number(uint(flags)),
        index,
        mode: m,
        stateGas: uint(stateGas),
        target: t.length ? hex(t) : null,
        value: uint(value),
      };
    }),
    maxFee: uint(maxFee),
    maxPriorityFeePerGas: uint(maxPriorityFeePerGas),
    nonce: uint(nonce),
    nonceKeys: list(nonceKeys).map(uint),
    payload,
    sender: hex(bytes(sender, 20)),
  };
}

export function reencode(tx) {
  return withType(rlp.encode(tx.payload));
}

export function sigHash(tx) {
  const payload = [...tx.payload];
  payload[4] = payload[4].map((f) => {
    if (Number(uint(f[0])) !== MODE_PROOF) return f;
    const data = f[5];
    const claim = data.length < CLAIM_LENGTH ? data : data.subarray(0, CLAIM_LENGTH);
    const proofLength = data.length < CLAIM_LENGTH ? 0 : data.length - CLAIM_LENGTH;
    return [...f.slice(0, 5), [claim, uintBytes(proofLength)]];
  });
  return keccak_256(withType(rlp.encode(payload)));
}

export function witnessHash(tx) {
  const digests = tx.frames.filter((f) => f.mode === MODE_PROOF).flatMap((f) => [...keccak_256(f.claim.proof)]);
  return keccak_256(new Uint8Array(digests));
}

export function txHash(tx) {
  return hex(keccak_256(withType(rlp.encode([sigHash(tx), witnessHash(tx)]))));
}

export function hex(b) {
  return `0x${Buffer.from(b).toString('hex')}`;
}

export function fromHex(h) {
  return Uint8Array.from(Buffer.from(h.replace(/^0x/u, ''), 'hex'));
}

// Data too short to hold a claim is taken as the claim, as geth does for the hashes.
function splitProofData(data) {
  if (data.length < CLAIM_LENGTH) return { key: hex(data.subarray(0, 32)), msg: hex(data.subarray(32)), proof: new Uint8Array() };
  return { key: hex(data.subarray(0, 32)), msg: hex(data.subarray(32, CLAIM_LENGTH)), proof: data.subarray(CLAIM_LENGTH) };
}

function uintBytes(n) {
  if (n === 0) return new Uint8Array();
  const h = n.toString(16);
  return fromHex(h.padStart(h.length + (h.length % 2), '0'));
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
