# Frame Scan

_⚠️ **Experimental proof of concept only.** A local block explorer built for a `hegota-devnet-0` geth devnet and shared purely for discussion._

A small local block explorer with [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) frame transaction (type `0x06`) support, plus decoding for the MetaMask post-quantum (PQ) accounts proof of concept.

- **Frame transactions:** decoded from the node's raw transaction bytes with its own RLP and EIP-8141 codec, showing each frame, its mode and its gas, plus the signature hash, witness hash and transaction hash.
- **Proofs:** PROOF frames for the protocol verifiers (secp256k1, P-256, leanSPHINCS, ML-DSA-44 and SLH-DSA-SHA2-128s at `0x81a1`–`0x81a5`) are shown with their algorithm, key and proof size, and verified independently of the node: leanSPHINCS with the reference `lean_sphincs` crate at the leanVM commit EIP-8141 pins, built to WebAssembly (`lib/lean-sphincs-verifier.wasm`), and the others with the `@noble` libraries.
- **Accounts:** [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegations, [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851) disabled ECDSA keys (`0xef0101`), and [EIP-8130](https://eips.ethereum.org/EIPS/eip-8130) Keystore accounts with their actors and account changes.
- **Blocks and addresses:** recent blocks, transactions and balances.

It shares no code with the wallet, so it can be used to check what the wallet sent.

## Usage

```sh
npm install
npm start
```

Then open http://127.0.0.1:8780.

| Variable | Default | Description |
|---|---|---|
| `RPC` | `http://127.0.0.1:8545` | JSON-RPC URL of the node |
| `PORT` | `8780` | Port of the explorer |
| `HOST` | `127.0.0.1` | Address to listen on, e.g. `0.0.0.0` in a container |
| `KEYSTORE` | `0x813012Bd8D971928475235BBac6F0488c4A100AC` | EIP-8130 Keystore |
| `PQ_DELEGATOR` | `0x9ca071A6329E67C7BA0477F47F887e920cD9D187` | PQ EIP-7702 DeleGator |

The node must serve the `hegota-devnet-0` transaction format, including `eth_getRawTransactionByHash`.

## leanSPHINCS verifier

`lib/lean-sphincs-verifier.wasm` is built from `lean-sphincs-verifier/`, which exports only verification from the leanVM `lean_sphincs` crate at commit `f26be5b1`, the one EIP-8141 specifies for the leanSPHINCS verifier (`0x81a3`). To rebuild it, with Rust installed:

```sh
lean-sphincs-verifier/build.sh
```
