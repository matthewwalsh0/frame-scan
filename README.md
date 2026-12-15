# Frame Scan

_⚠️ **Experimental proof of concept only.** A local block explorer built for a `hegota-devnet-0` geth devnet and shared purely for discussion._

A small local block explorer with [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) frame transaction (type `0x06`) support, plus decoding for the MetaMask post-quantum (PQ) accounts proof of concept.

- **Frame transactions:** decoded from the node's raw transaction bytes with its own RLP and EIP-8141 codec, showing each frame, its mode and its gas, plus the signature hash, witness hash and transaction hash.
- **Proofs:** PROOF frames for the protocol verifiers (secp256k1, leanSPHINCS, ML-DSA-65 and SLH-DSA-SHA2-128s at `0x81a1` and `0x81a3`–`0x81a5`) are shown with their algorithm, key and proof size, and verified independently of the node: leanSPHINCS with the reference `lean_sphincs` crate at the leanVM commit EIP-8141 pins, built to WebAssembly (`lib/lean-sphincs-verifier.wasm`), and the others with the `@noble` libraries.
- **Accounts:** [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegations, [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851) disabled ECDSA keys (`0xef0101`), and [EIP-8130](https://eips.ethereum.org/EIPS/eip-8130) Keystore actors and account changes. Each account keeps its actors in its own storage, applied by DELEGATECALLing the canonical Keystore code, so they are read with `eth_getStorageAt` from the account and its Keystore events are emitted by the account. New PQ accounts are recognised by their deploy frame to the deterministic CREATE2 deployer (`0x4e59…956C`), whose address is recomputed from the key.
- **Delegations:** `redeemDelegations` calls to a Delegation Framework DelegationManager, whether in a SENDER frame or in plain calldata, are decoded in full. This covers each delegation chain (leaf → root) with its delegator, delegate, authority and salt, its caveats with named enforcers and decoded terms, and each redemption's mode and executions, including ERC-20 calls. Delegation hashes are recomputed locally and cross-checked with `getDelegationHash`. ECDSA signatures are checked by recovering the signer over the EIP-712 typed data hash. For Keystore envelopes (`sigType 1 ‖ authenticator ‖ claim key`), the envelope digest `Keystore.envelopeDigest(1, delegator, typed hash)` is linked to the PROOF frame that proves it, and any inline proof is verified locally. CREATE2 deploys of known caveat enforcers are recognised by name.
- **Base transactions:** on the Base devnet, [EIP-8130](https://eips.ethereum.org/EIPS/eip-8130) transactions (type `0x79`) are decoded from their raw bytes: fields, call phases, signing hash and static intrinsic gas. The sender auth (authenticator ‖ data) is checked locally, ECDSA by recovery from `r ‖ s ‖ v` and the ML-DSA-65, SLH-DSA-SHA2-128s and leanSPHINCS authenticators by verifying `pk ‖ signature` over the signing hash. The actor `keccak256(pk)` is then looked up in the Keystore. On Base the Keystore keeps every account's actors in its own storage, keyed by account, and emits the Keystore events itself.
- **Monad transactions:** on the Monad devnet, type `0x40` transactions are decoded feature by feature. An ECDSA `SIGNATURE` is checked by recovering the signer. A `FLEX_AUTH` signature (scheme 1 ML-DSA-65, scheme 2 SLH-DSA-SHA2-128s) is verified over the signing payload, and the sender must equal `keccak256(scheme_id ‖ pk)[12:]`.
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
| `KEYSTORE` | `0x813012Bd8D971928475235BBac6F0488c4A100AC` | EIP-8130 Keystore code the accounts DELEGATECALL |
| `PQ_DELEGATOR` | `0xfC06B0682304F296Ae04C1c255C3a734d55c1a45` | PQ EIP-7702 DeleGator |
| `PQ_MODE` | by chain ID | `frame` (1337), `base` (84531337) or `monad` (20143): how the devnet supports PQ accounts |

The node must serve the `hegota-devnet-0` transaction format, including `eth_getRawTransactionByHash`.

## leanSPHINCS verifier

`lib/lean-sphincs-verifier.wasm` is built from `lean-sphincs-verifier/`, which exports only verification from the leanVM `lean_sphincs` crate at `bindings-v0.23.0-beta.3` (`c61a17c4`), the leanSPHINCS of `ethereum/lean-sphincs@e03316d`, which EIP-8141 pins for the leanSPHINCS verifier (`0x81a3`). To rebuild it, with Rust installed:

```sh
lean-sphincs-verifier/build.sh
```
