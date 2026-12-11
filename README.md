# Frame Scan

_⚠️ **Experimental proof of concept only.** A local block explorer built for a `bogota-devnet-1` geth devnet and shared purely for discussion._

A small local block explorer with [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) frame transaction (type `0x06`) support, plus decoding for the MetaMask post-quantum (PQ) accounts proof of concept.

- **Frame transactions:** decoded from the node's raw transaction bytes with its own RLP and EIP-8141 codec, showing each frame, its mode and its gas, plus the signature hash and the signature list.
- **Signatures:** ML-DSA-44, leanSPHINCS, SLH-DSA-SHA2-128s and ECDSA signatures are verified independently of the wallet and the node.
- **Accounts:** [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegations, disabled ECDSA keys, and [EIP-8130](https://eips.ethereum.org/EIPS/eip-8130) Keystore accounts with their actors and account changes.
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
| `PQ_DELEGATOR` | `0xF270A40e88cc774D18eCFce416621E37c4cBfB1D` | PQ EIP-7702 DeleGator |

The node must serve the `bogota-devnet-1` transaction format, including `eth_getRawTransactionByHash`.

## Credits

`lib/lean-sphincs-verifier.hex` is the runtime code of the reference leanSPHINCS EVM verifier from [`ethereum/lean-sphincs`](https://github.com/ethereum/lean-sphincs) (MIT OR Apache-2.0), used to check that the deployed verifier matches it.
