# ed25519-ccc

native ckb account support for solana, stellar and sui ed25519 wallets through @ckb-ccc/core

## how it works

- `contracts/ed25519-lock`: no_std rust lock script built for riscv64 (`-C target-feature=-a`, 82,088 bytes)
  - 21 byte args: mode (1B) + blake160(pubkey) (20B)
  - 96 byte WitnessArgs.lock: sig (64B) + pubkey (32B)
  - mode 0: solana signMessage over lowercase hex sighash_all
  - mode 1: stellar sep-53 sha256("Stellar Signed Message:\n" + hex)
  - mode 2: sui personal message blake2b([3, 0, 0, 64] + hex)
- `ts/src/index.ts`: browser-safe `SignerEd25519` extending `ccc.Signer` with phantom, freighter and sui wallet-standard providers
- `ts/src/node.ts`: node keypair signer (`SignerEd25519PrivateKey`) for cli and automated testing

## build and test

```bash
make test
make lint
cd ts && npm install && npm test
```

## measured cycles (ckb-testtool)

| mode | binary size | cycles |
|---|---|---|
| solana (0x00) | 82,088 bytes | 1,989,435 |
| stellar sep-53 (0x01) | 82,088 bytes | 1,991,965 |
| sui personal message (0x02) | 82,088 bytes | 1,977,593 |

## pudge testnet proofs

saved in `deployments.testnet.json` and `proofs.testnet.json` (deployed binary `0x8e5144bed23529f169813bb56eca02a6ff004f0c585c4b2b0b9b82bea56a0c93`):

- solana spend: `0x9063cece4ba0d4473c5b59ab7bb9c7e2a2f9f1da5a4977c0ebfb1bb0c319b8f4`
- stellar sep-53 spend: `0x36c9677d1a0b9713d14f4eb5f9f0d0f54cb02fe6579eddd55e6bab7e94271620`
- sui spend: `0xf9a10976fc39db032647ca4b974d3d8103a52500f4284a3f02ec308ce61d784a`
