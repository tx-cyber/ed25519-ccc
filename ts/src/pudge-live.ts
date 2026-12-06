import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { ccc } from "@ckb-ccc/core";
import {
  ED25519_MODE_SOLANA,
  ED25519_MODE_STELLAR_SEP53,
  ED25519_MODE_SUI,
  Ed25519LockConfig,
} from "./index.js";
import { SignerEd25519PrivateKey } from "./node.js";

function loadEnv(envPath: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of fs.readFileSync(envPath, "utf8").split("\n")) {
    const idx = line.indexOf("=");
    if (idx > 0) out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return out;
}

const env = loadEnv(path.resolve(import.meta.dirname, "../../.env"));
const privKey = env.TESTNET_PRIVATE_KEY;
if (!privKey) throw new Error("Missing TESTNET_PRIVATE_KEY in ../.env");

const client = new ccc.ClientPublicTestnet();
const treasury = new ccc.SignerCkbPrivateKey(client, privKey);
const treasuryLock = (await treasury.getRecommendedAddressObj()).script;
const bal = Number(await treasury.getBalance()) / 1e8;
console.log("Treasury:", await treasury.getRecommendedAddress(), "Balance:", bal, "CKB");

async function waitCommitted(txHash: string) {
  for (let i = 0; i < 60; i++) {
    const res = await client.getTransaction(txHash);
    if (res?.status === "committed") return;
    await new Promise((r) => setTimeout(r, 3000));
  }
  throw new Error(`Timed out waiting for ${txHash}`);
}

// 1. Deploy ed25519-lock
const binPath = path.resolve(
  import.meta.dirname,
  "../../target/riscv64imac-unknown-none-elf/release/ed25519-lock"
);
const binary = fs.readFileSync(binPath);
const codeHash = ccc.hashCkb(binary);

const deployTx = ccc.Transaction.from({
  inputs: [
    // Reclaim capacity from earlier Pudge code cells owned by treasuryLock
    { previousOutput: { txHash: "0x395fa2abe68f8641e613d6aa9edb7908806f1831e757d163db569dad6f1fb587", index: 0 } },
    { previousOutput: { txHash: "0xf07431cd54710e6a50e1c6e4646f733064f0928e039aa708cf5f97a2ca9d66e4", index: 0 } },
  ],
  outputs: [{ lock: treasuryLock }],
  outputsData: [ccc.hexFrom(binary)],
});
await deployTx.completeInputsByCapacity(treasury);
await deployTx.completeFeeBy(treasury, 1000);
const deployTxHash = await treasury.sendTransaction(deployTx);
console.log("Deploying ed25519-lock tx:", deployTxHash);
await waitCommitted(deployTxHash);

const lockConfig: Ed25519LockConfig = {
  codeHash,
  hashType: "data2",
  cellDep: { outPoint: { txHash: deployTxHash, index: 0 }, depType: "code" },
};

fs.writeFileSync(
  path.resolve(import.meta.dirname, "../../deployments.testnet.json"),
  JSON.stringify(
    {
      network: "pudge-testnet",
      contract: "ed25519-lock",
      txHash: deployTxHash,
      codeHash,
      hashType: "data2",
      binarySizeBytes: binary.length,
    },
    null,
    2
  ) + "\n"
);

// 2. Test Solana and Stellar signers live on Pudge
const proofs: Record<string, unknown> = {
  network: "pudge-testnet",
  deployTxHash,
  codeHash,
  runs: [],
};

for (const [label, mode] of [
  ["Solana", ED25519_MODE_SOLANA],
  ["Stellar SEP-53", ED25519_MODE_STELLAR_SEP53],
  ["Sui PersonalMessage", ED25519_MODE_SUI],
] as const) {
  const seed = crypto.randomBytes(32);
  const signer = new SignerEd25519PrivateKey(client, lockConfig, mode, seed);
  const userAddr = await signer.getRecommendedAddressObj();
  const internalPubkey = await signer.getInternalAddress();

  // Fund 300 CKB from treasury to the ed25519-locked CKB address
  const fundTx = ccc.Transaction.from({
    outputs: [{ lock: userAddr.script, capacity: 300n * 100_000_000n }],
  });
  await fundTx.completeInputsByCapacity(treasury);
  await fundTx.completeFeeBy(treasury, 1000);
  const fundTxHash = await treasury.sendTransaction(fundTx);
  console.log(`[${label}] funded ${userAddr.toString()} tx: ${fundTxHash}`);
  await waitCommitted(fundTxHash);

  // Spend 200 CKB back to treasury using the ed25519 signer!
  const spendTx = ccc.Transaction.from({
    outputs: [{ lock: treasuryLock, capacity: 200n * 100_000_000n }],
  });
  await spendTx.completeInputsByCapacity(signer);
  await spendTx.completeFeeBy(signer, 1200);
  const spendTxHash = await signer.sendTransaction(spendTx);
  console.log(`[${label}] spent via ${label} ed25519 key! tx: ${spendTxHash}`);
  await waitCommitted(spendTxHash);

  (proofs.runs as unknown[]).push({
    mode: label,
    internalPubkey,
    ckbAddress: userAddr.toString(),
    fundTxHash,
    spendTxHash,
  });
}

fs.writeFileSync(
  path.resolve(import.meta.dirname, "../../proofs.testnet.json"),
  JSON.stringify(proofs, null, 2) + "\n"
);
console.log("ALL PUDGE LIVE PROOFS COMMITTED!");
process.exit(0);
