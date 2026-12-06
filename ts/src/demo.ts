import { ccc } from "@ckb-ccc/core";
import crypto from "node:crypto";
import {
  ED25519_MODE_SOLANA,
  ED25519_MODE_STELLAR_SEP53,
} from "./index.js";
import { SignerEd25519PrivateKey } from "./node.js";

const client = new ccc.ClientPublicTestnet();
const dummyLockConfig = {
  codeHash: "0x" + "11".repeat(32),
  hashType: "data2" as const,
  cellDep: { outPoint: { txHash: "0x" + "22".repeat(32), index: 0 }, depType: "code" as const },
};

async function testMode(label: string, mode: number) {
  const seed = crypto.randomBytes(32);
  const signer = new SignerEd25519PrivateKey(client, dummyLockConfig, mode, seed);
  const addr = await signer.getRecommendedAddress();
  const internal = await signer.getInternalAddress();
  const hexMsg = ccc.hexFrom(crypto.randomBytes(32)).slice(2);
  const sig = await signer.signUtf8Hex(hexMsg);
  const pub = await signer.getEd25519PublicKey();

  const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
  const pubObj = crypto.createPublicKey({
    key: Buffer.concat([spkiPrefix, Buffer.from(pub)]),
    format: "der",
    type: "spki",
  });
  const payload =
    mode === ED25519_MODE_STELLAR_SEP53
      ? crypto
          .createHash("sha256")
          .update(Buffer.concat([Buffer.from("Stellar Signed Message:\n", "utf8"), Buffer.from(hexMsg, "utf8")]))
          .digest()
      : Buffer.from(hexMsg, "utf8");
  const ok = crypto.verify(null, payload, pubObj, Buffer.from(sig));
  console.log(`[${label}] pubkey(base58)=${internal} ckbAddr=${addr.slice(0, 22)}... sigLen=${sig.length} verified=${ok}`);
  if (!ok) throw new Error(`${label} signature verification failed`);
}

await testMode("Solana", ED25519_MODE_SOLANA);
await testMode("Stellar SEP-53", ED25519_MODE_STELLAR_SEP53);
