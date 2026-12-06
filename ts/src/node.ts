import { ccc } from "@ckb-ccc/core";
import { blake2b } from "@noble/hashes/blake2.js";
import bs58 from "bs58";
import crypto from "node:crypto";
import {
  ED25519_MODE_STELLAR_SEP53,
  ED25519_MODE_SUI,
  Ed25519LockConfig,
  SignerEd25519,
} from "./index.js";


export class SignerEd25519PrivateKey extends SignerEd25519 {
  private readonly privateKeyObj: crypto.KeyObject;
  private readonly rawPubkey: Uint8Array;

  constructor(
    client: ccc.Client,
    lockConfig: Ed25519LockConfig,
    mode: number,
    seed32: Uint8Array,
  ) {
    super(client, lockConfig, mode);

    const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
    this.privateKeyObj = crypto.createPrivateKey({
      key: Buffer.concat([pkcs8Prefix, Buffer.from(seed32)]),
      format: "der",
      type: "pkcs8",
    });

    const spki = crypto
      .createPublicKey(this.privateKeyObj)
      .export({ format: "der", type: "spki" });
    this.rawPubkey = new Uint8Array(spki.subarray(spki.length - 32));
  }

  async connect(): Promise<void> {}

  async isConnected(): Promise<boolean> {
    return true;
  }

  async getEd25519PublicKey(): Promise<Uint8Array> {
    return this.rawPubkey;
  }

  async getInternalAddress(): Promise<string> {
    return bs58.encode(this.rawPubkey);
  }

  async signUtf8Hex(hexMessage: string): Promise<Uint8Array> {
    const msgBytes = Buffer.from(hexMessage, "utf8");
    let payload: Uint8Array = msgBytes;

    if (this.mode === ED25519_MODE_STELLAR_SEP53) {
      payload = crypto
        .createHash("sha256")
        .update(Buffer.concat([Buffer.from("Stellar Signed Message:\n", "utf8"), msgBytes]))
        .digest();
    } else if (this.mode === ED25519_MODE_SUI) {
      const intentMsg = Buffer.concat([Buffer.from([3, 0, 0, msgBytes.length]), msgBytes]);
      payload = blake2b(intentMsg, { dkLen: 32 });
    }

    return new Uint8Array(crypto.sign(null, payload, this.privateKeyObj));
  }
}
