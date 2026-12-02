import { ccc } from "@ckb-ccc/core";
import { blake2b } from "@noble/hashes/blake2.js";
import bs58 from "bs58";
import crypto from "node:crypto";


export const ED25519_MODE_SOLANA = 0x00;
export const ED25519_MODE_STELLAR_SEP53 = 0x01;
export const ED25519_MODE_SUI = 0x02;

const WITNESS_LOCK_PLACEHOLDER = ccc.hexFrom(new Uint8Array(96));


export interface Ed25519LockConfig {
  codeHash: ccc.HexLike;
  hashType: ccc.HashTypeLike;
  cellDep: ccc.CellDepLike;
}


export abstract class SignerEd25519 extends ccc.Signer {
  constructor(
    client: ccc.Client,
    public readonly lockConfig: Ed25519LockConfig,
    public readonly mode: number,
  ) {
    super(client);
  }

  get type(): ccc.SignerType {
    return ccc.SignerType.CKB;
  }

  get signType(): ccc.SignerSignType {
    return ccc.SignerSignType.Unknown;
  }

  abstract getEd25519PublicKey(): Promise<Uint8Array>;
  abstract signUtf8Hex(hexMessage: string): Promise<Uint8Array>;


  async getLockScript(): Promise<ccc.Script> {
    const pubkey = await this.getEd25519PublicKey();
    const blake2bHash = ccc.hashCkb(pubkey);
    const pubkeyHash20 = ccc.bytesFrom(blake2bHash).slice(0, 20);
    const args = ccc.bytesConcat(new Uint8Array([this.mode]), pubkeyHash20);

    return ccc.Script.from({
      codeHash: this.lockConfig.codeHash,
      hashType: this.lockConfig.hashType,
      args: ccc.hexFrom(args),
    });
  }


  async getAddressObjs(): Promise<ccc.Address[]> {
    const script = await this.getLockScript();
    return [ccc.Address.from({ script, prefix: this.client.addressPrefix })];
  }


  async prepareTransaction(txLike: ccc.TransactionLike): Promise<ccc.Transaction> {
    const tx = ccc.Transaction.from(txLike);
    await tx.addCellDeps(this.lockConfig.cellDep);

    const lock = await this.getLockScript();
    await tx.prepareSighashAllWitness(lock, 96, this.client);

    return tx;
  }


  async signOnlyTransaction(txLike: ccc.TransactionLike): Promise<ccc.Transaction> {
    const tx = ccc.Transaction.from(txLike);
    const lock = await this.getLockScript();
    const lockHash = lock.hash();

    let groupIdx = -1;
    for (let i = 0; i < tx.inputs.length; i++) {
      await tx.inputs[i].completeExtraInfos(this.client);
      if (tx.inputs[i].cellOutput?.lock.hash() === lockHash) {
        groupIdx = i;
        break;
      }
    }

    if (groupIdx === -1) return tx;

    const witness0 = tx.getWitnessArgsAt(groupIdx) ?? ccc.WitnessArgs.from({});
    witness0.lock = WITNESS_LOCK_PLACEHOLDER;
    tx.setWitnessArgsAt(groupIdx, witness0);

    const sighashAll = await tx.getSignHashInfo(lock, this.client);
    if (!sighashAll) {
      throw new Error("failed to compute ckb sighash_all");
    }

    const hexMsg = ccc.hexFrom(sighashAll.message).slice(2);
    const sig = await this.signUtf8Hex(hexMsg);
    const pubkey = await this.getEd25519PublicKey();

    witness0.lock = ccc.hexFrom(ccc.bytesConcat(sig, pubkey));
    tx.setWitnessArgsAt(groupIdx, witness0);

    return tx;
  }
}


export class SignerSolanaPhantom extends SignerEd25519 {
  private pubkey?: Uint8Array;

  constructor(
    client: ccc.Client,
    lockConfig: Ed25519LockConfig,
    private readonly provider: {
      connect: () => Promise<{ publicKey: { toBytes: () => Uint8Array } }>;
      publicKey?: { toBytes: () => Uint8Array };
      signMessage: (msg: Uint8Array, encoding: "utf8") => Promise<{ signature: Uint8Array }>;
    },
  ) {
    super(client, lockConfig, ED25519_MODE_SOLANA);
  }

  async connect(): Promise<void> {
    const res = await this.provider.connect();
    this.pubkey = res.publicKey.toBytes();
  }

  async isConnected(): Promise<boolean> {
    return Boolean(this.pubkey ?? this.provider.publicKey);
  }

  async getEd25519PublicKey(): Promise<Uint8Array> {
    if (!this.pubkey && this.provider.publicKey) {
      this.pubkey = this.provider.publicKey.toBytes();
    }
    if (!this.pubkey) {
      throw new Error("solana wallet not connected");
    }
    return this.pubkey;
  }

  async getInternalAddress(): Promise<string> {
    return bs58.encode(await this.getEd25519PublicKey());
  }

  async signUtf8Hex(hexMessage: string): Promise<Uint8Array> {
    const { signature } = await this.provider.signMessage(
      new TextEncoder().encode(hexMessage),
      "utf8",
    );
    return signature;
  }
}


export class SignerStellarFreighter extends SignerEd25519 {
  private pubkey?: Uint8Array;
  private stellarAddress?: string;

  constructor(
    client: ccc.Client,
    lockConfig: Ed25519LockConfig,
    private readonly freighter: {
      requestAccess: () => Promise<{ address: string }>;
      signMessage: (msg: string, opts?: { address?: string }) => Promise<{ signedMessage: string }>;
      decodeStrKeyEd25519PublicKey: (gAddress: string) => Uint8Array;
    },
  ) {
    super(client, lockConfig, ED25519_MODE_STELLAR_SEP53);
  }

  async connect(): Promise<void> {
    const { address } = await this.freighter.requestAccess();
    this.stellarAddress = address;
    this.pubkey = this.freighter.decodeStrKeyEd25519PublicKey(address);
  }

  async isConnected(): Promise<boolean> {
    return Boolean(this.pubkey);
  }

  async getEd25519PublicKey(): Promise<Uint8Array> {
    if (!this.pubkey) {
      throw new Error("freighter wallet not connected");
    }
    return this.pubkey;
  }

  async getInternalAddress(): Promise<string> {
    if (!this.stellarAddress) {
      throw new Error("freighter wallet not connected");
    }
    return this.stellarAddress;
  }

  async signUtf8Hex(hexMessage: string): Promise<Uint8Array> {
    const { signedMessage } = await this.freighter.signMessage(hexMessage, {
      address: this.stellarAddress,
    });
    return new Uint8Array(Buffer.from(signedMessage, "base64"));
  }
}


export class SignerSuiWallet extends SignerEd25519 {
  private pubkey?: Uint8Array;
  private suiAddress?: string;

  constructor(
    client: ccc.Client,
    lockConfig: Ed25519LockConfig,
    private readonly wallet: {
      connect: () => Promise<{ address: string; publicKey: Uint8Array }>;
      signPersonalMessage: (input: { message: Uint8Array }) => Promise<{ signature: string }>;
    },
  ) {
    super(client, lockConfig, ED25519_MODE_SUI);
  }

  async connect(): Promise<void> {
    const res = await this.wallet.connect();
    this.suiAddress = res.address;
    this.pubkey = res.publicKey;
  }

  async isConnected(): Promise<boolean> {
    return Boolean(this.pubkey);
  }

  async getEd25519PublicKey(): Promise<Uint8Array> {
    if (!this.pubkey) {
      throw new Error("sui wallet not connected");
    }
    return this.pubkey;
  }

  async getInternalAddress(): Promise<string> {
    if (!this.suiAddress) {
      throw new Error("sui wallet not connected");
    }
    return this.suiAddress;
  }

  async signUtf8Hex(hexMessage: string): Promise<Uint8Array> {
    const { signature } = await this.wallet.signPersonalMessage({
      message: new TextEncoder().encode(hexMessage),
    });

    // sui returns 97 bytes as flag(1) + sig(64) + pubkey(32)
    const raw = Buffer.from(signature, "base64");
    return new Uint8Array(raw.subarray(1, 65));
  }
}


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
