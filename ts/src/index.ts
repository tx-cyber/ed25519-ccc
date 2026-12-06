import { ccc } from "@ckb-ccc/core";
import bs58 from "bs58";


export const ED25519_MODE_SOLANA = 0x00;
export const ED25519_MODE_STELLAR_SEP53 = 0x01;
export const ED25519_MODE_SUI = 0x02;

const WITNESS_LOCK_PLACEHOLDER = ccc.hexFrom(new Uint8Array(96));
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";


export interface Ed25519LockConfig {
  codeHash: ccc.HexLike;
  hashType: ccc.HashTypeLike;
  cellDep: ccc.CellDepLike;
}


function decodeStellarPublicKey(gAddress: string): Uint8Array {
  let bits = 0;
  let value = 0;
  const out: number[] = [];

  for (const ch of gAddress.toUpperCase()) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error("invalid stellar address character");
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  // stellar strkey layout: version(1) + pubkey(32) + crc16(2)
  if (out.length !== 35 || out[0] !== 6 << 3) {
    throw new Error("invalid stellar ed25519 strkey");
  }

  return new Uint8Array(out.slice(1, 33));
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

    const sighashAll = await tx.getSignHashInfo(lock, this.client);
    if (!sighashAll) {
      return tx;
    }

    const witness0 = tx.getWitnessArgs(sighashAll.position) ?? ccc.WitnessArgs.from({});
    if (!witness0.lock || ccc.bytesFrom(witness0.lock).length !== 96) {
      witness0.lock = WITNESS_LOCK_PLACEHOLDER;
      tx.setWitnessArgs(sighashAll.position, witness0);
    }

    const hexMsg = ccc.hexFrom(sighashAll.message).slice(2);
    const sig = await this.signUtf8Hex(hexMsg);
    const pubkey = await this.getEd25519PublicKey();

    witness0.lock = ccc.hexFrom(ccc.bytesConcat(sig, pubkey));
    tx.setWitnessArgs(sighashAll.position, witness0);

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
      requestAccess: () => Promise<{ address?: string; error?: string }>;
      signMessage: (
        msg: string,
        opts?: { address?: string },
      ) => Promise<{ signedMessage?: string; error?: string }>;
    },
  ) {
    super(client, lockConfig, ED25519_MODE_STELLAR_SEP53);
  }

  async connect(): Promise<void> {
    const res = await this.freighter.requestAccess();
    if (res.error || !res.address) {
      throw new Error(res.error ?? "freighter access denied");
    }
    this.stellarAddress = res.address;
    this.pubkey = decodeStellarPublicKey(res.address);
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
    const res = await this.freighter.signMessage(hexMessage, {
      address: this.stellarAddress,
    });
    if (res.error || !res.signedMessage) {
      throw new Error(res.error ?? "freighter signature rejected");
    }
    return ccc.bytesFrom(res.signedMessage, "base64");
  }
}


export interface SuiWalletStandardAccount {
  address: string;
  publicKey: Uint8Array;
}

export interface SuiWalletStandard {
  features: {
    "standard:connect": {
      connect: () => Promise<{ accounts: readonly SuiWalletStandardAccount[] }>;
    };
    "sui:signPersonalMessage": {
      signPersonalMessage: (input: {
        message: Uint8Array;
        account: SuiWalletStandardAccount;
      }) => Promise<{ signature: string }>;
    };
  };
}


export class SignerSuiWallet extends SignerEd25519 {
  private account?: SuiWalletStandardAccount;

  constructor(
    client: ccc.Client,
    lockConfig: Ed25519LockConfig,
    private readonly wallet: SuiWalletStandard,
  ) {
    super(client, lockConfig, ED25519_MODE_SUI);
  }

  async connect(): Promise<void> {
    const { accounts } = await this.wallet.features["standard:connect"].connect();
    const first = accounts[0];
    if (!first) {
      throw new Error("no sui account returned");
    }
    this.account = first;
  }

  async isConnected(): Promise<boolean> {
    return Boolean(this.account);
  }

  async getEd25519PublicKey(): Promise<Uint8Array> {
    if (!this.account) {
      throw new Error("sui wallet not connected");
    }
    return new Uint8Array(this.account.publicKey);
  }

  async getInternalAddress(): Promise<string> {
    if (!this.account) {
      throw new Error("sui wallet not connected");
    }
    return this.account.address;
  }

  async signUtf8Hex(hexMessage: string): Promise<Uint8Array> {
    if (!this.account) {
      throw new Error("sui wallet not connected");
    }

    const { signature } = await this.wallet.features["sui:signPersonalMessage"].signPersonalMessage({
      message: new TextEncoder().encode(hexMessage),
      account: this.account,
    });

    // sui serialized signature: [flag(1) || sig(64) || pubkey(32)], flag 0x00 = ed25519
    const raw = ccc.bytesFrom(signature, "base64");
    if (raw.length !== 97 || raw[0] !== 0x00) {
      throw new Error("expected 97-byte ed25519 sui signature");
    }
    return raw.slice(1, 65);
  }
}
