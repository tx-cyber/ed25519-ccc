use ckb_testtool::{
    ckb_hash::blake2b_256,
    ckb_types::{
        bytes::Bytes,
        core::{TransactionBuilder, TransactionView},
        packed::{CellDep, CellInput, CellOutput, WitnessArgs},
        prelude::*,
    },
    context::Context,
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

const MAX_CYCLES: u64 = 70_000_000;
const WITNESS_LOCK_LEN: usize = 96;

fn load_contract_bin() -> Bytes {
    std::fs::read("../target/riscv64imac-unknown-none-elf/release/ed25519-lock")
        .expect("build ed25519-lock first")
        .into()
}

fn sign_tx(tx: TransactionView, key: &SigningKey, mode: u8) -> TransactionView {
    let tx_hash = tx.hash();
    let zero_lock = Bytes::from(vec![0u8; WITNESS_LOCK_LEN]);
    let witness0 = WitnessArgs::new_builder().lock(Some(zero_lock).pack()).build();
    let w0_bytes = witness0.as_slice();

    let mut hasher = ckb_testtool::ckb_hash::new_blake2b();
    hasher.update(tx_hash.as_slice());
    hasher.update(&(w0_bytes.len() as u64).to_le_bytes());
    hasher.update(w0_bytes);
    let mut sighash_all = [0u8; 32];
    hasher.finalize(&mut sighash_all);

    let hex_msg = hex_lower(&sighash_all);
    let sig = if mode == 1 {
        let mut h = Sha256::new();
        h.update(b"Stellar Signed Message:\n");
        h.update(hex_msg);
        key.sign(&h.finalize())
    } else if mode == 2 {
        let mut h = blake2b_ref::Blake2bBuilder::new(32).build();
        h.update(&[3u8, 0u8, 0u8, 64u8]);
        h.update(&hex_msg);
        let mut digest = [0u8; 32];
        h.finalize(&mut digest);
        key.sign(&digest)
    } else {
        key.sign(&hex_msg)
    };

    let mut lock_field = Vec::with_capacity(WITNESS_LOCK_LEN);
    lock_field.extend_from_slice(&sig.to_bytes());
    lock_field.extend_from_slice(&key.verifying_key().to_bytes());
    let signed_w0 = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(lock_field)).pack())
        .build();

    tx.as_advanced_builder()
        .set_witnesses(vec![signed_w0.as_bytes().pack()])
        .build()
}

fn hex_lower(bytes: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

#[test]
fn test_solana_stellar_and_sui_ed25519_unlock() {
    let mut context = Context::default();
    let bin = load_contract_bin();
    let bin_len = bin.len();
    let code_out_point = context.deploy_cell(bin);

    for (mode, label) in [(0u8, "Solana"), (1u8, "Stellar SEP-53"), (2u8, "Sui PersonalMessage")] {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pubkey_hash = blake2b_256(key.verifying_key().as_bytes());
        let mut args = vec![mode];
        args.extend_from_slice(&pubkey_hash[0..20]);

        let lock_script = context
            .build_script(&code_out_point, Bytes::from(args))
            .expect("script");
        let input_out_point = context.create_cell(
            CellOutput::new_builder()
                .capacity(200_0000_0000u64.pack())
                .lock(lock_script.clone())
                .build(),
            Bytes::new(),
        );
        let tx = TransactionBuilder::default()
            .cell_dep(CellDep::new_builder().out_point(code_out_point.clone()).build())
            .input(CellInput::new_builder().previous_output(input_out_point).build())
            .output(
                CellOutput::new_builder()
                    .capacity(199_0000_0000u64.pack())
                    .lock(lock_script)
                    .build(),
            )
            .output_data(Bytes::new().pack())
            .build();
        let signed = sign_tx(tx, &key, mode);
        let cycles = context
            .verify_tx(&signed, MAX_CYCLES)
            .expect("valid ed25519 signature must pass");
        println!("[{label}] binary={bin_len} bytes, cycles={cycles}");
    }
}

#[test]
fn test_wrong_key_rejected() {
    let mut context = Context::default();
    let bin = load_contract_bin();
    let code_out_point = context.deploy_cell(bin);

    let owner_key = SigningKey::from_bytes(&[7u8; 32]);
    let wrong_key = SigningKey::from_bytes(&[9u8; 32]);
    let pubkey_hash = blake2b_256(owner_key.verifying_key().as_bytes());
    let mut args = vec![0u8];
    args.extend_from_slice(&pubkey_hash[0..20]);

    let lock_script = context
        .build_script(&code_out_point, Bytes::from(args))
        .expect("script");
    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(200_0000_0000u64.pack())
            .lock(lock_script.clone())
            .build(),
        Bytes::new(),
    );
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(input_out_point).build())
        .output(
            CellOutput::new_builder()
                .capacity(199_0000_0000u64.pack())
                .lock(lock_script)
                .build(),
        )
        .output_data(Bytes::new().pack())
        .build();
    let bad_signed = sign_tx(tx, &wrong_key, 0);
    assert!(context.verify_tx(&bad_signed, MAX_CYCLES).is_err());
}
