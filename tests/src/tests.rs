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


fn hex_lower(bytes: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];

    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }

    out
}


fn sign_tx_with_extras(
    tx: TransactionView,
    key: &SigningKey,
    mode: u8,
    input_type: Option<Bytes>,
    extra_witnesses: Vec<Bytes>,
) -> TransactionView {
    let tx_hash = tx.hash();
    let zero_lock = Bytes::from(vec![0u8; WITNESS_LOCK_LEN]);
    let witness0 = WitnessArgs::new_builder()
        .lock(Some(zero_lock).pack())
        .input_type(input_type.clone().pack())
        .build();
    let w0_bytes = witness0.as_slice();

    let mut hasher = ckb_testtool::ckb_hash::new_blake2b();
    hasher.update(tx_hash.as_slice());
    hasher.update(&(w0_bytes.len() as u64).to_le_bytes());
    hasher.update(w0_bytes);

    for ew in &extra_witnesses {
        hasher.update(&(ew.len() as u64).to_le_bytes());
        hasher.update(ew);
    }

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
        .input_type(input_type.pack())
        .build();

    let mut all_witnesses = vec![signed_w0.as_bytes().pack()];
    for ew in extra_witnesses {
        all_witnesses.push(ew.pack());
    }

    tx.as_advanced_builder()
        .set_witnesses(all_witnesses)
        .build()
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

        let signed = sign_tx_with_extras(tx, &key, mode, None, vec![]);
        let cycles = context
            .verify_tx(&signed, MAX_CYCLES)
            .expect("valid ed25519 signature must pass");
        println!("[{label}] binary={bin_len} bytes, cycles={cycles}");
    }
}


#[test]
fn test_multi_input_group_and_input_type_witness() {
    let mut context = Context::default();
    let code_out_point = context.deploy_cell(load_contract_bin());

    let key = SigningKey::from_bytes(&[11u8; 32]);
    let pubkey_hash = blake2b_256(key.verifying_key().as_bytes());
    let mut args = vec![0u8];
    args.extend_from_slice(&pubkey_hash[0..20]);

    let lock_script = context
        .build_script(&code_out_point, Bytes::from(args))
        .expect("script");
    let in1 = context.create_cell(
        CellOutput::new_builder()
            .capacity(100_0000_0000u64.pack())
            .lock(lock_script.clone())
            .build(),
        Bytes::new(),
    );
    let in2 = context.create_cell(
        CellOutput::new_builder()
            .capacity(100_0000_0000u64.pack())
            .lock(lock_script.clone())
            .build(),
        Bytes::new(),
    );

    let tx = TransactionBuilder::default()
        .cell_dep(CellDep::new_builder().out_point(code_out_point).build())
        .input(CellInput::new_builder().previous_output(in1).build())
        .input(CellInput::new_builder().previous_output(in2).build())
        .output(
            CellOutput::new_builder()
                .capacity(199_0000_0000u64.pack())
                .lock(lock_script)
                .build(),
        )
        .output_data(Bytes::new().pack())
        .build();

    let signed = sign_tx_with_extras(
        tx,
        &key,
        0,
        Some(Bytes::from(vec![1u8, 2, 3, 4])),
        vec![Bytes::from(vec![9u8; 8])],
    );
    context
        .verify_tx(&signed, MAX_CYCLES)
        .expect("multi-input group with input_type and trailing witness must pass");
}


#[test]
fn test_negative_cases_rejected() {
    let mut context = Context::default();
    let code_out_point = context.deploy_cell(load_contract_bin());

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
    let base_tx = TransactionBuilder::default()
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

    // wrong key
    let bad_key_tx = sign_tx_with_extras(base_tx.clone(), &wrong_key, 0, None, vec![]);
    assert!(context.verify_tx(&bad_key_tx, MAX_CYCLES).is_err());

    // missing WitnessArgs.lock
    let empty_lock_w = WitnessArgs::new_builder().build();
    let no_lock_tx = base_tx
        .clone()
        .as_advanced_builder()
        .set_witnesses(vec![empty_lock_w.as_bytes().pack()])
        .build();
    assert!(context.verify_tx(&no_lock_tx, MAX_CYCLES).is_err());

    // invalid mode byte (0x09)
    let mut bad_args = vec![9u8];
    bad_args.extend_from_slice(&pubkey_hash[0..20]);
    let bad_lock = context.build_script(&code_out_point, Bytes::from(bad_args)).expect("script");
    let bad_in = context.create_cell(
        CellOutput::new_builder().capacity(200_0000_0000u64.pack()).lock(bad_lock.clone()).build(),
        Bytes::new(),
    );
    let bad_mode_tx = TransactionBuilder::default()
        .cell_dep(CellDep::new_builder().out_point(code_out_point).build())
        .input(CellInput::new_builder().previous_output(bad_in).build())
        .output(CellOutput::new_builder().capacity(199_0000_0000u64.pack()).lock(bad_lock).build())
        .output_data(Bytes::new().pack())
        .build();
    let bad_mode_signed = sign_tx_with_extras(bad_mode_tx, &owner_key, 0, None, vec![]);
    assert!(context.verify_tx(&bad_mode_signed, MAX_CYCLES).is_err());
}
