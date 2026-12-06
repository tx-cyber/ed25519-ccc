#![no_std]
#![no_main]

use alloc::vec::Vec;
use ckb_std::{
    ckb_constants::Source,
    error::SysError,
    syscalls::{load_input, load_script, load_tx_hash, load_witness},
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

ckb_std::entry!(program_entry);
ckb_std::default_alloc!();


const ARGS_LEN: usize = 21;
const WITNESS_LOCK_LEN: usize = 96;

const MODE_SOLANA: u8 = 0;
const MODE_STELLAR_SEP53: u8 = 1;
const MODE_SUI: u8 = 2;


#[repr(i8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    IndexOutOfBound = 1,
    ItemMissing,
    LengthNotEnough,
    Encoding,
    InvalidArgs = 10,
    InvalidWitnessLen,
    PubkeyHashMismatch,
    InvalidPubkey,
    InvalidSignature,
}

impl From<SysError> for Error {
    fn from(err: SysError) -> Self {
        match err {
            SysError::IndexOutOfBound => Self::IndexOutOfBound,
            SysError::ItemMissing => Self::ItemMissing,
            SysError::LengthNotEnough(_) => Self::LengthNotEnough,
            SysError::Encoding => Self::Encoding,
            _ => Self::Encoding,
        }
    }
}


fn read_u32_le(slice: &[u8]) -> u32 {
    u32::from_le_bytes(slice[0..4].try_into().unwrap())
}


fn extract_script_args(script: &[u8]) -> Result<&[u8], Error> {
    if script.len() < 16 {
        return Err(Error::Encoding);
    }

    let total = read_u32_le(&script[0..4]) as usize;
    let off_args = read_u32_le(&script[12..16]) as usize;

    if total != script.len() || off_args + 4 > total {
        return Err(Error::Encoding);
    }

    let args_len = read_u32_le(&script[off_args..off_args + 4]) as usize;
    let start = off_args + 4;
    if start + args_len > total {
        return Err(Error::Encoding);
    }

    Ok(&script[start..start + args_len])
}


fn extract_witness_lock(witness: &[u8]) -> Result<(&[u8], usize, usize), Error> {
    if witness.len() < 16 {
        return Err(Error::InvalidWitnessLen);
    }

    let total = read_u32_le(&witness[0..4]) as usize;
    let off0 = read_u32_le(&witness[4..8]) as usize;
    let off1 = read_u32_le(&witness[8..12]) as usize;
    let off2 = read_u32_le(&witness[12..16]) as usize;

    // enforce standard 3-field WitnessArgs header so optional input/output_type fields cannot shift offsets
    if total != witness.len() || off0 != 16 || off0 >= off1 || off1 > off2 || off2 > total {
        return Err(Error::InvalidWitnessLen);
    }

    let lock_len = read_u32_le(&witness[off0..off0 + 4]) as usize;
    let start = off0 + 4;

    if start + lock_len != off1 {
        return Err(Error::InvalidWitnessLen);
    }

    Ok((&witness[start..start + lock_len], start, start + lock_len))
}


fn ckb_blake2b_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake2b_ref::Blake2bBuilder::new(32)
        .personal(b"ckb-default-hash")
        .build();

    for p in parts {
        hasher.update(p);
    }

    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}


fn load_witness_raw(index: usize, source: Source) -> Result<Vec<u8>, Error> {
    match load_witness(&mut [], 0, index, source) {
        Ok(_) => Ok(Vec::new()),
        Err(SysError::LengthNotEnough(len)) => {
            let mut buf = alloc::vec![0; len];
            load_witness(&mut buf, 0, index, source)?;
            Ok(buf)
        }
        Err(e) => Err(e.into()),
    }
}


fn compute_sighash_all(zeroed_w0: &[u8]) -> Result<[u8; 32], Error> {
    let mut tx_hash = [0u8; 32];
    load_tx_hash(&mut tx_hash, 0)?;

    let mut hasher = blake2b_ref::Blake2bBuilder::new(32)
        .personal(b"ckb-default-hash")
        .build();

    hasher.update(&tx_hash);
    hasher.update(&(zeroed_w0.len() as u64).to_le_bytes());
    hasher.update(zeroed_w0);

    let mut i = 1usize;
    loop {
        match load_witness_raw(i, Source::GroupInput) {
            Ok(w) => {
                hasher.update(&(w.len() as u64).to_le_bytes());
                hasher.update(&w);
                i += 1;
            }
            Err(Error::IndexOutOfBound) => break,
            Err(e) => return Err(e),
        }
    }

    let mut input_count = 0usize;
    let mut dummy = [0u8; 44];
    loop {
        match load_input(&mut dummy, 0, input_count, Source::Input) {
            Ok(_) | Err(SysError::LengthNotEnough(_)) => input_count += 1,
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        }
    }

    let mut j = input_count;
    loop {
        match load_witness_raw(j, Source::Input) {
            Ok(w) => {
                hasher.update(&(w.len() as u64).to_le_bytes());
                hasher.update(&w);
                j += 1;
            }
            Err(Error::IndexOutOfBound) => break,
            Err(e) => return Err(e),
        }
    }

    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    Ok(out)
}


fn to_hex_lower(bytes: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];

    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }

    out
}


pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(e) => e as i8,
    }
}


fn run() -> Result<(), Error> {
    let mut script_buf = [0u8; 256];
    let script_len = match load_script(&mut script_buf, 0) {
        Ok(n) => n,
        Err(SysError::LengthNotEnough(_)) => return Err(Error::InvalidArgs),
        Err(e) => return Err(e.into()),
    };

    let args = extract_script_args(&script_buf[..script_len])?;
    if args.len() != ARGS_LEN {
        return Err(Error::InvalidArgs);
    }

    let mode = args[0];
    if mode != MODE_SOLANA && mode != MODE_STELLAR_SEP53 && mode != MODE_SUI {
        return Err(Error::InvalidArgs);
    }

    let expected_pubkey_hash = &args[1..21];

    let mut witness0 = load_witness_raw(0, Source::GroupInput)?;
    let (lock_bytes, lock_start, lock_end) = extract_witness_lock(&witness0)?;
    if lock_bytes.len() != WITNESS_LOCK_LEN {
        return Err(Error::InvalidWitnessLen);
    }

    let sig_bytes: [u8; 64] = lock_bytes[0..64].try_into().unwrap();
    let pubkey_bytes: [u8; 32] = lock_bytes[64..96].try_into().unwrap();

    let pubkey_hash = ckb_blake2b_256(&[&pubkey_bytes]);
    if &pubkey_hash[0..20] != expected_pubkey_hash {
        return Err(Error::PubkeyHashMismatch);
    }

    // zero out the 96 byte lock slot before computing sighash_all
    witness0[lock_start..lock_end].fill(0);
    let sighash_all = compute_sighash_all(&witness0)?;
    let hex_msg = to_hex_lower(&sighash_all);

    let verifying_key = VerifyingKey::from_bytes(&pubkey_bytes).map_err(|_| Error::InvalidPubkey)?;
    let signature = Signature::from_bytes(&sig_bytes);

    if mode == MODE_SOLANA {
        verifying_key
            .verify(&hex_msg, &signature)
            .map_err(|_| Error::InvalidSignature)?;
    } else if mode == MODE_STELLAR_SEP53 {
        let mut hasher = Sha256::new();
        hasher.update(b"Stellar Signed Message:\n");
        hasher.update(hex_msg);

        let digest = hasher.finalize();
        verifying_key
            .verify(&digest, &signature)
            .map_err(|_| Error::InvalidSignature)?;
    } else {
        // sui personal msg uses unkeyed blake2b over [3, 0, 0, len] + hex
        let mut hasher = blake2b_ref::Blake2bBuilder::new(32).build();
        hasher.update(&[3u8, 0u8, 0u8, 64u8]);
        hasher.update(&hex_msg);

        let mut digest = [0u8; 32];
        hasher.finalize(&mut digest);

        verifying_key
            .verify(&digest, &signature)
            .map_err(|_| Error::InvalidSignature)?;
    }

    Ok(())
}
