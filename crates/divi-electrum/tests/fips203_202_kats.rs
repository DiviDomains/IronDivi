// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 human
// IronDivi - https://github.com/DiviDomains/IronDivi

//! Official NIST ACVP FIPS 203 (`ML-KEM-768`) and NIST FIPS 202 (`SHA3-256`,
//! `SHA3-512`, `SHAKE128`, `SHAKE256`) Known-Answer Test suites for `divi-electrum::tls`.

use divi_electrum::tls::{
    mlkem768, MLKEM768_CIPHERTEXT_LEN, MLKEM768_DECAP_LEN, MLKEM768_ENCAP_LEN, MLKEM768_SECRET_LEN,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct MlKemVectors {
    keygen: Vec<KeyGenCase>,
    encapsulation: Vec<EncapCase>,
    decapsulation: Vec<DecapGroup>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyGenCase {
    tc_id: u32,
    z: String,
    d: String,
    ek: String,
    dk: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncapCase {
    tc_id: u32,
    ek: String,
    dk: String,
    c: String,
    k: String,
    m: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DecapGroup {
    tg_id: u32,
    dk: String,
    tests: Vec<DecapCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DecapCase {
    tc_id: u32,
    c: String,
    k: String,
    reason: String,
}

#[derive(Deserialize)]
struct Fips202Vectors {
    sha3_256: Vec<HashCase>,
    sha3_512: Vec<HashCase>,
    shake128: Vec<HashCase>,
    shake256: Vec<HashCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HashCase {
    input_hex: String,
    output_hex: String,
    output_len: usize,
}

fn decode_32(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str)
        .expect("valid hex")
        .try_into()
        .expect("32-byte array")
}

#[test]
fn nist_acvp_fips203_mlkem768_kats() {
    let parsed: MlKemVectors =
        serde_json::from_str(include_str!("vectors/nist_acvp_mlkem768.json"))
            .expect("parse NIST ACVP ML-KEM-768 JSON");

    assert_eq!(parsed.keygen.len(), 25);
    assert_eq!(parsed.encapsulation.len(), 25);
    assert!(!parsed.decapsulation.is_empty());

    for tc in &parsed.keygen {
        let d = decode_32(&tc.d);
        let z = decode_32(&tc.z);
        let expected_ek: [u8; MLKEM768_ENCAP_LEN] = hex::decode(&tc.ek)
            .unwrap()
            .try_into()
            .expect("1184-byte ek");
        let expected_dk: [u8; MLKEM768_DECAP_LEN] = hex::decode(&tc.dk)
            .unwrap()
            .try_into()
            .expect("2400-byte dk");

        let (ek, dk) = mlkem768::keygen_derand(&d, &z);
        assert_eq!(ek, expected_ek, "KeyGen ek mismatch tcId={}", tc.tc_id);
        assert_eq!(dk, expected_dk, "KeyGen dk mismatch tcId={}", tc.tc_id);
        assert!(
            mlkem768::validate_decaps_key(&dk),
            "validate_decaps_key rejected valid NIST dk tcId={}",
            tc.tc_id
        );
    }

    for tc in &parsed.encapsulation {
        let ek = hex::decode(&tc.ek).unwrap();
        let dk = hex::decode(&tc.dk).unwrap();
        let m = decode_32(&tc.m);
        let expected_c: [u8; MLKEM768_CIPHERTEXT_LEN] = hex::decode(&tc.c)
            .unwrap()
            .try_into()
            .expect("1088-byte ct");
        let expected_k: [u8; MLKEM768_SECRET_LEN] = decode_32(&tc.k);

        let (c, k) = mlkem768::encaps_derand(&ek, &m)
            .unwrap_or_else(|| panic!("encaps_derand rejected valid NIST ek tcId={}", tc.tc_id));
        assert_eq!(c, expected_c, "Encap ct mismatch tcId={}", tc.tc_id);
        assert_eq!(k, expected_k, "Encap k mismatch tcId={}", tc.tc_id);

        assert!(mlkem768::validate_decaps_key(&dk));
        let k_dec = mlkem768::decaps(&dk, &c)
            .unwrap_or_else(|| panic!("decaps returned None for encap tcId={}", tc.tc_id));
        assert_eq!(
            k_dec, expected_k,
            "Decap roundtrip mismatch tcId={}",
            tc.tc_id
        );
    }

    let mut total_decap = 0usize;
    for tg in &parsed.decapsulation {
        let dk = hex::decode(&tg.dk).unwrap();
        assert!(
            mlkem768::validate_decaps_key(&dk),
            "validate_decaps_key failed on decap group tgId={}",
            tg.tg_id
        );
        for tc in &tg.tests {
            let ct = hex::decode(&tc.c).unwrap();
            let expected_k = decode_32(&tc.k);
            let k = mlkem768::decaps(&dk, &ct).unwrap_or_else(|| {
                panic!(
                    "decaps failed tgId={} tcId={} ({})",
                    tg.tg_id, tc.tc_id, tc.reason
                )
            });
            assert_eq!(
                k, expected_k,
                "Decap secret mismatch tgId={} tcId={} ({})",
                tg.tg_id, tc.tc_id, tc.reason
            );
            total_decap += 1;
        }
    }
    assert_eq!(total_decap, 10);
}

#[test]
fn nist_fips202_sha3_and_shake_kats() {
    let parsed: Fips202Vectors =
        serde_json::from_str(include_str!("vectors/nist_fips202_sha3_shake.json"))
            .expect("parse NIST FIPS 202 JSON");

    assert_eq!(parsed.sha3_256.len(), 49);
    assert_eq!(parsed.sha3_512.len(), 49);
    assert_eq!(parsed.shake128.len(), 49);
    assert_eq!(parsed.shake256.len(), 49);

    for (idx, tc) in parsed.sha3_256.iter().enumerate() {
        let input = hex::decode(&tc.input_hex).unwrap();
        let expected = hex::decode(&tc.output_hex).unwrap();
        assert_eq!(tc.output_len, 32);
        assert_eq!(
            mlkem768::sha3_256(&input).as_slice(),
            expected.as_slice(),
            "SHA3-256 mismatch at vector {idx}"
        );
    }

    for (idx, tc) in parsed.sha3_512.iter().enumerate() {
        let input = hex::decode(&tc.input_hex).unwrap();
        let expected = hex::decode(&tc.output_hex).unwrap();
        assert_eq!(tc.output_len, 64);
        assert_eq!(
            mlkem768::sha3_512(&input).as_slice(),
            expected.as_slice(),
            "SHA3-512 mismatch at vector {idx}"
        );
    }

    for (idx, tc) in parsed.shake128.iter().enumerate() {
        let input = hex::decode(&tc.input_hex).unwrap();
        let expected = hex::decode(&tc.output_hex).unwrap();
        assert_eq!(expected.len(), tc.output_len);
        let mut out = vec![0u8; tc.output_len];
        mlkem768::shake128(&input, &mut out);
        assert_eq!(out, expected, "SHAKE128 mismatch at vector {idx}");
    }

    for (idx, tc) in parsed.shake256.iter().enumerate() {
        let input = hex::decode(&tc.input_hex).unwrap();
        let expected = hex::decode(&tc.output_hex).unwrap();
        assert_eq!(expected.len(), tc.output_len);
        let mut out = vec![0u8; tc.output_len];
        mlkem768::shake256(&input, &mut out);
        assert_eq!(out, expected, "SHAKE256 mismatch at vector {idx}");
    }
}
