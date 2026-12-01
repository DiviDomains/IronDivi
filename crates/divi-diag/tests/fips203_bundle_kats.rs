// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 human
// IronDivi - https://github.com/DiviDomains/IronDivi

//! Official NIST ACVP FIPS 203 (`ML-KEM-768`) Known-Answer Test suite for
//! `divi-diag`'s `ml_kem::MlKem768` provider and hybrid age bundle wrapper (`O6b`).

use age::secrecy::ExposeSecret;
use age::Identity;
use age_core::format::FileKey;
use base64::prelude::*;
use divi_diag::bundle::{HybridIdentity, HybridRecipient};
use ml_kem::kem::Decapsulate;
use ml_kem::{EncapsulateDeterministic, Encoded, EncodedSizeUser, KemCore, MlKem768, B32};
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

fn decode_32(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str)
        .expect("valid hex")
        .try_into()
        .expect("32-byte array")
}

#[test]
fn nist_acvp_fips203_mlkem768_and_hybrid_bundle_kats() {
    let parsed: MlKemVectors = serde_json::from_str(include_str!(
        "../../divi-electrum/tests/vectors/nist_acvp_mlkem768.json"
    ))
    .expect("parse NIST ACVP ML-KEM-768 JSON");

    // 1. All 25 NIST ACVP KeyGen vectors against `ml_kem::MlKem768` and `HybridIdentity`.
    for tc in &parsed.keygen {
        let d = decode_32(&tc.d);
        let z = decode_32(&tc.z);
        let expected_ek = hex::decode(&tc.ek).unwrap();
        let expected_dk = hex::decode(&tc.dk).unwrap();

        let (dk, ek) = MlKem768::generate_deterministic(&B32::from(d), &B32::from(z));
        assert_eq!(
            ek.as_bytes().as_slice(),
            expected_ek.as_slice(),
            "ml_kem KeyGen ek mismatch tcId={}",
            tc.tc_id
        );
        assert_eq!(
            dk.as_bytes().as_slice(),
            expected_dk.as_slice(),
            "ml_kem KeyGen dk mismatch tcId={}",
            tc.tc_id
        );

        let id = HybridIdentity::from_seeds([0x5a; 32], d, z);
        assert_eq!(
            id.to_public().mlkem768_ek_bytes().as_slice(),
            expected_ek.as_slice(),
            "HybridIdentity public ek mismatch tcId={}",
            tc.tc_id
        );
    }

    // 2. All 25 NIST ACVP Encapsulation vectors against `ml_kem::MlKem768` and
    //    `HybridRecipient::wrap_file_key_deterministic` + `HybridIdentity::unwrap_stanza`.
    for tc in &parsed.encapsulation {
        let ek_bytes: [u8; 1184] = hex::decode(&tc.ek).unwrap().try_into().unwrap();
        let dk_bytes = hex::decode(&tc.dk).unwrap();
        let m = decode_32(&tc.m);
        let expected_c = hex::decode(&tc.c).unwrap();
        let expected_k = hex::decode(&tc.k).unwrap();

        let ek_enc =
            <&Encoded<<MlKem768 as KemCore>::EncapsulationKey>>::try_from(&ek_bytes[..]).unwrap();
        let ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(ek_enc);
        let (c, k) = ek.encapsulate_deterministic(&B32::from(m)).unwrap();
        assert_eq!(
            c.as_slice(),
            expected_c.as_slice(),
            "ml_kem Encap ct mismatch tcId={}",
            tc.tc_id
        );
        assert_eq!(
            k.as_slice(),
            expected_k.as_slice(),
            "ml_kem Encap k mismatch tcId={}",
            tc.tc_id
        );

        let dk_enc =
            <&Encoded<<MlKem768 as KemCore>::DecapsulationKey>>::try_from(&dk_bytes[..]).unwrap();
        let dk = <MlKem768 as KemCore>::DecapsulationKey::from_bytes(dk_enc);
        let ct_enc = <&ml_kem::Ciphertext<MlKem768>>::try_from(expected_c.as_slice()).unwrap();
        let k_dec = dk.decapsulate(ct_enc).unwrap();
        assert_eq!(
            k_dec.as_slice(),
            expected_k.as_slice(),
            "ml_kem Decap mismatch tcId={}",
            tc.tc_id
        );

        // Also match HybridRecipient stanza ciphertext to exact NIST ACVP vector `c`
        // when `(d, z)` seeds are taken from `dk[2368..2400]`? `d` is private pre-expansion,
        // so test stanza ciphertext emission using explicit NIST ek & m, plus round-trip via a keygen case.
        let recip = HybridRecipient::from_components([0x42; 32], ek_bytes)
            .expect("NIST ek passes HybridRecipient modulus check");
        let fk = FileKey::init_with_mut(|buf| buf.copy_from_slice(&[0x3c; 16]));
        let stanza = recip
            .wrap_file_key_deterministic(&fk, &[0x71; 32], &m)
            .expect("wrap deterministic succeeds");
        assert_eq!(stanza.tag, "X25519-MLKEM768");
        let ct_from_stanza = BASE64_STANDARD_NO_PAD
            .decode(&stanza.args[1])
            .expect("valid stanza ML-KEM ct");
        assert_eq!(
            ct_from_stanza, expected_c,
            "HybridRecipient stanza ct diverged from NIST vector tcId={}",
            tc.tc_id
        );
    }

    // End-to-end deterministic stanza round-trip & tamper rejection using KeyGen seeds.
    let kg0 = &parsed.keygen[0];
    let d0 = decode_32(&kg0.d);
    let z0 = decode_32(&kg0.z);
    let id0 = HybridIdentity::from_seeds([0x44; 32], d0, z0);
    let fk0 = FileKey::init_with_mut(|buf| buf.copy_from_slice(&[0xa5; 16]));
    let mut stanza0 = id0
        .to_public()
        .wrap_file_key_deterministic(&fk0, &[0x71; 32], &[0x29; 32])
        .unwrap();
    let unwrapped = id0
        .unwrap_stanza(&stanza0)
        .expect("matches stanza tag")
        .expect("hybrid unwrap succeeds");
    assert_eq!(unwrapped.expose_secret(), fk0.expose_secret());

    // Tamper 1 byte in the ML-KEM ciphertext -> implicit rejection alters wrap key -> AEAD fails (`None` per age::Identity).
    let mut ct_bad = BASE64_STANDARD_NO_PAD.decode(&stanza0.args[1]).unwrap();
    ct_bad[0] ^= 0x01;
    stanza0.args[1] = BASE64_STANDARD_NO_PAD.encode(&ct_bad);
    assert!(id0.unwrap_stanza(&stanza0).is_none());

    // 3. All 10 NIST ACVP Decapsulation vectors (including implicit rejection on modified ct).
    let mut total_decap = 0usize;
    for tg in &parsed.decapsulation {
        let dk_bytes = hex::decode(&tg.dk).unwrap();
        let dk_enc =
            <&Encoded<<MlKem768 as KemCore>::DecapsulationKey>>::try_from(&dk_bytes[..]).unwrap();
        let dk = <MlKem768 as KemCore>::DecapsulationKey::from_bytes(dk_enc);
        for tc in &tg.tests {
            let ct = hex::decode(&tc.c).unwrap();
            let expected_k = decode_32(&tc.k);
            let ct_enc = <&ml_kem::Ciphertext<MlKem768>>::try_from(ct.as_slice()).unwrap();
            let k = dk.decapsulate(ct_enc).unwrap();
            assert_eq!(
                k.as_slice(),
                &expected_k[..],
                "ml_kem Decap mismatch tgId={} tcId={} ({})",
                tg.tg_id,
                tc.tc_id,
                tc.reason
            );
            total_decap += 1;
        }
    }
    assert_eq!(total_decap, 10);
}
