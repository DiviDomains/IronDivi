// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 human
// IronDivi - https://github.com/DiviDomains/IronDivi

//! Official NIST FIPS 202 (`SHAKE256`) Known-Answer Test suite for
//! `divi_crypto::pq::{Shake256Xof, shake256}` (`O6b`).

use divi_crypto::pq::{shake256, Shake256Xof};
use serde::Deserialize;

#[derive(Deserialize)]
struct Fips202Vectors {
    shake256: Vec<HashCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HashCase {
    input_hex: String,
    output_hex: String,
    output_len: usize,
}

#[test]
fn nist_fips202_shake256_xof_and_fixed_kats() {
    let parsed: Fips202Vectors = serde_json::from_str(include_str!(
        "../../divi-electrum/tests/vectors/nist_fips202_sha3_shake.json"
    ))
    .expect("parse NIST FIPS 202 JSON");

    assert_eq!(parsed.shake256.len(), 49);

    for (idx, tc) in parsed.shake256.iter().enumerate() {
        let input = hex::decode(&tc.input_hex).unwrap();
        let expected = hex::decode(&tc.output_hex).unwrap();
        assert_eq!(expected.len(), tc.output_len);

        // One-shot XOF absorb + squeeze.
        let mut xof = Shake256Xof::new();
        xof.update(&input);
        let mut out = vec![0u8; tc.output_len];
        xof.squeeze(&mut out);
        assert_eq!(out, expected, "SHAKE256 one-shot mismatch at vector {idx}");

        // Incremental multi-chunk absorb + squeeze across rate boundaries (rate=136).
        let mut inc = Shake256Xof::new();
        for chunk in input.chunks(17) {
            inc.update(chunk);
        }
        let mut out_inc = vec![0u8; tc.output_len];
        let mut pos = 0usize;
        while pos < tc.output_len {
            let take = (tc.output_len - pos).min(13);
            inc.squeeze(&mut out_inc[pos..pos + take]);
            pos += take;
        }
        assert_eq!(
            out_inc, expected,
            "SHAKE256 incremental mismatch at vector {idx}"
        );

        if tc.output_len >= 32 {
            let fixed32 = shake256::<32>(&input);
            assert_eq!(
                &fixed32[..],
                &expected[..32],
                "shake256::<32> mismatch at vector {idx}"
            );
        }
        if tc.output_len >= 64 {
            let fixed64 = shake256::<64>(&input);
            assert_eq!(
                &fixed64[..],
                &expected[..64],
                "shake256::<64> mismatch at vector {idx}"
            );
        }
    }
}
