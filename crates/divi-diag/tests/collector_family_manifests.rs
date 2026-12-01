// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 human
// IronDivi - https://github.com/DiviDomains/IronDivi

//! End-to-end `divi-diag` package manifest, redaction, final-scan exclusion,
//! atomic manifest rewrite truncation, and sealed tar+zstd+age round-trip
//! coverage across all 17 collector and package families (`O4` / `G3`).

use divi_diag::bundle::{self, HybridIdentity};
use divi_diag::consent;
use divi_diag::ctx::Ctx;
use divi_diag::redact::Known;
use divi_diag::runner::{finalize_collected_package, PackageArtifact};
use divi_diag::scanner::Secret;
use divi_diag::tar::{self, Member};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;

const ALL_17_FAMILIES: [(&str, &str); 17] = [
    ("sys", "01-sys.txt"),
    ("platform", "02-platform.txt"),
    ("procs", "03-procs.txt"),
    ("storage", "04-storage.txt"),
    ("chain", "05-chain.txt"),
    ("files", "06-files.txt"),
    ("logs", "datadir-1/logs/debug.log"),
    ("probe", "07-probe.txt"),
    ("live", "08-live.txt"),
    ("components", "09-components.txt"),
    ("observed", "observed/summary.txt"),
    ("rpc", "datadir-1/rpc/getinfo.json"),
    ("capture", "capture/summary.txt"),
    ("attach", "host/attached/notes.txt"),
    ("tx", "tx/tx-inspect.txt"),
    ("import", "imported/bundle.txt"),
    ("host", "host/system.txt"),
];

#[test]
fn all_17_families_redact_scan_truncate_and_roundtrip_manifests() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("diag-pkg");
    fs::create_dir_all(&out).unwrap();

    // Pre-populate a much larger 02-manifest.txt with trailing garbage to prove
    // Parent::write_manifest truncates/replaces atomically instead of appending
    // or leaving stale trailing bytes.
    let stale_sentinel = "STALE_TRAIL_MUST_BE_TRUNCATED_COMPLETELY";
    let mut oversized_initial = String::new();
    for i in 0..200 {
        oversized_initial.push_str(&format!(
            "stale/file-{i}.txt\t12\t{}\tdiag\t{stale_sentinel}\n",
            "aa".repeat(32)
        ));
    }
    fs::write(out.join("02-manifest.txt"), &oversized_initial).unwrap();

    let host_canary = "canaryhost42.internal";
    let user_canary = "alicediaguser";
    let unredacted_secret_canary = "SecretPassphrase_MustNeverSurviveFinalScan_9911";

    let ctx = Ctx {
        known: Known {
            hostnames: vec![host_canary.into()],
            users: vec![user_canary.into()],
            machine_ids: vec![],
            ips: vec![],
        },
        offline: true,
        out_dir: out.clone(),
        ..Ctx::default()
    };

    let mut artifacts: Vec<PackageArtifact> = ALL_17_FAMILIES
        .iter()
        .map(|(owner, rel)| PackageArtifact {
            rel: (*rel).to_string(),
            owner: (*owner).to_string(),
            raw_content: format!(
                "collector={owner}\nhost={host_canary}\npath=/home/{user_canary}/.divi/divi.conf\nrpcpassword=Step1RedactedPass99\n"
            ),
        })
        .collect();

    // Add a file containing a bare secret canary that passes Step-1 pattern
    // redaction so Step-2 final_scan catches and removes it via `extra_secrets`.
    let poisoned_rel = "datadir-1/logs/leaked-secret.log";
    artifacts.push(PackageArtifact {
        rel: poisoned_rel.into(),
        owner: "logs".into(),
        raw_content: format!("opaque diagnostic marker {unredacted_secret_canary}\n"),
    });

    let finalized = finalize_collected_package(
        &out,
        ctx.clone(),
        [0x42; 32],
        &artifacts,
        vec![Secret {
            value: unredacted_secret_canary.into(),
            label: "test-canary".into(),
        }],
    )
    .expect("package finalization succeeds");

    // 1. Step-2 final_scan removed the poisoned file and recorded `# left out:`.
    assert!(
        !out.join(poisoned_rel).exists(),
        "poisoned file must be deleted"
    );
    assert!(
        finalized.left_out.iter().any(|(f, _)| f == poisoned_rel),
        "left_out missing poisoned file: {:?}",
        finalized.left_out
    );

    // 2. Step-1 redaction scrubbed known hostname, username, and rpcpassword from every kept artifact.
    for (_, rel) in &ALL_17_FAMILIES {
        let on_disk = fs::read_to_string(out.join(rel)).unwrap();
        assert!(
            !on_disk.contains(host_canary),
            "unredacted host in {rel}: {on_disk}"
        );
        assert!(
            !on_disk.contains(user_canary),
            "unredacted user in {rel}: {on_disk}"
        );
        assert!(
            !on_disk.contains("Step1RedactedPass99"),
            "unredacted rpcpassword in {rel}: {on_disk}"
        );
        assert!(
            on_disk.contains("rpcpassword=<set>"),
            "expected Step-1 marker in {rel}: {on_disk}"
        );
    }

    // 3. Atomic rewrite truncation: no stale sentinel and size < oversized_initial.
    let manifest_raw = fs::read_to_string(out.join("02-manifest.txt")).unwrap();
    assert!(
        !manifest_raw.contains(stale_sentinel),
        "manifest still holds stale tail"
    );
    assert!(
        manifest_raw.len() < oversized_initial.len(),
        "manifest did not shrink on overwrite: {} >= {}",
        manifest_raw.len(),
        oversized_initial.len()
    );
    assert!(
        !out.join(".02-manifest.tmp").exists(),
        "temporary manifest file left behind"
    );

    // 4. Parse manifest and verify every single file's size, sha256, and collector attribution.
    let (head, entries) = consent::read_manifest(&out).expect("valid manifest");
    assert!(
        head.iter()
            .any(|l| l.starts_with("# left out: ") && l.contains(poisoned_rel)),
        "manifest header missing left-out note: {head:?}"
    );
    let mut seen_families = BTreeSet::new();
    let mut by_rel: BTreeMap<String, (u64, String, String)> = BTreeMap::new();
    for e in &entries {
        let data = fs::read(out.join(&e.rel)).unwrap();
        assert_eq!(e.size, data.len() as u64, "size mismatch for {}", e.rel);
        assert_eq!(
            e.sha,
            hex::encode(Sha256::digest(&data)),
            "sha256 mismatch for {}",
            e.rel
        );
        by_rel.insert(e.rel.clone(), (e.size, e.sha.clone(), e.collector.clone()));
    }
    for (owner, rel) in &ALL_17_FAMILIES {
        let (_, _, recorded_owner) = by_rel
            .get(*rel)
            .unwrap_or_else(|| panic!("manifest missing {rel}"));
        assert_eq!(recorded_owner, owner, "owner mismatch for {rel}");
        seen_families.insert(*owner);
    }
    assert_eq!(seen_families.len(), 17);
    assert!(by_rel.contains_key("00-SUMMARY.txt"));
    assert!(!by_rel.contains_key(poisoned_rel));

    // 5. Rewrite a second time with one fewer artifact to confirm repeated rewrite truncation.
    let shorter_dir = tempfile::tempdir().unwrap();
    let mut larger_ctx = ctx.clone();
    larger_ctx.out_dir = shorter_dir.path().to_path_buf();
    finalize_collected_package(
        shorter_dir.path(),
        larger_ctx.clone(),
        [0x42; 32],
        &artifacts[..17],
        vec![],
    )
    .unwrap();
    let first_len = fs::metadata(shorter_dir.path().join("02-manifest.txt"))
        .unwrap()
        .len();
    fs::remove_file(shorter_dir.path().join(ALL_17_FAMILIES[16].1)).unwrap();
    finalize_collected_package(
        shorter_dir.path(),
        larger_ctx,
        [0x42; 32],
        &artifacts[..16],
        vec![],
    )
    .unwrap();
    let second_len = fs::metadata(shorter_dir.path().join("02-manifest.txt"))
        .unwrap()
        .len();
    assert!(second_len < first_len, "{second_len} >= {first_len}");
    let (_, second_entries) = consent::read_manifest(shorter_dir.path()).unwrap();
    assert!(second_entries
        .iter()
        .all(|e| e.rel != ALL_17_FAMILIES[16].1));

    // 6. Full consent::pack + bundle::seal/open round-trip under both classical
    //    `age1...` and hybrid PQ `age1pq1...` keys.
    let tar_bytes = consent::pack(&out, &entries, &manifest_raw).expect("pack tar");
    let id_hybrid = HybridIdentity::from_seeds([0x11; 32], [0x22; 32], [0x33; 32]);
    let sealed_hybrid =
        bundle::seal(&id_hybrid.to_public().to_string(), &tar_bytes).expect("hybrid seal");
    let opened_hybrid =
        bundle::open_with_identity(&sealed_hybrid, &id_hybrid).expect("hybrid open");
    assert_eq!(opened_hybrid, tar_bytes);

    let sealed_classical = bundle::seal(&id_hybrid.to_classical_public().to_string(), &tar_bytes)
        .expect("classical seal");
    let opened_classical = bundle::open(&id_hybrid.to_classical_secret_string(), &sealed_classical)
        .expect("classical open");
    assert_eq!(opened_classical, tar_bytes);

    // Unpack tar members and ensure all 17 family files + 00-SUMMARY.txt + 02-manifest.txt
    // match disk byte-for-byte with zero canary leakage.
    let members = tar::read_all(&mut Cursor::new(&opened_hybrid), 16 << 20, 64 << 20).unwrap();
    let mut unpacked = BTreeMap::new();
    for m in members {
        if let Member::File { name, data } = m {
            unpacked.insert(name, data);
        }
    }
    assert_eq!(
        unpacked.get("02-manifest.txt").unwrap(),
        manifest_raw.as_bytes()
    );
    for (_, rel) in &ALL_17_FAMILIES {
        assert_eq!(
            unpacked.get(*rel).unwrap(),
            &fs::read(out.join(rel)).unwrap()
        );
    }
    for (name, bytes) in &unpacked {
        let s = String::from_utf8_lossy(bytes);
        assert!(
            !s.contains(unredacted_secret_canary),
            "canary leaked in {name}"
        );
        assert!(!s.contains(host_canary), "host leaked in {name}");
        assert!(!s.contains(user_canary), "user leaked in {name}");
    }
}
