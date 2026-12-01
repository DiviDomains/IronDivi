// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 human
// IronDivi - https://github.com/DiviDomains/IronDivi
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// Portions derived from Divi Core (https://github.com/DiviProject/Divi)
// licensed under the MIT License. See LICENSE-MIT-UPSTREAM for details.

//! Real wallet encryption: encryptwallet, lock/unlock, passphrase change, persistence.

use divi_crypto::keys::SecretKey;
use divi_primitives::ChainMode;
use divi_wallet::{HdWallet, Network, WalletDb, WalletError};
use std::path::Path;
use tempfile::tempdir;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn new_wallet(path: &Path) -> WalletDb {
    let hd = HdWallet::from_mnemonic(MNEMONIC, None, ChainMode::Divi).unwrap();
    WalletDb::create_persistent(path, Network::Testnet, hd).unwrap()
}

/// True if any file under `dir` contains `needle`
fn dir_contains(dir: &Path, needle: &[u8]) -> bool {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if dir_contains(&path, needle) {
                return true;
            }
        } else if let Ok(data) = std::fs::read(&path) {
            if data.windows(needle.len()).any(|w| w == needle) {
                return true;
            }
        }
    }
    false
}

#[test]
fn encrypt_removes_plaintext_and_locks() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("wallet");
    let wallet = new_wallet(&path);
    let addr = wallet.new_receiving_address().unwrap();
    let imported = SecretKey::new_random();
    let imported_bytes = imported.as_bytes().to_vec();
    let imported_addr = wallet.import_key(imported, None).unwrap();
    let derived_secret = wallet
        .get_key_by_address(&addr)
        .unwrap()
        .secret
        .unwrap()
        .as_bytes()
        .to_vec();
    wallet.save().unwrap();
    assert!(
        dir_contains(&path, MNEMONIC.as_bytes()),
        "sanity: plaintext before"
    );

    assert_eq!(wallet.encryption_status(), "unencrypted");
    wallet.encrypt_wallet("correct horse").unwrap();

    assert!(wallet.is_encrypted());
    assert!(wallet.is_locked());
    assert_eq!(wallet.encryption_status(), "locked");
    assert!(wallet.mnemonic().is_none());
    // Public side still works while locked, the private side is gone
    assert!(wallet.is_mine(&addr));
    assert!(wallet.get_key_by_address(&addr).unwrap().secret.is_none());
    // A locked wallet hands out a keypool key; its secret stays locked away
    let pooled = wallet.new_receiving_address().unwrap();
    assert_ne!(pooled, addr);
    assert!(wallet.is_mine(&pooled) && !wallet.is_watch_only(&pooled));
    assert!(wallet.get_key_by_address(&pooled).unwrap().secret.is_none());

    drop(wallet);
    assert!(
        !dir_contains(&path, MNEMONIC.as_bytes()),
        "mnemonic on disk"
    );
    assert!(
        !dir_contains(&path, &imported_bytes),
        "imported key on disk"
    );
    assert!(!dir_contains(&path, &derived_secret), "derived key on disk");

    // Reopen from disk: encrypted, locked, public data intact
    let reopened = WalletDb::open(&path, Network::Testnet).unwrap();
    assert!(reopened.is_encrypted());
    assert!(reopened.is_locked());
    assert!(reopened.is_mine(&addr));
    assert!(reopened.is_mine(&imported_addr));
    assert!(reopened.mnemonic().is_none());
}

/// As soon as encryptwallet returns, with the wallet still open, no file in its
/// folder holds the phrase: Divi Core rewrites the wallet file at once
/// (wallet.cpp:1023-1026), and a start-up backup made next copies the folder as
/// it is on disk
#[test]
fn encrypt_leaves_no_plain_phrase_in_the_open_wallet_folder() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("wallet");
    let wallet = new_wallet(&path);
    let addr = wallet.new_receiving_address().unwrap();
    // A write to a column family of its own, as a running node makes: the
    // write-ahead log holding the plain phrase then also holds this one
    wallet.set_label(&addr, "label").unwrap();
    assert!(
        dir_contains(&path, MNEMONIC.as_bytes()),
        "sanity: plaintext before"
    );
    wallet.encrypt_wallet("correct horse").unwrap();
    assert!(
        !dir_contains(&path, MNEMONIC.as_bytes()),
        "mnemonic on disk while the wallet is open"
    );
    drop(wallet);
}

#[test]
fn unlock_restores_secrets_and_wrong_passphrase_fails() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("wallet");
    let wallet = new_wallet(&path);
    let addr = wallet.new_receiving_address().unwrap();
    let imported = SecretKey::new_random();
    let imported_bytes = imported.as_bytes().to_vec();
    let imported_addr = wallet.import_key(imported, None).unwrap();
    wallet.save().unwrap();
    let expected = wallet
        .get_key_by_address(&addr)
        .unwrap()
        .secret
        .unwrap()
        .as_bytes()
        .to_vec();
    wallet.encrypt_wallet("pw one").unwrap();
    drop(wallet);

    let wallet = WalletDb::open(&path, Network::Testnet).unwrap();
    assert!(matches!(
        wallet.unlock("not the passphrase", 60),
        Err(WalletError::WrongPassphrase)
    ));
    assert!(wallet.is_locked());
    assert!(matches!(
        wallet.unlock("", 60),
        Err(WalletError::InvalidPassphrase)
    ));

    wallet.unlock("pw one", 60).unwrap();
    assert!(!wallet.is_locked());
    assert_eq!(wallet.encryption_status(), "unlocked");
    assert!(wallet.unlocked_until() > 0);
    assert_eq!(wallet.mnemonic().as_deref(), Some(MNEMONIC));
    assert_eq!(
        wallet
            .get_key_by_address(&addr)
            .unwrap()
            .secret
            .unwrap()
            .as_bytes(),
        &expected[..]
    );
    assert_eq!(
        wallet
            .get_key_by_address(&imported_addr)
            .unwrap()
            .secret
            .unwrap()
            .as_bytes(),
        &imported_bytes[..]
    );
    // HD derivation continues where it left off
    let next = wallet.new_receiving_address().unwrap();
    assert_ne!(next.to_string(), addr.to_string());

    wallet.lock();
    assert!(wallet.is_locked());
    assert!(wallet.mnemonic().is_none());
    assert!(wallet.get_key_by_address(&addr).unwrap().secret.is_none());
}

#[test]
fn keys_created_while_unlocked_are_stored_encrypted() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("wallet");
    let wallet = new_wallet(&path);
    wallet.save().unwrap();
    wallet.encrypt_wallet("pw").unwrap();
    wallet.unlock("pw", 60).unwrap();

    let addr = wallet.new_receiving_address().unwrap();
    let secret = wallet
        .get_key_by_address(&addr)
        .unwrap()
        .secret
        .unwrap()
        .as_bytes()
        .to_vec();
    wallet.save_incremental().unwrap();
    wallet.save().unwrap();
    drop(wallet);

    assert!(
        !dir_contains(&path, &secret),
        "new key written in plaintext"
    );
    assert!(!dir_contains(&path, MNEMONIC.as_bytes()));

    let wallet = WalletDb::open(&path, Network::Testnet).unwrap();
    wallet.unlock("pw", 60).unwrap();
    assert_eq!(
        wallet
            .get_key_by_address(&addr)
            .unwrap()
            .secret
            .unwrap()
            .as_bytes(),
        &secret[..]
    );
}

#[test]
fn change_passphrase_replaces_old() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("wallet");
    let wallet = new_wallet(&path);
    wallet.save().unwrap();
    wallet.encrypt_wallet("old pass").unwrap();

    // Works while locked, and a wrong old passphrase changes nothing
    assert!(matches!(
        wallet.change_passphrase("bad", "new pass"),
        Err(WalletError::WrongPassphrase)
    ));
    wallet.change_passphrase("old pass", "new pass").unwrap();
    drop(wallet);

    let wallet = WalletDb::open(&path, Network::Testnet).unwrap();
    assert!(matches!(
        wallet.unlock("old pass", 60),
        Err(WalletError::WrongPassphrase)
    ));
    wallet.unlock("new pass", 60).unwrap();
    assert_eq!(wallet.mnemonic().as_deref(), Some(MNEMONIC));
}

#[test]
fn encrypt_twice_and_edge_cases() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("wallet");
    let wallet = new_wallet(&path);
    assert!(matches!(
        wallet.change_passphrase("a", "b"),
        Err(WalletError::WalletNotEncrypted)
    ));
    assert!(matches!(
        wallet.encrypt_wallet(""),
        Err(WalletError::InvalidPassphrase)
    ));
    assert!(!wallet.is_encrypted());
    wallet.encrypt_wallet("pw").unwrap();
    assert!(matches!(
        wallet.encrypt_wallet("pw2"),
        Err(WalletError::AlreadyEncrypted)
    ));
    // In-memory wallets cannot be encrypted: there is nowhere to keep the sealed key
    let mem = WalletDb::new(Network::Testnet);
    assert!(mem.encrypt_wallet("pw").is_err());
    assert!(!mem.is_encrypted());
}

#[test]
fn unlock_timeout_relocks_and_wipes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("wallet");
    let wallet = new_wallet(&path);
    let addr = wallet.new_receiving_address().unwrap();
    wallet.save().unwrap();
    wallet.encrypt_wallet("pw").unwrap();
    wallet.unlock("pw", 1).unwrap();
    assert!(!wallet.is_locked());
    std::thread::sleep(std::time::Duration::from_millis(1300));
    assert!(wallet.is_locked());
    assert!(wallet.get_key_by_address(&addr).unwrap().secret.is_none());
}

/// An earlier timed unlock that has run out, with nothing having checked the
/// lock since, must not leave the next unlock without its keys
#[test]
fn unlock_after_an_unnoticed_timeout_keeps_keys() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("wallet");
    let wallet = new_wallet(&path);
    let addr = wallet.new_receiving_address().unwrap();
    wallet.save().unwrap();
    wallet.encrypt_wallet("pw").unwrap();
    wallet.unlock("pw", 1).unwrap();
    // Let the 1-second unlock run out without calling is_locked
    std::thread::sleep(std::time::Duration::from_millis(1300));
    wallet.unlock("pw", 60).unwrap();
    assert!(!wallet.is_locked());
    assert!(wallet.get_key_by_address(&addr).unwrap().secret.is_some());
    // A send derives its change key from the HD seed
    wallet.new_change_address().unwrap();
}

/// The log lines written while `f` runs on this thread
fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone)]
    struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf(Default::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let out = tracing::subscriber::with_default(subscriber, f);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// Change a byte of the stored encrypted secret of `hash` in a closed wallet
fn damage_encrypted_secret(path: &Path, hash: &[u8]) {
    let cfs = rocksdb::DB::list_cf(&rocksdb::Options::default(), path).unwrap();
    let db = rocksdb::DB::open_cf(&rocksdb::Options::default(), path, &cfs).unwrap();
    let cf = db.cf_handle("wallet_keys").unwrap();
    // The encrypted secret's key: the key hash, then 0x01 (persistence.rs)
    let key = [hash, &[0x01]].concat();
    let mut value = db.get_cf(cf, &key).unwrap().expect("an encrypted secret");
    let last = value.len() - 5;
    value[last] ^= 0x5a;
    db.put_cf(cf, &key, &value).unwrap();
}

/// As Divi Core's CCryptoKeyStore::Unlock (crypter.cpp:225-250): the imported
/// keys are decrypted in CKeyID order. One that fails first is a wrong
/// passphrase; one that fails after another decrypted is logged as a corrupted
/// wallet (divid then stops on an assert; irondivid stays up and locked)
#[test]
fn a_damaged_imported_key_is_a_wrong_passphrase_or_logged_as_corruption() {
    const CORRUPT: &str = "The wallet is probably corrupted: Some keys decrypt but not all.";
    for damaged in [0, 1] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("w");
        let mut hashes = {
            let wallet = new_wallet(&path);
            let hashes: Vec<Vec<u8>> = [[0x31u8; 32], [0x62u8; 32]]
                .iter()
                .map(|b| {
                    let address = wallet
                        .import_key(SecretKey::from_bytes(b).unwrap(), None)
                        .unwrap();
                    address.hash.as_bytes().to_vec()
                })
                .collect();
            wallet.encrypt_wallet("pw").unwrap();
            hashes
        };
        // In divid's CKeyID order: a little-endian number, compared from the last
        // byte. The keys are chosen so that a byte-by-byte order is the other one.
        let mut bytewise = hashes.clone();
        bytewise.sort();
        hashes.sort_by_key(|h| h.iter().rev().copied().collect::<Vec<u8>>());
        assert_ne!(bytewise, hashes, "pick keys whose two orders differ");
        damage_encrypted_secret(&path, &hashes[damaged]);

        let wallet = WalletDb::open(&path, Network::Testnet).unwrap();
        let (unlocked, log) = logged(|| wallet.unlock("pw", 60));
        assert!(
            matches!(unlocked, Err(WalletError::WrongPassphrase)),
            "damaged key {damaged}: {unlocked:?}"
        );
        assert!(wallet.is_locked());
        assert_eq!(
            log.contains(CORRUPT),
            damaged == 1,
            "damaged key {damaged}: {log}"
        );
    }
}

/// As Divi Core's CCryptoKeyStore::Unlock (crypter.cpp:225-250): derived HD
/// keys in `mapCryptedKeys` are checked in the same CKeyID order and return
/// WrongPassphrase (-14 over RPC) rather than a raw Storage error when a key
/// record is damaged or mismatched, logging corruption if an earlier key
/// decrypted.
#[test]
fn a_damaged_hd_key_is_a_wrong_passphrase_or_logged_as_corruption() {
    const CORRUPT: &str = "The wallet is probably corrupted: Some keys decrypt but not all.";
    for damaged in [0, 1] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("w_hd");
        let mut hashes = {
            let wallet = new_wallet(&path);
            let a = wallet.new_receiving_address().unwrap();
            let b = wallet.new_receiving_address().unwrap();
            wallet.encrypt_wallet("pw").unwrap();
            drop(wallet);
            let cfs = rocksdb::DB::list_cf(&rocksdb::Options::default(), &path).unwrap();
            let db = rocksdb::DB::open_cf(&rocksdb::Options::default(), &path, &cfs).unwrap();
            let cf = db.cf_handle("wallet_keys").unwrap();
            let mut all_hashes: Vec<Vec<u8>> = db
                .iterator_cf(cf, rocksdb::IteratorMode::Start)
                .map(|r| r.unwrap().0.to_vec())
                .filter(|k| k.len() == 21 && k[20] == 0x01)
                .map(|k| k[..20].to_vec())
                .collect();
            all_hashes.sort_by_key(|h| h.iter().rev().copied().collect::<Vec<u8>>());
            assert!(
                all_hashes.contains(&a.hash.as_bytes().to_vec())
                    && all_hashes.contains(&b.hash.as_bytes().to_vec()),
                "derived HD keys must be stored encrypted"
            );
            assert!(all_hashes.len() >= 2);
            all_hashes
        };
        let target = hashes.remove(damaged);
        damage_encrypted_secret(&path, &target);

        let wallet = WalletDb::open(&path, Network::Testnet).unwrap();
        let (unlocked, log) = logged(|| wallet.unlock("pw", 60));
        assert!(
            matches!(unlocked, Err(WalletError::WrongPassphrase)),
            "damaged HD key {damaged}: {unlocked:?}"
        );
        assert!(wallet.is_locked());
        assert_eq!(
            log.contains(CORRUPT),
            damaged == 1,
            "damaged HD key {damaged}: {log}"
        );
    }
}
