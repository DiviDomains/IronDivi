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

//! Process-wide network-adjusted clock tests (`divi_primitives::clock::set_time_offset`),
//! serialized through `OFFSET_LOCK`.

use std::sync::Arc;

use divi_crypto::compute_block_hash;
use divi_network::addrbook::AddressBook;
use divi_network::sync::{BlockSync, SyncState};
use divi_network::{PeerClock, PeerManager, REGTEST_MAGIC};
use divi_primitives::block::BlockHeader;
use divi_primitives::Hash256;
use divi_storage::{Chain, ChainDatabase, ChainParams, NetworkType};

static OFFSET_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

struct ResetOffset;
impl Drop for ResetOffset {
    fn drop(&mut self) {
        divi_primitives::clock::set_time_offset(0);
    }
}

/// divid dates a seed's addresses 3 to 7 days before GetTime, the node's own
/// clock, whatever the network time offset (net.cpp:1046); the address book
/// then reads them on the adjusted clock as any other
#[test]
fn seed_addresses_are_dated_on_the_node_s_clock() {
    let _guard = OFFSET_LOCK.lock();
    let _reset = ResetOffset;
    let clock = PeerClock::system();
    divi_primitives::clock::set_time_offset(2 * 24 * 60 * 60);
    let book = AddressBook::with_clock(REGTEST_MAGIC, clock.clone());
    let seeds: Vec<std::net::SocketAddr> = (1..=50u8)
        .map(|k| format!("{k}.{k}.4.4:51476").parse().unwrap())
        .collect();
    book.add_seeds(&seeds);
    let now = clock.time();
    let dates: Vec<i64> = book.sample().iter().map(|(t, _)| *t as i64).collect();
    drop(_reset);
    assert!(!dates.is_empty());
    for date in dates {
        let ago = now - date;
        assert!(
            (3 * 86_400 - 1..=7 * 86_400 + 1).contains(&ago),
            "dated {ago} s before the node's clock"
        );
    }
}

/// Header sync enforces the 2-hour future timestamp bound against the
/// network-adjusted clock (`GetAdjustedTime`, BlockCheckingHelpers.cpp:29-31),
/// rejecting a header 2h30m ahead at zero offset while accepting it at +1h.
#[test]
fn header_future_timestamp_limit_uses_adjusted_clock() {
    let _guard = OFFSET_LOCK.lock();
    let _reset = ResetOffset;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let params =
            ChainParams::for_network(NetworkType::Regtest, divi_primitives::ChainMode::Divi);
        let chain = Arc::new(Chain::new(db, params).unwrap());
        let genesis = chain.tip().unwrap().hash;
        let sync = BlockSync::new(chain, PeerManager::new(Default::default()));

        let mut header = BlockHeader::new();
        header.prev_block = genesis;
        header.time = divi_primitives::clock::now().max(0) as u32 + 9_000;
        header.bits = 0x207fffff;
        let target = Hash256::from_compact(header.bits);
        while compute_block_hash(&header) > target {
            header.nonce += 1;
        }

        divi_primitives::clock::set_time_offset(0);
        sync.handle_headers(1, vec![header.clone()]).await;
        assert_eq!(
            sync.state(),
            SyncState::Idle,
            "header 2h30m ahead must be rejected when adjusted offset is 0"
        );

        divi_primitives::clock::set_time_offset(3_600);
        sync.handle_headers(1, vec![header]).await;
        assert_eq!(
            sync.state(),
            SyncState::BlockDownload,
            "header 2h30m ahead of local clock must be accepted when adjusted offset is +1h"
        );
    });
}
