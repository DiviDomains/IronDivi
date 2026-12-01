// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 human
// IronDivi - https://github.com/DiviDomains/IronDivi
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.

//! Differential C++ Divi Core parity fixture (O2b) for PoS stake modifiers across
//! the `HardenedStakeModifier` fork boundary (`1_609_459_199`), competing
//! branches, bidirectional reorgs, and `ChainDatabase` disk reloads.
//!
//! Pinned C++ Divi Core references (`1b553a3b`, `divi/src/`):
//! - `ForkActivation.cpp:19,28,48-60` (`UNIX_TIMESTAMP_FOR_DEC_31ST_MIDNIGHT`)
//! - `StakeModifierIntervalHelpers.h:5-20` (`MODIFIER_INTERVAL = 60`, ratio `3`)
//! - `ChainExtensionService.cpp:34-200` (`ComputeNextStakeModifier`)
//! - `PoSStakeModifierService.cpp:16-40` (`PoSStakeModifierService`)
//! - `LegacyPoSStakeModifierService.cpp:29-56` (`LegacyPoSStakeModifierService`)

mod common;

use common::{bip34_height, mine, sign_input, Coin, COIN, REGTEST_BITS};
use divi_crypto::{compute_block_hash, compute_merkle_root, double_sha256, SecretKey};
use divi_primitives::amount::Amount;
use divi_primitives::block::Block;
use divi_primitives::hash::Hash256;
use divi_primitives::script::Script;
use divi_primitives::transaction::{OutPoint, Transaction, TxIn, TxOut};
use divi_primitives::ChainMode;
use divi_storage::pos_validation::{compute_and_verify_proof_of_stake, StakingData};
use divi_storage::{BlockIndex, Chain, ChainDatabase, ChainParams, NetworkType};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

/// ForkActivation.cpp:19 — Dec 31 2020 23:59:59 UTC.
const HARDENED_STAKE_MODIFIER_ACTIVATION: i64 = 1_609_459_199;
/// StakeModifierIntervalHelpers.h:5-6
const CPP_MODIFIER_INTERVAL: i64 = 60;
const CPP_MODIFIER_INTERVAL_RATIO: i64 = 3;
/// 0.1 DIVI so `REGTEST_BITS` (`0x207fffff`) keeps `coin_age_weight == 1` over 4000..7999s
/// and never overflows `2^256`, making stake target rejection non-vacuous.
const STAKE_SATOSHIS: i64 = COIN / 10;

/// Clean-room transcription of a C++ `CBlockIndex` subset needed for stake-modifier
/// parity checks.
#[derive(Clone)]
struct CppBlockNode {
    hash: Hash256,
    prev_hash: Option<Hash256>,
    height: u32,
    time: u32,
    is_pos: bool,
    stake_modifier: u64,
    generated_stake_modifier: bool,
}

fn cpp_selection_interval_section(section: i64) -> i64 {
    assert!((0..64).contains(&section));
    CPP_MODIFIER_INTERVAL * 63 / (63 + ((63 - section) * (CPP_MODIFIER_INTERVAL_RATIO - 1)))
}

fn cpp_selection_interval() -> i64 {
    (0..64).map(cpp_selection_interval_section).sum()
}

fn cpp_stake_entropy_bit(block_hash: &Hash256) -> u64 {
    let b = block_hash.as_bytes();
    u64::from(b[0] & 1)
}

fn cpp_last_generated_ancestor<'a>(
    nodes: &'a BTreeMap<Hash256, CppBlockNode>,
    mut cursor: &'a CppBlockNode,
) -> &'a CppBlockNode {
    while let Some(prev) = cursor.prev_hash {
        if cursor.generated_stake_modifier {
            return cursor;
        }
        cursor = &nodes[&prev];
    }
    cursor
}

/// Clean-room transcription of `ChainExtensionService.cpp:140-200` (`ComputeNextStakeModifier`).
fn cpp_compute_next_stake_modifier(
    nodes: &BTreeMap<Hash256, CppBlockNode>,
    prev: Option<&CppBlockNode>,
) -> (u64, bool) {
    let Some(pindex_prev) = prev else {
        return (0, true);
    };
    if pindex_prev.height == 0 {
        return (0x7374_616b_656d_6f64, true);
    }

    let last_gen = cpp_last_generated_ancestor(nodes, pindex_prev);
    assert!(last_gen.generated_stake_modifier);
    if (last_gen.time as i64) / CPP_MODIFIER_INTERVAL
        >= (pindex_prev.time as i64) / CPP_MODIFIER_INTERVAL
    {
        return (last_gen.stake_modifier, false);
    }

    let lower_bound = ((pindex_prev.time as i64) / CPP_MODIFIER_INTERVAL) * CPP_MODIFIER_INTERVAL
        - cpp_selection_interval();
    let mut candidates: Vec<(i64, Hash256)> = Vec::new();
    let mut walk = Some(pindex_prev);
    while let Some(cur) = walk {
        if (cur.time as i64) < lower_bound {
            break;
        }
        candidates.push((cur.time as i64, cur.hash));
        walk = cur.prev_hash.map(|h| &nodes[&h]);
    }
    candidates.reverse();
    candidates.sort();

    let mut next_modifier = 0u64;
    let mut selected = HashSet::new();
    let mut upper_bound = lower_bound;

    for round in 0..candidates.len().min(64) {
        upper_bound += cpp_selection_interval_section(round as i64);
        let mut chosen: Option<&CppBlockNode> = None;
        let mut best_sel = [0xffu8; 32];

        for &(_, hash) in &candidates {
            let cand = &nodes[&hash];
            if chosen.is_some() && (cand.time as i64) > upper_bound {
                break;
            }
            if selected.contains(&hash) {
                continue;
            }
            let seed = if cand.is_pos { Hash256::zero() } else { hash };
            let mut msg = [0u8; 40];
            msg[..32].copy_from_slice(seed.as_bytes());
            msg[32..40].copy_from_slice(&last_gen.stake_modifier.to_le_bytes());
            let mut sel = double_sha256(&msg);
            if cand.is_pos {
                let mut shifted = [0u8; 32];
                shifted[..28].copy_from_slice(&sel[4..32]);
                sel = shifted;
            }
            let sel_h = Hash256::from_bytes(sel);
            if chosen.is_none() || sel_h < Hash256::from_bytes(best_sel) {
                best_sel = sel;
                chosen = Some(cand);
            }
        }

        let pick = chosen.expect("candidate exists in round");
        next_modifier |= cpp_stake_entropy_bit(&pick.hash) << round;
        selected.insert(pick.hash);
    }

    let final_modifier = if (pindex_prev.time as i64) >= HARDENED_STAKE_MODIFIER_ACTIVATION {
        let mut buf = [0u8; 40];
        buf[..32].copy_from_slice(pindex_prev.hash.as_bytes());
        buf[32..40].copy_from_slice(&next_modifier.to_le_bytes());
        let h = double_sha256(&buf);
        u64::from_le_bytes(h[..8].try_into().unwrap())
    } else {
        next_modifier
    };

    (final_modifier, true)
}

/// Returns both the Core stake modifier (hardened or legacy) and the unhardened
/// raw selection bits for negative-control testing.
fn cpp_validation_stake_modifier(
    nodes: &BTreeMap<Hash256, CppBlockNode>,
    branch_chain: &[Hash256],
    parent_hash: &Hash256,
    kernel_block_height: u32,
) -> (u64, u64) {
    let parent = &nodes[parent_hash];
    if (parent.time as i64) >= HARDENED_STAKE_MODIFIER_ACTIVATION {
        let mut cur = Some(parent);
        while let Some(idx) = cur {
            if idx.generated_stake_modifier {
                // Reconstruct raw unhardened 64 bits from the prior ancestor step.
                let prev = idx.prev_hash.map(|h| &nodes[&h]);
                let raw_bits = unhardened_bits_for(nodes, prev);
                return (idx.stake_modifier, raw_bits);
            }
            cur = idx.prev_hash.map(|h| &nodes[&h]);
        }
        panic!("hardened modifier missing");
    }

    // LegacyPoSStakeModifierService::GetKernelStakeModifier (LegacyPoSStakeModifierService.cpp:29-56)
    let kernel_node = &nodes[&branch_chain[kernel_block_height as usize]];
    let start_time = kernel_node.time as i64;
    let interval = cpp_selection_interval();
    let mut selected_ts = start_time;
    let mut pindex = kernel_node;
    let mut h = kernel_block_height as usize;
    while selected_ts < start_time + interval {
        if h + 1 >= branch_chain.len() {
            let m = if pindex.generated_stake_modifier {
                pindex.stake_modifier
            } else {
                0
            };
            return (m, m);
        }
        h += 1;
        pindex = &nodes[&branch_chain[h]];
        if pindex.generated_stake_modifier {
            selected_ts = pindex.time as i64;
        }
    }
    (pindex.stake_modifier, pindex.stake_modifier)
}

fn unhardened_bits_for(
    nodes: &BTreeMap<Hash256, CppBlockNode>,
    prev: Option<&CppBlockNode>,
) -> u64 {
    let Some(pindex_prev) = prev else {
        return 0;
    };
    if pindex_prev.height == 0 {
        return 0x7374_616b_656d_6f64;
    }
    let last_gen = cpp_last_generated_ancestor(nodes, pindex_prev);
    if (last_gen.time as i64) / CPP_MODIFIER_INTERVAL
        >= (pindex_prev.time as i64) / CPP_MODIFIER_INTERVAL
    {
        return last_gen.stake_modifier;
    }
    let lower_bound = ((pindex_prev.time as i64) / CPP_MODIFIER_INTERVAL) * CPP_MODIFIER_INTERVAL
        - cpp_selection_interval();
    let mut candidates: Vec<(i64, Hash256)> = Vec::new();
    let mut walk = Some(pindex_prev);
    while let Some(cur) = walk {
        if (cur.time as i64) < lower_bound {
            break;
        }
        candidates.push((cur.time as i64, cur.hash));
        walk = cur.prev_hash.map(|h| &nodes[&h]);
    }
    candidates.reverse();
    candidates.sort();
    let mut raw = 0u64;
    let mut selected = HashSet::new();
    let mut upper_bound = lower_bound;
    for round in 0..candidates.len().min(64) {
        upper_bound += cpp_selection_interval_section(round as i64);
        let mut chosen: Option<&CppBlockNode> = None;
        let mut best_sel = [0xffu8; 32];
        for &(_, hash) in &candidates {
            let cand = &nodes[&hash];
            if chosen.is_some() && (cand.time as i64) > upper_bound {
                break;
            }
            if selected.contains(&hash) {
                continue;
            }
            let seed = if cand.is_pos { Hash256::zero() } else { hash };
            let mut msg = [0u8; 40];
            msg[..32].copy_from_slice(seed.as_bytes());
            msg[32..40].copy_from_slice(&last_gen.stake_modifier.to_le_bytes());
            let mut sel = double_sha256(&msg);
            if cand.is_pos {
                let mut shifted = [0u8; 32];
                shifted[..28].copy_from_slice(&sel[4..32]);
                sel = shifted;
            }
            let sel_h = Hash256::from_bytes(sel);
            if chosen.is_none() || sel_h < Hash256::from_bytes(best_sel) {
                best_sel = sel;
                chosen = Some(cand);
            }
        }
        let pick = chosen.unwrap();
        raw |= cpp_stake_entropy_bit(&pick.hash) << round;
        selected.insert(pick.hash);
    }
    raw
}

struct Builder {
    dir: tempfile::TempDir,
    db: Arc<ChainDatabase>,
    chain: Chain,
    key: SecretKey,
    pay: Script,
    tag: u32,
    cpp_nodes: BTreeMap<Hash256, CppBlockNode>,
}

impl Builder {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("chainstate");
        let db = Arc::new(ChainDatabase::open(&db_path).unwrap());
        let params = ChainParams::for_network(NetworkType::Regtest, ChainMode::Divi);
        let chain = Chain::new(Arc::clone(&db), params).unwrap();
        let key = SecretKey::from_bytes(&[7u8; 32]).unwrap();
        let pay = Script::new_p2pkh(key.public_key().pubkey_hash().as_bytes());
        let genesis = chain.tip().unwrap();
        let mut cpp_nodes = BTreeMap::new();
        cpp_nodes.insert(
            genesis.hash,
            CppBlockNode {
                hash: genesis.hash,
                prev_hash: None,
                height: 0,
                time: genesis.time,
                is_pos: false,
                stake_modifier: 0,
                generated_stake_modifier: false,
            },
        );
        Self {
            dir,
            db,
            chain,
            key,
            pay,
            tag: 0,
            cpp_nodes,
        }
    }

    fn reopen(&mut self) {
        let db_path = self.dir.path().join("chainstate");
        // Drop old handle cleanly by replacing with a closed/new instance after drop.
        let placeholder_chain = {
            let db = std::mem::replace(
                &mut self.db,
                Arc::new(ChainDatabase::open(self.dir.path().join("unused_tmp")).unwrap()),
            );
            let dummy = Chain::new(
                Arc::clone(&self.db),
                ChainParams::for_network(NetworkType::Regtest, ChainMode::Divi),
            )
            .unwrap();
            let old_chain = std::mem::replace(&mut self.chain, dummy);
            drop(old_chain);
            drop(db);
            let reopened_db = Arc::new(ChainDatabase::open_existing(&db_path).unwrap());
            let reopened_chain = Chain::open_existing(
                Arc::clone(&reopened_db),
                ChainParams::for_network(NetworkType::Regtest, ChainMode::Divi),
            )
            .unwrap();
            (reopened_db, reopened_chain)
        };
        self.db = placeholder_chain.0;
        self.chain = placeholder_chain.1;
        let _ = std::fs::remove_dir_all(self.dir.path().join("unused_tmp"));
    }

    fn coinbase(&mut self, height: u32, outputs: Vec<TxOut>) -> Transaction {
        self.tag += 1;
        let mut sig = bip34_height(height);
        sig.push(4);
        sig.extend_from_slice(&self.tag.to_le_bytes());
        Transaction {
            version: 1,
            vin: vec![TxIn::coinbase(Script::from_bytes(sig))],
            vout: outputs,
            lock_time: 0,
        }
    }

    fn accept_pow(&mut self, time: u32, extra: Vec<Transaction>) -> BlockIndex {
        let parent = self.chain.tip().unwrap();
        let height = parent.height + 1;
        let mut block = Block::default();
        block.header.version = 4;
        block.header.prev_block = parent.hash;
        block.header.time = time;
        block.header.bits = REGTEST_BITS;
        block.transactions = vec![self.coinbase(
            height,
            vec![TxOut::new(Amount::from_sat(1250 * COIN), self.pay.clone())],
        )];
        block.transactions.extend(extra);
        block.header.merkle_root = compute_merkle_root(&block.transactions);
        mine(&mut block);

        self.chain.accept_block(block.clone()).unwrap();
        let idx = self.chain.tip().unwrap();
        assert_eq!(idx.height, height);
        self.record_cpp(&idx, false);
        idx
    }

    fn record_cpp(&mut self, idx: &BlockIndex, is_pos: bool) {
        let prev = self.cpp_nodes.get(&idx.prev_hash);
        let (expected_mod, expected_gen) = cpp_compute_next_stake_modifier(&self.cpp_nodes, prev);
        assert_eq!(
            (idx.stake_modifier, idx.generated_stake_modifier),
            (expected_mod, expected_gen),
            "height {} hash {} stake modifier mismatch vs C++ transcription",
            idx.height,
            idx.hash
        );
        self.cpp_nodes.insert(
            idx.hash,
            CppBlockNode {
                hash: idx.hash,
                prev_hash: Some(idx.prev_hash),
                height: idx.height,
                time: idx.time,
                is_pos,
                stake_modifier: expected_mod,
                generated_stake_modifier: expected_gen,
            },
        );
    }

    fn make_pos_block(&mut self, parent: &BlockIndex, time: u32, kernel: Coin) -> Block {
        let height = parent.height + 1;
        let reward = {
            let r = divi_consensus::block_subsidy::get_block_subsidy(height, 100);
            r.stake + r.masternode
        };
        let mut coinstake = Transaction {
            version: 1,
            vin: vec![TxIn::new(kernel.outpoint, Script::new(), 0xffff_ffff)],
            vout: vec![
                TxOut::new(Amount::ZERO, Script::default()),
                TxOut::new(kernel.value + reward, self.pay.clone()),
            ],
            lock_time: 0,
        };
        sign_input(&mut coinstake, 0, &self.pay, kernel.value, &self.key);
        let marker = self.coinbase(height, vec![TxOut::new(Amount::ZERO, Script::default())]);
        let mut block = Block::default();
        block.header.version = 4;
        block.header.prev_block = parent.hash;
        block.header.time = time;
        block.header.bits = REGTEST_BITS;
        block.transactions = vec![marker, coinstake];
        block.header.merkle_root = compute_merkle_root(&block.transactions);
        let hash = compute_block_hash(&block.header);
        block.block_sig = divi_crypto::sign_hash_recoverable(&self.key, hash.as_bytes())
            .unwrap()
            .to_compact_with_recovery()
            .to_vec();
        block
    }

    fn kernel_hits(
        &self,
        modifier: u64,
        kernel: &Coin,
        kernel_block: &CppBlockNode,
        parent_hash: Hash256,
        block_time: u32,
    ) -> bool {
        let sd = StakingData {
            n_bits: REGTEST_BITS,
            block_time_of_first_confirmation: kernel_block.time,
            block_hash_of_first_confirmation: kernel_block.hash,
            utxo_being_staked: kernel.outpoint,
            utxo_value: kernel.value,
            block_hash_of_chain_tip: parent_hash,
        };
        compute_and_verify_proof_of_stake(modifier, &sd, block_time)
            .unwrap()
            .1
    }

    fn pick_valid_kernel(
        &self,
        branch_chain: &[Hash256],
        parent_hash: &Hash256,
        block_time: u32,
        pool: &mut Vec<Coin>,
        kernel_block: &CppBlockNode,
    ) -> Coin {
        let (true_mod, _) = cpp_validation_stake_modifier(
            &self.cpp_nodes,
            branch_chain,
            parent_hash,
            kernel_block.height,
        );
        let pos = pool
            .iter()
            .position(|c| self.kernel_hits(true_mod, c, kernel_block, *parent_hash, block_time))
            .expect("sufficient 0.1 DIVI pool outputs to hit target");
        pool.remove(pos)
    }

    fn accept_pos_on_branch(
        &mut self,
        branch_chain: &mut Vec<Hash256>,
        time: u32,
        pool: &mut Vec<Coin>,
        kernel_block: &CppBlockNode,
    ) -> BlockIndex {
        let parent_hash = *branch_chain.last().unwrap();
        let parent = self.chain.get_block_index(&parent_hash).unwrap().unwrap();
        let kernel = self.pick_valid_kernel(branch_chain, &parent_hash, time, pool, kernel_block);
        let block = self.make_pos_block(&parent, time, kernel);
        let hash = compute_block_hash(&block.header);
        self.chain.accept_block(block).unwrap();
        let idx = self.chain.get_block_index(&hash).unwrap().unwrap();
        self.record_cpp(&idx, true);
        branch_chain.push(hash);
        idx
    }

    fn assert_branch_matches_cpp(&self, label: &str, branch_chain: &[Hash256]) {
        for (h, hash) in branch_chain.iter().enumerate() {
            let idx = self
                .chain
                .get_block_index(hash)
                .unwrap()
                .unwrap_or_else(|| panic!("{label}: missing block index at height {h}"));
            let cpp = &self.cpp_nodes[hash];
            assert_eq!(
                (idx.height, idx.stake_modifier, idx.generated_stake_modifier),
                (cpp.height, cpp.stake_modifier, cpp.generated_stake_modifier),
                "{label}: height {h} diverged from C++ transcription"
            );
        }
    }
}

#[test]
fn stake_modifier_straddling_hardened_activation_matches_cpp_across_branches_reorgs_and_reloads() {
    let mut b = Builder::new();
    let mut trunk = Vec::with_capacity(101);
    trunk.push(b.chain.tip().unwrap().hash);

    // Block 1 at t = 1_609_449_000 (creates 1250 DIVI coinbase mature by height 21).
    let b1_idx = b.accept_pow(1_609_449_000, vec![]);
    trunk.push(b1_idx.hash);
    let b1_block = b.db.get_block(&b1_idx.hash).unwrap().unwrap();
    let b1_coin = Coin {
        outpoint: OutPoint::new(b1_block.transactions[0].txid(), 0),
        value: Amount::from_sat(1250 * COIN),
        height: 1,
    };

    for h in 2..=79u32 {
        let idx = b.accept_pow(1_609_449_000 + (h - 1) * 60, vec![]);
        trunk.push(idx.hash);
    }

    // Height 80 (t = 1_609_453_740): split b1_coin into 128 outputs of 0.1 DIVI each.
    // Every PoS block at t in 1_609_459_080..=1_609_459_700 has age 5340..=5960s,
    // keeping `coin_age_weight == 1` strictly.
    let mut outputs: Vec<TxOut> = (0..128)
        .map(|_| TxOut::new(Amount::from_sat(STAKE_SATOSHIS), b.pay.clone()))
        .collect();
    let remainder = b1_coin.value.as_sat() - 128 * STAKE_SATOSHIS;
    outputs.push(TxOut::new(Amount::from_sat(remainder), b.pay.clone()));
    let mut split_tx = Transaction {
        version: 1,
        vin: vec![TxIn::new(b1_coin.outpoint, Script::new(), 0xffff_ffff)],
        vout: outputs,
        lock_time: 0,
    };
    sign_input(&mut split_tx, 0, &b.pay, b1_coin.value, &b.key);
    let split_txid = split_tx.txid();
    let b80_idx = b.accept_pow(1_609_453_740, vec![split_tx]);
    trunk.push(b80_idx.hash);
    let kernel_block = b.cpp_nodes[&b80_idx.hash].clone();

    let mut pool_a: Vec<Coin> = (0..64)
        .map(|vout| Coin {
            outpoint: OutPoint::new(split_txid, vout),
            value: Amount::from_sat(STAKE_SATOSHIS),
            height: 80,
        })
        .collect();
    let mut pool_b: Vec<Coin> = (64..128)
        .map(|vout| Coin {
            outpoint: OutPoint::new(split_txid, vout),
            value: Amount::from_sat(STAKE_SATOSHIS),
            height: 80,
        })
        .collect();

    // Heights 81..=100 step cleanly to t = 1_609_459_010 (bucket 26_824_316).
    for h in 81..=99u32 {
        let t = 1_609_453_740 + (h - 80) * 260;
        let idx = b.accept_pow(t, vec![]);
        trunk.push(idx.hash);
    }
    let b100_idx = b.accept_pow(1_609_459_010, vec![]);
    trunk.push(b100_idx.hash);
    assert_eq!(b.chain.tip().unwrap().height, 100);

    // Branch A (101..=108): straddles 1_609_459_198 -> 1_609_459_199 -> 1_609_459_200
    // and includes same-60s-interval hardened inheritance (105 generated, 106 inherited).
    let mut branch_a = trunk.clone();
    let times_a = [
        1_609_459_085, // 101 (bucket 318): legacy
        1_609_459_198, // 102 (bucket 319): pre-fork boundary - 1s
        1_609_459_199, // 103 (bucket 319): exact activation timestamp
        1_609_459_200, // 104 (bucket 320): parent 103 is at 199 -> hardened validation active
        1_609_459_205, // 105 (bucket 320): first hardened generated modifier
        1_609_459_215, // 106 (bucket 320): same 60s interval -> hardened inherited
        1_609_459_265, // 107 (bucket 321): inherits (parent 106 in bucket 320)
        1_609_459_325, // 108 (bucket 322): hardened generated
    ];
    for &t in &times_a[..5] {
        b.accept_pos_on_branch(&mut branch_a, t, &mut pool_a, &kernel_block);
    }

    // Negative control 1: at height 106 (parent A105 generated the first hardened
    // modifier at 1_609_459_205 >= activation), choose a 0.1 DIVI UTXO that satisfies
    // the *unhardened* modifier bits yet fails the *hardened* modifier, and assert
    // `accept_block` rejects it.
    let parent_105 = b
        .chain
        .get_block_index(branch_a.last().unwrap())
        .unwrap()
        .unwrap();
    let (true_hardened_106, unhardened_106) = cpp_validation_stake_modifier(
        &b.cpp_nodes,
        &branch_a,
        &parent_105.hash,
        kernel_block.height,
    );
    assert_ne!(true_hardened_106, unhardened_106);
    let bad_coin = pool_a
        .iter()
        .copied()
        .find(|c| {
            b.kernel_hits(
                unhardened_106,
                c,
                &kernel_block,
                parent_105.hash,
                times_a[5],
            ) && !b.kernel_hits(
                true_hardened_106,
                c,
                &kernel_block,
                parent_105.hash,
                times_a[5],
            )
        })
        .expect("pool_a has a UTXO hitting unhardened modifier and missing hardened modifier");
    let bad_block = b.make_pos_block(&parent_105, times_a[5], bad_coin);
    let msg = common::err_text(b.chain.accept_block(bad_block));
    assert!(
        msg.contains("PoS verification failed") || msg.contains("target"),
        "expected PoS rejection for unhardened modifier: {msg}"
    );
    assert_eq!(b.chain.tip().unwrap().height, 105);

    for &t in &times_a[5..] {
        b.accept_pos_on_branch(&mut branch_a, t, &mut pool_a, &kernel_block);
    }
    assert_eq!(b.chain.tip().unwrap().height, 108);
    assert!(b.cpp_nodes[&branch_a[105]].generated_stake_modifier);
    assert!(!b.cpp_nodes[&branch_a[106]].generated_stake_modifier);
    assert_eq!(
        b.cpp_nodes[&branch_a[106]].stake_modifier,
        b.cpp_nodes[&branch_a[105]].stake_modifier
    );
    b.assert_branch_matches_cpp("active A before reorg", &branch_a);

    // Branch B (101..=110): competing fork from height 100 straddling the same
    // boundary with distinct timestamps and UTXOs, overtaking A at height 109.
    let mut branch_b = trunk.clone();
    let times_b = [
        1_609_459_086, // 101
        1_609_459_197, // 102
        1_609_459_199, // 103
        1_609_459_201, // 104
        1_609_459_206, // 105 (hardened generated)
        1_609_459_216, // 106 (same 60s bucket -> inherited)
        1_609_459_266, // 107
        1_609_459_326, // 108
        1_609_459_386, // 109 -> triggers A -> B reorg
        1_609_459_446, // 110
    ];
    for &t in &times_b[..7] {
        b.accept_pos_on_branch(&mut branch_b, t, &mut pool_b, &kernel_block);
    }
    // Before overtaking A, tip must still be A108.
    assert_eq!(b.chain.tip().unwrap().hash, branch_a[108]);

    // Negative control 2: submitting a PoS block for B108 whose kernel hits A's
    // modifier at 107/108 yet misses B's modifier at B107 must be rejected.
    let b107 = b
        .chain
        .get_block_index(branch_b.last().unwrap())
        .unwrap()
        .unwrap();
    let (mod_b108, _) =
        cpp_validation_stake_modifier(&b.cpp_nodes, &branch_b, &b107.hash, kernel_block.height);
    let mod_a108 = b.cpp_nodes[&branch_a[108]].stake_modifier;
    assert_ne!(mod_b108, mod_a108);
    let cross_coin = pool_b
        .iter()
        .copied()
        .find(|c| {
            b.kernel_hits(mod_a108, c, &kernel_block, b107.hash, times_b[7])
                && !b.kernel_hits(mod_b108, c, &kernel_block, b107.hash, times_b[7])
        })
        .expect("pool_b has a UTXO hitting branch A modifier and missing branch B modifier");
    let wrong_branch_block = b.make_pos_block(&b107, times_b[7], cross_coin);
    let msg = common::err_text(b.chain.accept_block(wrong_branch_block));
    assert!(
        msg.contains("PoS verification failed") || msg.contains("target"),
        "expected PoS rejection for cross-branch modifier: {msg}"
    );

    for &t in &times_b[7..] {
        b.accept_pos_on_branch(&mut branch_b, t, &mut pool_b, &kernel_block);
    }
    assert_eq!(b.chain.tip().unwrap().hash, branch_b[110]);
    assert_eq!(b.chain.tip().unwrap().height, 110);
    b.assert_branch_matches_cpp("active B after A->B reorg", &branch_b);
    b.assert_branch_matches_cpp("side A after A->B reorg", &branch_a);

    // First ChainDatabase reopen: verify active B and side-branch A reload
    // intact, then extend active B to height 111.
    b.reopen();
    assert_eq!(b.chain.tip().unwrap().hash, branch_b[110]);
    b.assert_branch_matches_cpp("active B after reopen #1", &branch_b);
    b.assert_branch_matches_cpp("side A after reopen #1", &branch_a);
    b.accept_pos_on_branch(&mut branch_b, 1_609_459_506, &mut pool_b, &kernel_block);
    assert_eq!(b.chain.tip().unwrap().hash, branch_b[111]);

    // Reorg back B -> A by extending A from 108 to 113.
    for t in [
        1_609_459_385,
        1_609_459_445,
        1_609_459_505,
        1_609_459_565,
        1_609_459_625,
    ] {
        b.accept_pos_on_branch(&mut branch_a, t, &mut pool_a, &kernel_block);
    }
    assert_eq!(b.chain.tip().unwrap().hash, branch_a[113]);
    b.assert_branch_matches_cpp("active A after B->A reorg", &branch_a);
    b.assert_branch_matches_cpp("side B after B->A reorg", &branch_b);

    // Second ChainDatabase reopen: verify active A (113) and side B (111) stay exact.
    b.reopen();
    assert_eq!(b.chain.tip().unwrap().hash, branch_a[113]);
    b.assert_branch_matches_cpp("active A after reopen #2", &branch_a);
    b.assert_branch_matches_cpp("side B after reopen #2", &branch_b);
}
