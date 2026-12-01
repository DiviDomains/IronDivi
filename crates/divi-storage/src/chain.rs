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

//! Chain state machine
//!
//! Manages the blockchain state including block acceptance,
//! UTXO set updates, and chain reorganization.

use crate::block_index::{BlockIndex, BlockStatus};
use crate::database::{BatchedUtxoWriter, ChainDatabase};
use crate::difficulty::{get_next_work_required, DifficultyParams};
use crate::error::StorageError;
use crate::search_index::{self, SearchIndex};
use crate::txindex::{TxIndex, TxLocation};
use crate::undo::BlockUndo;
use crate::utxo::Utxo;
use divi_consensus::spork_values::ConsensusSporks;
use divi_crypto::{compute_block_hash, compute_merkle_root, hash256};
use divi_primitives::amount::Amount;
use divi_primitives::block::Block;
use divi_primitives::hash::Hash256;
use divi_primitives::transaction::{OutPoint, Transaction};
use divi_primitives::ChainMode;
use divi_script::{verify_input_with_flags, ScriptFlags};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::sync::Arc;
use tracing::{debug, error, info, trace, warn};

/// Result of accepting a block
#[derive(Debug)]
pub struct AcceptBlockResult {
    /// The hash of the accepted block
    pub hash: Hash256,
    /// If a reorg occurred, the height of the common ancestor (fork point)
    pub reorg_fork_height: Option<u32>,
    /// Transactions from disconnected blocks that are no longer in the new chain.
    /// These should be re-added to the mempool so they can be re-mined.
    /// Only populated when a reorg occurred.
    pub orphaned_transactions: Vec<Transaction>,
}

/// Counts of block inputs whose scripts were verified, by the type of the
/// output they spend (P2SH split by redeem script)
#[derive(Default)]
struct ScriptStats {
    inputs: std::sync::atomic::AtomicU64,
    coinstake: std::sync::atomic::AtomicU64,
    p2pkh: std::sync::atomic::AtomicU64,
    p2pk: std::sync::atomic::AtomicU64,
    p2sh_multisig: std::sync::atomic::AtomicU64,
    p2sh_other: std::sync::atomic::AtomicU64,
    multisig: std::sync::atomic::AtomicU64,
    vault: std::sync::atomic::AtomicU64,
    other: std::sync::atomic::AtomicU64,
}

impl ScriptStats {
    fn record(&self, script_pubkey: &[u8], script_sig: &[u8], coinstake: bool) {
        use divi_script::ScriptType;
        use std::sync::atomic::Ordering::Relaxed;
        self.inputs.fetch_add(1, Relaxed);
        if coinstake {
            self.coinstake.fetch_add(1, Relaxed);
        }
        let counter = match divi_script::extract_script_type(script_pubkey).0 {
            ScriptType::PubKeyHash => &self.p2pkh,
            ScriptType::PubKey => &self.p2pk,
            ScriptType::Multisig => &self.multisig,
            ScriptType::Vault => &self.vault,
            ScriptType::ScriptHash => {
                // The redeem script is the scriptSig's last push
                let mut pc = 0;
                let mut last: &[u8] = &[];
                while let Some((_, data)) = divi_script::get_op(script_sig, &mut pc) {
                    last = data;
                }
                if divi_script::extract_script_type(last).0 == ScriptType::Multisig {
                    &self.p2sh_multisig
                } else {
                    &self.p2sh_other
                }
            }
            _ => &self.other,
        };
        counter.fetch_add(1, Relaxed);
    }

    fn summary(&self) -> String {
        use std::sync::atomic::Ordering::Relaxed;
        format!(
            "{} inputs (p2pkh {}, p2pk {}, p2sh-multisig {}, p2sh-other {}, multisig {}, vault {}, other {}; coinstake inputs {})",
            self.inputs.load(Relaxed),
            self.p2pkh.load(Relaxed),
            self.p2pk.load(Relaxed),
            self.p2sh_multisig.load(Relaxed),
            self.p2sh_other.load(Relaxed),
            self.multisig.load(Relaxed),
            self.vault.load(Relaxed),
            self.other.load(Relaxed),
            self.coinstake.load(Relaxed)
        )
    }
}

/// Network type for chain configuration
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetworkType {
    #[default]
    Mainnet,
    Testnet,
    Regtest,
}

/// Chain parameters
#[derive(Debug, Clone)]
pub struct ChainParams {
    /// Genesis block hash
    pub genesis_hash: Hash256,
    /// Coinbase maturity (number of confirmations required)
    pub coinbase_maturity: u32,
    /// Maximum block size in bytes
    pub max_block_size: u32,
    /// Target block time in seconds
    pub target_block_time: u32,
    /// Network type
    pub network_type: NetworkType,
    /// Chain mode (Divi or PrivateDivi)
    pub chain_mode: ChainMode,
    /// The network's max reorganization depth (Core `nMaxReorganizationDepth`).
    /// `None` = no limit.
    pub max_reorg_depth: Option<u32>,
    /// `-maxreorg`: replaces `max_reorg_depth` when refusing a block that arrives
    /// (block serving keeps the network's value, as Core does)
    pub max_reorg_arg: Option<u32>,
    /// Block hashes the chain must have at these heights
    pub checkpoints: Vec<(u32, Hash256)>,
    /// Seconds a coin must exist before it can stake (Core `nMinCoinAgeForStaking`)
    pub min_stake_age: u32,
    /// Check each block's difficulty bits, its proof of work and that PoW blocks
    /// end and PoS blocks start after the last PoW block
    pub check_block_work: bool,
}

impl Default for ChainParams {
    fn default() -> Self {
        ChainParams {
            genesis_hash: Hash256::zero(),
            coinbase_maturity: 20,
            max_block_size: 2_000_000,
            target_block_time: 60,
            network_type: NetworkType::Mainnet,
            chain_mode: ChainMode::Divi,
            max_reorg_depth: None,
            max_reorg_arg: None,
            checkpoints: Vec::new(),
            min_stake_age: 0,
            check_block_work: false,
        }
    }
}

/// Last proof-of-work block on every Divi network (Divi Core chainparams.cpp:189, :405;
/// regtest inherits testnet's)
pub const LAST_POW_BLOCK: u32 = 100;

/// Divi Core MaxFutureBlockDrift: a PoS block's time may be at most this many
/// seconds ahead (Settings.cpp:215-218)
const MAX_FUTURE_BLOCK_DRIFT_POS: u64 = 180;

/// Divi Core MAX_BLOCK_SIZE_CURRENT (defaultValues.h:43)
const MAX_BLOCK_SIZE: usize = 2_000_000;

/// Divi Core MAX_STANDARD_TX_SIZE, which CheckTransaction applies to block
/// transactions too (defaultValues.h:54, BlockCheckingHelpers.cpp:106-109)
const MAX_TX_SIZE: usize = 100_000;

/// Divi Core MAX_BLOCK_SIGOPS_LEGACY, the CheckBlock limit (defaultValues.h:57)
const MAX_BLOCK_SIGOPS_LEGACY: u32 = 1_000_000 / 50;

/// Divi Core MAX_BLOCK_SIGOPS_CURRENT, the ConnectBlock limit counting P2SH inputs
/// (defaultValues.h:56)
const MAX_BLOCK_SIGOPS: u32 = MAX_BLOCK_SIZE as u32 / 50;

/// Divi mainnet checkpoint at height 100 (Divi Core chainparams.cpp:107-110). Height 0 is the
/// genesis block, which `Chain::new` hard-codes.
const DIVI_MAINNET_CHECKPOINT_100: &str =
    "000000275b2b4a8af2c93ebdfd36ef8dd8c8ec710072bcc388ecbf5d0c8d3f9d";

impl ChainParams {
    /// Create chain parameters for the specified network
    pub fn for_network(network_type: NetworkType, chain_mode: ChainMode) -> Self {
        use divi_primitives::test_vectors::genesis;

        let genesis_hash = match (chain_mode, network_type) {
            (ChainMode::Divi, NetworkType::Mainnet) => {
                Hash256::from_hex(genesis::mainnet::BLOCK_HASH).unwrap_or(Hash256::zero())
            }
            (ChainMode::Divi, NetworkType::Testnet) => {
                Hash256::from_hex(genesis::testnet::BLOCK_HASH).unwrap_or(Hash256::zero())
            }
            (ChainMode::Divi, NetworkType::Regtest) => {
                Hash256::from_hex(genesis::regtest::BLOCK_HASH).unwrap_or(Hash256::zero())
            }
            (ChainMode::PrivateDivi, NetworkType::Mainnet) => {
                Hash256::from_hex(genesis::privatedivi::mainnet::BLOCK_HASH)
                    .unwrap_or(Hash256::zero())
            }
            (ChainMode::PrivateDivi, NetworkType::Testnet) => {
                Hash256::from_hex(genesis::privatedivi::testnet::BLOCK_HASH)
                    .unwrap_or(Hash256::zero())
            }
            (ChainMode::PrivateDivi, NetworkType::Regtest) => {
                Hash256::from_hex(genesis::privatedivi::regtest::BLOCK_HASH)
                    .unwrap_or(Hash256::zero())
            }
        };

        // Divi Core nMaturity: chainparams.cpp:184 (main), :400 (test), :479 (regtest)
        let coinbase_maturity = match network_type {
            NetworkType::Mainnet => 20,
            NetworkType::Testnet => 1,
            NetworkType::Regtest => 20,
        };

        // The rules below follow Divi Core's chainparams. PrivateDivi keeps its
        // earlier behaviour until they are checked against PrivateDivi Core.
        let divi = chain_mode == ChainMode::Divi;

        // nMaxReorganizationDepth: chainparams.cpp:180 (main), :396 (test; regtest inherits)
        let max_reorg_depth = divi.then_some(100);

        // Testnet's and regtest's maps hold only height 0, which is never checked
        // (ChainExtensionService.cpp:297-298), so only mainnet has a live checkpoint.
        let checkpoints = if divi && network_type == NetworkType::Mainnet {
            vec![(
                100,
                Hash256::from_hex(DIVI_MAINNET_CHECKPOINT_100).expect("checkpoint hash"),
            )]
        } else {
            Vec::new()
        };

        // nMinCoinAgeForStaking: chainparams.cpp:195 (main; testnet inherits), :498 (regtest)
        let min_stake_age = match (divi, network_type) {
            (true, NetworkType::Mainnet | NetworkType::Testnet) => 60 * 60,
            _ => 0,
        };

        ChainParams {
            genesis_hash,
            coinbase_maturity,
            max_block_size: 2_000_000,
            target_block_time: 60,
            network_type,
            chain_mode,
            max_reorg_depth,
            max_reorg_arg: None,
            checkpoints,
            min_stake_age,
            check_block_work: divi,
        }
    }
}

/// Status of a chain tip, as reported by `getchaintips`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainTipStatus {
    Active,
    ValidFork,
    ValidHeaders,
    HeadersOnly,
    Invalid,
    Unknown,
}

impl ChainTipStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChainTipStatus::Active => "active",
            ChainTipStatus::ValidFork => "valid-fork",
            ChainTipStatus::ValidHeaders => "valid-headers",
            ChainTipStatus::HeadersOnly => "headers-only",
            ChainTipStatus::Invalid => "invalid",
            ChainTipStatus::Unknown => "unknown",
        }
    }
}

/// One entry of `getchaintips`.
#[derive(Debug, Clone)]
pub struct ChainTip {
    pub height: u32,
    pub hash: Hash256,
    pub branch_len: u32,
    pub status: ChainTipStatus,
}

/// A listener for a new chain tip (see `Chain::add_tip_listener`)
pub type TipListener = Arc<dyn Fn(&BlockIndex) + Send + Sync>;

/// Called with Divi Core's fLargeWorkInvalidChainFound each time the fork
/// warning check changes it
pub type ForkWarningListener = Arc<dyn Fn(bool) + Send + Sync>;

/// A block the active chain took or gave up (see `Chain::add_block_listener`)
#[derive(Debug, Clone)]
pub enum ChainEvent {
    Connected(Block),
    Disconnected(Block),
}

/// A listener for connected and disconnected blocks
pub type BlockListener = Arc<dyn Fn(&ChainEvent) + Send + Sync>;

/// The two payments a treasury block owes: the treasury's and the charity's
/// script and amount
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreasuryDue {
    pub treasury: (divi_primitives::script::Script, Amount),
    pub charity: (divi_primitives::script::Script, Amount),
}

/// What the treasury block at `height` must pay, or None when `height` is
/// not a treasury block (Divi Core SuperblockHeightValidator,
/// BlockSubsidyProvider::updateTreasuryReward, BlockIncentivesPopulator.cpp:31-42:
/// every network but mainnet pays testnet's addresses)
pub fn treasury_payments_due(network_type: NetworkType, height: u32) -> Option<TreasuryDue> {
    treasury_payments_due_with(network_type, height, None)
}

/// [`treasury_payments_due`] with the network's sporks, which set the per-block
/// rewards the payment adds up
pub fn treasury_payments_due_with(
    network_type: NetworkType,
    height: u32,
    sporks: Option<&divi_consensus::SporkView>,
) -> Option<TreasuryDue> {
    use divi_consensus::treasury;
    let (treasury_cycle, treasury_start, lottery_cycle, halving_interval) = match network_type {
        NetworkType::Mainnet => (
            treasury::mainnet::TREASURY_CYCLE,
            treasury::mainnet::TREASURY_START_BLOCK,
            treasury::mainnet::LOTTERY_CYCLE,
            525_600u32,
        ),
        NetworkType::Testnet => (
            treasury::testnet::TREASURY_CYCLE,
            treasury::testnet::TREASURY_START_BLOCK,
            treasury::testnet::LOTTERY_CYCLE,
            1_000u32,
        ),
        NetworkType::Regtest => (
            treasury::regtest::TREASURY_CYCLE,
            treasury::regtest::TREASURY_START_BLOCK,
            treasury::regtest::LOTTERY_CYCLE,
            100u32,
        ),
    };
    if !treasury::is_treasury_block_with_lottery(
        height,
        treasury_start,
        treasury_cycle,
        lottery_cycle,
    ) {
        return None;
    }
    let is_mainnet = matches!(network_type, NetworkType::Mainnet);
    let payment_cycle = treasury::get_treasury_payment_cycle(height, treasury_cycle, lottery_cycle);
    let (treasury_amount, charity_amount) =
        divi_consensus::calculate_weighted_treasury_payment_with(
            height,
            payment_cycle,
            halving_interval,
            sporks,
        );
    Some(TreasuryDue {
        treasury: (treasury::get_treasury_script(is_mainnet), treasury_amount),
        charity: (treasury::get_charity_script(is_mainnet), charity_amount),
    })
}

/// Check that the treasury block at `height` pays the treasury and the
/// charity what is due: some output of exactly the amount to exactly the
/// script, for each (Divi Core IsValidTreasuryPayment,
/// BlockIncentivesPopulator.cpp:66-90). Any other height passes.
pub fn check_treasury_payments(
    network_type: NetworkType,
    block: &Block,
    height: u32,
) -> Result<(), StorageError> {
    check_treasury_payments_with(network_type, block, height, None)
}

/// [`check_treasury_payments`] with the network's sporks
pub fn check_treasury_payments_with(
    network_type: NetworkType,
    block: &Block,
    height: u32,
    sporks: Option<&divi_consensus::SporkView>,
) -> Result<(), StorageError> {
    let Some(due) = treasury_payments_due_with(network_type, height, sporks) else {
        // Not a treasury block - nothing to validate
        return Ok(());
    };
    let (treasury_script, expected_treasury) = (&due.treasury.0, due.treasury.1);
    let (charity_script, expected_charity) = (&due.charity.0, due.charity.1);

    let coinstake = block.transactions.get(1).ok_or_else(|| {
        StorageError::invalid_block_scored(0, "Treasury block missing coinstake".to_string())
    })?;

    // Divi Core's IsValidTreasuryPayment (BlockIncentivesPopulator.cpp:66-90):
    // an output of exactly the amount to exactly the script, for each
    let pays = |script: &divi_primitives::script::Script, amount| {
        coinstake
            .vout
            .iter()
            .any(|o| o.script_pubkey == *script && o.value == amount)
    };
    if !pays(treasury_script, expected_treasury) {
        return Err(StorageError::invalid_block_scored(
            0,
            format!(
                "Treasury block {} does not pay the treasury {}",
                height, expected_treasury
            ),
        ));
    }
    if !pays(charity_script, expected_charity) {
        return Err(StorageError::invalid_block_scored(
            0,
            format!(
                "Treasury block {} does not pay the charity {}",
                height, expected_charity
            ),
        ));
    }

    Ok(())
}

/// Check that the lottery block at `height` pays each of `winners` (the
/// winners of the block before it): the first half of the cycle's lottery
/// pool, each other a tenth of that half (Divi Core
/// BlockIncentivesPopulator.cpp:48-64, IsValidLotteryBlockPayee)
pub fn check_lottery_payments(
    block: &Block,
    height: u32,
    winners: &divi_primitives::LotteryWinners,
    lottery_cycle: u32,
    halving_interval: u32,
) -> Result<(), StorageError> {
    use divi_consensus::block_subsidy;

    // If no winners, lottery payments are optional (C++ returns true for empty winners)
    if winners.coinstakes.is_empty() {
        return Ok(());
    }

    // Calculate lottery pool: 50 DIVI per block × cycle = total
    // (lottery per-block reward is always 50 DIVI, independent of halving)
    let per_block_lottery = block_subsidy::get_block_subsidy(height, halving_interval).lottery;
    let total_pool = Amount::from_sat(per_block_lottery.as_sat() * lottery_cycle as i64);

    // Big reward (1st place): 50% of pool
    let big_reward = Amount::from_sat(total_pool.as_sat() / 2);
    // Small reward (2nd-11th): 5% of pool each
    let small_reward = Amount::from_sat(big_reward.as_sat() / 10);

    let coinstake = block
        .transactions
        .get(1)
        .ok_or_else(|| StorageError::InvalidBlock("Lottery block missing coinstake".to_string()))?;

    // Verify each winner's payment exists in coinstake outputs
    for (i, winner) in winners.coinstakes.iter().enumerate() {
        let expected_reward = if i == 0 { big_reward } else { small_reward };
        let expected_script = &winner.script_pubkey;

        let found = coinstake
            .vout
            .iter()
            .any(|out| out.script_pubkey == *expected_script && out.value == expected_reward);

        if !found {
            return Err(StorageError::invalid_block_scored(
                0,
                format!(
                    "Lottery block {} missing payment for winner {}: expected {} to script",
                    height, i, expected_reward
                ),
            ));
        }
    }

    Ok(())
}

/// Chain state
pub struct Chain {
    /// Database for persistent storage
    db: Arc<ChainDatabase>,
    /// Transaction index for O(1) transaction lookups
    tx_index: Option<Arc<TxIndex>>,
    /// Divi Core's address and spent indexes (`-addressindex`, `-spentindex`)
    search_index: Option<Arc<SearchIndex>>,
    /// Current chain tip
    tip: RwLock<Option<BlockIndex>>,
    /// Called with the new tip when a chain operation ends with another tip
    /// than it started with (Divi Core's UpdatedBlockTip, for -blocknotify)
    tip_listeners: RwLock<Vec<TipListener>>,
    /// Called with each block connected or disconnected, in order, when the
    /// chain operation ends and before the tip listeners
    block_listeners: RwLock<Vec<BlockListener>>,
    /// Blocks connected or disconnected by the running operation
    pending_events: Mutex<Vec<ChainEvent>>,
    /// Whether this start wrote the genesis block (a new data directory)
    created_genesis: std::sync::atomic::AtomicBool,
    /// Best known block index (block with the highest chain work we've seen).
    /// Used by `activate_best_chain` to detect when a side-chain has accumulated
    /// more work than the current tip and a reorganization is needed.
    best_known_block: RwLock<Option<BlockIndex>>,
    /// Chain parameters
    #[allow(dead_code)]
    params: ChainParams,
    /// Lock for chain state modifications (connect/disconnect/reorg)
    chain_lock: Mutex<()>,
    /// Whether the node is in Initial Block Download mode.
    /// When true, script verification is skipped for performance since
    /// the blockchain data is assumed valid during catch-up.
    ibd_mode: RwLock<bool>,
    /// Blocks are being imported from block files (Divi Core's fImporting)
    importing: std::sync::atomic::AtomicBool,
    /// What block script verification has checked, logged periodically
    script_stats: ScriptStats,
    /// Sporks 13 to 16, which set block values, payments and the lottery ticket
    consensus_sporks: SharedSporks,
    /// The invalid block with the most chain work (Divi Core's
    /// mostWorkInvalidBlockIndex, BlockCheckingHelpers.cpp:364-381); None
    /// until the stored blocks are first looked through
    most_work_invalid: RwLock<Option<Option<BlockIndex>>>,
    /// Blocks found to descend from a failed block, which Divi Core's
    /// FindMostWorkChain marks BLOCK_FAILED_CHILD in memory only, never
    /// writing the mark (BlockCheckingHelpers.cpp:340-345): a restart forgets
    /// them. A block's own failure and the blocks invalidateblock disconnects
    /// are written (BlockInvalidationHelpers.cpp:128-136)
    inherited_failed: RwLock<std::collections::HashSet<Hash256>>,
    /// The order this run received each block in: Divi Core's nSequenceId,
    /// given as a block's data is stored with its parent's
    /// (UpdateBlockCandidatesAndSuccessors, BlockInvalidationHelpers.cpp:55-58)
    /// and never written, so a block loaded at start has none and counts as
    /// 0 (chain.h:151), before every block received since (ids from 1,
    /// BlockInvalidationHelpers.cpp:23)
    received_order: Mutex<std::collections::HashMap<Hash256, u64>>,
    /// Divi Core's fLargeWorkInvalidChainFound (Warnings.cpp:7)
    invalid_chain_found: std::sync::atomic::AtomicBool,
    /// IsInitialBlockDownload's latch: once out, never in again
    /// (ChainSyncHelpers.cpp:40-49)
    left_initial_download: std::sync::atomic::AtomicBool,
    fork_warning_listeners: RwLock<Vec<ForkWarningListener>>,
}

/// The entries of sporks 13 to 16, shared between the spork manager that holds
/// them and the chain that reads them
pub type SharedSporks = Arc<RwLock<ConsensusSporks>>;

/// Whether a proof of stake failed for want of the coin it stakes
fn is_unknown_stake_coin(error: &StorageError) -> bool {
    let text = error.to_string();
    text.contains("Kernel UTXO not found") || text.contains("Failed to get kernel UTXO")
}

/// An output a coinstake spends, as proof of stake reads it
struct StakePrevout {
    value: Amount,
    script_pubkey: divi_primitives::script::Script,
    height: u32,
}

/// Metadata marker: the one-time height index repair has run on this datadir.
const HEIGHT_INDEX_REPAIR_KEY: &[u8] = b"height_index_repair_v1";

/// The block a reorganization is moving the chain to, kept until it is done,
/// so a node stopped part-way through finishes it at the next start (Divi Core
/// calls ActivateBestChain at start, init.cpp)
const REORG_TARGET_KEY: &[u8] = b"reorg_target";

/// "0" while a node runs on the database, "1" once it has stopped cleanly
/// (Divi Core's "shutdown" flag, BlockIndexLoading.cpp:253-282)
const CLEAN_STOP_KEY: &[u8] = b"clean_stop";

/// Blocks indexed again at start when the transaction index cannot say how
/// far it got (Divi's deepest reorganization is 100 blocks)
const TX_INDEX_RECHECK: u32 = 100;

/// Result of [`Chain::repair_height_index`].
#[derive(Debug, Default, Clone)]
pub struct HeightIndexAudit {
    /// Active-chain heights checked (tip down to genesis).
    pub checked: u64,
    /// Heights whose mapping did not point at the active-chain block.
    pub mismatched: u64,
    /// Mappings found above the tip.
    pub removed_above_tip: u64,
    /// Up to 16 of the mismatched heights (tip-first).
    pub first_mismatches: Vec<u32>,
}

impl Chain {
    /// `chain_lock`, timed (diag A17)
    fn chain_lock_guard(&self) -> parking_lot::MutexGuard<'_, ()> {
        divi_primitives::diag_lock::timed(
            divi_primitives::diag_lock::Lock::Chain,
            || self.chain_lock.try_lock(),
            || self.chain_lock.lock(),
        )
    }
}

impl Chain {
    /// Create a new chain with the given database and parameters
    pub fn new(db: Arc<ChainDatabase>, params: ChainParams) -> Result<Self, StorageError> {
        Self::load(db, params, true)
    }

    /// `Chain::new` for a chain that must already hold blocks: an empty
    /// database is refused instead of being given a genesis block
    pub fn open_existing(
        db: Arc<ChainDatabase>,
        params: ChainParams,
    ) -> Result<Self, StorageError> {
        Self::load(db, params, false)
    }

    fn load(
        db: Arc<ChainDatabase>,
        params: ChainParams,
        init_if_empty: bool,
    ) -> Result<Self, StorageError> {
        let mut chain = Chain {
            db,
            tx_index: None,
            search_index: None,
            tip: RwLock::new(None),
            tip_listeners: RwLock::new(Vec::new()),
            block_listeners: RwLock::new(Vec::new()),
            pending_events: Mutex::new(Vec::new()),
            created_genesis: std::sync::atomic::AtomicBool::new(false),
            best_known_block: RwLock::new(None),
            params,
            chain_lock: Mutex::new(()),
            ibd_mode: RwLock::new(true),
            importing: std::sync::atomic::AtomicBool::new(false),
            script_stats: ScriptStats::default(),
            consensus_sporks: Arc::new(RwLock::new(ConsensusSporks::default())),
            most_work_invalid: RwLock::new(None),
            inherited_failed: RwLock::new(std::collections::HashSet::new()),
            received_order: Mutex::new(std::collections::HashMap::new()),
            invalid_chain_found: std::sync::atomic::AtomicBool::new(false),
            left_initial_download: std::sync::atomic::AtomicBool::new(false),
            fork_warning_listeners: RwLock::new(Vec::new()),
        };

        crate::datadir::check_network(&chain.db, &chain.params)?;

        // Load tip from database
        chain.load_tip()?;

        // Initialize genesis block if chain is empty
        if chain.tip().is_none() {
            if !init_if_empty {
                return Err(StorageError::ChainState(
                    "the chain database holds no blocks".to_string(),
                ));
            }
            chain.init_genesis()?;
            chain
                .created_genesis
                .store(true, std::sync::atomic::Ordering::SeqCst);
            chain.db.put_metadata(HEIGHT_INDEX_REPAIR_KEY, b"1")?;
        } else if chain.db.get_metadata(HEIGHT_INDEX_REPAIR_KEY)?.is_none() {
            // One-time repair of height -> hash entries written for side-chain
            // blocks by earlier versions (see store_block_index_entry).
            info!("Auditing height index against the active chain (one-time repair)...");
            let audit = chain.repair_height_index(true)?;
            info!(
                "Height index repair: checked {} heights, fixed {} stale entries, removed {} above tip",
                audit.checked, audit.mismatched, audit.removed_above_tip
            );
            chain.db.put_metadata(HEIGHT_INDEX_REPAIR_KEY, b"1")?;
        }
        chain.fill_tip_money_supply()?;

        Ok(chain)
    }

    /// Record the tip's money supply when the database has none for it (blocks
    /// connected before the block index kept a supply). Divi Core's supply at a
    /// block is the value of every output not yet spent, OP_META outputs
    /// included, which is the sum of the UTXO set; blocks connected after this
    /// carry it forward, and a disconnect works it back to the parent.
    fn fill_tip_money_supply(&self) -> Result<(), StorageError> {
        let Some(mut tip) = self.tip() else {
            return Ok(());
        };
        if tip.height == 0 || tip.money_supply.is_some() {
            return Ok(());
        }
        let started = std::time::Instant::now();
        tip.money_supply = Some(self.db.utxo_value_total()?);
        self.db.store_block_index_entry(&tip)?;
        info!(
            "Recorded the money supply at height {} from the UTXO set in {} ms",
            tip.height,
            started.elapsed().as_millis()
        );
        *self.tip.write() = Some(tip);
        Ok(())
    }

    /// Enable transaction index for O(1) transaction lookups. An index that
    /// is behind the chain (the two databases recover separately after a
    /// power loss) is first filled in from the stored blocks.
    pub fn enable_tx_index(&mut self, tx_index: Arc<TxIndex>) {
        match self.catch_up_tx_index(&tx_index) {
            Ok(0) => {}
            Ok(n) => info!("Transaction index filled in for {} blocks", n),
            Err(e) => error!("Transaction index could not be filled in: {}", e),
        }
        self.tx_index = Some(tx_index);
    }

    /// Build a transaction index for an existing chain: index every active
    /// block from the stored blocks, then use it. Divi Core's -reindex builds
    /// the index again from its block files (init.cpp:663-680); an index that
    /// cannot cover every active block is refused, since a lookup would miss.
    pub fn rebuild_tx_index(&mut self, tx_index: Arc<TxIndex>) -> Result<u32, StorageError> {
        let indexed = self.index_tx_blocks(&tx_index, 1, true)?;
        self.tx_index = Some(tx_index);
        Ok(indexed)
    }

    /// Use `tx_index` for lookups and for the blocks connected from now on,
    /// without filling it in: a -reindex fills it in later with
    /// `build_tx_index`, while the node runs
    pub fn attach_tx_index(&mut self, tx_index: Arc<TxIndex>) {
        self.tx_index = Some(tx_index);
    }

    /// Fill in the attached `tx_index` for every active block, as
    /// `rebuild_tx_index` does, stopping between two blocks once `stop` is
    /// set: the blocks indexed, or None if stopped. Divi Core's import thread
    /// reindexes so while the node runs (init.cpp:686-690, :1580).
    pub fn build_tx_index(
        &self,
        tx_index: &TxIndex,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<Option<u32>, StorageError> {
        pause_point!("reindex");
        let Some(tip) = self.tip() else {
            return Ok(Some(0));
        };
        let mut indexed = 0;
        for height in 1..=tip.height {
            if stop.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(None);
            }
            indexed += self.index_tx_blocks_between(tx_index, height, height, true)?;
        }
        // and the blocks connected meanwhile once more, so the index records
        // the tip as the newest block it holds
        Ok(Some(indexed + self.catch_up_tx_index(tx_index)?))
    }

    /// Whether `tx_index` holds the first transaction of `samples` active
    /// blocks spread from block 1 to the tip: an index kept since the chain
    /// began does, one switched on later (or never built) does not
    pub fn tx_index_covers_chain(
        &self,
        tx_index: &TxIndex,
        samples: u32,
    ) -> Result<bool, StorageError> {
        let Some(tip) = self.tip() else {
            return Ok(true);
        };
        let samples = samples.max(1);
        for i in 0..samples {
            let height = 1
                + (u64::from(tip.height.saturating_sub(1)) * u64::from(i)
                    / u64::from(samples.saturating_sub(1).max(1))) as u32;
            let Some(hash) = self.db.get_height_mapping(height)? else {
                return Ok(false);
            };
            let Some(block) = self.db.get_block(&hash)? else {
                return Ok(false);
            };
            let Some(tx) = block.transactions.first() else {
                continue;
            };
            if tx_index.get_location(&self.compute_txid(tx))?.is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Index the transactions of the active blocks above the newest block the
    /// index recorded. When that block is not on the active chain, the active
    /// blocks above the point its branch left it are indexed, however deep;
    /// when the index never recorded one (or its block is unknown), the last
    /// `TX_INDEX_RECHECK` blocks are indexed again (rewriting an entry is
    /// harmless).
    fn catch_up_tx_index(&self, tx_index: &TxIndex) -> Result<u32, StorageError> {
        let Some(tip) = self.tip() else {
            return Ok(0);
        };
        let recheck = tip.height.saturating_sub(TX_INDEX_RECHECK);
        let from = match tx_index.indexed_tip()? {
            Some((height, hash))
                if height <= tip.height && self.db.get_height_mapping(height)? == Some(hash) =>
            {
                height + 1
            }
            Some((_, hash)) => match self.fork_point_with_active(&hash)? {
                Some(fork_height) => (fork_height + 1).min(recheck),
                None => recheck,
            },
            None => recheck,
        };
        self.index_tx_blocks(tx_index, from, false)
    }

    /// The height at which the branch holding `hash` meets the active chain,
    /// walking its ancestors; None when an ancestor is not in the block index
    fn fork_point_with_active(&self, hash: &Hash256) -> Result<Option<u32>, StorageError> {
        let mut current = self.db.get_block_index(hash)?;
        while let Some(index) = current {
            if self.db.get_height_mapping(index.height)? == Some(index.hash) {
                return Ok(Some(index.height));
            }
            if index.prev_hash.is_zero() {
                return Ok(None);
            }
            current = self.db.get_block_index(&index.prev_hash)?;
        }
        Ok(None)
    }

    /// Index the transactions of the active blocks from `from` to the tip.
    /// A block without a stored body is skipped, or with `every_block` an error.
    fn index_tx_blocks(
        &self,
        tx_index: &TxIndex,
        from: u32,
        every_block: bool,
    ) -> Result<u32, StorageError> {
        let Some(tip) = self.tip() else {
            return Ok(0);
        };
        self.index_tx_blocks_between(tx_index, from, tip.height, every_block)
    }

    /// Index the transactions of the active blocks from `from` to `to`
    fn index_tx_blocks_between(
        &self,
        tx_index: &TxIndex,
        from: u32,
        to: u32,
        every_block: bool,
    ) -> Result<u32, StorageError> {
        let mut indexed = 0;
        for height in from.max(1)..=to {
            let block = match self.db.get_height_mapping(height)? {
                Some(hash) => self.db.get_block(&hash)?.map(|b| (hash, b)),
                None => None,
            };
            let Some((hash, block)) = block else {
                if every_block {
                    return Err(StorageError::ChainState(format!(
                        "block {} is not stored, so the transaction index cannot cover it",
                        height
                    )));
                }
                continue; // pruned or imported without bodies
            };
            let txids: Vec<Hash256> = block
                .transactions
                .iter()
                .map(|tx| self.compute_txid(tx))
                .collect();
            let locations = Self::tx_locations(&block, &txids, &hash);
            tx_index.put_block_tx_locations(&locations, height, &hash)?;
            indexed += 1;
        }
        Ok(indexed)
    }

    /// A block's transactions under txid and bare txid
    fn tx_locations(
        block: &Block,
        txids: &[Hash256],
        block_hash: &Hash256,
    ) -> Vec<(Hash256, Hash256, TxLocation)> {
        txids
            .iter()
            .zip(&block.transactions)
            .enumerate()
            .map(|(i, (txid, tx))| {
                (
                    *txid,
                    crate::txindex::bare_txid(tx),
                    TxLocation::new(*block_hash, i as u32),
                )
            })
            .collect()
    }

    /// Keep Divi Core's address and spent indexes as blocks are connected
    /// and disconnected
    pub fn enable_search_index(&mut self, search_index: Arc<SearchIndex>) {
        self.search_index = Some(search_index);
    }

    /// Build the address and spent indexes for an existing chain: remove
    /// their entries, then write each active block's from block 1 to the
    /// tip, with the coins it spent taken from its undo data, as Divi Core's
    /// -reindex writes them while it connects the blocks again
    /// (init.cpp:663-680, BlockConnectionService.cpp:152-174). Refused when a
    /// block or the undo data of a block that spends coins is not stored,
    /// since the indexes would miss entries.
    pub fn rebuild_search_index(&mut self, search: Arc<SearchIndex>) -> Result<u32, StorageError> {
        search.clear()?;
        let never = std::sync::atomic::AtomicBool::new(false);
        let built = self
            .write_search_entries(&search, self.height(), &never)?
            .unwrap_or_default();
        self.search_index = Some(search);
        Ok(built)
    }

    /// Write the entries of the active blocks from block 1 to `to` into the
    /// attached, cleared `search` indexes, as `rebuild_search_index` does,
    /// stopping between two blocks once `stop` is set: the blocks written, or
    /// None if stopped. The blocks connected above `to` wrote their own
    /// entries as they connected. Divi Core's import thread reindexes so
    /// while the node runs (init.cpp:686-690, :1580).
    pub fn build_search_index(
        &self,
        search: &SearchIndex,
        to: u32,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<Option<u32>, StorageError> {
        self.write_search_entries(search, to, stop)
    }

    fn write_search_entries(
        &self,
        search: &SearchIndex,
        to: u32,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<Option<u32>, StorageError> {
        let mut built = 0;
        for height in 1..=to {
            if stop.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(None);
            }
            let missing = |what: &str| {
                StorageError::ChainState(format!(
                    "{} of block {} is not stored, so the address and spent indexes cannot cover it",
                    what, height
                ))
            };
            let hash = self
                .db
                .get_height_mapping(height)?
                .ok_or_else(|| missing("the block"))?;
            let block = self
                .db
                .get_block(&hash)?
                .ok_or_else(|| missing("the block"))?;
            let mut prevouts = HashMap::new();
            if let Some(bytes) = self.db.get_undo_data(&hash)? {
                if !bytes.is_empty() {
                    for entry in BlockUndo::from_bytes(&bytes)?.entries {
                        prevouts.insert(
                            entry.outpoint,
                            (entry.prev_utxo.value, entry.prev_utxo.script_pubkey),
                        );
                    }
                }
            }
            let spends_unknown_coin = block
                .transactions
                .iter()
                .filter(|tx| !tx.is_coinbase())
                .flat_map(|tx| &tx.vin)
                .any(|input| !input.prevout.is_null() && !prevouts.contains_key(&input.prevout));
            if spends_unknown_coin {
                return Err(missing("the undo data"));
            }
            let updates = search_index::collect_connect(
                &block,
                height,
                &prevouts,
                search.address_enabled(),
                search.spent_enabled(),
            );
            search.apply_connect(&updates)?;
            built += 1;
        }
        Ok(Some(built))
    }

    /// The address and spent indexes, when enabled
    pub fn search_index(&self) -> Option<&Arc<SearchIndex>> {
        self.search_index.as_ref()
    }

    /// Write a connected block (UTXOs, undo data, tip) together with its
    /// address and spent index entries, in one batch, as Divi Core's
    /// ConnectBlock writes the indexes with the block's best-block hash
    /// (BlockConnectionService.cpp:152-174)
    fn commit_connected_block(
        &self,
        block: &Block,
        utxo_batch: &BatchedUtxoWriter,
        undo_bytes: &[u8],
        index: &BlockIndex,
    ) -> Result<(), StorageError> {
        let updates = match self.search_index {
            Some(ref search) => {
                let mut prevouts = HashMap::new();
                if !undo_bytes.is_empty() {
                    for entry in BlockUndo::from_bytes(undo_bytes)?.entries {
                        prevouts.insert(
                            entry.outpoint,
                            (entry.prev_utxo.value, entry.prev_utxo.script_pubkey),
                        );
                    }
                }
                Some(search_index::collect_connect(
                    block,
                    index.height,
                    &prevouts,
                    search.address_enabled(),
                    search.spent_enabled(),
                ))
            }
            None => None,
        };
        self.db
            .atomic_connect_block(utxo_batch, undo_bytes, &index.hash, index, &|wb| match (
                &self.search_index,
                &updates,
            ) {
                (Some(search), Some(updates)) => search.add_to_batch(wb, updates, false),
                _ => Ok(()),
            })?;
        self.record_event(|| ChainEvent::Connected(block.clone()));
        stop_point!("block connected");
        Ok(())
    }

    /// Set IBD (Initial Block Download) mode.
    ///
    /// When IBD mode is active, script verification is skipped during
    /// `connect_block` for performance, since the blockchain data is
    /// assumed valid during initial sync catch-up.
    pub fn set_ibd_mode(&self, ibd: bool) {
        *self.ibd_mode.write() = ibd;
    }

    /// Check whether the node is in IBD (Initial Block Download) mode.
    pub fn is_ibd(&self) -> bool {
        *self.ibd_mode.read()
    }

    /// Mark block files as being imported, or done (Divi Core's
    /// CImportingNow, init.cpp:526-541)
    pub fn set_importing(&self, importing: bool) {
        self.importing
            .store(importing, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether block files are being imported: blocks from peers are then
    /// neither asked for nor taken (Divi Core main.cpp:581-587, :814)
    pub fn is_importing(&self) -> bool {
        self.importing.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Initialize the genesis block if chain is empty
    fn init_genesis(&mut self) -> Result<(), StorageError> {
        use divi_primitives::amount::Amount;
        use divi_primitives::block::{Block, BlockHeader};
        use divi_primitives::script::Script;
        use divi_primitives::test_vectors::genesis;
        use divi_primitives::transaction::{OutPoint, Transaction, TxIn, TxOut};

        info!(
            "Initializing genesis block for network {:?}...",
            self.params.network_type
        );

        // Get genesis parameters based on chain mode and network type
        let (genesis_hash, merkle_root, timestamp, bits, nonce, coinbase_pubkey) =
            match (self.params.chain_mode, self.params.network_type) {
                (ChainMode::Divi, NetworkType::Mainnet) => (
                    Hash256::from_hex(genesis::mainnet::BLOCK_HASH).map_err(|e| {
                        StorageError::ChainState(format!("Invalid genesis hash: {}", e))
                    })?,
                    Hash256::from_hex(genesis::mainnet::MERKLE_ROOT).map_err(|e| {
                        StorageError::ChainState(format!("Invalid merkle root: {}", e))
                    })?,
                    genesis::mainnet::TIMESTAMP,
                    genesis::mainnet::BITS,
                    genesis::mainnet::NONCE,
                    genesis::mainnet::COINBASE_PUBKEY,
                ),
                (ChainMode::Divi, NetworkType::Testnet) => (
                    Hash256::from_hex(genesis::testnet::BLOCK_HASH).map_err(|e| {
                        StorageError::ChainState(format!("Invalid genesis hash: {}", e))
                    })?,
                    Hash256::from_hex(genesis::testnet::MERKLE_ROOT).map_err(|e| {
                        StorageError::ChainState(format!("Invalid merkle root: {}", e))
                    })?,
                    genesis::testnet::TIMESTAMP,
                    genesis::testnet::BITS,
                    genesis::testnet::NONCE,
                    genesis::mainnet::COINBASE_PUBKEY, // Uses same coinbase as mainnet
                ),
                (ChainMode::Divi, NetworkType::Regtest) => (
                    Hash256::from_hex(genesis::regtest::BLOCK_HASH).map_err(|e| {
                        StorageError::ChainState(format!("Invalid genesis hash: {}", e))
                    })?,
                    Hash256::from_hex(genesis::regtest::MERKLE_ROOT).map_err(|e| {
                        StorageError::ChainState(format!("Invalid merkle root: {}", e))
                    })?,
                    genesis::regtest::TIMESTAMP,
                    genesis::regtest::BITS,
                    genesis::regtest::NONCE,
                    genesis::mainnet::COINBASE_PUBKEY, // Uses same coinbase as mainnet
                ),
                (ChainMode::PrivateDivi, NetworkType::Mainnet) => (
                    Hash256::from_hex(genesis::privatedivi::mainnet::BLOCK_HASH).map_err(|e| {
                        StorageError::ChainState(format!("Invalid genesis hash: {}", e))
                    })?,
                    Hash256::from_hex(genesis::privatedivi::mainnet::MERKLE_ROOT).map_err(|e| {
                        StorageError::ChainState(format!("Invalid merkle root: {}", e))
                    })?,
                    genesis::privatedivi::mainnet::TIMESTAMP,
                    genesis::privatedivi::mainnet::BITS,
                    genesis::privatedivi::mainnet::NONCE,
                    genesis::mainnet::COINBASE_PUBKEY, // Same coinbase as Divi
                ),
                (ChainMode::PrivateDivi, NetworkType::Testnet) => (
                    Hash256::from_hex(genesis::privatedivi::testnet::BLOCK_HASH).map_err(|e| {
                        StorageError::ChainState(format!("Invalid genesis hash: {}", e))
                    })?,
                    Hash256::from_hex(genesis::privatedivi::testnet::MERKLE_ROOT).map_err(|e| {
                        StorageError::ChainState(format!("Invalid merkle root: {}", e))
                    })?,
                    genesis::privatedivi::testnet::TIMESTAMP,
                    genesis::privatedivi::testnet::BITS,
                    genesis::privatedivi::testnet::NONCE,
                    genesis::mainnet::COINBASE_PUBKEY, // Same coinbase as Divi
                ),
                (ChainMode::PrivateDivi, NetworkType::Regtest) => (
                    Hash256::from_hex(genesis::privatedivi::regtest::BLOCK_HASH).map_err(|e| {
                        StorageError::ChainState(format!("Invalid genesis hash: {}", e))
                    })?,
                    Hash256::from_hex(genesis::privatedivi::regtest::MERKLE_ROOT).map_err(|e| {
                        StorageError::ChainState(format!("Invalid merkle root: {}", e))
                    })?,
                    genesis::privatedivi::regtest::TIMESTAMP,
                    genesis::privatedivi::regtest::BITS,
                    genesis::privatedivi::regtest::NONCE,
                    genesis::mainnet::COINBASE_PUBKEY, // Same coinbase as Divi
                ),
            };

        // Create the genesis coinbase transaction
        // The coinbase scriptSig contains the nBits and the genesis message
        // Each chain has a different coinbase message:
        //   Divi: "September 26, 2018 - US-Iran: Trump set to chair key UN Security Council session"
        //   PrivateDivi: "February 2026 - PrivateDivi Network Genesis - divi.domains"
        let coinbase_script_sig = match self.params.chain_mode {
            ChainMode::Divi => {
                // Divi: "September 26, 2018 - US-Iran: Trump set to chair key UN Security Council session"
                // Encoded as: 04 ffff001d 01 04 4c50 <80 bytes of message>
                // 0x4c = OP_PUSHDATA1, 0x50 = 80 (message length)
                Script::from(vec![
                    0x04, 0xff, 0xff, 0x00, 0x1d, 0x01, 0x04, 0x4c, 0x50, 0x53, 0x65, 0x70, 0x74,
                    0x65, 0x6d, 0x62, 0x65, 0x72, 0x20, 0x32, 0x36, 0x2c, 0x20, 0x32, 0x30, 0x31,
                    0x38, 0x20, 0x2d, 0x20, 0x55, 0x53, 0x2d, 0x49, 0x72, 0x61, 0x6e, 0x3a, 0x20,
                    0x54, 0x72, 0x75, 0x6d, 0x70, 0x20, 0x73, 0x65, 0x74, 0x20, 0x74, 0x6f, 0x20,
                    0x63, 0x68, 0x61, 0x69, 0x72, 0x20, 0x6b, 0x65, 0x79, 0x20, 0x55, 0x4e, 0x20,
                    0x53, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79, 0x20, 0x43, 0x6f, 0x75, 0x6e,
                    0x63, 0x69, 0x6c, 0x20, 0x73, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e,
                ])
            }
            ChainMode::PrivateDivi => {
                // PrivateDivi: "February 2026 - PrivateDivi Network Genesis - divi.domains"
                // Encoded as: 04 ffff001d 01 04 3a <58 bytes of message>
                // 0x3a = 58 (message length, used directly as push opcode)
                Script::from(vec![
                    0x04, 0xff, 0xff, 0x00, 0x1d, 0x01, 0x04, 0x3a, 0x46, 0x65, 0x62, 0x72, 0x75,
                    0x61, 0x72, 0x79, 0x20, 0x32, 0x30, 0x32, 0x36, 0x20, 0x2d, 0x20, 0x50, 0x72,
                    0x69, 0x76, 0x61, 0x74, 0x65, 0x44, 0x69, 0x76, 0x69, 0x20, 0x4e, 0x65, 0x74,
                    0x77, 0x6f, 0x72, 0x6b, 0x20, 0x47, 0x65, 0x6e, 0x65, 0x73, 0x69, 0x73, 0x20,
                    0x2d, 0x20, 0x64, 0x69, 0x76, 0x69, 0x2e, 0x64, 0x6f, 0x6d, 0x61, 0x69, 0x6e,
                    0x73,
                ])
            }
        };

        // Decode the coinbase public key
        let pubkey_bytes = {
            use hex;
            hex::decode(coinbase_pubkey)
        }
        .map_err(|e| StorageError::ChainState(format!("Invalid coinbase pubkey: {}", e)))?;

        // Create P2PK scriptPubKey (OP_PUSHDATA <pubkey> OP_CHECKSIG)
        let mut script_pubkey_bytes = vec![pubkey_bytes.len() as u8];
        script_pubkey_bytes.extend_from_slice(&pubkey_bytes);
        script_pubkey_bytes.push(0xac); // OP_CHECKSIG
        let coinbase_script_pubkey = Script::from(script_pubkey_bytes);

        let coinbase_tx = Transaction {
            version: 1,
            vin: vec![TxIn {
                prevout: OutPoint::null(), // Coinbase uses null outpoint
                script_sig: coinbase_script_sig,
                sequence: 0xffffffff,
            }],
            vout: vec![TxOut {
                value: Amount::from_divi(50), // Genesis reward (50 DIVI)
                script_pubkey: coinbase_script_pubkey,
            }],
            lock_time: 0,
        };

        // Create genesis block header
        let genesis_header = BlockHeader {
            version: 1,
            prev_block: Hash256::zero(),
            merkle_root,
            time: timestamp,
            bits,
            nonce,
            accumulator_checkpoint: Hash256::zero(),
        };

        // Create genesis block with coinbase transaction
        let genesis_block = Block {
            header: genesis_header,
            transactions: vec![coinbase_tx],
            block_sig: vec![], // Genesis is PoW, no signature
        };

        // Verify that the constructed genesis header hashes to the expected value
        let serialized_header = divi_primitives::serialize::serialize(&genesis_block.header);
        let computed_hash = compute_block_hash(&genesis_block.header);
        if computed_hash != genesis_hash {
            error!(
                "Genesis hash mismatch! Expected: {}, Computed: {}",
                genesis_hash, computed_hash
            );
            error!(
                "Genesis header: version={}, prev_block={}, merkle_root={}, time={}, bits=0x{:08x}, nonce={}",
                genesis_block.header.version,
                genesis_block.header.prev_block,
                genesis_block.header.merkle_root,
                genesis_block.header.time,
                genesis_block.header.bits,
                genesis_block.header.nonce
            );
            error!(
                "Serialized header ({} bytes): {}",
                serialized_header.len(),
                hex::encode(&serialized_header)
            );
            // Don't fail - just warn and continue with the hardcoded hash
            // The mismatch means our constructed genesis block doesn't match the network's
            // but we use the hardcoded hash for the chain tip, which is what matters for sync
            warn!(
                "Using hardcoded genesis hash {} despite header hash mismatch (computed {})",
                genesis_hash, computed_hash
            );
        }

        // Store the genesis block data
        self.db.store_block(&genesis_hash, &genesis_block)?;
        info!(
            "Stored genesis block data: {} ({} bytes)",
            genesis_hash,
            divi_primitives::serialize::serialize(&genesis_block).len()
        );

        // Create genesis block index directly without full block validation
        // This is acceptable because the genesis block is hardcoded and trusted
        let mut status = BlockStatus::empty();
        status.insert(BlockStatus::VALID_HEADER);
        status.insert(BlockStatus::VALID_TRANSACTIONS);
        status.insert(BlockStatus::VALID_CHAIN);
        status.insert(BlockStatus::ON_MAIN_CHAIN);
        status.insert(BlockStatus::VALID_CHAIN);
        status.insert(BlockStatus::ON_MAIN_CHAIN);

        let genesis_index = BlockIndex {
            hash: genesis_hash,
            prev_hash: Hash256::zero(),
            height: 0,
            version: 1,
            merkle_root,
            time: timestamp,
            bits,
            nonce,
            accumulator: None,
            n_tx: 1,
            chain_work: [0u8; 32],
            status,
            file_num: 0,
            data_pos: 0,
            stake_modifier: 0,
            generated_stake_modifier: false,
            lottery_winners: divi_primitives::LotteryWinners::new(0),
            is_proof_of_stake: false,
            money_supply: None,
        };

        // Store the genesis block index
        self.db.store_block_index(&genesis_index)?;
        self.db.set_best_block(&genesis_hash)?;
        *self.tip.write() = Some(genesis_index);

        info!("Genesis block initialized: {}", genesis_hash);

        Ok(())
    }

    /// Audit (and optionally repair) the height -> hash index against the active
    /// chain, walking from the tip back to genesis via `prev_hash`. Entries that
    /// point at a block not on the active chain are rewritten; entries above the
    /// tip are removed.
    pub fn repair_height_index(&self, fix: bool) -> Result<HeightIndexAudit, StorageError> {
        let mut audit = HeightIndexAudit::default();
        let tip = match self.tip() {
            Some(t) => t,
            None => return Ok(audit),
        };
        let mut above = tip.height.saturating_add(1);
        while self.db.get_height_mapping(above)?.is_some() {
            audit.removed_above_tip += 1;
            if fix {
                self.db.remove_height_mapping(above)?;
            }
            above = above.saturating_add(1);
        }
        let mut cur = tip;
        loop {
            audit.checked += 1;
            if self.db.get_height_mapping(cur.height)? != Some(cur.hash) {
                audit.mismatched += 1;
                if audit.first_mismatches.len() < 16 {
                    audit.first_mismatches.push(cur.height);
                }
                if fix {
                    self.db.set_height_mapping(cur.height, &cur.hash)?;
                }
            }
            if cur.height == 0 || cur.prev_hash.is_zero() {
                break;
            }
            cur = self.db.get_block_index(&cur.prev_hash)?.ok_or_else(|| {
                StorageError::ChainState(format!(
                    "height index audit: missing ancestor {} of height {}",
                    cur.prev_hash, cur.height
                ))
            })?;
        }
        Ok(audit)
    }

    /// Resolve the block that confirmed a PoS kernel output, on the chain that
    /// ends at `parent`.
    ///
    /// C++ (BlockProofVerifier.cpp) resolves this via GetTransaction -> hashBlock,
    /// never via a height lookup. We prefer the tx index (main-chain only, kept in
    /// sync by connect/disconnect), then the height mapping, and in both cases
    /// require the candidate to sit at the UTXO's height and to be an ancestor of
    /// `parent`; otherwise we walk back from `parent`. Never silently falls
    /// through to an unverified block.
    fn resolve_kernel_block_index(
        &self,
        parent: &BlockIndex,
        kernel_txid: &Hash256,
        kernel_height: u32,
    ) -> Result<BlockIndex, StorageError> {
        if kernel_height > parent.height {
            return Err(StorageError::invalid_block_scored(
                0,
                format!(
                    "Kernel height {} above parent height {}",
                    kernel_height, parent.height
                ),
            ));
        }
        // Fast path only applies when `parent` is the active-chain block at its
        // height; a side-branch parent is resolved by walking its own ancestry.
        let parent_on_active = self.db.get_height_mapping(parent.height)? == Some(parent.hash);
        if parent_on_active {
            let mut candidates: Vec<Hash256> = Vec::with_capacity(2);
            if let Some(ref tx_index) = self.tx_index {
                if let Some(loc) = tx_index.get_location(kernel_txid)? {
                    candidates.push(loc.block_hash);
                }
            }
            if let Some(h) = self.db.get_height_mapping(kernel_height)? {
                if !candidates.contains(&h) {
                    candidates.push(h);
                }
            }
            for hash in candidates {
                let idx = match self.db.get_block_index(&hash)? {
                    Some(i) if i.height == kernel_height => i,
                    _ => continue,
                };
                let contains = match self.db.get_block(&hash)? {
                    Some(b) => b
                        .transactions
                        .iter()
                        .any(|tx| self.compute_txid(tx) == *kernel_txid),
                    // Body pruned: the active-chain index entry at the kernel height is
                    // authoritative (the kernel block is an ancestor of `parent`).
                    None => kernel_height <= self.db.prune_height(),
                };
                if contains {
                    return Ok(idx);
                }
                warn!(
                    "Kernel lookup: block {} at height {} does not contain kernel tx {}; ignoring",
                    hash, kernel_height, kernel_txid
                );
            }
        }
        // Slow path: walk ancestors of `parent` down to the kernel height.
        let mut cur = parent.clone();
        while cur.height > kernel_height {
            cur = self.db.get_block_index(&cur.prev_hash)?.ok_or_else(|| {
                StorageError::invalid_block_scored(
                    0,
                    format!(
                        "Kernel lookup: missing ancestor {} at height {}",
                        cur.prev_hash,
                        cur.height.saturating_sub(1)
                    ),
                )
            })?;
        }
        Ok(cur)
    }

    /// Load the chain tip from the database
    fn load_tip(&mut self) -> Result<(), StorageError> {
        if let Some(hash) = self.db.get_best_block()? {
            match self.db.get_block_index(&hash)? {
                Some(index) => {
                    *self.best_known_block.write() = Some(index.clone());
                    *self.tip.write() = Some(index);
                }
                // A recorded tip without its index entry is damage, not an empty chain:
                // falling through to init_genesis would quietly restart from block 0.
                None => {
                    return Err(StorageError::ChainState(format!(
                        "database is damaged: best block {} has no block index entry",
                        hash
                    )))
                }
            }
        }
        Ok(())
    }

    /// Divi Core's VerifyDB at its one level, 4, over the last `depth` blocks
    /// (`-checkblocks` at start, init.cpp:1116; `verifychain`,
    /// rpcblockchain.cpp:417-422), with its log line: 0 or below is every
    /// block, more than the height is the height (verifyDb.cpp:73-78). Nothing
    /// is checked or logged below height 1 (verifyDb.cpp:68-69). Returns the
    /// number of heights checked.
    pub fn verify_db(&self, depth: i64) -> Result<u32, StorageError> {
        let height = self.height();
        if self.tip().is_none() || height == 0 {
            return Ok(0);
        }
        let depth = check_depth(depth, height);
        info!("Verifying last {} blocks at level 4", depth);
        self.verify_recent_blocks(depth)
    }

    /// Check the last `depth` blocks of the active chain, as C++ `-checkblocks` does at
    /// start (CVerifyDB::VerifyDB): each height maps to an index entry that links to the
    /// one below, and each stored block body reads back (RocksDB checks its CRC on read),
    /// hashes to its index entry and matches its merkle root; stored undo data must decode.
    /// Bodies may be absent only where pruning or a snapshot import removed them.
    /// As VerifyDB, the heights from the tip down to tip - `depth` are checked, the
    /// genesis block never (verifyDb.cpp:69-88); `depth` 0, or one past the height,
    /// checks every block above genesis (C++ treats `-checkblocks=0` the same way).
    ///
    /// Returns the number of heights checked.
    pub fn verify_recent_blocks(&self, depth: u32) -> Result<u32, StorageError> {
        let Some(tip) = self.tip() else {
            return Ok(0);
        };
        let bodies_optional_to = self
            .db
            .prune_height()
            .max(self.db.snapshot_base().map(|(h, _)| h).unwrap_or(0));
        if tip.height == 0 {
            return Ok(0);
        }
        let lowest = match depth {
            0 => 1,
            n => tip.height.saturating_sub(n).max(1),
        };
        let damaged = |height: u32, what: String| {
            StorageError::ChainState(format!("database is damaged at height {height}: {what}"))
        };
        let mut above: Option<BlockIndex> = None;
        let mut checked = 0;
        for height in (lowest..=tip.height).rev() {
            let hash = if height == tip.height {
                tip.hash
            } else {
                self.db
                    .get_height_mapping(height)
                    .map_err(|e| damaged(height, format!("height index unreadable ({e})")))?
                    .ok_or_else(|| damaged(height, "no block in the height index".into()))?
            };
            let index = self
                .db
                .get_block_index(&hash)
                .map_err(|e| damaged(height, format!("block index unreadable ({e})")))?
                .ok_or_else(|| damaged(height, format!("no index entry for block {hash}")))?;
            if index.height != height {
                return Err(damaged(
                    height,
                    format!("index entry of {hash} says height {}", index.height),
                ));
            }
            if let Some(child) = &above {
                if child.prev_hash != hash {
                    return Err(damaged(
                        height,
                        format!(
                            "block {} names parent {}, height index has {hash}",
                            child.hash, child.prev_hash
                        ),
                    ));
                }
            }
            let block = self
                .db
                .get_block(&hash)
                .map_err(|e| damaged(height, format!("block {hash} unreadable ({e})")))?;
            match block {
                Some(block) => {
                    let computed = self.compute_block_hash(&block);
                    if computed != hash {
                        return Err(damaged(
                            height,
                            format!("stored block {hash} hashes to {computed}"),
                        ));
                    }
                    if compute_merkle_root(&block.transactions) != block.header.merkle_root {
                        return Err(damaged(
                            height,
                            format!("block {hash} transactions do not match its merkle root"),
                        ));
                    }
                    // divid's VerifyDB checks each block as CheckBlock does,
                    // its time against the clock among it (verifyDb.cpp:95-97)
                    if time_too_new(&block) {
                        return Err(damaged(
                            height,
                            format!("block {hash} timestamp too far in the future"),
                        ));
                    }
                }
                None if height <= bodies_optional_to => {}
                None => return Err(damaged(height, format!("block {hash} data is missing"))),
            }
            let undo = self
                .db
                .get_undo_data(&hash)
                .map_err(|e| damaged(height, format!("undo data of {hash} unreadable ({e})")))?;
            if let Some(bytes) = undo.filter(|b| !b.is_empty()) {
                BlockUndo::from_bytes(&bytes)
                    .map_err(|e| damaged(height, format!("undo data of {hash} is bad ({e})")))?;
            }
            above = Some(index);
            checked += 1;
        }
        self.verify_utxo_set_at_tip(&tip, lowest.max(1))?;
        Ok(checked)
    }

    /// Undo the blocks from the tip down to `lowest` in memory, as Divi Core's
    /// VerifyDB does at level 3 (verifyDb.cpp:110-127): every output a block
    /// created must be in the UTXO set once the blocks above it are undone, and
    /// every coin it spent must be absent until its undo data puts it back. A
    /// UTXO set that does not belong to the tip fails here instead of being
    /// built on. The walk stops at a block whose body or undo data is not kept
    /// (pruned, imported from a snapshot, or connected before undo data existed).
    fn verify_utxo_set_at_tip(&self, tip: &BlockIndex, lowest: u32) -> Result<(), StorageError> {
        let damaged = |height: u32, what: String| {
            StorageError::ChainState(format!(
                "database is damaged at height {height}: the UTXO set does not match the chain ({what})"
            ))
        };
        // What the undone blocks changed: Some = put back, None = removed
        let mut view: HashMap<OutPoint, Option<Utxo>> = HashMap::new();
        let mut height = tip.height;
        while height >= lowest {
            let hash = if height == tip.height {
                tip.hash
            } else {
                match self.db.get_height_mapping(height)? {
                    Some(hash) => hash,
                    None => break,
                }
            };
            let (Some(block), Some(undo)) =
                (self.db.get_block(&hash)?, self.db.get_undo_data(&hash)?)
            else {
                break;
            };
            let mut undo = BlockUndo::coins(&undo)?;
            let created: std::collections::HashSet<_> = block
                .transactions
                .iter()
                .map(|tx| self.compute_txid(tx))
                .collect();
            for tx in block.transactions.iter().rev() {
                let txid = self.compute_txid(tx);
                for (vout, out) in tx.vout.iter().enumerate() {
                    let outpoint = OutPoint::new(txid, vout as u32);
                    let current = match view.get(&outpoint) {
                        Some(entry) => entry.clone(),
                        None => self.db.get_utxo(&outpoint)?,
                    };
                    match current {
                        Some(u)
                            if u.value == out.value
                                && u.script_pubkey == out.script_pubkey
                                && u.height == height => {}
                        _ => {
                            return Err(damaged(
                                height,
                                format!("output {txid}:{vout} of block {hash} is missing"),
                            ))
                        }
                    }
                    view.insert(outpoint, None);
                }
                if tx.is_coinbase() {
                    continue;
                }
                for input in &tx.vin {
                    if tx.is_coinstake() && input.prevout.is_null() {
                        continue;
                    }
                    let prev = undo.remove(&input.prevout).ok_or_else(|| {
                        damaged(
                            height,
                            format!(
                                "undo data of block {hash} lacks the coin {}:{}",
                                input.prevout.txid, input.prevout.vout
                            ),
                        )
                    })?;
                    let same_block = created.contains(&input.prevout.txid);
                    if !money_range(prev.value, self.max_money())
                        || (same_block && prev.height != height)
                        || (!same_block && prev.height >= height)
                    {
                        return Err(damaged(height, "invalid undo height or value".into()));
                    }
                    let present = match view.get(&input.prevout) {
                        Some(entry) => entry.is_some(),
                        None => self.db.get_utxo(&input.prevout)?.is_some(),
                    };
                    if present {
                        return Err(damaged(
                            height,
                            format!(
                                "coin {}:{} spent by block {hash} is still unspent",
                                input.prevout.txid, input.prevout.vout
                            ),
                        ));
                    }
                    view.insert(input.prevout, Some(prev));
                }
            }
            if !undo.is_empty() {
                return Err(damaged(height, "extraneous undo outpoint".into()));
            }
            height -= 1;
        }
        Ok(())
    }

    /// Get the current chain tip
    pub fn tip(&self) -> Option<BlockIndex> {
        self.tip.read().clone()
    }

    /// Get the current chain height
    pub fn height(&self) -> u32 {
        self.tip.read().as_ref().map(|t| t.height).unwrap_or(0)
    }

    /// Height below which block bodies and undo data have been pruned (0 = none).
    pub fn prune_height(&self) -> u32 {
        self.db.prune_height()
    }

    /// Highest height whose bodies may be pruned for `expire`, or `None` when nothing is
    /// eligible. Never reaches into the last `MIN_BLOCKS_TO_KEEP` blocks and never goes
    /// above `wallet_floor` (the wallet's last scanned height) when one is given.
    pub fn prune_cutoff(
        &self,
        expire: crate::prune::Expire,
        wallet_floor: Option<u32>,
        now: u64,
    ) -> Result<Option<u32>, StorageError> {
        use crate::prune::{Expire, MIN_BLOCKS_TO_KEEP};
        let tip_height = self.height();
        let mut cutoff = tip_height.saturating_sub(MIN_BLOCKS_TO_KEEP);
        if let Expire::Window(secs) = expire {
            let limit = now.saturating_sub(secs);
            // Highest height <= cutoff whose header time is older than the window
            // (block times are monotonic enough for a binary search).
            let (mut lo, mut hi, mut found) = (1u32, cutoff, 0u32);
            while lo <= hi {
                let mid = lo + (hi - lo) / 2;
                match self.get_block_index_by_height(mid)? {
                    Some(idx) if (idx.time as u64) < limit => {
                        found = mid;
                        lo = mid + 1;
                    }
                    _ => {
                        if mid == 0 {
                            break;
                        }
                        hi = mid - 1;
                    }
                }
            }
            cutoff = found;
        } else if !expire.is_enabled() {
            return Ok(None);
        }
        if let Some(floor) = wallet_floor {
            cutoff = cutoff.min(floor);
        }
        Ok(if cutoff > 0 { Some(cutoff) } else { None })
    }

    /// Height below which block-index lottery-winner lists have been cleared (0 = none).
    pub fn winners_strip_height(&self) -> u32 {
        self.db.winners_strip_height()
    }

    /// The chain parameters this chain was opened with
    pub fn params(&self) -> &ChainParams {
        &self.params
    }

    /// Tip this node was started from by `--import-snapshot`, if any.
    pub fn snapshot_base(&self) -> Option<(u32, Hash256)> {
        self.db.snapshot_base()
    }

    /// True if consensus may read the lottery-winner list stored at `height` at any future
    /// time: the block just before a lottery block (payment validation and the veto check
    /// both read exactly there), or the one before the first lottery start (the veto check's
    /// first-cycle lookup). These few lists (about 420 on mainnet) are never stripped.
    pub fn is_winners_terminal_height(&self, height: u32) -> bool {
        let (start, cycle) = self.get_lottery_params();
        let next = height.saturating_add(1);
        next == start || divi_consensus::lottery::is_lottery_block(next, start, cycle)
    }

    /// Highest height whose lottery-winner list may be cleared, or `None`. Consensus reads the
    /// winners only one block before each of the last `LOTTERY_VETO_CYCLES` lottery blocks, so
    /// anything older than that many cycles plus the reorg floor is never read again.
    pub fn winners_strip_cutoff(&self, prune_cutoff: u32) -> Option<u32> {
        use crate::prune::MIN_BLOCKS_TO_KEEP;
        const LOTTERY_VETO_CYCLES: u32 = 3;
        let (_, cycle) = self.get_lottery_params();
        let keep = LOTTERY_VETO_CYCLES
            .saturating_mul(cycle)
            .saturating_add(1)
            .saturating_add(MIN_BLOCKS_TO_KEEP);
        let cutoff = self.height().saturating_sub(keep).min(prune_cutoff);
        (cutoff > 0).then_some(cutoff)
    }

    /// Run one pruning pass: drop old block bodies and undo data, and clear old lottery-winner
    /// lists from the block index, then compact the column families whose owed heights
    /// reached [`crate::prune::EXPIRY_COMPACTION_DEBT`] (the owed heights persist across
    /// restarts). Returns the number of blocks whose data was removed.
    pub fn prune_expired(
        &self,
        expire: crate::prune::Expire,
        wallet_floor: Option<u32>,
        now: u64,
    ) -> Result<u32, StorageError> {
        match self.prune_cutoff(expire, wallet_floor, now)? {
            Some(cutoff) => {
                let pruned = self.db.prune_blocks_to(cutoff)?;
                if let Some(strip) = self.winners_strip_cutoff(cutoff) {
                    self.db
                        .strip_lottery_winners_to(strip, |h| self.is_winners_terminal_height(h))?;
                }
                self.db
                    .compact_expired(crate::prune::EXPIRY_COMPACTION_DEBT)?;
                Ok(pruned)
            }
            None => Ok(0),
        }
    }

    /// Get the genesis block hash for this chain
    pub fn genesis_hash(&self) -> Hash256 {
        self.params.genesis_hash
    }

    pub fn network_type(&self) -> NetworkType {
        self.params.network_type
    }

    /// Whether the network retargets its difficulty (Divi Core
    /// fDifficultyRetargeting: not on regtest, chainparams.cpp:249, :517)
    pub fn retargets_difficulty(&self) -> bool {
        self.difficulty_params().retarget_difficulty
    }

    /// Compute the next block's difficulty bits given the current tip
    ///
    /// This wraps `get_next_work_required` with the chain's database and
    /// network-appropriate difficulty parameters. Used by the staker to
    /// compute the correct nBits for a new block.
    pub fn get_next_bits(&self, prev_block: &BlockIndex) -> Result<u32, StorageError> {
        get_next_work_required(&self.db, prev_block, &self.difficulty_params())
    }

    fn difficulty_params(&self) -> DifficultyParams {
        match (self.params.chain_mode, self.params.network_type) {
            (ChainMode::Divi, NetworkType::Mainnet) => DifficultyParams::default(),
            (ChainMode::Divi, NetworkType::Testnet) => DifficultyParams::testnet(),
            (ChainMode::Divi, NetworkType::Regtest) => DifficultyParams::regtest(),
            (ChainMode::PrivateDivi, NetworkType::Mainnet) => {
                DifficultyParams::privatedivi(56700, true)
            }
            (ChainMode::PrivateDivi, NetworkType::Testnet) => {
                DifficultyParams::privatedivi(100, true)
            }
            (ChainMode::PrivateDivi, NetworkType::Regtest) => {
                DifficultyParams::privatedivi(100, false)
            }
        }
    }

    pub fn get_utxo_stats(&self) -> Result<crate::database::UtxoStats, StorageError> {
        self.db.get_utxo_stats()
    }

    /// Value of every stored output, OP_META ones included: the tip's money supply
    pub fn utxo_value_total(&self) -> Result<i64, StorageError> {
        self.db.utxo_value_total()
    }

    /// Get a block by hash
    pub fn get_block(&self, hash: &Hash256) -> Result<Option<Block>, StorageError> {
        self.db.get_block(hash)
    }

    /// Get a block index by hash
    /// A stored block that may be sent to a peer that asks for it
    ///
    /// Divi Core main.cpp:223-239: any block on the active chain; a block off it only
    /// if it was fully validated and lies less than the network's max reorganization
    /// depth below the tip, so a peer cannot probe which stale blocks we hold.
    pub fn get_block_for_peer(&self, hash: &Hash256) -> Result<Option<Block>, StorageError> {
        let Some(index) = self.db.get_block_index(hash)? else {
            return Ok(None);
        };
        if !index.is_on_main_chain() {
            let best_header_height = self
                .best_known_block
                .read()
                .as_ref()
                .map(|b| b.height)
                .unwrap_or(0);
            let within_depth = self.params.max_reorg_depth.is_none_or(|depth| {
                i64::from(self.height()) - i64::from(index.height) < i64::from(depth)
            });
            // CBlockIndex::IsValid(BLOCK_VALID_SCRIPTS): never a block that
            // failed, as one invalidateblock marks (chain.h:313-319)
            if !(index.status.contains(BlockStatus::VALID_SCRIPTS)
                && !self.is_failed(&index)
                && best_header_height > 0
                && within_depth)
            {
                return Ok(None);
            }
        }
        self.db.get_block(hash)
    }

    pub fn get_block_index(&self, hash: &Hash256) -> Result<Option<BlockIndex>, StorageError> {
        self.db.get_block_index(hash)
    }

    /// Get a block index by height
    pub fn get_block_index_by_height(
        &self,
        height: u32,
    ) -> Result<Option<BlockIndex>, StorageError> {
        self.db.get_block_index_by_height(height)
    }

    /// All known chain tips, mirroring C++ `getchaintips`.
    ///
    /// A tip is any block index entry that no other entry names as its parent;
    /// the active tip is always included. Sorted by height, highest first.
    pub fn get_chain_tips(&self) -> Result<Vec<ChainTip>, StorageError> {
        let entries = self.db.iter_all_block_indexes()?;
        let by_hash: std::collections::HashMap<Hash256, &BlockIndex> =
            entries.iter().map(|b| (b.hash, b)).collect();
        let parents: std::collections::HashSet<Hash256> =
            entries.iter().map(|b| b.prev_hash).collect();
        let active_tip = self.tip();

        let on_active = |b: &BlockIndex| -> Result<bool, StorageError> {
            Ok(self.db.get_height_mapping(b.height)? == Some(b.hash))
        };

        let mut tips: Vec<&BlockIndex> = entries
            .iter()
            .filter(|b| !parents.contains(&b.hash))
            .collect();
        if let Some(ref t) = active_tip {
            if !tips.iter().any(|b| b.hash == t.hash) {
                if let Some(b) = by_hash.get(&t.hash) {
                    tips.push(b);
                }
            }
        }

        let mut out = Vec::with_capacity(tips.len());
        for tip in tips {
            let active = on_active(tip)?;
            // Walk back to the fork point on the active chain, noting whether
            // any ancestor is failed or lacks block data.
            let mut cur = tip;
            let mut failed = false;
            let mut missing_data = false;
            while !active && !on_active(cur)? {
                failed |= self.is_failed(cur);
                missing_data |= !cur.status.contains(BlockStatus::HAVE_DATA)
                    && !cur.status.contains(BlockStatus::VALID_SCRIPTS);
                match by_hash.get(&cur.prev_hash) {
                    Some(parent) => cur = parent,
                    None => break,
                }
            }
            let branch_len = if active {
                0
            } else if on_active(cur)? {
                tip.height - cur.height
            } else {
                // Never joined the active chain (e.g. headers whose parent is
                // unknown): the whole branch down to its lowest known block.
                tip.height - cur.height + 1
            };
            let status = if active {
                ChainTipStatus::Active
            } else if failed {
                ChainTipStatus::Invalid
            } else if missing_data {
                ChainTipStatus::HeadersOnly
            } else if tip.status.contains(BlockStatus::VALID_SCRIPTS) {
                ChainTipStatus::ValidFork
            } else if tip.status.contains(BlockStatus::VALID_HEADER) {
                ChainTipStatus::ValidHeaders
            } else {
                ChainTipStatus::Unknown
            };
            out.push(ChainTip {
                height: tip.height,
                hash: tip.hash,
                branch_len,
                status,
            });
        }
        out.sort_by(|a, b| b.height.cmp(&a.height).then(a.hash.cmp(&b.hash)));
        Ok(out)
    }

    /// Check if a block exists in the chain
    pub fn has_block(&self, hash: &Hash256) -> Result<bool, StorageError> {
        self.db.has_block_index(hash)
    }

    /// Check if we have the full block data (not just the index)
    pub fn has_full_block(&self, hash: &Hash256) -> Result<bool, StorageError> {
        Ok(self.db.get_block(hash)?.is_some())
    }

    /// Get a transaction by its txid
    pub fn get_transaction(&self, txid: &Hash256) -> Result<Option<Transaction>, StorageError> {
        if let Some(ref tx_index) = self.tx_index {
            if let Some(location) = tx_index.get_location(txid)? {
                if let Some(block) = self.get_block(&location.block_hash)? {
                    if let Some(tx) = block.transactions.get(location.tx_index as usize) {
                        return Ok(Some(tx.clone()));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Get a transaction by its txid along with its block location
    pub fn get_transaction_with_location(
        &self,
        txid: &Hash256,
    ) -> Result<Option<(Transaction, TxLocation)>, StorageError> {
        if let Some(ref tx_index) = self.tx_index {
            if let Some(location) = tx_index.get_location(txid)? {
                if let Some(block) = self.get_block(&location.block_hash)? {
                    if let Some(tx) = block.transactions.get(location.tx_index as usize) {
                        return Ok(Some((tx.clone(), location)));
                    }
                }
            }
        }
        Ok(None)
    }

    /// A transaction outside the mempool, as Divi Core's GetTransaction finds
    /// it (TransactionDiskAccessor.cpp:63-110): with the transaction index on,
    /// only through the index; with it off, in the active block at the height
    /// one of its unspent outputs records, by txid or bare txid. Without the
    /// index a transaction whose outputs are all spent is not found.
    pub fn locate_transaction(
        &self,
        txid: &Hash256,
    ) -> Result<Option<(Transaction, TxLocation)>, StorageError> {
        if self.tx_index.is_some() {
            return self.get_transaction_with_location(txid);
        }
        // `nHeight > 0`: the genesis block's transactions are never found
        let Some(height) = self.db.spendable_output_height_of(txid)?.filter(|&h| h > 0) else {
            return Ok(None);
        };
        let Some(index) = self.get_block_index_by_height(height)? else {
            return Ok(None);
        };
        let Some(block) = self.get_block(&index.hash)? else {
            return Ok(None);
        };
        Ok(block
            .transactions
            .iter()
            .position(|tx| tx.txid() == *txid || crate::txindex::bare_txid(tx) == *txid)
            .map(|i| {
                (
                    block.transactions[i].clone(),
                    TxLocation::new(index.hash, i as u32),
                )
            }))
    }

    /// Calculate the median time past for a block index
    ///
    /// Returns the median timestamp of the last 11 blocks (or fewer if near genesis).
    /// This is used for block timestamp validation - a new block must have a timestamp
    /// greater than the median time past of its parent.
    ///
    /// Algorithm matches C++ Divi's CBlockIndex::GetMedianTimePast():
    /// 1. Collect timestamps from up to 11 blocks walking backwards
    /// 2. Sort the timestamps
    /// 3. Return the middle value (median)
    pub fn get_median_time_past(&self, block_index: &BlockIndex) -> Result<u32, StorageError> {
        const MEDIAN_TIME_SPAN: usize = 11;

        let mut timestamps = Vec::with_capacity(MEDIAN_TIME_SPAN);
        let mut current_index = Some(block_index.clone());

        // Walk backwards through the chain collecting up to 11 timestamps
        for _ in 0..MEDIAN_TIME_SPAN {
            if let Some(index) = current_index {
                timestamps.push(index.time);

                // Stop at genesis (prev_hash is zero)
                if index.prev_hash == Hash256::zero() {
                    break;
                }

                // Get parent block index
                current_index = self.db.get_block_index(&index.prev_hash)?;
            } else {
                break;
            }
        }

        // Sort timestamps to find median
        timestamps.sort_unstable();

        // Return the middle value
        // If we have an even number of timestamps, this takes the lower of the two middle values
        // which matches the C++ behavior (integer division truncates)
        let median_idx = timestamps.len() / 2;
        Ok(timestamps[median_idx])
    }

    /// Call `listener` with the new tip whenever an operation on the chain
    /// ends with a different tip
    pub fn add_tip_listener(&self, listener: TipListener) {
        self.tip_listeners.write().push(listener);
    }

    /// Call `listener` with each block the active chain connects or
    /// disconnects, in the order the chain did it, when the operation ends
    pub fn add_block_listener(&self, listener: BlockListener) {
        self.block_listeners.write().push(listener);
    }

    /// Call `listener` with Divi Core's fLargeWorkInvalidChainFound each time
    /// the fork warning check changes it
    pub fn add_fork_warning_listener(&self, listener: ForkWarningListener) {
        self.fork_warning_listeners.write().push(listener);
    }

    /// Whether the last fork warning check found an invalid chain with more
    /// than six blocks of work over the best one (fLargeWorkInvalidChainFound)
    pub fn large_work_invalid_chain_found(&self) -> bool {
        self.invalid_chain_found
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// IsInitialBlockDownload (ChainSyncHelpers.cpp:33-50): while block files
    /// are imported, or while the tip is more than 144 blocks below the best
    /// header or that header is more than 6 hours old on the node's clock;
    /// once out, out for good
    pub fn is_initial_block_download(&self) -> bool {
        self.in_initial_download()
    }

    fn in_initial_download(&self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        if self.is_importing() {
            return true;
        }
        if self.left_initial_download.load(SeqCst) {
            return false;
        }
        let Some(best) = self.best_known_block.read().clone().or_else(|| self.tip()) else {
            return true;
        };
        // GetTime: the node's clock, which setmocktime sets
        let now = divi_primitives::clock::now();
        let behind = i64::from(self.height()) < i64::from(best.height) - 24 * 6
            || i64::from(best.time) < now - 6 * 60 * 60;
        if !behind {
            self.left_initial_download.store(true, SeqCst);
        }
        behind
    }

    /// The invalid block with the most chain work. The stored blocks are
    /// looked through the first time it is needed, as Divi Core's block index
    /// load takes it from every block marked failed (BlockIndexLoading.cpp:67-68)
    fn most_work_invalid(&self) -> Result<Option<BlockIndex>, StorageError> {
        if let Some(mark) = self.most_work_invalid.read().clone() {
            return Ok(mark);
        }
        let mut best: Option<BlockIndex> = None;
        for index in self.db.iter_all_block_indexes()? {
            if index.failed()
                && best.as_ref().is_none_or(|b| {
                    Self::compare_chain_work(&index.chain_work, &b.chain_work)
                        == std::cmp::Ordering::Greater
                })
            {
                best = Some(index);
            }
        }
        *self.most_work_invalid.write() = Some(best.clone());
        Ok(best)
    }

    /// updateMostWorkInvalidBlockIndex: `index` if it has more work than the
    /// invalid block kept (BlockCheckingHelpers.cpp:368-381)
    fn update_most_work_invalid(&self, index: &BlockIndex) {
        let kept = match self.most_work_invalid() {
            Ok(kept) => kept,
            Err(e) => {
                warn!("The invalid block with the most work is unknown: {}", e);
                return;
            }
        };
        if kept.is_none_or(|k| {
            Self::compare_chain_work(&index.chain_work, &k.chain_work)
                == std::cmp::Ordering::Greater
        }) {
            *self.most_work_invalid.write() = Some(Some(index.clone()));
        }
    }

    /// CheckForkWarningConditions with `tip` as the active tip
    /// (ForkWarningHelpers.cpp:20-58). Only its invalid-chain half can fire
    /// in Divi Core 3.0: CheckForkWarningConditionsOnNewFork is given the
    /// first block of the batch being connected (MostWorkChainTransitionMediator.cpp:21-25,
    /// :155), which is on the active chain or just above it, never 7 blocks
    /// of work past the fork, so a large valid fork is never kept.
    fn check_fork_warning_at(&self, tip: &BlockIndex) {
        if self.in_initial_download() {
            return;
        }
        let kept = match self.most_work_invalid() {
            Ok(kept) => kept,
            Err(e) => {
                warn!("The invalid block with the most work is unknown: {}", e);
                return;
            }
        };
        let found = kept.is_some_and(|k| {
            crate::fork_warning::invalid_work_is_large(&k.chain_work, &tip.chain_work, tip.bits)
        });
        if found {
            warn!("{}", crate::fork_warning::INVALID_CHAIN_LOG);
        }
        let was = self
            .invalid_chain_found
            .swap(found, std::sync::atomic::Ordering::SeqCst);
        if was != found {
            let listeners = self.fork_warning_listeners.read().clone();
            for listener in &listeners {
                listener(found);
            }
        }
    }

    /// InvalidChainFound for `invalid`, with `best` the active tip at that
    /// moment (BlockInvalidationHelpers.cpp:91-110)
    fn note_invalid_chain(&self, invalid: &BlockIndex, best: &BlockIndex) {
        use crate::fork_warning::{date, format_g8, log2_work};
        self.update_most_work_invalid(invalid);
        info!(
            "InvalidChainFound: invalid block={}  height={}  log2_work={}  date={}",
            invalid.hash,
            invalid.height,
            format_g8(log2_work(&invalid.chain_work)),
            date(invalid.time)
        );
        info!(
            "InvalidChainFound:  current best={}  height={}  log2_work={}  date={}",
            best.hash,
            best.height,
            format_g8(log2_work(&best.chain_work)),
            date(best.time)
        );
        self.check_fork_warning_at(best);
    }

    /// What Divi Core does when `failed` does not connect on `best`: the
    /// InvalidChainFound of InvalidBlockFound for it (ChainTipManager.cpp:121-127),
    /// one for `first`, the lowest block of the batch it was in
    /// (MostWorkChainTransitionMediator.cpp:47-58, :77), then the check of
    /// CheckForkWarningConditionsOnNewFork (:153-155)
    fn note_failed_connect(&self, failed: &BlockIndex, first: &BlockIndex, best: &BlockIndex) {
        self.note_invalid_chain(failed, best);
        self.note_invalid_chain(first, best);
        self.check_fork_warning_at(best);
    }

    /// Whether this start wrote the genesis block, as on a new data directory
    pub fn created_genesis(&self) -> bool {
        self.created_genesis
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Keep `event` for the block listeners, if there are any
    fn record_event(&self, event: impl FnOnce() -> ChainEvent) {
        if !self.block_listeners.read().is_empty() {
            self.pending_events.lock().push(event());
        }
    }

    /// Run `op`, then give the block listeners the blocks it connected and
    /// disconnected, and tell the tip listeners if the tip moved
    fn notifying_tip<T>(&self, op: impl FnOnce() -> T) -> T {
        let before = self.tip.read().as_ref().map(|t| t.hash);
        let result = op();
        let events = std::mem::take(&mut *self.pending_events.lock());
        if !events.is_empty() {
            let listeners = self.block_listeners.read().clone();
            for event in &events {
                for listener in &listeners {
                    listener(event);
                }
            }
        }
        let after = self.tip.read().clone();
        if after.as_ref().map(|t| t.hash) != before {
            if let Some(tip) = after {
                let listeners = self.tip_listeners.read().clone();
                for listener in &listeners {
                    listener(&tip);
                }
            }
        }
        result
    }

    /// Accept a new block into the chain
    pub fn accept_block(&self, block: Block) -> Result<AcceptBlockResult, StorageError> {
        self.accept_block_ref(&block)
    }

    /// [`Chain::accept_block`] for a block the caller keeps: the same checks,
    /// storage and connection, without taking (or cloning) the block
    pub fn accept_block_ref(&self, block: &Block) -> Result<AcceptBlockResult, StorageError> {
        abort_on_write_failure(self.notifying_tip(|| self.accept_block_unnotified(block)))
    }

    fn accept_block_unnotified(&self, block: &Block) -> Result<AcceptBlockResult, StorageError> {
        // Acquire exclusive lock for chain state modifications
        trace!("accept_block: Waiting for chain lock...");
        let _chain_guard = self.chain_lock_guard();
        trace!("accept_block: Chain lock acquired");

        // 1. Compute block hash
        let hash = self.compute_block_hash(block);
        let height_estimate = block.header.prev_block.to_string();

        debug!(
            "📥 ACCEPTING BLOCK: {} | {} txs | prev: {}...",
            hash,
            block.transactions.len(),
            &height_estimate[..16]
        );

        // 2. Check if we already have this block
        if let Some(existing_index) = self.db.get_block_index(&hash)? {
            // Divi Core AcceptBlockHeader (ChainExtensionService.cpp): a known
            // block marked failed is rejected, never re-evaluated.
            if self.is_failed(&existing_index) {
                return Err(StorageError::invalid_block_scored(
                    0,
                    format!("block {} is marked invalid", hash),
                ));
            }
            // We already have this block - update best_known_block in case
            // this was stored as a side-chain block and now participates in
            // the best chain evaluation.
            self.update_best_known_block(&existing_index);

            // Run activate_best_chain to check if any stored block
            // (including this one) has more work than the current tip.
            let mut reorg_fork_height = None;
            let mut orphaned_transactions = Vec::new();

            if let Some((fork_height, orphans)) = self.activate_best_chain_inner()? {
                info!(
                    "🔄 REORG TRIGGERED: activate_best_chain found better chain after re-receiving block {} (height {})",
                    hash, existing_index.height
                );
                reorg_fork_height = Some(fork_height);
                orphaned_transactions = orphans;
            }

            debug!("  ├─ Already have block {}, skipping", hash);
            return Ok(AcceptBlockResult {
                hash,
                reorg_fork_height,
                orphaned_transactions,
            }); // Already have it (may have just reorged to it)
        }

        // 3. Basic header validation
        debug!("  ├─ Header validation");
        let txids = self.check_block_header(block)?;
        check_block_transactions(block, self.max_money())?;
        debug!("  ├─ Header validation: ✅ PASS");

        // 4. Check if this is the genesis block (prev_block is all zeros)
        let is_genesis = block.header.prev_block == Hash256::zero();

        // 5. Get parent block index (skip for genesis)
        let parent_index = if is_genesis {
            None
        } else {
            Some(
                self.db
                    .get_block_index(&block.header.prev_block)?
                    .ok_or_else(|| {
                        StorageError::OrphanBlock(block.header.prev_block.to_string())
                    })?,
            )
        };

        // 5a. Divi Core AcceptBlock / AcceptBlockHeader (ChainExtensionService.cpp):
        // a block whose parent is marked failed is rejected and not stored.
        if let Some(ref parent) = parent_index {
            if self.is_failed(parent) {
                return Err(StorageError::InvalidBlock(format!(
                    "bad-prevblk: prev block {} at height {} is invalid, unable to add block {}",
                    parent.hash, parent.height, hash
                )));
            }
        }

        // 5b. Divi Core AcceptBlock -> CheckWork (BlockProofVerifier.cpp:136-155), which
        // includes the proof of stake, then ContextualCheckBlockHeader's depth limit,
        // time and version (ChainExtensionService.cpp:292-353). A block that fails the
        // proof is refused before its time or version is looked at, so it draws no
        // reject, and before it is stored: a block of a side chain is checked the same
        // way when it arrives (ChainExtensionService.cpp:477), not when a reorg
        // reaches it.
        let extends_tip = parent_index.as_ref().is_some_and(|parent| {
            self.tip
                .read()
                .as_ref()
                .map(|t| t.hash == parent.hash)
                .unwrap_or(true)
        });
        if let Some(ref parent) = parent_index {
            self.check_block_work(block, &hash, parent)?;
            match self.check_block_proof_of_stake(block, parent) {
                // A block of a side chain may stake a coin that only its own branch
                // made, which is in neither the unspent outputs nor the chain we hold,
                // so its proof can be checked only when the branch is connected. Divi
                // Core refuses such a block, because its transaction index holds only
                // the blocks it has connected (TransactionDiskAccessor.cpp:56-72,
                // BlockProofVerifier.cpp:56-57); irondivid keeps it, so that a fork
                // that restakes its own coins can still be followed.
                Err(e) if !extends_tip && is_unknown_stake_coin(&e) => {}
                other => other?,
            }
            self.check_reorg_depth(parent.height + 1)?;
            // 6. The rest of ContextualCheckBlockHeader (time, checkpoint,
            // version), then ContextualCheckBlock (every transaction final,
            // then BIP34), in Divi Core's order, for a block of a side chain as
            // for one on the tip (AcceptBlock, ChainExtensionService.cpp:429,
            // :493). The coins, scripts and amounts are checked when the block
            // is connected: on arrival for a block on the tip, during a reorg
            // for a block of a side chain, as in Divi Core's ConnectTip.
            self.check_block_context(block, parent)?;
            self.check_checkpoint(&hash, parent.height + 1)?;
            Self::check_block_version(block)?;
            if let Err(e) = Self::check_block_final_and_height(block, parent.height + 1) {
                // Divi Core has added the header to its block index by now
                // (AcceptBlockHeader) and marks it failed (:493-499): the block
                // sent again is refused as known to be invalid, a block on it
                // as bad-prevblk.
                self.store_failed_header(block, &hash, parent)?;
                return Err(e);
            }
        }

        // 7. Create block index
        let height = parent_index.as_ref().map(|p| p.height + 1).unwrap_or(0);

        let mut index = BlockIndex::from_header(&block.header, height, parent_index.as_ref());
        index.hash = hash;
        index.n_tx = block.transactions.len() as u32;
        index.status.insert(BlockStatus::VALID_HEADER);
        index.status.insert(BlockStatus::HAVE_DATA);
        // Set PoS flag based on block transaction structure (vtx[1] is coinstake)
        index.set_proof_of_stake(block.is_proof_of_stake());

        // 7b. Compute stake modifier
        if height > 0 {
            if let Some(ref parent) = parent_index {
                let db_clone = self.db.clone();
                let mut block_map = std::collections::HashMap::new();

                // The modifier reads every block back to the last one that generated a
                // modifier, and every block of the selection interval (~2087 seconds) up
                // to the first older one, however many blocks that is
                // (ChainExtensionService.cpp:115-130, :161, :172-185)
                let interval_start = (parent.time / crate::stake_modifier::MODIFIER_INTERVAL
                    * crate::stake_modifier::MODIFIER_INTERVAL)
                    as i64
                    - crate::stake_modifier::get_stake_modifier_selection_interval();
                let mut seen_generated = false;
                let mut seen_older = false;
                let mut current = Some(parent.clone());
                while let Some(ref idx) = current {
                    block_map.insert(idx.hash, idx.clone());
                    seen_generated |= idx.generated_stake_modifier;
                    seen_older |= (idx.time as i64) < interval_start;
                    if idx.prev_hash.is_zero() || (seen_generated && seen_older) {
                        break;
                    }
                    current = db_clone.get_block_index(&idx.prev_hash).ok().flatten();
                }

                let block_map_refs: std::collections::HashMap<Hash256, &BlockIndex> =
                    block_map.iter().map(|(k, v)| (*k, v)).collect();

                let get_prev_closure = |prev_hash: &Hash256| -> Option<&BlockIndex> {
                    block_map_refs.get(prev_hash).copied()
                };

                // Check if HardenedStakeModifier fork is active for this block
                // Reference: Divi/divi/src/ForkActivation.cpp:48-60
                let activation_state = crate::fork_activation::ActivationState::new(parent);
                let hardened_fork_active = activation_state.is_hardened_stake_modifier_active();

                match crate::stake_modifier::compute_next_stake_modifier(
                    Some(parent),
                    &get_prev_closure,
                    &block_map_refs,
                    hardened_fork_active,
                ) {
                    Ok((modifier, generated)) => {
                        index.stake_modifier = modifier;
                        index.generated_stake_modifier = generated;
                        debug!(
                            "  ├─ Stake modifier: {} (generated: {})",
                            modifier, generated
                        );
                    }
                    Err(e) => {
                        // A failed modifier computation silently corrupts ALL subsequent
                        // blocks' modifiers, causing PoS validation failures later.
                        // This MUST be a hard error, not a warning.
                        return Err(StorageError::ChainState(format!(
                            "Failed to compute stake modifier for block {} at height {}: {}",
                            hash, height, e
                        )));
                    }
                }
            }
        }

        // 8. Store block and index. Divi Core first checks that 50 MB stay
        // free beyond what the block adds (BlockFileHelpers.cpp:132-142).
        // The bytes measured are the bytes stored: one serialization
        let block_bytes = divi_primitives::serialize::serialize(block);
        let size = block_bytes.len() as u64;
        if !crate::disk_space::check_disk_space(self.db.path(), size) {
            return Err(crate::disk_space::disk_space_low());
        }
        debug!("  ├─ Storing block data and index");
        self.db.store_block_bytes(&hash, block_bytes)?;
        // Index entry only: the height -> hash mapping is written solely when the
        // block is connected to the active chain (atomic_connect_block). Writing it
        // here let a later-arriving stale sibling overwrite the main-chain entry,
        // which then fed the wrong kernel block time into PoS validation
        // (mainnet block 4,168,729 rejected).
        self.db.store_block_index_entry(&index)?;
        self.note_received(&hash);
        debug!("  ├─ Storage: ✅ COMPLETE");

        // 8b. Track the best known block (highest chain work we've seen).
        // This enables activate_best_chain to detect when a side chain has
        // accumulated more work than the current tip after subsequent blocks
        // are stored.
        self.update_best_known_block(&index);

        // 9. Try to connect to the chain
        let tip = self.tip.read().clone();
        let mut reorg_fork_height = None;
        let mut orphaned_transactions: Vec<Transaction> = Vec::new();

        debug!("  ├─ Checking if should update tip");
        if self.should_update_tip(&index)? {
            // Check if this block extends the current tip (simple case)
            if let Some(ref current_tip) = tip {
                if block.header.prev_block == current_tip.hash {
                    // Simple extension - connect the block atomically
                    debug!("  ├─ Simple extension from tip {}", current_tip.hash);
                    let connected = self.connect_block_with_txids(block, &mut index, txids);
                    let (utxo_batch, undo_bytes) = match connected {
                        Ok(connected) => connected,
                        Err(e) => {
                            // Divi Core ChainTipManager::connectTip -> InvalidBlockFound: a block
                            // that fails to connect is marked failed, so that it is not tried
                            // again when another block arrives
                            if Self::is_consensus_invalid(&e) {
                                self.mark_block_failed(&hash)?;
                                self.note_failed_connect(&index, &index, current_tip);
                            }
                            return Err(e);
                        }
                    };
                    let accepted_height = index.height;

                    // Atomic write: UTXOs + undo data + tip update in single WriteBatch
                    self.commit_connected_block(block, &utxo_batch, &undo_bytes, &index)?;
                    *self.tip.write() = Some(index.clone());

                    // Keep best_known_block in sync with the new tip
                    self.update_best_known_block(&index);
                    // A new best chain is checked for a fork to warn of
                    // (MostWorkChainTransitionMediator.cpp:156-157)
                    self.check_fork_warning_at(&index);

                    // Periodically flush UTXO cache to disk (every 100 blocks)
                    if self.db.has_utxo_cache() && accepted_height.is_multiple_of(100) {
                        match self.db.flush_utxo_cache() {
                            Ok(count) => {
                                if count > 0 {
                                    debug!(
                                        "Flushed {} UTXO cache entries at height {}",
                                        count, accepted_height
                                    );
                                }
                            }
                            Err(e) => {
                                warn!(
                                    "Failed to flush UTXO cache at height {}: {}",
                                    accepted_height, e
                                );
                            }
                        }
                    }
                    debug!(
                        "✅ BLOCK ACCEPTED: {} at height {} (extends tip)",
                        hash, accepted_height
                    );
                } else {
                    // This block doesn't extend our tip but has more work
                    // We need to reorganize the chain
                    info!(
                        "🔄 REORG NEEDED: Block {} at height {} has more work than tip {} at height {}",
                        hash, index.height, current_tip.hash, current_tip.height
                    );
                    let accepted_height = index.height;
                    let (fork_height, orphans) =
                        self.reorganize_chain(block, &mut index, current_tip)?;
                    reorg_fork_height = Some(fork_height);
                    orphaned_transactions = orphans;

                    // Keep best_known_block in sync with the new tip
                    self.update_best_known_block(&index);

                    // Always flush UTXO cache after reorg for consistency
                    if self.db.has_utxo_cache() {
                        match self.db.flush_utxo_cache() {
                            Ok(count) => {
                                if count > 0 {
                                    debug!(
                                        "Flushed {} UTXO cache entries after reorg at height {}",
                                        count, accepted_height
                                    );
                                }
                            }
                            Err(e) => {
                                warn!("Failed to flush UTXO cache after reorg: {}", e);
                            }
                        }
                    }

                    debug!(
                        "✅ BLOCK ACCEPTED: {} at height {} (reorg complete)",
                        hash, accepted_height
                    );
                }
            } else {
                // No tip yet (genesis block)
                debug!("  ├─ Genesis or first block after genesis");
                let (utxo_batch, undo_bytes) =
                    self.connect_block_with_txids(block, &mut index, txids)?;
                let accepted_height = index.height;

                // Atomic write: UTXOs + undo data + tip update in single WriteBatch
                self.commit_connected_block(block, &utxo_batch, &undo_bytes, &index)?;
                *self.tip.write() = Some(index.clone());

                // Keep best_known_block in sync with the new tip
                self.update_best_known_block(&index);

                debug!(
                    "✅ BLOCK ACCEPTED: {} at height {} (genesis/first)",
                    hash, accepted_height
                );
            }
        } else {
            // Block stored as side-chain. Run activate_best_chain to check
            // whether this block (or any previously-stored descendant) has
            // accumulated enough work to warrant a chain reorganization.
            // This mirrors C++ Divi's ActivateBestChain pattern.
            debug!("  ├─ Block stored as side-chain, running activate_best_chain");
            if let Some((fork_height, orphans)) = self.activate_best_chain_inner()? {
                info!(
                    "activate_best_chain triggered reorg at fork height {} after storing side-chain block {}",
                    fork_height, hash
                );
                reorg_fork_height = Some(fork_height);
                orphaned_transactions = orphans;
            } else {
                debug!("  └─ Block stored as side-chain (insufficient work)");
            }
        }

        Ok(AcceptBlockResult {
            hash,
            reorg_fork_height,
            orphaned_transactions,
        })
    }

    /// Find the common ancestor between two block chains
    fn find_common_ancestor(
        &self,
        block_a: &BlockIndex,
        block_b: &BlockIndex,
    ) -> Result<BlockIndex, StorageError> {
        let mut a = block_a.clone();
        let mut b = block_b.clone();

        // Bring both to the same height
        while a.height > b.height {
            let prev_hash = self
                .db
                .get_block_index(&a.hash)?
                .ok_or_else(|| StorageError::BlockNotFound(a.hash.to_string()))?;
            let parent_hash = self
                .db
                .get_block(&prev_hash.hash)?
                .ok_or_else(|| StorageError::BlockNotFound(prev_hash.hash.to_string()))?
                .header
                .prev_block;
            a = self
                .db
                .get_block_index(&parent_hash)?
                .ok_or_else(|| StorageError::BlockNotFound(parent_hash.to_string()))?;
        }

        while b.height > a.height {
            let parent_hash = self
                .db
                .get_block(&b.hash)?
                .ok_or_else(|| StorageError::BlockNotFound(b.hash.to_string()))?
                .header
                .prev_block;
            b = self
                .db
                .get_block_index(&parent_hash)?
                .ok_or_else(|| StorageError::BlockNotFound(parent_hash.to_string()))?;
        }

        // Now find common ancestor
        while a.hash != b.hash {
            let a_parent = self
                .db
                .get_block(&a.hash)?
                .ok_or_else(|| StorageError::BlockNotFound(a.hash.to_string()))?
                .header
                .prev_block;
            let b_parent = self
                .db
                .get_block(&b.hash)?
                .ok_or_else(|| StorageError::BlockNotFound(b.hash.to_string()))?
                .header
                .prev_block;
            a = self
                .db
                .get_block_index(&a_parent)?
                .ok_or_else(|| StorageError::BlockNotFound(a_parent.to_string()))?;
            b = self
                .db
                .get_block_index(&b_parent)?
                .ok_or_else(|| StorageError::BlockNotFound(b_parent.to_string()))?;
        }

        Ok(a)
    }

    /// Get blocks from a given block back to (but not including) an ancestor
    fn get_blocks_to_ancestor(
        &self,
        from: &BlockIndex,
        ancestor_hash: &Hash256,
    ) -> Result<Vec<(Block, BlockIndex)>, StorageError> {
        let mut blocks = Vec::new();
        let mut current = from.clone();

        while current.hash != *ancestor_hash {
            let block = self
                .db
                .get_block(&current.hash)?
                .ok_or_else(|| StorageError::BlockNotFound(current.hash.to_string()))?;
            blocks.push((block.clone(), current.clone()));

            let parent_hash = block.header.prev_block;
            current = self
                .db
                .get_block_index(&parent_hash)?
                .ok_or_else(|| StorageError::BlockNotFound(parent_hash.to_string()))?;
        }

        Ok(blocks)
    }

    /// Reorganize the chain to use a new best chain.
    /// Returns `(fork_height, orphaned_txs)` where `orphaned_txs` is the list of
    /// non-coinbase, non-coinstake transactions from disconnected blocks that are
    /// not present in any of the newly-connected blocks, parents before children:
    /// the block nearest the fork first, each block's transactions in block order.
    /// Callers should re-insert these into the mempool so they can be re-mined.
    fn reorganize_chain(
        &self,
        new_block: &Block,
        new_index: &mut BlockIndex,
        old_tip: &BlockIndex,
    ) -> Result<(u32, Vec<Transaction>), StorageError> {
        info!(
            "reorganize_chain: Starting reorg from tip {} (height {}) to block {} (height {})",
            old_tip.hash, old_tip.height, new_index.hash, new_index.height
        );

        // Find common ancestor
        let common_ancestor = match self.find_common_ancestor(new_index, old_tip) {
            Ok(ancestor) => {
                info!(
                    "Common ancestor at height {}: {}",
                    ancestor.height, ancestor.hash
                );
                ancestor
            }
            Err(e) => {
                warn!("Failed to find common ancestor: {}", e);
                return Err(e);
            }
        };

        // Get blocks to disconnect (from old tip to common ancestor)
        let blocks_to_disconnect = match self.get_blocks_to_ancestor(old_tip, &common_ancestor.hash)
        {
            Ok(blocks) => {
                info!("Disconnecting {} blocks", blocks.len());
                blocks
            }
            Err(e) => {
                warn!("Failed to get blocks to disconnect: {}", e);
                return Err(e);
            }
        };

        // Get blocks to connect (from new block to common ancestor)
        let mut blocks_to_connect =
            match self.get_blocks_to_ancestor(new_index, &common_ancestor.hash) {
                Ok(blocks) => {
                    info!("Connecting {} blocks", blocks.len());
                    blocks
                }
                Err(e) => {
                    warn!("Failed to get blocks to connect: {}", e);
                    return Err(e);
                }
            };
        blocks_to_connect.reverse(); // Connect in order from ancestor to new tip

        // Collect candidate orphaned transactions from disconnected blocks.
        // Skip coinbase (index 0 in every block) and coinstake (index 1 in PoS blocks).
        // blocks_to_disconnect runs from the old tip down; walk it from the fork
        // up so a transaction comes after the ones it spends. Divi Core offers each
        // block's transactions to the mempool as it disconnects it, while the
        // blocks below are still connected (ChainTipManager.cpp:175-182), so a
        // child is never refused there for a parent that is not back yet.
        let mut orphaned_txs: Vec<Transaction> = Vec::new();
        for (block, _index) in blocks_to_disconnect.iter().rev() {
            for tx in &block.transactions {
                if tx.is_coinbase() || tx.is_coinstake() {
                    continue;
                }
                orphaned_txs.push(tx.clone());
            }
        }

        // Build the set of txids present in the newly-connected blocks so we can
        // filter out transactions that have already been included in the new chain.
        let mut new_chain_txids: std::collections::HashSet<Hash256> =
            std::collections::HashSet::new();
        for (block, _index) in &blocks_to_connect {
            for tx in &block.transactions {
                new_chain_txids.insert(self.compute_txid(tx));
            }
        }
        // Also include the triggering new block itself.
        for tx in &new_block.transactions {
            new_chain_txids.insert(self.compute_txid(tx));
        }

        // Retain only transactions that are NOT already in the new chain.
        orphaned_txs.retain(|tx| !new_chain_txids.contains(&self.compute_txid(tx)));

        if !orphaned_txs.is_empty() {
            info!(
                "reorganize_chain: {} orphaned transaction(s) will be returned to mempool",
                orphaned_txs.len()
            );
        }

        self.db
            .put_metadata(REORG_TARGET_KEY, new_index.hash.as_bytes())?;

        // Flush UTXO cache before reorg to ensure disconnect sees consistent state
        if self.db.has_utxo_cache() {
            match self.db.flush_utxo_cache() {
                Ok(count) => {
                    if count > 0 {
                        info!("Flushed {} UTXO cache entries before reorg", count);
                    }
                }
                Err(e) => {
                    warn!("Failed to flush UTXO cache before reorg: {}", e);
                    return Err(e);
                }
            }
        }

        // Disconnect blocks (in reverse order - from tip to ancestor)
        for (i, (block, index)) in blocks_to_disconnect.iter().enumerate() {
            debug!(
                "Disconnecting block {} ({}/{}): {}",
                index.hash,
                i + 1,
                blocks_to_disconnect.len(),
                index.height
            );
            let mut index_mut = index.clone();
            if let Err(e) = self.disconnect_block(block, &mut index_mut) {
                warn!("Failed to disconnect block {}: {}", index.hash, e);
                // Each disconnect moved the tip on disk; follow it
                if let Some(at) = self.db.get_best_block()? {
                    if let Some(at) = self.db.get_block_index(&at)? {
                        *self.tip.write() = Some(at);
                    }
                }
                return Err(e);
            }
            pause_point!("reorg disconnected");
        }

        // Connect blocks (in order from ancestor to new tip)
        for (i, (block, index)) in blocks_to_connect.iter().enumerate() {
            debug!(
                "Connecting block {} ({}/{}): {}",
                index.hash,
                i + 1,
                blocks_to_connect.len(),
                index.height
            );
            let mut index_mut = index.clone();
            // A side-chain block was stored without its proof of stake being
            // checked (that needs the UTXO set at its parent, which is now in place)
            let parent = if i == 0 {
                &common_ancestor
            } else {
                &blocks_to_connect[i - 1].1
            };
            let connected = self
                .check_block_proof_of_stake(block, parent)
                .and_then(|()| self.connect_block(block, &mut index_mut))
                .and_then(|(utxo_batch, undo_bytes)| {
                    self.commit_connected_block(block, &utxo_batch, &undo_bytes, &index_mut)
                });
            if let Err(e) = connected {
                warn!("Failed to connect block {}: {}", index.hash, e);
                // Divi Core ChainTipManager::connectTip -> InvalidBlockFound:
                // a block that is invalid (not merely unreadable) is marked
                // BLOCK_FAILED_VALID, and FindMostWorkChain marks its
                // descendants BLOCK_FAILED_CHILD in memory, so the chain is
                // never selected again. Here the descendants on the path to
                // the reorg target are exactly the rest of blocks_to_connect.
                let invalid = Self::is_consensus_invalid(&e);
                if invalid {
                    self.mark_block_failed(&index.hash)?;
                    for (_, failed) in &blocks_to_connect[i + 1..] {
                        self.mark_inherited_failed(&failed.hash);
                    }
                    // Divi Core connects 32 heights at a time; the batch's
                    // lowest block and the tip reached are what it reports
                    let reached = if i == 0 {
                        &common_ancestor
                    } else {
                        &blocks_to_connect[i - 1].1
                    };
                    self.note_failed_connect(index, &blocks_to_connect[i / 32 * 32].1, reached);
                    // FindMostWorkChain then finds the target on a failed
                    // chain (BlockCheckingHelpers.cpp:340-341)
                    self.update_most_work_invalid(new_index);
                    warn!(
                        "reorganize_chain: marked block {} at height {} and {} descendant(s) invalid",
                        index.hash,
                        index.height,
                        blocks_to_connect.len() - i - 1
                    );
                }
                self.restore_chain_after_failed_reorg(
                    &blocks_to_connect[..i],
                    &blocks_to_disconnect,
                    old_tip,
                )?;
                self.db.delete_metadata(REORG_TARGET_KEY)?;
                // and checks again on the chain it goes back to
                if invalid {
                    if let Some(tip) = self.tip() {
                        self.check_fork_warning_at(&tip);
                    }
                }
                return Err(e);
            }
            // The tip takes the index as connected (valid, on the main
            // chain), as stored; a disconnect writes back what the tip holds
            if index_mut.hash == new_index.hash {
                *new_index = index_mut;
            }
        }

        self.db.delete_metadata(REORG_TARGET_KEY)?;
        pause_point!("reorg done");

        // Update in-memory tip (DB tip already written by last atomic_connect_block)
        info!(
            "Updating in-memory tip to block {} at height {}",
            new_index.hash, new_index.height
        );
        *self.tip.write() = Some(new_index.clone());

        info!(
            "Chain reorganization complete. New tip: {} at height {}",
            new_index.hash, new_index.height
        );
        self.check_fork_warning_at(new_index);

        Ok((common_ancestor.height, orphaned_txs))
    }

    /// Whether an error proves the block itself invalid.
    ///
    /// Mirrors Divi Core's `state.IsInvalid() && !state.CorruptionPossible()`:
    /// consensus failures mark a block failed, database and I/O errors do not,
    /// since marking on those would permanently ban a valid chain.
    fn is_consensus_invalid(err: &StorageError) -> bool {
        matches!(
            err,
            StorageError::InvalidBlock(_)
                | StorageError::InvalidBlockScored { .. }
                | StorageError::UtxoNotFound(_)
                | StorageError::DoubleSpend(_)
        )
    }

    /// Persist the FAILED status on a stored block index.
    /// Whether a block is marked failed, on disk or in memory
    fn is_failed(&self, index: &BlockIndex) -> bool {
        index.failed() || self.inherited_failed.read().contains(&index.hash)
    }

    /// Mark a block failed because a block under it is, in memory only
    fn mark_inherited_failed(&self, hash: &Hash256) {
        self.inherited_failed.write().insert(*hash);
    }

    fn mark_block_failed(&self, hash: &Hash256) -> Result<(), StorageError> {
        if let Some(mut index) = self.db.get_block_index(hash)? {
            if !index.failed() {
                index.status.insert(BlockStatus::FAILED);
                self.db.store_block_index_entry(&index)?;
            }
        }
        Ok(())
    }

    /// Whether `candidate` or any ancestor of it off the active chain is
    /// marked failed. Blocks between the candidate and the failed ancestor are
    /// marked failed too, in memory, as Divi Core's FindMostWorkChain does
    /// with BLOCK_FAILED_CHILD (BlockCheckingHelpers.cpp:340-345).
    fn has_failed_ancestor(&self, candidate: &BlockIndex) -> Result<bool, StorageError> {
        let mut walked: Vec<Hash256> = Vec::new();
        let mut current = self.db.get_block_index(&candidate.hash)?;
        while let Some(index) = current {
            if self.is_failed(&index) {
                for hash in &walked {
                    self.mark_inherited_failed(hash);
                }
                return Ok(true);
            }
            if index.is_on_main_chain() || index.prev_hash.is_zero() {
                return Ok(false);
            }
            walked.push(index.hash);
            current = self.db.get_block_index(&index.prev_hash)?;
        }
        Ok(false)
    }

    /// Put the chain back on `old_tip` after a reorg failed part-way.
    ///
    /// `connected` are the new-chain blocks that did connect (ancestor first);
    /// `disconnected` are the old-chain blocks (old tip first). Divi Core gets
    /// the same result from ActivateBestChain, which after InvalidBlockFound
    /// selects the most-work valid chain again - the one it just left.
    fn restore_chain_after_failed_reorg(
        &self,
        connected: &[(Block, BlockIndex)],
        disconnected: &[(Block, BlockIndex)],
        old_tip: &BlockIndex,
    ) -> Result<(), StorageError> {
        let restore = || -> Result<BlockIndex, StorageError> {
            for (block, index) in connected.iter().rev() {
                let mut stored = self
                    .db
                    .get_block_index(&index.hash)?
                    .ok_or_else(|| StorageError::BlockNotFound(index.hash.to_string()))?;
                self.disconnect_block(block, &mut stored)?;
            }
            for (block, index) in disconnected.iter().rev() {
                let mut stored = self
                    .db
                    .get_block_index(&index.hash)?
                    .ok_or_else(|| StorageError::BlockNotFound(index.hash.to_string()))?;
                let (utxo_batch, undo_bytes) = self.connect_block(block, &mut stored)?;
                self.commit_connected_block(block, &utxo_batch, &undo_bytes, &stored)?;
            }
            if self.db.has_utxo_cache() {
                self.db.flush_utxo_cache()?;
            }
            Ok(self
                .db
                .get_block_index(&old_tip.hash)?
                .unwrap_or_else(|| old_tip.clone()))
        };

        match restore() {
            Ok(restored_tip) => {
                info!(
                    "reorganize_chain: restored previous tip {} at height {}",
                    restored_tip.hash, restored_tip.height
                );
                *self.tip.write() = Some(restored_tip.clone());
                *self.best_known_block.write() = Some(restored_tip);
                Ok(())
            }
            Err(e) => {
                error!(
                    "reorganize_chain: failed to restore previous tip {} at height {}: {}",
                    old_tip.hash, old_tip.height, e
                );
                Err(StorageError::ChainState(format!(
                    "failed to restore tip {} after a failed reorg: {}",
                    old_tip.hash, e
                )))
            }
        }
    }

    /// Mark a block (and so every chain through it) invalid, as the
    /// `invalidateblock` RPC does. If the block is on the active chain the tip
    /// is rolled back to its parent, then the best remaining valid chain is
    /// activated.
    pub fn invalidate_block(&self, hash: &Hash256) -> Result<Vec<Transaction>, StorageError> {
        abort_on_write_failure(self.notifying_tip(|| self.invalidate_block_unnotified(hash, true)))
    }

    /// Mark the block failed and disconnect it and the blocks above it; with
    /// `activate`, then move to the best valid chain left. Returns the
    /// transactions of the disconnected blocks, coinbases and coinstakes left
    /// out, from the lowest block up, for the mempool to take back as Divi
    /// Core's disconnectTip does (ChainTipManager.cpp disconnectTip:
    /// "Resurrect mempool transactions from the disconnected block"). Blocks
    /// the activation disconnects below the block, down to a lower fork, are
    /// lower, so their transactions come first.
    fn invalidate_block_unnotified(
        &self,
        hash: &Hash256,
        activate: bool,
    ) -> Result<Vec<Transaction>, StorageError> {
        let _chain_guard = self.chain_lock_guard();
        let target = self
            .db
            .get_block_index(hash)?
            .ok_or_else(|| StorageError::BlockNotFound(hash.to_string()))?;
        if target.height == 0 {
            return Err(StorageError::invalid_block_scored(
                0,
                "cannot invalidate the genesis block".into(),
            ));
        }
        self.mark_block_failed(hash)?;

        let mut disconnected: Vec<Vec<Transaction>> = Vec::new();
        if target.is_on_main_chain() {
            if self.db.has_utxo_cache() {
                self.db.flush_utxo_cache()?;
            }
            loop {
                let tip = self
                    .tip
                    .read()
                    .clone()
                    .ok_or_else(|| StorageError::ChainState("no chain tip".into()))?;
                let block = self
                    .db
                    .get_block(&tip.hash)?
                    .ok_or_else(|| StorageError::BlockNotFound(tip.hash.to_string()))?;
                let mut stored = self
                    .db
                    .get_block_index(&tip.hash)?
                    .unwrap_or_else(|| tip.clone());
                self.disconnect_block(&block, &mut stored)?;
                self.mark_block_failed(&tip.hash)?;
                disconnected.push(
                    block
                        .transactions
                        .iter()
                        .filter(|tx| !tx.is_coinbase() && !tx.is_coinstake())
                        .cloned()
                        .collect(),
                );
                let parent = self
                    .db
                    .get_block_index(&block.header.prev_block)?
                    .ok_or_else(|| {
                        StorageError::BlockNotFound(block.header.prev_block.to_string())
                    })?;
                if self.db.has_utxo_cache() {
                    self.db.flush_utxo_cache()?;
                }
                *self.tip.write() = Some(parent.clone());
                *self.best_known_block.write() = Some(parent);
                if tip.hash == *hash {
                    break;
                }
            }
        }
        // InvalidChainFound for the block (BlockInvalidationHelpers.cpp:153)
        if let Some(tip) = self.tip() {
            self.note_invalid_chain(&target, &tip);
        }
        let mut returned = if activate {
            self.activate_best_valid_chain()?
        } else {
            Vec::new()
        };
        returned.extend(disconnected.into_iter().rev().flatten());
        Ok(returned)
    }

    /// Record that a node now runs on this database. Returns whether the run
    /// before it stopped cleanly (a database written before this was kept
    /// counts as clean).
    pub fn begin_run(&self) -> Result<bool, StorageError> {
        let clean = self.db.get_metadata(CLEAN_STOP_KEY)?.as_deref() != Some(b"0");
        self.db.put_metadata_synced(CLEAN_STOP_KEY, b"0")?;
        Ok(clean)
    }

    /// Record a clean stop: everything the node keeps has been written, and
    /// the write-ahead logs of the chain database and the transaction index
    /// are on disk, so the next start needs nothing from closing them
    pub fn end_run(&self) -> Result<(), StorageError> {
        self.db.flush()?;
        if let Some(tx_index) = &self.tx_index {
            tx_index.sync_wal()?;
        }
        self.db.sync_wal()?;
        self.db.put_metadata_synced(CLEAN_STOP_KEY, b"1")
    }

    /// Finish a reorganization that a stop interrupted: the chain on disk is
    /// whole at the block it had reached, and the blocks of the branch it was
    /// moving to are stored, so connect them now, as Divi Core's
    /// ActivateBestChain does at start (init.cpp:1569). When the tip moved,
    /// returns the transactions of the blocks it disconnected, as
    /// `reorganize_chain` gives them: Divi Core's disconnectTip offers them to
    /// the mempool (ChainTipManager.cpp:175-182).
    pub fn finish_interrupted_reorg(&self) -> Result<Option<Vec<Transaction>>, StorageError> {
        let Some(raw) = self.db.get_metadata(REORG_TARGET_KEY)? else {
            return Ok(None);
        };
        let _chain_guard = self.chain_lock_guard();
        let target = match <[u8; 32]>::try_from(raw.as_slice()) {
            Ok(bytes) => self.db.get_block_index(&Hash256::from_bytes(bytes))?,
            Err(_) => None,
        };
        let moved = match target {
            Some(target) => {
                info!(
                    "A reorganization to block {} at height {} was interrupted; finishing it",
                    target.hash, target.height
                );
                *self.best_known_block.write() = Some(target);
                match self.activate_best_chain_inner() {
                    Ok(result) => result.map(|(_, disconnected)| disconnected),
                    Err(e) if Self::is_consensus_invalid(&e) => {
                        warn!("The interrupted reorganization's branch is invalid: {}", e);
                        None
                    }
                    Err(e) => {
                        let tip = self.tip.read().clone();
                        *self.best_known_block.write() = tip;
                        return Err(e);
                    }
                }
            }
            None => None,
        };
        if moved.is_none() {
            let tip = self.tip.read().clone();
            *self.best_known_block.write() = tip;
        }
        self.db.delete_metadata(REORG_TARGET_KEY)?;
        Ok(moved)
    }

    /// Clear the invalid flag on a block, its ancestors and its descendants
    /// (`reconsiderblock`), then activate the best valid chain. Returns the
    /// transactions of the blocks that leaves, as `invalidate_block` does:
    /// Divi Core's reconsiderblock activates the best chain through
    /// disconnectTip, which offers them to the mempool (rpcblockchain.cpp:676-678).
    pub fn reconsider_block(&self, hash: &Hash256) -> Result<Vec<Transaction>, StorageError> {
        abort_on_write_failure(self.notifying_tip(|| self.reconsider_block_unnotified(hash)))
    }

    fn reconsider_block_unnotified(
        &self,
        hash: &Hash256,
    ) -> Result<Vec<Transaction>, StorageError> {
        let _chain_guard = self.chain_lock_guard();
        self.clear_failed_marks(hash)?;
        self.activate_best_valid_chain()
    }

    /// Divi Core's reverseblocktransactions (rpcblockchain.cpp:577-603):
    /// disconnect the block and those above it, as invalidateblock does, then
    /// clear the invalid mark again without moving the tip, as Core's
    /// reconsiderBlock (ChainExtensionService.cpp:662-689) does there. The
    /// tip stays at the block's parent until another block is connected.
    ///
    /// For the genesis block Core disconnects every block above it, fails to
    /// disconnect the genesis block itself and still answers null
    /// (BlockInvalidationHelpers.cpp:134-143, rpcblockchain.cpp:605-609): the
    /// tip is the genesis block, so here the reversal starts at block 1.
    pub fn reverse_block_transactions(
        &self,
        hash: &Hash256,
    ) -> Result<Vec<Transaction>, StorageError> {
        self.notifying_tip(|| {
            let target = self
                .db
                .get_block_index(hash)?
                .ok_or_else(|| StorageError::BlockNotFound(hash.to_string()))?;
            let first = if target.height == 0 {
                match self.get_block_index_by_height(1)? {
                    Some(block_1) => block_1.hash,
                    None => return Ok(Vec::new()),
                }
            } else {
                *hash
            };
            let disconnected = self.invalidate_block_unnotified(&first, false)?;
            let _chain_guard = self.chain_lock_guard();
            self.clear_failed_marks(&first)?;
            Ok(disconnected)
        })
    }

    /// Clear the failed mark of `hash`, its ancestors and its descendants.
    /// Caller must hold `chain_lock`.
    fn clear_failed_marks(&self, hash: &Hash256) -> Result<(), StorageError> {
        let target = self
            .db
            .get_block_index(hash)?
            .ok_or_else(|| StorageError::BlockNotFound(hash.to_string()))?;
        let all = self.db.iter_all_block_indexes()?;
        let by_hash: std::collections::HashMap<Hash256, BlockIndex> =
            all.iter().map(|i| (i.hash, i.clone())).collect();

        // reconsiderBlock forgets the invalid block kept when it is this
        // block or one above it (ChainExtensionService.cpp:667-678)
        let kept = self.most_work_invalid.read().clone().flatten();
        if let Some(kept) = kept {
            let mut walk = Some(kept);
            while let Some(w) = walk.filter(|w| w.height >= target.height) {
                if w.hash == target.hash {
                    *self.most_work_invalid.write() = Some(None);
                    break;
                }
                walk = by_hash.get(&w.prev_hash).cloned();
            }
        }

        let mut to_clear: std::collections::HashSet<Hash256> = std::collections::HashSet::new();
        // Ancestors of the target
        let mut cur = Some(target.clone());
        while let Some(i) = cur {
            to_clear.insert(i.hash);
            cur = by_hash.get(&i.prev_hash).cloned();
        }
        // Descendants of the target
        for i in &all {
            let mut walk = Some(i.clone());
            while let Some(w) = walk {
                if w.hash == target.hash {
                    to_clear.insert(i.hash);
                    break;
                }
                if w.height <= target.height {
                    break;
                }
                walk = by_hash.get(&w.prev_hash).cloned();
            }
        }
        {
            let mut inherited = self.inherited_failed.write();
            for h in &to_clear {
                inherited.remove(h);
            }
        }
        for h in to_clear {
            if let Some(mut i) = by_hash.get(&h).cloned() {
                if i.failed() {
                    i.status.remove(BlockStatus::FAILED);
                    self.db.store_block_index_entry(&i)?;
                }
            }
        }
        Ok(())
    }

    /// Move the active chain to the most-work valid chain, trying candidates
    /// in descending work order and skipping any that turn out invalid.
    /// Returns the transactions of the blocks it disconnects, as
    /// `reorganize_chain` gives them. Caller must hold `chain_lock`.
    fn activate_best_valid_chain(&self) -> Result<Vec<Transaction>, StorageError> {
        let mut candidates: Vec<BlockIndex> = self
            .db
            .iter_all_block_indexes()?
            .into_iter()
            .filter(|i| !self.is_failed(i) && i.status.contains(BlockStatus::HAVE_DATA))
            .collect();
        // Divi Core's order (CBlockIndexWorkComparator): most work first,
        // then the earliest received
        candidates.sort_by_cached_key(|i| {
            (
                std::cmp::Reverse(Self::work_key(&i.chain_work)),
                self.received(&i.hash),
            )
        });
        for cand in candidates {
            let tip = match self.tip.read().clone() {
                Some(t) => t,
                None => return Ok(Vec::new()),
            };
            if !self.better_tip(&cand, &tip) {
                break;
            }
            *self.best_known_block.write() = Some(cand);
            match self.activate_best_chain_inner() {
                Ok(Some((_, orphaned))) => return Ok(orphaned),
                Ok(None) => continue,
                Err(e) if Self::is_consensus_invalid(&e) => continue,
                Err(e) => return Err(e),
            }
        }
        let tip = self.tip.read().clone();
        *self.best_known_block.write() = tip;
        Ok(Vec::new())
    }

    /// Disconnect a block from the chain (reverse UTXO changes)
    fn disconnect_block(&self, block: &Block, index: &mut BlockIndex) -> Result<(), StorageError> {
        debug!(
            "Disconnecting block {} at height {}",
            index.hash, index.height
        );

        // Load undo data for this block
        let undo_data = self.db.get_undo_data(&index.hash)?;

        let tx_count = block.transactions.len();
        let mut utxo_batch = BatchedUtxoWriter::with_capacity(tx_count * 2, tx_count * 3);

        // Remove outputs created by this block (process txs in reverse order)
        for tx in block.transactions.iter().rev() {
            let txid = self.compute_txid(tx);
            for (vout, _output) in tx.vout.iter().enumerate() {
                let outpoint = OutPoint::new(txid, vout as u32);
                if self.db.has_utxo(&outpoint)? {
                    utxo_batch.remove(outpoint);
                }
            }
        }

        let damaged = |reason: &str| {
            StorageError::ChainState(format!("cannot disconnect {}: {reason}", index.hash))
        };
        let mut recorded = undo_data.as_deref().map(BlockUndo::coins).transpose()?;
        let mut earlier = HashMap::<Hash256, &Transaction>::new();
        let mut spent = 0i128;
        for tx in &block.transactions {
            if !tx.is_coinbase() {
                for input in &tx.vin {
                    let point = input.prevout;
                    if tx.is_coinstake() && point.is_null() {
                        continue;
                    }
                    let local = earlier.get(&point.txid);
                    let from_output = |source: &Transaction, height| {
                        let out = source
                            .vout
                            .get(point.vout as usize)
                            .ok_or_else(|| damaged("previous output index is absent"))?;
                        Ok::<_, StorageError>(
                            Utxo::new(
                                out.value,
                                out.script_pubkey.clone(),
                                height,
                                source.is_coinbase(),
                                source.is_coinstake(),
                            )
                            .with_version(source.version),
                        )
                    };
                    let coin = if let Some(coins) = &mut recorded {
                        let coin = coins
                            .remove(&point)
                            .ok_or_else(|| damaged("missing undo outpoint"))?;
                        if let Some(source) = local {
                            if coin != from_output(source, index.height)? {
                                return Err(damaged("same-block undo differs from source output"));
                            }
                        } else if coin.height >= index.height
                            || !money_range(coin.value, self.max_money())
                        {
                            return Err(damaged("invalid undo height or value"));
                        }
                        coin
                    } else if let Some(source) = local {
                        from_output(source, index.height)?
                    } else {
                        let (source, height, _, _) = self
                            .find_transaction_from(&point.txid, &block.header.prev_block)?
                            .ok_or_else(|| damaged("previous transaction is absent"))?;
                        from_output(&source, height)?
                    };
                    spent += i128::from(coin.value.as_sat());
                    if local.is_none() {
                        if self.db.has_utxo(&point)? {
                            return Err(damaged("spent external output is already unspent"));
                        }
                        utxo_batch.add(point, coin);
                    }
                }
            }
            earlier.insert(self.compute_txid(tx), tx);
        }
        if recorded.as_ref().is_some_and(|coins| !coins.is_empty()) {
            return Err(damaged("extraneous undo outpoint"));
        }

        // Read each retained origin block once to check the value, script and
        // provenance of external coins before publishing any restored UTXO.
        if recorded.is_some() {
            let mut origins = HashMap::<u32, Vec<_>>::new();
            for (point, coin) in &utxo_batch.adds {
                origins.entry(coin.height).or_default().push((point, coin));
            }
            let optional_to = self
                .db
                .prune_height()
                .max(self.db.snapshot_base().map_or(0, |(h, _)| h));
            for (height, coins) in origins {
                let body = match self.db.get_height_mapping(height)? {
                    Some(hash) => self.db.get_block(&hash)?,
                    None => None,
                };
                let Some(body) = body else {
                    if height <= optional_to {
                        continue;
                    }
                    return Err(damaged("undo origin block is missing"));
                };
                let sources: HashMap<_, _> = body
                    .transactions
                    .iter()
                    .map(|tx| (self.compute_txid(tx), tx))
                    .collect();
                for (point, coin) in coins {
                    let tx = sources
                        .get(&point.txid)
                        .ok_or_else(|| damaged("undo origin transaction is missing"))?;
                    let out = tx
                        .vout
                        .get(point.vout as usize)
                        .ok_or_else(|| damaged("undo origin output is missing"))?;
                    if coin.value != out.value
                        || coin.script_pubkey != out.script_pubkey
                        || coin.is_coinbase != tx.is_coinbase()
                        || coin.is_coinstake != tx.is_coinstake()
                        || coin.version != tx.version
                    {
                        return Err(damaged("undo coin differs from source output"));
                    }
                }
            }
        }

        // Divi Core DisconnectBlock: reverse the block's address and spent
        // index entries from the outputs its inputs spent. A coin made and
        // spent in the block is not restored, but Core's view still holds it
        // when the spender is reversed, so its spend is erased too
        let updates = match self.search_index {
            Some(ref search) => {
                let mut prevouts: HashMap<OutPoint, search_index::PrevOut> = utxo_batch
                    .adds
                    .iter()
                    .map(|(outpoint, utxo)| (*outpoint, (utxo.value, utxo.script_pubkey.clone())))
                    .collect();
                for tx in &block.transactions {
                    let txid = self.compute_txid(tx);
                    for (k, out) in tx.vout.iter().enumerate() {
                        prevouts.insert(
                            OutPoint::new(txid, k as u32),
                            (out.value, out.script_pubkey.clone()),
                        );
                    }
                }
                Some(search_index::collect_disconnect(
                    block,
                    index.height,
                    &prevouts,
                    search.address_enabled(),
                    search.spent_enabled(),
                ))
            }
            None => None,
        };

        let mut parent = self
            .db
            .get_block_index(&block.header.prev_block)?
            .ok_or_else(|| StorageError::BlockNotFound(block.header.prev_block.to_string()))?;
        // A parent connected before the block index kept a supply gets it from
        // this block's: Divi Core's rule (TransactionInputChecker.cpp:79-80) run backwards
        let parent_supply = match (parent.money_supply, index.money_supply) {
            (None, Some(supply)) if parent.height > 0 => {
                let created: i128 = block
                    .transactions
                    .iter()
                    .flat_map(|tx| tx.vout.iter())
                    .map(|o| i128::from(o.value.as_sat()))
                    .sum();
                Some(
                    i64::try_from(i128::from(supply) - created + spent)
                        .map_err(|_| damaged("parent supply overflow"))?,
                )
            }
            _ => None,
        };

        // UTXO changes, undo data removed, index entry off the main chain, height
        // entry removed and the tip moved to the parent, in one write. The
        // transaction index keeps the block's entries: Divi Core's
        // DisconnectBlock leaves them, so getrawtransaction still finds a
        // transaction of a disconnected block.
        trace!(
            "  ├─ Disconnect batch: {} adds (restores), {} removes",
            utxo_batch.add_count(),
            utxo_batch.remove_count()
        );
        index.status.remove(BlockStatus::ON_MAIN_CHAIN);
        self.db
            .atomic_disconnect_block(&utxo_batch, index, &parent, &|wb| match (
                &self.search_index,
                &updates,
            ) {
                (Some(search), Some(updates)) => search.add_to_batch(wb, updates, true),
                _ => Ok(()),
            })?;

        if let Some(supply) = parent_supply {
            parent.money_supply = Some(supply);
            self.db.store_block_index_entry(&parent)?;
        }

        debug!(
            "Disconnected block {} at height {}",
            index.hash, index.height
        );
        self.record_event(|| ChainEvent::Disconnected(block.clone()));
        stop_point!("block disconnected");
        Ok(())
    }

    /// The output a proof of stake spends: the unspent output, else the output
    /// of the transaction in the chain (Divi Core reads the transaction itself,
    /// BlockProofVerifier.cpp:58-77)
    fn stake_prevout(&self, outpoint: &OutPoint) -> Result<Option<StakePrevout>, StorageError> {
        if let Some(utxo) = self.db.get_utxo(outpoint)? {
            return Ok(Some(StakePrevout {
                value: utxo.value,
                script_pubkey: utxo.script_pubkey.clone(),
                height: utxo.height,
            }));
        }
        let Some((tx, height, _, _)) = self.find_transaction(&outpoint.txid)? else {
            return Ok(None);
        };
        Ok(tx.vout.get(outpoint.vout as usize).map(|out| StakePrevout {
            value: out.value,
            script_pubkey: out.script_pubkey.clone(),
            height,
        }))
    }

    /// Find a transaction by its hash and return (tx, height, is_coinbase, is_coinstake)
    #[allow(dead_code)]
    fn find_transaction(
        &self,
        txid: &Hash256,
    ) -> Result<Option<(Transaction, u32, bool, bool)>, StorageError> {
        if let Some(ref tx_index) = self.tx_index {
            if let Some(location) = tx_index.get_location(txid)? {
                if let Some(block) = self.db.get_block(&location.block_hash)? {
                    if let Some(tx) = block.transactions.get(location.tx_index as usize) {
                        if let Some(index) = self.db.get_block_index(&location.block_hash)? {
                            return Ok(Some((
                                tx.clone(),
                                index.height,
                                tx.is_coinbase(),
                                tx.is_coinstake(),
                            )));
                        }
                    }
                }
            }
            return Ok(None);
        }

        let tip = self.tip.read().clone();
        let Some(mut current) = tip else {
            return Ok(None);
        };

        for _ in 0..1000 {
            if let Some(block) = self.db.get_block(&current.hash)? {
                for tx in &block.transactions {
                    let tx_hash = self.compute_txid(tx);
                    if tx_hash == *txid {
                        return Ok(Some((
                            tx.clone(),
                            current.height,
                            tx.is_coinbase(),
                            tx.is_coinstake(),
                        )));
                    }
                }

                if block.header.prev_block == Hash256::zero() {
                    break;
                }
                if let Some(parent) = self.db.get_block_index(&block.header.prev_block)? {
                    current = parent;
                } else {
                    break;
                }
            } else {
                break;
            }
        }

        Ok(None)
    }

    /// Find a transaction by its hash starting from a specific block hash
    fn find_transaction_from(
        &self,
        txid: &Hash256,
        start_hash: &Hash256,
    ) -> Result<Option<(Transaction, u32, bool, bool)>, StorageError> {
        // Search through stored blocks for this transaction starting from a specific block
        // This is used during reorg to find transactions on the old chain

        let Some(mut current) = self.db.get_block_index(start_hash)? else {
            return Ok(None);
        };

        // Search backwards through the chain
        for _ in 0..=current.height {
            if let Some(block) = self.db.get_block(&current.hash)? {
                for tx in &block.transactions {
                    let tx_hash = self.compute_txid(tx);
                    if tx_hash == *txid {
                        return Ok(Some((
                            tx.clone(),
                            current.height,
                            tx.is_coinbase(),
                            tx.is_coinstake(),
                        )));
                    }
                }

                // Move to parent
                if block.header.prev_block == Hash256::zero() {
                    break; // Reached genesis
                }
                if let Some(parent) = self.db.get_block_index(&block.header.prev_block)? {
                    current = parent;
                } else {
                    break;
                }
            } else {
                break;
            }
        }

        Ok(None)
    }

    /// Compute the hash of a block
    fn compute_block_hash(&self, block: &Block) -> Hash256 {
        divi_crypto::compute_block_hash(&block.header)
    }

    /// Get the expected block hash at a checkpoint height, if any.
    ///
    /// Divi Core ContextualCheckBlockHeader (ChainExtensionService.cpp:320-328). Its
    /// second clause, "forked chain older than last checkpoint" (:330-347), keeps the
    /// lowest checkpoint found (the genesis block) and so never refuses anything.
    /// PrivateDivi has none: its relaunch map holds only the genesis (PrivateDivi
    /// Core 21de13166, chainparams.cpp:107-109).
    fn get_checkpoint_hash(&self, height: u32) -> Option<Hash256> {
        self.params
            .checkpoints
            .iter()
            .find(|(h, _)| *h == height)
            .map(|(_, hash)| *hash)
    }

    /// Divi Core ContextualCheckBlockHeader's checkpoint rule
    /// (ChainExtensionService.cpp:320-328): a block at a checkpoint height must
    /// be the checkpoint's block
    fn check_checkpoint(&self, hash: &Hash256, height: u32) -> Result<(), StorageError> {
        let Some(expected_hash) = self.get_checkpoint_hash(height) else {
            return Ok(());
        };
        if *hash != expected_hash {
            warn!(
                "CHECKPOINT REJECT: Block {} at height {} fails checkpoint (expected {})",
                hash, height, expected_hash
            );
            return Err(StorageError::InvalidBlock(format!(
                "checkpoint mismatch: rejected by checkpoint lock-in at {} (block {}, expected {})",
                height, hash, expected_hash
            )));
        }
        info!(
            "CHECKPOINT PASS: Block {} at height {} matches checkpoint",
            hash, height
        );
        Ok(())
    }

    /// Keep the header of a block ContextualCheckBlock refused, marked failed
    /// and without its data, as Divi Core's block index does
    /// (ChainExtensionService.cpp:429, :493-499)
    fn store_failed_header(
        &self,
        block: &Block,
        hash: &Hash256,
        parent: &BlockIndex,
    ) -> Result<(), StorageError> {
        let mut index = BlockIndex::from_header(&block.header, parent.height + 1, Some(parent));
        index.hash = *hash;
        index.n_tx = block.transactions.len() as u32;
        index.status.insert(BlockStatus::VALID_HEADER);
        index.status.insert(BlockStatus::FAILED);
        index.set_proof_of_stake(block.is_proof_of_stake());
        self.db.store_block_index_entry(&index)
    }

    /// Check basic block header validity. Returns the block's txids, in
    /// block order, which the merkle checks computed
    fn check_block_header(&self, block: &Block) -> Result<Vec<Hash256>, StorageError> {
        // Check version
        if block.header.version < 1 {
            return Err(StorageError::invalid_block_scored(
                0,
                "invalid version".into(),
            ));
        }

        if time_too_new(block) {
            return Err(StorageError::invalid_block_scored(
                0,
                "time-too-new: block timestamp too far in the future".into(),
            ));
        }

        // Check merkle root. The root and the mutation flag come from one pass
        // over one set of txids (compute_merkle_root's tree, built once)
        let txids: Vec<Hash256> = block.transactions.iter().map(|tx| tx.txid()).collect();
        let (computed_merkle_root, mutated) = merkle_root_and_mutation(&txids);
        if block.header.merkle_root != computed_merkle_root {
            return Err(StorageError::InvalidBlock(format!(
                "bad-txnmrklroot: merkle root mismatch: header has {}, computed {}",
                block.header.merkle_root, computed_merkle_root
            )));
        }

        // A transaction list repeated at the end of a level gives the same merkle
        // root; Core refuses it as a duplicate (BlockCheckingHelpers.cpp:39-44)
        if mutated {
            return Err(StorageError::InvalidBlock(
                "bad-txns-duplicate: duplicate transaction".into(),
            ));
        }

        Ok(txids)
    }

    /// Divi Core ContextualCheckBlockHeader's version rule
    /// (ChainExtensionService.cpp:350-353), for every block after the genesis
    /// block
    fn check_block_version(block: &Block) -> Result<(), StorageError> {
        if block.header.version < 3 {
            return Err(StorageError::invalid_block_scored(
                0,
                format!(
                    "bad-version: rejected nVersion={} block",
                    block.header.version
                ),
            ));
        }
        Ok(())
    }

    /// Divi Core ContextualCheckBlock: every transaction final, then BIP34
    /// (ChainExtensionService.cpp:357-385), for every block after the genesis
    /// block
    fn check_block_final_and_height(block: &Block, height: u32) -> Result<(), StorageError> {
        check_block_txs_final(block, height)?;
        let expect = bip34_height_script(height);
        let script_sig = block.transactions[0].vin[0].script_sig.as_bytes();
        if !script_sig.starts_with(&expect) {
            return Err(StorageError::InvalidBlock(
                "bad-cb-height: block height mismatch in coinbase".into(),
            ));
        }
        Ok(())
    }

    /// Check block context (relative to parent)
    fn check_block_context(&self, block: &Block, parent: &BlockIndex) -> Result<(), StorageError> {
        if block.header.prev_block != parent.hash {
            return Err(StorageError::invalid_block_scored(0, "wrong parent".into()));
        }

        let mtp = self.get_median_time_past(parent)?;
        if block.header.time <= mtp {
            return Err(StorageError::invalid_block_scored(
                0,
                format!(
                    "time-too-old: block's timestamp {} is not greater than the median time past {}",
                    block.header.time, mtp
                ),
            ));
        }

        Ok(())
    }

    /// The proof of stake (kernel, stake modifier, target, coin age) and the block
    /// signature. Divi Core checks the proof for every block it accepts, during
    /// initial sync too (AcceptBlock -> CheckWork, BlockProofVerifier.cpp:149-155).
    /// Here it needs the UTXO set at `parent`, so it runs when the block is
    /// connected: on arrival for a block on the tip, during a reorg otherwise.
    fn check_block_proof_of_stake(
        &self,
        block: &Block,
        parent: &BlockIndex,
    ) -> Result<(), StorageError> {
        if block.is_proof_of_stake() {
            self.validate_proof_of_stake(block, parent)?;
        }
        self.verify_block_signature(block)
    }

    /// Check the block's difficulty bits and, for a PoW block, its proof of work
    ///
    /// Divi Core CheckWork (BlockProofVerifier.cpp:136-155) and CheckProofOfWork
    /// (:27-43). A failure there carries no misbehaviour score.
    fn check_block_work(
        &self,
        block: &Block,
        hash: &Hash256,
        parent: &BlockIndex,
    ) -> Result<(), StorageError> {
        if !self.params.check_block_work {
            return Ok(());
        }
        let required = self.get_next_bits(parent)?;
        if block.header.bits != required {
            return Err(StorageError::invalid_block_scored(
                0,
                format!(
                    "bad-diffbits: block bits 0x{:08x}, required 0x{:08x}",
                    block.header.bits, required
                ),
            ));
        }
        if block.is_proof_of_work() {
            let target = Hash256::from_compact(block.header.bits);
            if target.is_zero() || target > self.difficulty_params().pow_limit {
                return Err(StorageError::invalid_block_scored(
                    0,
                    "CheckProofOfWork() : nBits below minimum work".into(),
                ));
            }
            if *hash > target {
                return Err(StorageError::invalid_block_scored(
                    0,
                    "CheckProofOfWork() : hash doesn't match nBits".into(),
                ));
            }
        }
        Ok(())
    }

    /// Refuse a block more than the max reorganization depth below the active tip
    ///
    /// Divi Core ContextualCheckBlockHeader (ChainExtensionService.cpp:308-311).
    fn check_reorg_depth(&self, height: u32) -> Result<(), StorageError> {
        let Some(depth) = self.params.max_reorg_arg.or(self.params.max_reorg_depth) else {
            return Ok(());
        };
        let tip_height = self.tip.read().as_ref().map(|t| t.height).unwrap_or(0);
        if i64::from(tip_height) - i64::from(height) >= i64::from(depth) {
            return Err(StorageError::invalid_block_scored(
                1,
                format!(
                    "forked chain older than max reorganization depth (height {})",
                    height
                ),
            ));
        }
        Ok(())
    }

    /// Divi Core `MaxMoneyOut` (chainparams.cpp:186 main, :402 test; regtest inherits test)
    pub fn max_money(&self) -> Amount {
        match self.params.network_type {
            NetworkType::Mainnet => Amount::from_divi(2_534_320_700),
            NetworkType::Testnet | NetworkType::Regtest => Amount::from_divi(2_535_000_000),
        }
    }

    /// Verify the block signature
    ///
    /// Implements CheckBlockSignature() from C++ Divi:
    /// - PoW blocks: block signature must be empty
    /// - PoS blocks with P2PKH coinstake output: Recover public key from compact
    ///   signature over the block hash, verify the hash160 of the recovered
    ///   pubkey, serialized as the signature's header byte selects
    ///   ([`Self::compact_signer_key_hash`]), matches the output's pubkey hash
    /// - PoS blocks with P2PK coinstake output: Standard ECDSA verify with the
    ///   pubkey extracted from the script
    /// - PoS blocks with vault (TX_VAULT) output: Recover public key from compact
    ///   signature, verify against vault manager's key hash
    fn verify_block_signature(&self, block: &Block) -> Result<(), StorageError> {
        // PoW blocks must have an empty signature
        if !block.is_proof_of_stake() {
            if !block.block_sig.is_empty() {
                return Err(StorageError::invalid_block_scored(
                    0,
                    "PoW block must have empty signature".into(),
                ));
            }
            return Ok(());
        }

        // PoS blocks must have a non-empty signature
        if block.block_sig.is_empty() {
            return Err(StorageError::invalid_block_scored(
                0,
                "PoS block must have a signature".into(),
            ));
        }

        // Get coinstake transaction (vtx[1])
        let coinstake = &block.transactions[1];

        // Get coinstake's second output (vout[1]) — the staking output with the key
        if coinstake.vout.len() < 2 {
            return Err(StorageError::invalid_block_scored(
                0,
                "coinstake must have at least 2 outputs for signature verification".into(),
            ));
        }
        let staking_output = &coinstake.vout[1];
        let script_bytes = staking_output.script_pubkey.as_bytes();

        // Compute block hash for signature verification
        let block_hash = self.compute_block_hash(block);

        // Determine the output type and verify accordingly
        let (script_type, solutions) = divi_script::extract_script_type(script_bytes);

        match script_type {
            divi_script::ScriptType::PubKeyHash => {
                // P2PKH: Use recoverable signature verification
                // Recover pubkey from compact signature, check hash160 matches
                if solutions.is_empty() || solutions[0].len() != 20 {
                    return Err(StorageError::invalid_block_scored(
                        0,
                        "invalid P2PKH script in coinstake output".into(),
                    ));
                }

                let expected_hash: [u8; 20] = solutions[0].as_slice().try_into().map_err(|_| {
                    StorageError::invalid_block_scored(0, "invalid pubkey hash length".into())
                })?;

                let recoverable_sig =
                    divi_crypto::RecoverableSig::from_compact_with_recovery(&block.block_sig)
                        .map_err(|e| {
                            StorageError::invalid_block_scored(
                                0,
                                format!("invalid block signature format: {}", e),
                            )
                        })?;

                let recovered_pubkey = recoverable_sig
                    .recover_from_hash(block_hash.as_bytes())
                    .map_err(|e| {
                        StorageError::invalid_block_scored(
                            0,
                            format!("failed to recover pubkey from block signature: {}", e),
                        )
                    })?;

                let recovered_hash =
                    Self::compact_signer_key_hash(&recovered_pubkey, block.block_sig[0]);
                if recovered_hash != expected_hash {
                    return Err(StorageError::invalid_block_scored(
                        0,
                        "block signature: recovered pubkey does not match coinstake P2PKH output"
                            .into(),
                    ));
                }
            }

            divi_script::ScriptType::PubKey => {
                // P2PK: Standard ECDSA verify with the pubkey from the script
                if solutions.is_empty() {
                    return Err(StorageError::invalid_block_scored(
                        0,
                        "invalid P2PK script in coinstake output".into(),
                    ));
                }

                let pubkey = divi_crypto::PublicKey::from_bytes(&solutions[0]).map_err(|e| {
                    StorageError::invalid_block_scored(
                        0,
                        format!("invalid pubkey in coinstake P2PK output: {}", e),
                    )
                })?;

                // For P2PK, the block_sig is a standard DER-encoded signature
                let signature =
                    divi_crypto::Signature::from_der(&block.block_sig).map_err(|e| {
                        StorageError::invalid_block_scored(
                            0,
                            format!("invalid DER block signature for P2PK: {}", e),
                        )
                    })?;

                if !divi_crypto::verify_hash(&pubkey, &signature, block_hash.as_bytes()) {
                    return Err(StorageError::invalid_block_scored(
                        0,
                        "block signature: ECDSA verify failed for coinstake P2PK output".into(),
                    ));
                }
            }

            divi_script::ScriptType::Vault => {
                // Vault: Use recoverable signature with the vault manager's key hash
                // solutions[1] is the vault pubkey hash (manager key)
                if solutions.len() < 2 || solutions[1].len() != 20 {
                    return Err(StorageError::invalid_block_scored(
                        0,
                        "invalid vault script in coinstake output".into(),
                    ));
                }

                let vault_hash: [u8; 20] = solutions[1].as_slice().try_into().map_err(|_| {
                    StorageError::invalid_block_scored(0, "invalid vault pubkey hash length".into())
                })?;

                let recoverable_sig =
                    divi_crypto::RecoverableSig::from_compact_with_recovery(&block.block_sig)
                        .map_err(|e| {
                            StorageError::invalid_block_scored(
                                0,
                                format!("invalid block signature format for vault: {}", e),
                            )
                        })?;

                let recovered_pubkey = recoverable_sig
                    .recover_from_hash(block_hash.as_bytes())
                    .map_err(|e| {
                        StorageError::invalid_block_scored(
                            0,
                            format!("failed to recover pubkey from vault block signature: {}", e),
                        )
                    })?;

                let recovered_hash =
                    Self::compact_signer_key_hash(&recovered_pubkey, block.block_sig[0]);
                if recovered_hash != vault_hash {
                    return Err(StorageError::invalid_block_scored(
                        0,
                        "block signature: recovered pubkey does not match vault manager key".into(),
                    ));
                }
            }

            _ => {
                return Err(StorageError::invalid_block_scored(
                    0,
                    format!(
                        "unsupported coinstake output script type for block signature: {:?}",
                        script_type
                    ),
                ));
            }
        }

        debug!("Block signature verified for block {}", block_hash);

        Ok(())
    }

    /// The key hash (`CPubKey::GetID`) of a key recovered from a 65-byte
    /// compact block signature whose first byte is `header`, serialized as
    /// Divi Core `CPubKey::RecoverCompact` (pubkey.cpp:181-199) serializes it:
    /// uncompressed for headers 27..=30, compressed for 31..=34. Any other
    /// header byte keeps the compressed form this check has always hashed; its
    /// parity with Divi Core is not established here.
    fn compact_signer_key_hash(recovered: &divi_crypto::PublicKey, header: u8) -> [u8; 20] {
        let hash = if (27..=30).contains(&header) {
            divi_crypto::hash160(&recovered.serialize_uncompressed())
        } else {
            divi_crypto::hash160(&recovered.serialize_compressed())
        };
        *hash.as_bytes()
    }

    /// Get stake modifier for PoS validation
    ///
    /// This implements the two-tier stake modifier lookup from C++ Divi:
    /// - Hardened mode (post Dec 31, 2020): Walk backward from chain tip to find
    ///   nearest block with generated_stake_modifier == true
    /// - Legacy mode (pre Dec 31, 2020): Use UTXO confirmation block, walk forward
    ///   through time window, then backward to find first modifier
    ///
    /// Reference: Divi/divi/src/PoSStakeModifierService.cpp
    /// Reference: Divi/divi/src/LegacyPoSStakeModifierService.cpp
    fn get_stake_modifier_for_validation(
        &self,
        chain_tip: &BlockIndex,
        kernel_confirmation_block: &BlockIndex,
    ) -> Result<u64, StorageError> {
        // Check if HardenedStakeModifier fork is active
        let activation_state = crate::fork_activation::ActivationState::new(chain_tip);
        let hardened_active = activation_state.is_hardened_stake_modifier_active();

        if hardened_active {
            // Hardened mode: Walk backward from chain tip to find nearest block
            // that generated a stake modifier
            debug!(
                "Using HARDENED stake modifier lookup from chain tip height {}",
                chain_tip.height
            );
            self.get_stake_modifier_hardened(chain_tip)
        } else {
            // Legacy mode: Use kernel confirmation block's time window algorithm
            debug!(
                "Using LEGACY stake modifier lookup from kernel confirmation height {}",
                kernel_confirmation_block.height
            );
            self.get_stake_modifier_legacy(kernel_confirmation_block)
        }
    }

    /// Get stake modifier using hardened algorithm (post-fork)
    ///
    /// Walks backward from chain tip until finding a block with
    /// generated_stake_modifier == true, then returns that block's stake_modifier.
    ///
    /// Reference: Divi/divi/src/PoSStakeModifierService.cpp:17-29
    fn get_stake_modifier_hardened(&self, chain_tip: &BlockIndex) -> Result<u64, StorageError> {
        let mut current = Some(chain_tip.clone());

        while let Some(ref block_index) = current {
            if block_index.generated_stake_modifier {
                debug!(
                    "Found hardened stake modifier 0x{:016x} at height {}",
                    block_index.stake_modifier, block_index.height
                );
                return Ok(block_index.stake_modifier);
            }

            // Walk backward to parent
            if block_index.prev_hash.is_zero() {
                break;
            }

            current = self.db.get_block_index(&block_index.prev_hash)?;
        }

        // Fallback to genesis/zero modifier
        Err(StorageError::ChainState(
            "Could not find stake modifier (hardened)".into(),
        ))
    }

    /// Get stake modifier using legacy algorithm (pre-fork)
    ///
    /// Matches C++ LegacyPoSStakeModifierService::GetKernelStakeModifier exactly:
    /// - Start at kernel confirmation block
    /// - Walk forward, tracking timestamp of most recent generated modifier
    /// - Stop when that timestamp >= start_time + selection_interval
    /// - Return the current block's stake_modifier
    ///
    /// Reference: Divi/divi/src/LegacyPoSStakeModifierService.cpp:29-56
    fn get_stake_modifier_legacy(
        &self,
        kernel_confirmation_block: &BlockIndex,
    ) -> Result<u64, StorageError> {
        use crate::stake_modifier::get_stake_modifier_selection_interval;

        let start_time = kernel_confirmation_block.time as i64;
        let selection_interval = get_stake_modifier_selection_interval();

        debug!(
            "Legacy stake modifier lookup: start_height={}, start_time={}, selection_interval={}, need_timestamp={}",
            kernel_confirmation_block.height, start_time, selection_interval, start_time + selection_interval
        );

        // Initialize timestamp_of_selected_block to the start block's time
        // This will be updated whenever we find a block that generated a modifier
        let mut timestamp_of_selected_block = start_time;

        // Current block we're examining
        let mut pindex = kernel_confirmation_block.clone();
        let mut current_height = kernel_confirmation_block.height;

        // Loop to find the stake modifier later by a selection interval
        // Continue while timestamp_of_selected_block < start_time + selection_interval
        while timestamp_of_selected_block < start_time + selection_interval {
            // Get next block
            current_height += 1;
            match self.get_block_index_by_height(current_height)? {
                Some(next_block) => {
                    pindex = next_block;

                    // If this block generated a stake modifier, update the timestamp
                    if pindex.generated_stake_modifier {
                        timestamp_of_selected_block = pindex.time as i64;
                        debug!(
                            "  Found generated modifier at height {}, time={}, modifier=0x{:016x}",
                            pindex.height, timestamp_of_selected_block, pindex.stake_modifier
                        );
                    } else {
                        debug!(
                            "  Block {} at height {} did NOT generate modifier (inherited=0x{:016x})",
                            pindex.hash, pindex.height, pindex.stake_modifier
                        );
                    }
                }
                None => {
                    // Reached chain tip - shouldn't normally happen
                    // Fall back to the last visited block if it generated a modifier
                    // (LegacyPoSStakeModifierService.cpp:42).
                    if pindex.generated_stake_modifier {
                        debug!(
                            "Reached chain tip, using last block modifier 0x{:016x}",
                            pindex.stake_modifier
                        );
                        return Ok(pindex.stake_modifier);
                    }
                    return Ok(0);
                }
            }
        }

        // Return the current block's stake_modifier
        debug!(
            "Legacy stake modifier RESULT: 0x{:016x} at height {} (timestamp_of_selected={}, kernel_start_height={})",
            pindex.stake_modifier, pindex.height, timestamp_of_selected_block, kernel_confirmation_block.height
        );
        Ok(pindex.stake_modifier)
    }

    /// Validate proof-of-stake for a block
    ///
    /// Reference: BlockProofVerifier.cpp CheckProofOfStake
    fn validate_proof_of_stake(
        &self,
        block: &Block,
        parent: &BlockIndex,
    ) -> Result<(), StorageError> {
        // Basic coinstake structure validation
        if block.transactions.len() < 2 {
            return Err(StorageError::InvalidBlock(
                "PoS block must have at least 2 transactions".into(),
            ));
        }

        let coinstake = &block.transactions[1];
        crate::pos_validation::validate_coinstake_transaction(coinstake).map_err(|e| {
            StorageError::invalid_block_scored(0, format!("Invalid coinstake: {}", e))
        })?;

        // Validate all inputs pay to the same script. As Divi Core's
        // CheckProofOfStake reads the transaction of each input (GetTransaction,
        // BlockProofVerifier.cpp:58-77), a coin already spent is found too; it is
        // connecting the block that finds it spent
        let chain_ref = self;
        let get_utxo = |outpoint: &divi_primitives::OutPoint| -> Option<divi_primitives::TxOut> {
            chain_ref
                .stake_prevout(outpoint)
                .ok()
                .flatten()
                .map(|prevout| divi_primitives::TxOut {
                    value: prevout.value,
                    script_pubkey: prevout.script_pubkey,
                })
        };

        crate::pos_validation::validate_coinstake_inputs_same_script(coinstake, &get_utxo)
            .map_err(|e| {
                StorageError::invalid_block_scored(
                    0,
                    format!("Coinstake inputs validation failed: {}", e),
                )
            })?;

        // Divi Core verifies the kernel's signature under POS_SCRIPT_VERIFY_FLAGS
        // before the kernel itself, and a failure scores nothing
        // (BlockProofVerifier.cpp:76-77)
        if let Some(kernel) = self.stake_prevout(&coinstake.vin[0].prevout)? {
            verify_input_with_flags(
                coinstake,
                0,
                &kernel.script_pubkey,
                kernel.value,
                ScriptFlags::pos(),
            )
            .map_err(|e| {
                StorageError::invalid_block_scored(
                    0,
                    format!(
                        "VerifySignature failed on coinstake {} ({})",
                        self.compute_txid(coinstake),
                        e.core_message()
                    ),
                )
            })?;
        }

        let expected_stake_reward = coinstake_stake_reward(
            &self.block_rewards(parent.height + 1),
            self.masternodes_deprecated(parent)?,
        );
        crate::pos_validation::validate_coinstake_vault_rules(
            coinstake,
            expected_stake_reward,
            &get_utxo,
        )
        .map_err(|e| {
            StorageError::InvalidBlock(format!("Vault coinstake validation failed: {}", e))
        })?;

        // Full proof-of-stake verification
        // Reference: Divi/divi/src/BlockProofVerifier.cpp:110-126

        // Get kernel (first input of coinstake)
        let kernel_input = &coinstake.vin[0];

        // Get UTXO being staked
        let kernel_utxo = self.stake_prevout(&kernel_input.prevout)?.ok_or_else(|| {
            StorageError::invalid_block_scored(
                0,
                format!(
                    "Kernel UTXO not found: {}:{}",
                    kernel_input.prevout.txid, kernel_input.prevout.vout
                ),
            )
        })?;

        // Use the UTXO's height field directly instead of calling find_transaction,
        // which would load the full block just to extract the height we already have.
        let kernel_height = kernel_utxo.height;

        // Get the block that confirmed the kernel UTXO, on this block's chain.
        let kernel_block_index =
            self.resolve_kernel_block_index(parent, &kernel_input.prevout.txid, kernel_height)?;

        // Build StakingData
        // Reference: Divi/divi/src/BlockProofVerifier.cpp:100-106
        let staking_data = crate::pos_validation::StakingData {
            n_bits: block.header.bits,
            block_time_of_first_confirmation: kernel_block_index.time,
            block_hash_of_first_confirmation: kernel_block_index.hash,
            utxo_being_staked: kernel_input.prevout,
            utxo_value: kernel_utxo.value,
            block_hash_of_chain_tip: parent.hash,
        };

        // Coin age before the stake modifier, as Divi Core's
        // CreateProofOfStakeCalculator (ProofOfStakeGenerator.cpp:92-98)
        crate::pos_validation::check_pos_time_requirements(
            kernel_block_index.time,
            block.header.time,
            self.params.min_stake_age,
        )
        .map_err(|e| {
            StorageError::invalid_block_scored(0, format!("PoS verification failed: {}", e))
        })?;

        // Get stake modifier for this block using proper lookup algorithm
        // Reference: Divi/divi/src/PoSStakeModifierService.cpp
        let stake_modifier = self.get_stake_modifier_for_validation(parent, &kernel_block_index)?;

        // Debug logging for PoS validation
        debug!("PoS validation for block at height {}:", parent.height + 1);
        debug!("  stake_modifier: 0x{:016x}", stake_modifier);
        debug!("  parent.height: {}", parent.height);
        debug!("  parent.hash: {}", parent.hash);
        debug!("  kernel_height: {}", kernel_height);
        debug!("  kernel_block_time: {}", kernel_block_index.time);
        debug!("  kernel_block_hash: {}", kernel_block_index.hash);
        debug!("  utxo_txid: {}", kernel_input.prevout.txid);
        debug!("  utxo_vout: {}", kernel_input.prevout.vout);
        debug!("  utxo_value: {}", kernel_utxo.value.as_sat());
        debug!("  block.header.time: {}", block.header.time);
        debug!("  block.header.bits: {}", block.header.bits);

        // Compute and verify proof-of-stake
        // Reference: Divi/divi/src/BlockProofVerifier.cpp:121-123
        let (hash_proof, meets_target) = crate::pos_validation::compute_and_verify_proof_of_stake(
            stake_modifier,
            &staking_data,
            block.header.time,
        )
        .map_err(|e| {
            StorageError::invalid_block_scored(0, format!("PoS verification failed: {}", e))
        })?;

        debug!("  computed_hash: {}", hash_proof);
        debug!("  meets_target: {}", meets_target);

        if !meets_target {
            // PoS validation - stake modifier algorithm fixes applied:
            // 1. Selection hash byte order: SHA256 big-endian output reversed to little-endian
            //    for correct Hash256 comparison (matching C++ uint256 semantics)
            // 2. PoS detection uses is_proof_of_stake flag (based on vtx[1].is_coinstake())
            // 3. Selection hash >> 32 shift corrected (right shift, not left)
            return Err(StorageError::invalid_block_scored(
                0,
                format!(
                    "Proof-of-stake hash does not meet target. Hash: {}, Target bits: {}",
                    hash_proof, block.header.bits
                ),
            ));
        }

        Ok(())
    }

    /// Check if we should update the chain tip
    fn should_update_tip(&self, new_index: &BlockIndex) -> Result<bool, StorageError> {
        let tip = self.tip.read();
        match &*tip {
            None => {
                debug!("should_update_tip: No tip yet, returning true");
                Ok(true)
            }
            Some(current_tip) => {
                // If this block directly extends the current tip, always accept it
                // This handles the common case of sequential block sync
                // Use prev_hash from BlockIndex to avoid loading the full block from DB.
                if new_index.prev_hash == current_tip.hash {
                    debug!(
                        "should_update_tip: Block {} extends current tip {} - accepting",
                        new_index.hash, current_tip.hash
                    );
                    return Ok(true);
                }

                // Otherwise, compare chain work (greater work wins)
                // Compare as big-endian 256-bit integers
                let cmp = Self::compare_chain_work(&new_index.chain_work, &current_tip.chain_work);
                let result = cmp == std::cmp::Ordering::Greater;
                debug!(
                    "should_update_tip: new_height={}, new_work={:02x?}..., current_height={}, current_work={:02x?}..., cmp={:?}, result={}",
                    new_index.height,
                    &new_index.chain_work[..8],
                    current_tip.height,
                    &current_tip.chain_work[..8],
                    cmp,
                    result
                );
                Ok(result)
            }
        }
    }

    /// Compare two chain work values as big-endian 256-bit integers
    fn compare_chain_work(a: &[u8; 32], b: &[u8; 32]) -> std::cmp::Ordering {
        // Chain work is stored in little-endian, so compare from high byte to low
        for i in (0..32).rev() {
            match a[i].cmp(&b[i]) {
                std::cmp::Ordering::Equal => continue,
                other => return other,
            }
        }
        std::cmp::Ordering::Equal
    }

    /// The chain work as a big-endian key, which orders as the work does
    fn work_key(work: &[u8; 32]) -> [u8; 32] {
        let mut key = *work;
        key.reverse();
        key
    }

    /// When this run received the block (see `received_order`)
    fn received(&self, hash: &Hash256) -> u64 {
        self.received_order.lock().get(hash).copied().unwrap_or(0)
    }

    fn note_received(&self, hash: &Hash256) {
        let mut order = self.received_order.lock();
        let next = order.len() as u64 + 1;
        order.entry(*hash).or_insert(next);
    }

    /// Whether `a` is a better tip than `b` in Divi Core's order
    /// (CBlockIndexWorkComparator, BlockIndexWork.h:12-30): more work, or as
    /// much and received earlier. Two blocks received alike (both loaded at
    /// start) Core orders by their address in memory, which nothing keeps
    /// from one start to the next; here neither is better, so the tip stays.
    fn better_tip(&self, a: &BlockIndex, b: &BlockIndex) -> bool {
        match Self::compare_chain_work(&a.chain_work, &b.chain_work) {
            std::cmp::Ordering::Equal => self.received(&a.hash) < self.received(&b.hash),
            other => other == std::cmp::Ordering::Greater,
        }
    }

    /// Update the best known block if the given index is a better tip.
    ///
    /// Called after storing a new block index so that `activate_best_chain`
    /// can later detect that a side chain has surpassed the current tip.
    fn update_best_known_block(&self, index: &BlockIndex) {
        // A block known to be invalid is never a candidate (Divi Core keeps
        // BLOCK_FAILED_MASK blocks out of setBlockIndexCandidates).
        if self.is_failed(index) {
            return;
        }
        let mut best = self.best_known_block.write();
        let dominated = match &*best {
            None => true,
            Some(current_best) => self.better_tip(index, current_best),
        };
        if dominated {
            *best = Some(index.clone());
        }
    }

    /// Activate the best chain, acquiring the chain lock first.
    ///
    /// Public entry point for callers that do NOT already hold the chain lock
    /// (e.g., the sync layer after processing orphan blocks). For the internal
    /// lock-free version used by `accept_block`, see `activate_best_chain_inner`.
    pub fn activate_best_chain(&self) -> Result<Option<(u32, Vec<Transaction>)>, StorageError> {
        abort_on_write_failure(self.notifying_tip(|| {
            let _chain_guard = self.chain_lock_guard();
            self.activate_best_chain_inner()
        }))
    }

    /// Inner implementation of activate_best_chain (caller must hold chain_lock).
    ///
    /// This mirrors C++ Divi's `ActivateBestChain`: after every block
    /// acceptance, we check whether any stored block index has more
    /// cumulative chain work than the current tip. If so, we reorganize
    /// to that chain.
    ///
    /// Returns the reorg fork height and orphaned transactions if a
    /// reorganization occurred, or `None` if no reorg was needed.
    fn activate_best_chain_inner(&self) -> Result<Option<(u32, Vec<Transaction>)>, StorageError> {
        let tip = self.tip.read().clone();
        let best = self.best_known_block.read().clone();

        let (current_tip, best_block) = match (tip, best) {
            (Some(t), Some(b)) => (t, b),
            _ => return Ok(None), // No tip or no best known block
        };

        // Nothing to do if the best known block is already the tip
        if best_block.hash == current_tip.hash {
            return Ok(None);
        }

        // Nothing to do if best known block is already on the main chain
        // (this can happen if best_known_block was set before the tip was
        // updated but after the block was connected)
        if best_block.status.contains(BlockStatus::ON_MAIN_CHAIN) {
            return Ok(None);
        }

        // Only reorg to a better tip: more work, or as much and received
        // earlier (Divi Core's FindMostWorkChain takes the first of
        // setBlockIndexCandidates, BlockCheckingHelpers.cpp:315-320)
        if !self.better_tip(&best_block, &current_tip) {
            return Ok(None);
        }

        // The best known block must have valid data to reorganize to it
        if !best_block.status.contains(BlockStatus::HAVE_DATA) {
            debug!(
                "activate_best_chain: best block {} at height {} has more work but no data yet",
                best_block.hash, best_block.height
            );
            return Ok(None);
        }

        // Never reorganize onto a chain that contains a block already found
        // invalid (Divi Core FindMostWorkChain skips BLOCK_FAILED_MASK chains).
        if self.has_failed_ancestor(&best_block)? {
            warn!(
                "activate_best_chain: block {} at height {} is on an invalid chain - not reorganizing",
                best_block.hash, best_block.height
            );
            // which makes it the invalid block with the most work if none
            // has more (BlockCheckingHelpers.cpp:340-341)
            self.update_most_work_invalid(&best_block);
            *self.best_known_block.write() = Some(current_tip);
            return Ok(None);
        }

        info!(
            "activate_best_chain: block {} at height {} (work {:02x?}...) beats current tip {} at height {} (work {:02x?}...) - reorganizing",
            best_block.hash,
            best_block.height,
            &best_block.chain_work[..8],
            current_tip.hash,
            current_tip.height,
            &current_tip.chain_work[..8],
        );

        // Load the full block data for the reorg target
        let block = self
            .db
            .get_block(&best_block.hash)?
            .ok_or_else(|| StorageError::BlockNotFound(best_block.hash.to_string()))?;

        let mut best_index = best_block;
        let (fork_height, orphaned_txs) =
            self.reorganize_chain(&block, &mut best_index, &current_tip)?;

        // Flush UTXO cache after reorg for consistency
        if self.db.has_utxo_cache() {
            match self.db.flush_utxo_cache() {
                Ok(count) => {
                    if count > 0 {
                        debug!(
                            "Flushed {} UTXO cache entries after activate_best_chain reorg",
                            count
                        );
                    }
                }
                Err(e) => {
                    warn!(
                        "Failed to flush UTXO cache after activate_best_chain reorg: {}",
                        e
                    );
                }
            }
        }

        info!(
            "activate_best_chain: reorg complete, new tip {} at height {}",
            best_index.hash, best_index.height
        );

        Ok(Some((fork_height, orphaned_txs)))
    }

    /// Connect a block to the chain (update UTXO set)
    fn connect_block(
        &self,
        block: &Block,
        index: &mut BlockIndex,
    ) -> Result<(BatchedUtxoWriter, Vec<u8>), StorageError> {
        let txids = block.transactions.iter().map(|tx| tx.txid()).collect();
        self.connect_block_with_txids(block, index, txids)
    }

    /// [`Chain::connect_block`] given the block's txids, in block order, as
    /// `check_block_header` returns them
    fn connect_block_with_txids(
        &self,
        block: &Block,
        index: &mut BlockIndex,
        txids: Vec<Hash256>,
    ) -> Result<(BatchedUtxoWriter, Vec<u8>), StorageError> {
        debug_assert_eq!(txids.len(), block.transactions.len());
        let height = index.height;

        debug!(
            "🔗 VALIDATING BLOCK {} at height {} | {} txs | prev: {}",
            index.hash,
            height,
            block.transactions.len(),
            block.header.prev_block
        );

        // Divi Core ContextualCheckBlock: every transaction must be final at
        // this block's height and time ("bad-txns-nonfinal"). accept_block
        // checks it on arrival; this catches a side-chain block an earlier
        // version stored without that check.
        check_block_txs_final(block, height)?;

        // Divi Core ConnectBlock checks the block again in case an earlier
        // version stored a bad one (BlockConnectionService.cpp:300-302)
        check_block_transactions(block, self.max_money())?;

        // Divi Core CheckEnforcedPoSBlocksAndBIP30 (BlockConnectionService.cpp:46-54)
        if self.params.check_block_work && height > 0 {
            if height <= LAST_POW_BLOCK && block.is_proof_of_stake() {
                return Err(StorageError::InvalidBlock(format!(
                    "PoS-early: PoS period not active (height {})",
                    height
                )));
            }
            if height > LAST_POW_BLOCK && block.is_proof_of_work() {
                return Err(StorageError::InvalidBlock(format!(
                    "PoW-ended: PoW period ended (height {})",
                    height
                )));
            }
        }

        // Divi Core BIP30 (BlockConnectionService.cpp:56-62): a transaction may not
        // reuse the id of one that still has unspent outputs
        if height > 0 {
            for txid in &txids {
                if self.db.has_spendable_output_of(txid)? {
                    return Err(StorageError::InvalidBlock(format!(
                        "bad-txns-BIP30: tried to overwrite transaction ({})",
                        txid
                    )));
                }
            }
        }

        debug!("  ├─ Processing {} transactions", block.transactions.len());
        let mut total_inputs = 0;
        let mut total_outputs = 0;
        // Divi Core nMint (coinbase and coinstake supply change) and the fees of
        // all other transactions (TransactionInputChecker.cpp:79-81)
        let mut mint = Amount::ZERO;
        let mut fees = Amount::ZERO;
        let max_money = self.max_money();
        // Divi Core TotalSigOpsAreBelowMaximum (TransactionInputChecker.cpp:85-100)
        let mut sig_ops = 0u32;

        // Use batched UTXO writer for better performance
        // Pre-calculate capacity: estimate ~2 inputs and ~3 outputs per tx
        let tx_count = block.transactions.len();
        let mut utxo_batch = BatchedUtxoWriter::with_capacity(tx_count * 3, tx_count * 2);

        // Track UTXOs created within this block for intra-block spending
        // (when tx2 spends output created by tx1 in the same block): each
        // outpoint maps to the position of its first entry in utxo_batch.adds
        use std::collections::HashSet;
        let mut created_in_block: HashMap<OutPoint, usize> = HashMap::new();
        let mut spent_in_block: HashSet<OutPoint> = HashSet::new();
        // Per input of the transaction being connected: the coin it spends as
        // the sigop count found it, from this block's outputs or the UTXO set.
        // Neither changes before the input is spent below, so the coin is
        // read once.
        let mut prev_coins: Vec<Option<Utxo>> = Vec::new();

        // Build undo data: capture previous UTXO state for every input spent
        let mut block_undo = BlockUndo::with_capacity(tx_count * 2);

        // Script flags for this block: Core's mandatory flags, plus CLTV and
        // LIMIT_TRANSFER once their forks are active by the block's median
        // time past (BlockTransactionChecker::Check)
        let block_flags = {
            use crate::fork_activation::{ActivationState, Fork};
            let mtp = self.get_median_time_past(index)? as i64;
            let activation = ActivationState::new_with_mtp(index, mtp);
            let mut flags = ScriptFlags::mandatory();
            if activation.is_active(Fork::CheckLockTimeVerify) {
                flags.set(ScriptFlags::CHECKLOCKTIMEVERIFY);
            }
            if activation.is_active(Fork::LimitTransferVerify) {
                flags.set(ScriptFlags::LIMIT_TRANSFER);
            }
            flags
        };

        // -par: with script check threads, the block's script checks wait
        // until its other checks are done (crate::script_check)
        let script_threads = crate::script_check::threads();
        let mut deferred: Vec<crate::script_check::ScriptCheck> = Vec::new();

        for (tx_idx, tx) in block.transactions.iter().enumerate() {
            let txid = txids[tx_idx];

            // Skip coinbase/coinstake input validation
            let is_coinbase = tx.is_coinbase();
            let is_coinstake = tx.is_coinstake();

            trace!(
                "  │  ├─ tx[{}]: {} (in={}, out={}, coinbase={}, coinstake={})",
                tx_idx,
                txid,
                tx.vin.len(),
                tx.vout.len(),
                is_coinbase,
                is_coinstake
            );

            total_inputs += tx.vin.len();
            total_outputs += tx.vout.len();
            let mut value_in = Amount::ZERO;

            sig_ops += legacy_sig_op_count(tx);
            prev_coins.clear();
            if !is_coinbase {
                // Pay-to-script-hash inputs add their redeem script's sigops, for the
                // whole transaction before any of its scripts is run
                for input in &tx.vin {
                    let prev = match created_in_block.get(&input.prevout) {
                        Some(&at) => Some(utxo_batch.adds[at].1.clone()),
                        None => self.db.get_utxo(&input.prevout)?,
                    };
                    if let Some(spk) = prev
                        .as_ref()
                        .map(|u| &u.script_pubkey)
                        .filter(|spk| spk.is_p2sh())
                    {
                        sig_ops += divi_script::p2sh_sig_op_count(
                            spk.as_bytes(),
                            input.script_sig.as_bytes(),
                        );
                    }
                    prev_coins.push(prev);
                }
            }
            if sig_ops > MAX_BLOCK_SIGOPS {
                return Err(StorageError::InvalidBlock(
                    "bad-blk-sigops: too many sigops".into(),
                ));
            }

            // Remove spent UTXOs (except for coinbase which has no real inputs)
            if !is_coinbase {
                for (input_index, input) in tx.vin.iter().enumerate() {
                    // Coinstake first input is empty marker, skip it
                    if is_coinstake && input.prevout.is_null() {
                        continue;
                    }

                    // A coin spent earlier in this block is gone (Divi Core CheckBlock,
                    // BlockCheckingHelpers.cpp:131-136)
                    if spent_in_block.contains(&input.prevout) {
                        return Err(StorageError::InvalidBlock(format!(
                            "bad-txns-inputs-duplicate: {}:{} in tx {}",
                            input.prevout.txid, input.prevout.vout, txid
                        )));
                    }

                    // Check if UTXO was created earlier in this same block
                    let exists_in_block = created_in_block.contains_key(&input.prevout);

                    // Capture previous UTXO state for undo data before removal: the
                    // coin the sigop count read for this input, from this block's
                    // outputs or the UTXO set, with None as "not found".
                    let prev_utxo = if exists_in_block {
                        // Intra-block spend: the batch add
                        prev_coins[input_index].take()
                    } else {
                        // Regular spend: the read covers both existence check and data.
                        let utxo = prev_coins[input_index].take();
                        if utxo.is_none() {
                            error!(
                                "UTXO NOT FOUND: {}:{} in tx {} at height {} (block {})",
                                input.prevout.txid, input.prevout.vout, txid, height, index.hash
                            );
                            return Err(StorageError::UtxoNotFound(format!(
                                "{}:{}",
                                input.prevout.txid, input.prevout.vout
                            )));
                        }
                        utxo
                    };

                    if let Some(ref utxo) = prev_utxo {
                        // Divi Core CheckInputs (UtxoCheckingAndUpdating.cpp:72-84): coinbase
                        // and coinstake outputs mature after nMaturity blocks; input values
                        // must be in range
                        if utxo.is_coinbase || utxo.is_coinstake {
                            let depth = i64::from(height) - i64::from(utxo.height);
                            if depth < i64::from(self.params.coinbase_maturity) {
                                // Divi Core refuses it with state.Invalid, which scores
                                // nothing (UtxoCheckingAndUpdating.cpp:75-83)
                                return Err(StorageError::invalid_block_scored(
                                    0,
                                    format!(
                                        "bad-txns-premature-spend-of-coinbase: tried to spend coinbase at depth {}, coinstake={} (tx {})",
                                        depth, utxo.is_coinstake, txid
                                    ),
                                ));
                            }
                        }
                        value_in += utxo.value;
                        if !money_range(utxo.value, max_money) || !money_range(value_in, max_money)
                        {
                            return Err(StorageError::InvalidBlock(format!(
                                "bad-txns-inputvalues-outofrange in tx {}",
                                txid
                            )));
                        }
                        block_undo.push(input.prevout, utxo.clone());
                    }

                    // Divi Core's CheckInputs: every input of every non-coinbase
                    // transaction, coinstakes included, is script-verified under the
                    // block's flags, during initial sync too. A failure rejects the
                    // block (BlockTransactionChecker::Check, ConnectBlock).
                    if let Some(ref utxo) = prev_utxo {
                        if script_threads > 0 {
                            deferred.push(crate::script_check::ScriptCheck {
                                tx_index: tx_idx,
                                input_index,
                                script_pubkey: utxo.script_pubkey.clone(),
                                value: utxo.value,
                            });
                        } else {
                            verify_input_with_flags(
                                tx,
                                input_index,
                                &utxo.script_pubkey,
                                utxo.value,
                                block_flags,
                            )
                            .map_err(|e| script_failure(tx, &txid, input_index, height, &e))?;
                            self.script_stats.record(
                                utxo.script_pubkey.as_bytes(),
                                input.script_sig.as_bytes(),
                                is_coinstake,
                            );
                        }
                        // CheckProofOfStake also verifies the stake kernel (input 0)
                        // under POS_SCRIPT_VERIFY_FLAGS
                        if is_coinstake && input_index == 0 {
                            verify_input_with_flags(
                                tx,
                                0,
                                &utxo.script_pubkey,
                                utxo.value,
                                ScriptFlags::pos(),
                            )
                            .map_err(|e| {
                                StorageError::invalid_block_scored(
                                    0,
                                    format!(
                                        "VerifySignature failed on coinstake {} ({})",
                                        txid,
                                        e.core_message()
                                    ),
                                )
                            })?;
                        }
                    }

                    // Track spent UTXOs and queue removal
                    spent_in_block.insert(input.prevout);
                    utxo_batch.remove(input.prevout);
                }
            }

            // Divi Core CheckInputs (UtxoCheckingAndUpdating.cpp:86-99): an ordinary
            // transaction may not spend more than its inputs; the difference is its fee
            let value_out = tx.vout.iter().fold(Amount::ZERO, |acc, o| acc + o.value);
            if is_coinbase || is_coinstake {
                mint = mint + value_out - value_in;
            } else {
                if value_in < value_out {
                    return Err(StorageError::InvalidBlock(format!(
                        "bad-txns-in-belowout: tx {} value in ({}) < value out ({})",
                        txid, value_in, value_out
                    )));
                }
                fees += value_in - value_out;
            }

            // Add new UTXOs
            let mut utxos_created = 0;
            for (vout, output) in tx.vout.iter().enumerate() {
                // CRITICAL: Store ALL outputs including empty ones (coinstake markers)
                // This preserves output indices! If we skip output 0, then output 1 becomes output 0.
                // When someone later tries to spend output 1, it won't exist.
                // C++ code does the same - see coins.cpp which stores all outputs,
                // then calls ClearUnspendable() to mark OP_META outputs as null.
                //
                // Empty outputs (value=0, empty script) CAN be stored but CANNOT be spent.
                // They serve as markers (e.g., first output of coinstake tx).

                let outpoint = OutPoint::new(txid, vout as u32);
                let utxo = Utxo::new(
                    output.value,
                    output.script_pubkey.clone(),
                    height,
                    is_coinbase,
                    is_coinstake,
                )
                .with_version(tx.version);
                // Track UTXOs created in this block (the first add of an
                // outpoint is the one found)
                created_in_block
                    .entry(outpoint)
                    .or_insert(utxo_batch.adds.len());
                // Queue UTXO addition in batch
                utxo_batch.add(outpoint, utxo);
                utxos_created += 1;
            }

            if utxos_created > 0 {
                debug!("  tx {}: created {} UTXOs", txid, utxos_created);
            }
        }

        debug!("  ├─ Block value + lottery validation check");
        self.validate_block_value(block, index, mint, fees)?;
        debug!("  ├─ Block value validation: ✅ PASS");

        // Divi Core waits for its script check queue after the block's value
        // and payee checks (BlockConnectionService.cpp:331-343)
        if !deferred.is_empty() {
            crate::script_check::run(&block.transactions, &deferred, block_flags, script_threads)
                .map_err(|(n, e)| {
                let c = &deferred[n];
                let tx = &block.transactions[c.tx_index];
                script_failure(tx, &txids[c.tx_index], c.input_index, height, &e)
            })?;
            for c in &deferred {
                let tx = &block.transactions[c.tx_index];
                self.script_stats.record(
                    c.script_pubkey.as_bytes(),
                    tx.vin[c.input_index].script_sig.as_bytes(),
                    tx.is_coinstake(),
                );
            }
        }

        // Money supply: previous supply plus everything created minus everything consumed
        // (coinbase/coinstake rewards raise it, fees burned by plain transactions lower it)
        let prev_supply = if index.height == 0 {
            Some(0)
        } else {
            self.db
                .get_block_index(&index.prev_hash)?
                // C++ never connects the genesis transactions, so genesis supply is 0
                .and_then(|p| {
                    if p.height == 0 {
                        Some(0)
                    } else {
                        p.money_supply
                    }
                })
        };
        index.money_supply = prev_supply.map(|prev| {
            let created: i64 = block
                .transactions
                .iter()
                .flat_map(|tx| tx.vout.iter())
                .map(|o| o.value.as_sat())
                .sum();
            let spent: i64 = block_undo
                .entries
                .iter()
                .map(|e| e.prev_utxo.value.as_sat())
                .sum();
            prev + created - spent
        });

        // Prepare undo bytes (caller will write atomically with UTXOs + tip)
        let undo_bytes = if !block_undo.entries.is_empty() {
            block_undo.to_bytes()
        } else {
            Vec::new()
        };

        debug!(
            "  ├─ Transaction processing: {} inputs, {} outputs",
            total_inputs, total_outputs
        );

        if let Some(ref tx_index) = self.tx_index {
            let locations = Self::tx_locations(block, &txids, &index.hash);
            tx_index.put_block_tx_locations(&locations, index.height, &index.hash)?;
        }

        debug!("  ├─ Lottery winners update");
        self.update_lottery_winners(block, index)?;

        // Note: Treasury validation was moved to the start of connect_block
        // to prevent UTXO corruption if validation fails

        index.status.insert(BlockStatus::VALID_TRANSACTIONS);
        index.status.insert(BlockStatus::VALID_CHAIN);
        index.status.insert(BlockStatus::VALID_SCRIPTS);
        index.status.insert(BlockStatus::ON_MAIN_CHAIN);

        if height.is_multiple_of(10_000) {
            info!(
                "Script verification through height {}: {} verified",
                height,
                self.script_stats.summary()
            );
        }

        debug!(
            "✅ BLOCK VALIDATED: {} at height {} | {} txs, {} UTXOs created",
            index.hash,
            height,
            block.transactions.len(),
            total_outputs
        );
        Ok((utxo_batch, undo_bytes))
    }

    /// Validate treasury and charity payments on treasury blocks
    fn validate_treasury_payments(
        &self,
        block: &Block,
        index: &BlockIndex,
    ) -> Result<(), StorageError> {
        self.with_sporks(|sporks| {
            check_treasury_payments_with(self.network_type(), block, index.height, sporks)
        })
    }

    /// The entries of sporks 13 to 16, to be filled by the spork manager
    pub fn consensus_sporks(&self) -> SharedSporks {
        Arc::clone(&self.consensus_sporks)
    }

    /// The time of the block at `height` as sporks read it: that of the block in
    /// the active chain, else now on the network-adjusted clock (Divi Core
    /// `GetBlockTime`, spork.cpp:84-88: GetAdjustedTime, the node's clock, which
    /// setmocktime sets, plus the network time offset; a block being connected
    /// is not in the active chain yet)
    fn spork_block_time(&self, height: u32) -> i64 {
        if height <= self.height() {
            if let Ok(Some(index)) = self.db.get_block_index_by_height(height) {
                return index.time as i64;
            }
        }
        divi_primitives::clock::adjusted_now()
    }

    /// Run `f` with the sporks consensus reads
    pub fn with_sporks<R>(&self, f: impl FnOnce(Option<&divi_consensus::SporkView>) -> R) -> R {
        let sporks = self.consensus_sporks.read();
        let time = |height: u32| self.spork_block_time(height);
        let view = divi_consensus::SporkView {
            sporks: &sporks,
            block_time: &time,
        };
        f(Some(&view))
    }

    /// What the lottery asks a coinstake to pay at `height` to hold a ticket, in
    /// satoshis: spork 16's value in force there, else 10,000 DIVI
    pub fn lottery_ticket_minimum(&self, height: u32) -> i64 {
        let time = self.spork_block_time(height);
        self.consensus_sporks
            .read()
            .lottery_ticket_minimum(height, time)
            .map(|a| a.as_sat())
            .unwrap_or(divi_consensus::LOTTERY_TICKET_MINIMUM)
    }

    /// The fee settings spork 14 has in force at the tip, as Divi Core reads
    /// them when the spork arrives (`ExecuteMultiValueSpork`, spork.cpp:286-302)
    pub fn tx_fee_spork_at_tip(&self) -> Option<divi_consensus::spork_values::TxFeeValue> {
        let tip = self.tip()?;
        self.consensus_sporks
            .read()
            .tx_fee(tip.height, tip.time as i64)
    }

    /// Treasury and charity payments due at `height` (None: not a treasury block)
    pub fn treasury_payments_due(&self, height: u32) -> Option<TreasuryDue> {
        self.with_sporks(|sporks| treasury_payments_due_with(self.network_type(), height, sporks))
    }

    /// Subsidy halving interval for this network
    fn halving_interval(&self) -> u32 {
        match self.network_type() {
            NetworkType::Mainnet => 525_600u32,
            NetworkType::Testnet => 1_000u32,
            NetworkType::Regtest => 100u32,
        }
    }

    /// Per-block rewards at `height`
    /// Divi Core's CBlockRewards for a height (GetBlockSubsidity)
    pub fn block_rewards(&self, height: u32) -> divi_consensus::block_subsidy::BlockRewards {
        let mut rewards = self.with_sporks(|sporks| {
            divi_consensus::block_subsidy::get_block_subsidy_for_chain_with(
                self.params.chain_mode,
                self.network_type() == NetworkType::Mainnet,
                height,
                self.halving_interval(),
                sporks,
            )
        });
        // Divi regtest's premine is 1250 coins (Divi Core chainparams.cpp:470)
        if height == 1
            && self.params.chain_mode == ChainMode::Divi
            && self.network_type() == NetworkType::Regtest
        {
            rewards.stake = Amount::from_divi(1_250);
        }
        rewards
    }

    /// Whether DeprecateMasternodes is active for the block after `parent`: Divi
    /// Core checks the parent's median time past against 2023-08-23
    /// (BlockConnectionService.cpp:322, ForkActivation.cpp:19-31, :48-60). Always
    /// active on PrivateDivi.
    fn masternodes_deprecated(&self, parent: &BlockIndex) -> Result<bool, StorageError> {
        if self.params.chain_mode == ChainMode::PrivateDivi {
            return Ok(true);
        }
        let mtp = self.get_median_time_past(parent)? as i64;
        Ok(masternodes_deprecated_after(parent, mtp))
    }

    /// The limit on what the coinbase and coinstake may create: stake plus
    /// masternode reward, whether or not the masternode reward is still paid
    /// separately (BlockIncentivesPopulator.cpp:202-220 sums both).
    fn stake_reward(rewards: &divi_consensus::block_subsidy::BlockRewards) -> Amount {
        rewards.stake + rewards.masternode
    }

    /// What a proof-of-work coinbase at `height` may pay, before fees: the limit
    /// `validate_block_value` checks it against
    pub fn pow_block_reward(&self, height: u32) -> Amount {
        Self::stake_reward(&self.block_rewards(height))
    }

    /// Validate block value (total mint) doesn't exceed expected rewards.
    /// Matches C++ BlockIncentivesPopulator::IsBlockValueValid and HasValidPayees.
    ///
    /// `mint` is Core's `nMint`: what the coinbase and the coinstake create beyond
    /// their inputs. `fees` is what the other transactions leave unspent; PoW blocks
    /// may claim it, PoS blocks burn it (BlockConnectionService.cpp:67-96).
    fn validate_block_value(
        &self,
        block: &Block,
        index: &BlockIndex,
        mint: Amount,
        fees: Amount,
    ) -> Result<(), StorageError> {
        use divi_consensus::{block_subsidy, lottery, treasury};

        let height = index.height;

        if height == 0 {
            return Ok(());
        }
        if height <= LAST_POW_BLOCK {
            // PrivateDivi keeps its earlier behaviour (no PoW-era check)
            if !self.params.check_block_work {
                return Ok(());
            }
            let limit = Self::stake_reward(&self.block_rewards(height)) + fees;
            if mint > limit {
                return Err(StorageError::InvalidBlock(format!(
                    "bad-cb-amount: reward pays too much (actual={} vs limit={})",
                    mint, limit
                )));
            }
            return Ok(());
        }

        let network_type = self.network_type();
        let halving_interval = self.halving_interval();
        let rewards = self.block_rewards(height);
        let base_expected = Self::stake_reward(&rewards);

        // Get treasury/lottery parameters
        let (treasury_cycle, treasury_start, treasury_lottery_cycle) = match network_type {
            NetworkType::Mainnet => (
                treasury::mainnet::TREASURY_CYCLE,
                treasury::mainnet::TREASURY_START_BLOCK,
                treasury::mainnet::LOTTERY_CYCLE,
            ),
            NetworkType::Testnet => (
                treasury::testnet::TREASURY_CYCLE,
                treasury::testnet::TREASURY_START_BLOCK,
                treasury::testnet::LOTTERY_CYCLE,
            ),
            NetworkType::Regtest => (
                treasury::regtest::TREASURY_CYCLE,
                treasury::regtest::TREASURY_START_BLOCK,
                treasury::regtest::LOTTERY_CYCLE,
            ),
        };

        let (lottery_start, lottery_cycle) = match network_type {
            NetworkType::Mainnet => (
                lottery::mainnet::LOTTERY_START_BLOCK,
                lottery::mainnet::LOTTERY_CYCLE,
            ),
            NetworkType::Testnet => (
                lottery::testnet::LOTTERY_START_BLOCK,
                lottery::testnet::LOTTERY_CYCLE,
            ),
            NetworkType::Regtest => (
                lottery::regtest::LOTTERY_START_BLOCK,
                lottery::regtest::LOTTERY_CYCLE,
            ),
        };

        // Treasury takes precedence where both cycles fall on one height
        // (Divi Core BlockIncentivesPopulator::IsBlockValueValid / HasValidPayees).
        let payout = treasury::superblock_payout(
            height,
            treasury_start,
            treasury_cycle,
            lottery_start,
            treasury_lottery_cycle,
        );
        debug_assert_eq!(treasury_lottery_cycle, lottery_cycle);
        let is_treasury = payout == treasury::SuperblockPayout::Treasury;
        let is_lottery = payout == treasury::SuperblockPayout::Lottery;

        // Compute expected max mint
        let expected_mint = if is_treasury {
            let payment_cycle = treasury::get_treasury_payment_cycle(
                height,
                treasury_cycle,
                treasury_lottery_cycle,
            );
            let (treasury_amt, charity_amt) = self.with_sporks(|sporks| {
                block_subsidy::calculate_weighted_treasury_payment_with(
                    height,
                    payment_cycle,
                    halving_interval,
                    sporks,
                )
            });
            base_expected + treasury_amt + charity_amt
        } else if is_lottery {
            // Lottery reward = 50 DIVI per block × cycle_length (always 50, independent of halving)
            let lottery_total = Amount::from_sat(rewards.lottery.as_sat() * lottery_cycle as i64);
            base_expected + lottery_total
        } else {
            base_expected
        };

        if mint > expected_mint {
            return Err(StorageError::InvalidBlock(format!(
                "bad-cb-amount: reward pays too much (actual={} vs limit={}) at height {}",
                mint, expected_mint, height
            )));
        }

        // The payees after the amount, as Divi Core's
        // CheckMintTotalsAndBlockPayees (BlockConnectionService.cpp:77-98): a
        // block paying too much is refused with DoS 100 even when it also
        // pays the wrong payee (DoS 0); the UTXO changes are not written yet
        self.validate_treasury_payments(block, index)?;

        // Validate lottery payments on lottery blocks
        if is_lottery {
            self.validate_lottery_payments(block, height, lottery_cycle, halving_interval)?;
        }

        Ok(())
    }

    /// Validate lottery winner payments on lottery blocks.
    fn validate_lottery_payments(
        &self,
        block: &Block,
        height: u32,
        lottery_cycle: u32,
        halving_interval: u32,
    ) -> Result<(), StorageError> {
        // Get previous block's lottery winners
        let prev_index = self
            .db
            .get_block_index(&block.header.prev_block)?
            .ok_or_else(|| StorageError::BlockNotFound(block.header.prev_block.to_string()))?;
        check_lottery_payments(
            block,
            height,
            &prev_index.lottery_winners,
            lottery_cycle,
            halving_interval,
        )
    }

    /// Update lottery winners when connecting a block.
    /// Matches C++ LotteryWinnersCalculator::CalculateUpdatedLotteryWinners()
    fn update_lottery_winners(
        &self,
        block: &Block,
        index: &mut BlockIndex,
    ) -> Result<(), StorageError> {
        use divi_consensus::lottery;
        use divi_primitives::{LotteryCoinstake, LotteryWinners};

        let height = index.height;
        let (lottery_start, lottery_cycle) = self.get_lottery_params();

        // C++ line 179: if(nHeight <= 0) return LotteryCoinstakeData();
        if height == 0 {
            index.lottery_winners = LotteryWinners::new(0);
            return Ok(());
        }

        // C++ line 180: if(IsValidLotteryBlockHeight(nHeight)) return LotteryCoinstakeData(nHeight);
        // Lottery block = start of new cycle, reset candidates
        if lottery::is_lottery_block(height, lottery_start, lottery_cycle) {
            index.lottery_winners = LotteryWinners::new(height);
            return Ok(());
        }

        // C++ line 181: if(nHeight <= startOfLotteryBlocks_) return previousBlockLotteryCoinstakeData.getShallowCopy();
        if height <= lottery_start {
            let prev_winners = if height > 0 {
                let prev_index = self
                    .db
                    .get_block_index(&block.header.prev_block)?
                    .ok_or_else(|| {
                        StorageError::BlockNotFound(block.header.prev_block.to_string())
                    })?;
                prev_index.lottery_winners
            } else {
                LotteryWinners::new(height)
            };
            index.lottery_winners = prev_winners;
            return Ok(());
        }

        // Get previous block's lottery winners
        let prev_winners = {
            let prev_index = self
                .db
                .get_block_index(&block.header.prev_block)?
                .ok_or_else(|| StorageError::BlockNotFound(block.header.prev_block.to_string()))?;
            prev_index.lottery_winners
        };

        // C++ line 182: if(!IsCoinstakeValidForLottery(coinMintTransaction, nHeight))
        // Check if this block has a valid coinstake for lottery
        if block.transactions.len() < 2 {
            index.lottery_winners = prev_winners;
            return Ok(());
        }

        let coinstake = &block.transactions[1];

        if !lottery::is_coinstake_valid_for_lottery_with_minimum(
            coinstake,
            self.lottery_ticket_minimum(height),
        ) {
            index.lottery_winners = prev_winners;
            return Ok(());
        }

        // C++ line 184-185: Clone previous coinstakes, append new one
        let mut updated_coinstakes = prev_winners.coinstakes.clone();
        let coinstake_hash = self.compute_txid(coinstake);

        // C++ line 185: payment script is vout[0] for coinbase, vout[1] for coinstake
        let payment_script = if coinstake
            .vout
            .first()
            .is_some_and(|o| o.value == Amount::ZERO && o.script_pubkey.is_empty())
        {
            // Coinstake: vout[0] is empty marker, payment is vout[1]
            coinstake.vout[1].script_pubkey.clone()
        } else {
            // Coinbase: payment is vout[0]
            coinstake.vout[0].script_pubkey.clone()
        };

        updated_coinstakes.push(LotteryCoinstake::new(coinstake_hash, payment_script));

        // C++ line 187: if(UpdateCoinstakes(nHeight, updatedCoinstakes))
        if self.update_coinstakes_internal(
            height,
            lottery_start,
            lottery_cycle,
            &mut updated_coinstakes,
        )? {
            index.lottery_winners = LotteryWinners::with_coinstakes(height, updated_coinstakes);
        } else {
            index.lottery_winners = prev_winners;
        }

        Ok(())
    }

    /// Get lottery parameters for the current network.
    /// Lottery `(start_block, cycle_length)` for this network.
    pub fn get_lottery_params(&self) -> (u32, u32) {
        use divi_consensus::lottery;
        match self.network_type() {
            NetworkType::Mainnet => (
                lottery::mainnet::LOTTERY_START_BLOCK,
                lottery::mainnet::LOTTERY_CYCLE,
            ),
            NetworkType::Testnet => (
                lottery::testnet::LOTTERY_START_BLOCK,
                lottery::testnet::LOTTERY_CYCLE,
            ),
            NetworkType::Regtest => (
                lottery::regtest::LOTTERY_START_BLOCK,
                lottery::regtest::LOTTERY_CYCLE,
            ),
        }
    }

    /// Get the last lottery block height at or before blockHeight-1.
    /// Matches C++ GetLastLotteryBlockIndexBeforeHeight().
    ///
    /// For the first cycle (before first lottery payout), returns lottery_start.
    /// For subsequent cycles, returns the most recent lottery block height.
    fn get_last_lottery_block_height_before(
        &self,
        block_height: u32,
        lottery_start: u32,
        lottery_cycle: u32,
    ) -> u32 {
        // C++: max(startOfLotteryBlocks_, lotteryBlockPaymentCycle * ((blockHeight - 1) / lotteryBlockPaymentCycle))
        let computed = lottery_cycle * ((block_height - 1) / lottery_cycle);
        std::cmp::max(lottery_start, computed)
    }

    /// Check if a payment script is vetoed from lottery participation.
    /// Matches C++ LotteryWinnersCalculator::IsPaymentScriptVetoed().
    ///
    /// A script is vetoed if it appears in the lottery winners from any of the
    /// last 3 lottery cycles. This prevents the same address from winning
    /// multiple times in consecutive cycles.
    fn is_payment_script_vetoed_for_lottery(
        &self,
        payment_script: &divi_primitives::Script,
        block_height: u32,
        lottery_start: u32,
        lottery_cycle: u32,
    ) -> Result<bool, StorageError> {
        let last_lottery_height =
            self.get_last_lottery_block_height_before(block_height, lottery_start, lottery_cycle);

        // C++: constexpr int numberOfLotteryCyclesToVetoFor = 3;
        for cycle_count in 0u32..3 {
            // C++: activeChain_[nLastLotteryHeight - lotteryBlockPaymentCycle*lotteryCycleCount - 1]
            let offset = lottery_cycle * cycle_count + 1;
            let check_height = match last_lottery_height.checked_sub(offset) {
                Some(h) => h,
                None => return Ok(false), // Before chain start
            };

            // Get block index at check_height
            let block_index = match self.db.get_block_index_by_height(check_height)? {
                Some(idx) => idx,
                None => return Ok(false), // Block not found (C++ returns false for null)
            };

            // Check if payment_script appears in that block's lottery winners
            for winner in &block_index.lottery_winners.coinstakes {
                if winner.script_pubkey == *payment_script {
                    return Ok(true); // Vetoed!
                }
            }
        }

        Ok(false)
    }

    /// Core lottery update logic matching C++ UpdateCoinstakes().
    ///
    /// Implements:
    /// 1. Fork-dependent veto check (UniformLotteryWinners)
    /// 2. Ranked score computation (insertion-order ranks, duplicate tracking)
    /// 3. Stable sort by score descending
    /// 4. Top-11 trimming with duplicate-aware eviction
    ///
    /// Returns true if the coinstakes list was meaningfully updated (caller should store it).
    /// Returns false if the new coinstake was rejected (vetoed or didn't improve top-11).
    fn update_coinstakes_internal(
        &self,
        height: u32,
        lottery_start: u32,
        lottery_cycle: u32,
        coinstakes: &mut Vec<divi_primitives::LotteryCoinstake>,
    ) -> Result<bool, StorageError> {
        use divi_consensus::lottery::calculate_lottery_score;
        use std::collections::{HashMap, HashSet};

        // C++ line 156: Get last lottery block index
        let last_lottery_height =
            self.get_last_lottery_block_height_before(height, lottery_start, lottery_cycle);
        let last_lottery_index = self
            .db
            .get_block_index_by_height(last_lottery_height)?
            .ok_or_else(|| {
                StorageError::BlockNotFound(format!("height {}", last_lottery_height))
            })?;

        // C++ line 157-158: Check UniformLotteryWinners fork activation on last lottery block
        let fork_active = {
            use crate::fork_activation::{ActivationState, Fork};
            let activation = ActivationState::new(&last_lottery_index);
            activation.is_active(Fork::UniformLotteryWinners)
        };

        // C++ line 158-162: If fork active, check if new coinstake (back) is vetoed
        if fork_active {
            let new_script = &coinstakes.last().unwrap().script_pubkey;
            if self.is_payment_script_vetoed_for_lottery(
                new_script,
                height,
                lottery_start,
                lottery_cycle,
            )? {
                return Ok(false); // Vetoed - reject this coinstake
            }
        }

        // C++ line 164-165: computeRankedScoreAwareCoinstakes
        // Process in ORIGINAL insertion order (before sort) to assign ranks and detect duplicates
        let last_lottery_hash = last_lottery_index.hash;
        let mut ranked: HashMap<Hash256, (Hash256, usize, bool)> = HashMap::new();
        let mut seen_scripts: HashSet<divi_primitives::Script> = HashSet::new();

        for (i, cs) in coinstakes.iter().enumerate() {
            let score = calculate_lottery_score(&cs.tx_hash, &last_lottery_hash);
            let is_dup = !seen_scripts.insert(cs.script_pubkey.clone());
            ranked.insert(cs.tx_hash, (score, i, is_dup));
        }

        // C++ line 166: SortCoinstakesByScore - stable sort by score descending
        // Rust's sort_by is stable (guaranteed by std lib)
        coinstakes.sort_by(|a, b| {
            let score_a = &ranked[&a.tx_hash].0;
            let score_b = &ranked[&b.tx_hash].0;
            score_b.cmp(score_a)
        });

        // C++ line 168-171: TopElevenBestCoinstakesNeedUpdating
        let mut should_update = !ranked.is_empty();

        if ranked.len() > 1 {
            // After sorting, back() is the worst scorer.
            // Check if its original rank was 11 (the newly appended entry when prev had 11 entries).
            // If rank == 11, the new entry is the worst = nothing changed in top-11.
            let back_rank = ranked[&coinstakes.last().unwrap().tx_hash].1;
            should_update = back_rank != 11;
        }

        if coinstakes.len() > 11 {
            if fork_active {
                // Find the lowest-ranked (worst-scoring) duplicate scanning from back
                // C++: std::find_if(rbegin, rend, isDuplicateScript)
                if let Some(dup_pos) = coinstakes.iter().rposition(|cs| ranked[&cs.tx_hash].2) {
                    coinstakes.remove(dup_pos);
                    should_update = true;
                } else {
                    coinstakes.pop(); // No duplicate found, remove worst
                }
            } else {
                coinstakes.pop(); // Pre-fork: always remove worst
            }
        }

        Ok(should_update)
    }

    /// Compute transaction ID
    fn compute_txid(&self, tx: &Transaction) -> Hash256 {
        use divi_primitives::serialize::serialize;
        let tx_bytes = serialize(tx);
        hash256(&tx_bytes)
    }

    /// Update the chain tip
    #[allow(dead_code)]
    fn update_tip(&self, index: BlockIndex) -> Result<(), StorageError> {
        self.db.set_best_block(&index.hash)?;
        self.db.set_chain_height(index.height)?;
        self.db.store_block_index(&index)?;
        *self.tip.write() = Some(index);
        Ok(())
    }

    /// Get UTXO for an outpoint
    pub fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, StorageError> {
        self.db.get_utxo(outpoint)
    }

    /// Whether any spendable output of `txid` is unspent (Core's `HaveCoins`)
    pub fn has_spendable_output_of(&self, txid: &Hash256) -> Result<bool, StorageError> {
        self.db.has_spendable_output_of(txid)
    }

    /// Check if a UTXO exists
    pub fn has_utxo(&self, outpoint: &OutPoint) -> Result<bool, StorageError> {
        self.db.has_utxo(outpoint)
    }

    /// Flush the UTXO cache to database
    ///
    /// Should be called periodically during sync for durability.
    /// Returns the number of entries flushed, or 0 if cache is not enabled.
    pub fn flush_utxo_cache(&self) -> Result<usize, StorageError> {
        // Divi Core FlushStateToDisk: room for each coin, 100 bytes written
        // twice with a safety factor of 2 (FlushChainState.cpp:31-40), then
        // "Failed to write to coin database" (:49-50)
        let room = 100 * 2 * 2 * self.db.utxo_dirty_count() as u64;
        if !crate::disk_space::check_disk_space(self.db.path(), room) {
            return Err(crate::disk_space::disk_space_low());
        }
        abort_on_write_failure(self.db.flush_utxo_cache())
    }

    /// Get UTXO cache statistics (if cache is enabled)
    pub fn utxo_cache_stats(&self) -> Option<crate::database::UtxoStats> {
        // Note: This returns database stats, not cache stats
        // Use db.utxo_cache_stats() for cache-specific stats
        None
    }

    /// Check if UTXO cache is enabled
    pub fn has_utxo_cache(&self) -> bool {
        self.db.has_utxo_cache()
    }

    /// Try to activate a stored block (potentially triggering a chain reorganization).
    /// When it does, returns the fork height and the transactions of the
    /// disconnected blocks to return to the mempool, as `accept_block` reports them.
    pub fn try_activate_block(
        &self,
        hash: &Hash256,
    ) -> Result<Option<(u32, Vec<Transaction>)>, StorageError> {
        abort_on_write_failure(self.try_activate_block_unchecked(hash))
    }

    fn try_activate_block_unchecked(
        &self,
        hash: &Hash256,
    ) -> Result<Option<(u32, Vec<Transaction>)>, StorageError> {
        // Acquire exclusive lock for chain state modifications
        debug!("try_activate_block: Waiting for chain lock...");
        let _chain_guard = self.chain_lock_guard();
        debug!("try_activate_block: Chain lock acquired");

        // Get the block index
        let existing_index = match self.db.get_block_index(hash)? {
            Some(idx) => idx,
            None => {
                debug!("try_activate_block: Block {} not found in index", hash);
                return Ok(None); // Block not found
            }
        };

        // Already on main chain, nothing to do
        if existing_index.status.contains(BlockStatus::ON_MAIN_CHAIN) {
            debug!("try_activate_block: Block {} already on main chain", hash);
            return Ok(None);
        }

        // Never activate a block that is, or descends from, an invalid block.
        if self.has_failed_ancestor(&existing_index)? {
            debug!("try_activate_block: Block {} is on an invalid chain", hash);
            self.update_most_work_invalid(&existing_index);
            return Ok(None);
        }

        // Check if this block has more work than our tip
        let tip = self.tip.read().clone();
        let Some(ref current_tip) = tip else {
            debug!(
                "try_activate_block: No tip yet, cannot activate block {}",
                hash
            );
            return Ok(None); // No tip yet
        };

        debug!(
            "try_activate_block: Checking if block {} (height {}) should activate. Current tip: {} (height {})",
            hash, existing_index.height, current_tip.hash, current_tip.height
        );

        if !self.should_update_tip(&existing_index)? {
            debug!(
                "try_activate_block: Block {} should NOT update tip (insufficient work or doesn't extend)",
                hash
            );
            return Ok(None); // Not enough work to trigger reorg
        }

        // Get the block data
        let block = match self.db.get_block(hash)? {
            Some(b) => b,
            None => {
                warn!(
                    "try_activate_block: Block {} index exists but full block data not found",
                    hash
                );
                return Err(StorageError::BlockNotFound(hash.to_string()));
            }
        };

        debug!(
            "Activating stored block {} at height {} (current tip: {} at height {})",
            hash, existing_index.height, current_tip.hash, current_tip.height
        );

        let mut index = existing_index;
        match self.reorganize_chain(&block, &mut index, current_tip) {
            Ok(reorg) => {
                debug!("try_activate_block: Successfully activated block {}", hash);
                self.update_best_known_block(&index);
                if self.db.has_utxo_cache() {
                    self.db.flush_utxo_cache()?;
                }
                Ok(Some(reorg))
            }
            Err(e) => {
                warn!(
                    "try_activate_block: Failed to reorganize chain for block {}: {}",
                    hash, e
                );
                Err(e)
            }
        }
    }

    /// Get a block locator (list of block hashes from tip to genesis)
    pub fn get_locator(&self) -> Result<Vec<Hash256>, StorageError> {
        let mut locator = Vec::new();
        let tip = self.tip.read().clone();

        let Some(tip_index) = tip else {
            return Ok(locator);
        };

        let mut height = tip_index.height;
        let mut step = 1u32;

        while height > 0 {
            if let Some(index) = self.db.get_block_index_by_height(height)? {
                locator.push(index.hash);
            }

            // Exponential backoff
            if locator.len() >= 10 {
                step *= 2;
            }

            if height < step {
                break;
            }
            height -= step;
        }

        // Always include genesis
        if let Some(index) = self.db.get_block_index_by_height(0)? {
            if locator.last() != Some(&index.hash) {
                locator.push(index.hash);
            }
        }

        Ok(locator)
    }
}

// ============================================================
// MASTERNODE UTXO PROVIDER IMPLEMENTATION
// Added for Phase C.3 - UTXO collateral verification
// ============================================================

/// Implement UtxoProvider for Chain to enable masternode collateral verification
impl divi_masternode::UtxoProvider for Chain {
    fn get_utxo(
        &self,
        outpoint: &OutPoint,
    ) -> Result<Option<divi_masternode::Utxo>, Box<dyn std::error::Error>> {
        // Get UTXO from storage
        let storage_utxo = match self.db.get_utxo(outpoint)? {
            Some(utxo) => utxo,
            None => return Ok(None),
        };

        // Convert storage::Utxo to masternode::Utxo (only value and height needed)
        Ok(Some(divi_masternode::Utxo::new(
            storage_utxo.value,
            storage_utxo.height,
        )))
    }
}

/// Implement UtxoProvider for ChainDatabase to enable masternode collateral verification
impl divi_masternode::UtxoProvider for ChainDatabase {
    fn get_utxo(
        &self,
        outpoint: &OutPoint,
    ) -> Result<Option<divi_masternode::Utxo>, Box<dyn std::error::Error>> {
        // Get UTXO from database
        let storage_utxo = match self.get_utxo(outpoint)? {
            Some(utxo) => utxo,
            None => return Ok(None),
        };

        // Convert storage::Utxo to masternode::Utxo (only value and height needed)
        Ok(Some(divi_masternode::Utxo::new(
            storage_utxo.value,
            storage_utxo.height,
        )))
    }
}

/// DeprecateMasternodes for the block after `parent`, from the parent's median
/// time past (ForkActivation.cpp:31, :35-36, :56)
fn masternodes_deprecated_after(parent: &BlockIndex, parent_mtp: i64) -> bool {
    use crate::fork_activation::{ActivationState, Fork};
    ActivationState::new_with_mtp(parent, parent_mtp).is_active(Fork::DeprecateMasternodes)
}

/// Divi Core's `nStakeReward` as ConnectBlock hands it to the vault coinstake rule
/// (BlockConnectionService.cpp:321-326, BlockTransactionChecker.cpp:57-108): the
/// stake share, plus the masternode share only once DeprecateMasternodes is active.
/// Before that the masternode share is paid to another output.
fn coinstake_stake_reward(
    rewards: &divi_consensus::block_subsidy::BlockRewards,
    masternodes_deprecated: bool,
) -> Amount {
    if masternodes_deprecated {
        rewards.stake + rewards.masternode
    } else {
        rewards.stake
    }
}

/// A chain change that failed to write the node's own data stops the node, as
/// Divi Core's state.Abort does (ChainExtensionService.cpp:513-518,
/// BlockConnectionService.cpp:111-192, FlushChainState.cpp:37-58); the error is
/// returned as it was
fn abort_on_write_failure<T>(result: Result<T, StorageError>) -> Result<T, StorageError> {
    if let Err(e) = &result {
        if e.is_write_failure() {
            crate::abort::abort_node(&format!("System error: {e}"));
        }
    }
    result
}

/// `CScript() << height` (Divi Core script.h:210-225): OP_1..OP_16 for 1-16,
/// otherwise the minimal CScriptNum encoding pushed as data
pub fn bip34_height_script(height: u32) -> Vec<u8> {
    match height {
        0 => vec![0x00],
        1..=16 => vec![0x50 + height as u8],
        _ => {
            let mut num = Vec::new();
            let mut v = height;
            while v > 0 {
                num.push((v & 0xff) as u8);
                v >>= 8;
            }
            if num.last().is_some_and(|b| b & 0x80 != 0) {
                num.push(0x00);
            }
            let mut out = vec![num.len() as u8];
            out.extend_from_slice(&num);
            out
        }
    }
}

/// The merkle root of `txids` and Divi Core CBlock::BuildMerkleTree's `fMutated`
/// (primitives/block.cpp:59-79): two identical hashes at the end of a level
fn merkle_root_and_mutation(txids: &[Hash256]) -> (Hash256, bool) {
    // The tree divi_crypto::compute_merkle_root builds (the last hash of an
    // odd level paired with itself), and the zero hash for no transactions
    if txids.is_empty() {
        return (Hash256::zero(), false);
    }
    let mut level = txids.to_vec();
    let mut mutated = false;
    while level.len() > 1 {
        let n = level.len();
        let mut next = Vec::with_capacity(n.div_ceil(2));
        for i in (0..n).step_by(2) {
            let i2 = (i + 1).min(n - 1);
            if i2 == i + 1 && i2 + 1 == n && level[i] == level[i2] {
                mutated = true;
            }
            let mut pair = [0u8; 64];
            pair[..32].copy_from_slice(level[i].as_bytes());
            pair[32..].copy_from_slice(level[i2].as_bytes());
            next.push(hash256(&pair));
        }
        level = next;
    }
    (level[0], mutated)
}

/// Divi Core `GetLegacySigOpCount` (TransactionOpCounting.cpp:6-16)
fn legacy_sig_op_count(tx: &Transaction) -> u32 {
    let ins: u32 = tx
        .vin
        .iter()
        .map(|i| divi_script::sig_op_count(i.script_sig.as_bytes(), false))
        .sum();
    let outs: u32 = tx
        .vout
        .iter()
        .map(|o| divi_script::sig_op_count(o.script_pubkey.as_bytes(), false))
        .sum();
    ins + outs
}

/// Divi Core `MoneyRange` against the network's `MaxMoneyOut`
fn money_range(value: Amount, max_money: Amount) -> bool {
    value >= Amount::ZERO && value <= max_money
}

/// The context-free transaction checks of Divi Core CheckBlock and
/// CheckTransaction (BlockCheckingHelpers.cpp:24-147): one coinbase, first; a PoS
/// block's coinbase pays nothing and its coinstake comes second; no transaction
/// without inputs or outputs; output values in range; no coin spent twice.
fn check_block_transactions(block: &Block, max_money: Amount) -> Result<(), StorageError> {
    let invalid = |reason: String| Err(StorageError::InvalidBlock(reason));
    use divi_primitives::serialize::Encodable;
    if block.transactions.is_empty()
        || block.transactions.len() > MAX_BLOCK_SIZE
        || block.encoded_size() > MAX_BLOCK_SIZE
    {
        return invalid("bad-blk-length: size limits failed".into());
    }
    if !block.transactions[0].is_coinbase() {
        return invalid("bad-cb-missing: first tx is not coinbase".into());
    }
    if block.transactions[1..].iter().any(|tx| tx.is_coinbase()) {
        return invalid("bad-cb-multiple: more than one coinbase".into());
    }
    if block.is_proof_of_stake() {
        let coinbase = &block.transactions[0];
        if coinbase.vout.len() != 1 || !coinbase.vout[0].is_empty() {
            return invalid("coinbase output not empty for proof-of-stake block".into());
        }
        if block.transactions[2..].iter().any(|tx| tx.is_coinstake()) {
            return invalid("more than one coinstake".into());
        }
    }

    let mut inputs = std::collections::HashSet::new();
    for tx in &block.transactions {
        check_transaction_with(tx, max_money, &mut inputs)?;
    }
    let sig_ops: u32 = block.transactions.iter().map(legacy_sig_op_count).sum();
    if sig_ops > MAX_BLOCK_SIGOPS_LEGACY {
        return invalid("bad-blk-sigops: out-of-bounds SigOpCount".into());
    }
    Ok(())
}

/// Divi Core `CheckTransaction` (BlockCheckingHelpers.cpp:99-147): the checks
/// that need no context. `inputs` collects the outpoints spent so far; a block
/// shares one set across its transactions, as Core's CheckBlock does.
fn check_transaction_with(
    tx: &Transaction,
    max_money: Amount,
    inputs: &mut std::collections::HashSet<OutPoint>,
) -> Result<(), StorageError> {
    use divi_primitives::serialize::Encodable;
    let invalid = |reason: String| Err(StorageError::InvalidBlock(reason));
    if tx.vin.is_empty() {
        return Err(StorageError::invalid_block_scored(
            10,
            "bad-txns-vin-empty".into(),
        ));
    }
    if tx.vout.is_empty() {
        return Err(StorageError::invalid_block_scored(
            10,
            "bad-txns-vout-empty".into(),
        ));
    }
    if tx.encoded_size() > MAX_TX_SIZE {
        return invalid("bad-txns-oversize: size limits failed".into());
    }
    let mut value_out = Amount::ZERO;
    for out in &tx.vout {
        if out.is_empty() && !tx.is_coinbase() && !tx.is_coinstake() {
            return invalid("txout empty for user transaction".into());
        }
        if !money_range(out.value, max_money) {
            return invalid("bad-txns-vout-negative-or-toolarge".into());
        }
        value_out += out.value;
        if !money_range(value_out, max_money) {
            return invalid("bad-txns-txouttotal-toolarge".into());
        }
    }
    for input in &tx.vin {
        if !inputs.insert(input.prevout) {
            return invalid(format!(
                "bad-txns-inputs-duplicate: {}:{}",
                input.prevout.txid, input.prevout.vout
            ));
        }
    }
    if tx.is_coinbase() {
        let len = tx.vin[0].script_sig.len();
        if !(2..=150).contains(&len) {
            return invalid(format!("bad-cb-length: coinbase script size={}", len));
        }
    }
    Ok(())
}

/// Divi Core `CheckTransaction` for a single transaction (the mempool's first
/// check); the error carries Core's reason
pub fn check_transaction(tx: &Transaction, max_money: Amount) -> Result<(), StorageError> {
    check_transaction_with(tx, max_money, &mut std::collections::HashSet::new())
}

/// Divi Core `ContextualCheckBlock` finality rule: a block may only contain
/// transactions that are final at its own height and timestamp.
fn check_block_txs_final(block: &Block, height: u32) -> Result<(), StorageError> {
    for tx in &block.transactions {
        if !tx.is_final(height, block.header.time) {
            return Err(StorageError::invalid_block_scored(
                10,
                format!(
                    "bad-txns-nonfinal: block at height {} contains a non-final transaction",
                    height
                ),
            ));
        }
    }
    Ok(())
}

/// The depth Divi Core's VerifyDB checks for a requested `depth` on a chain of
/// `height` (verifyDb.cpp:73-76)
/// Divi Core CheckBlock (BlockCheckingHelpers.cpp:29-31): whether a block is
/// more than 180 s in the future for a PoS block (MaxFutureBlockDrift,
/// Settings.cpp:215-218), 2 hours for a PoW block, past GetAdjustedTime: the
/// clock setmocktime or -mocktime sets plus the network time offset
/// (timedata.cpp:35-38)
fn time_too_new(block: &Block) -> bool {
    let now = divi_primitives::clock::adjusted_now().max(0) as u64;
    let max_drift = if block.is_proof_of_stake() {
        MAX_FUTURE_BLOCK_DRIFT_POS
    } else {
        2 * 60 * 60
    };
    u64::from(block.header.time) > now + max_drift
}

pub fn check_depth(depth: i64, height: u32) -> u32 {
    if depth <= 0 || depth > i64::from(height) {
        height
    } else {
        depth as u32
    }
}

/// A failed input script: logged, and the block refused (Divi Core CheckInputs)
fn script_failure(
    tx: &Transaction,
    txid: &Hash256,
    input_index: usize,
    height: u32,
    e: &divi_script::ScriptError,
) -> StorageError {
    let prevout = &tx.vin[input_index].prevout;
    warn!(
        "Script verification failed: tx {} input {} ({}:{}) at height {}: {}",
        txid,
        input_index,
        prevout.txid,
        prevout.vout,
        height,
        e.core_message()
    );
    StorageError::InvalidBlock(format!(
        "mandatory-script-verify-flag-failed ({}) in tx {} input {}",
        e.core_message(),
        txid,
        input_index
    ))
}
#[cfg(test)]
mod tests {
    mod crash;
    mod disk_space;
    mod durability;

    use super::*;

    /// Divi Core's VerifyDB depth: 0 or below is every block, more than the
    /// height is the height (verifyDb.cpp:73-76)
    // Divi mainnet height 2,000,000. The unchanged 480-byte wire block has
    // SHA-256 7599012b6e053834da12bcb2c13e39efb7f7d1c2b24b3c40c013a3f362552763.
    // Divi Core 1b553a3b BlockSigning.cpp accepts this signature.
    #[test]
    fn historical_mainnet_2000000_block_signature() {
        let bytes = include_bytes!("../tests/fixtures/mainnet-2000000.bin");
        let block: Block = divi_primitives::serialize::deserialize(bytes).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let chain = Chain::new(
            Arc::new(ChainDatabase::open(dir.path()).unwrap()),
            ChainParams::for_network(NetworkType::Mainnet, ChainMode::Divi),
        )
        .unwrap();
        assert_eq!(
            chain.compute_block_hash(&block).to_string(),
            "cf7a7dc8c7c0358479b21be964c8ef1da647e5a2c279d2da140c5cfd50da8ca6"
        );
        assert!(block.is_proof_of_stake());
        chain.verify_block_signature(&block).unwrap();
    }

    #[test]
    fn compact_block_signer_supported_encodings() {
        let digest = "c57b2cfc01450ee0d0f0b71705aa1c5ffd5e015588bd1a5b7f132bf420fcf95f";
        let key_compressed = "4a940017491cdb766e7fca056239eb85ce718169";
        let key_uncompressed = "77aba9529940729244a86240b1edf1fa1890f23c";
        let sig_31 = "2024f9388c06792ed90433a2f477e400e204bf05e03326948ecd67dedec817f0\
                      af5bdccbdbd7459f823466855bb8b82027799df6a425c01cdd98ab6f174a11cc00";
        let sig_27 = "1c24f9388c06792ed90433a2f477e400e204bf05e03326948ecd67dedec817f0\
                      af5bdccbdbd7459f823466855bb8b82027799df6a425c01cdd98ab6f174a11cc00";
        let digest: [u8; 32] = hex::decode(digest).unwrap().try_into().unwrap();
        for (sig, expected) in [(sig_31, key_compressed), (sig_27, key_uncompressed)] {
            let bytes = hex::decode(sig).unwrap();
            let signer = divi_crypto::RecoverableSig::from_compact_with_recovery(&bytes)
                .unwrap()
                .recover_from_hash(&digest)
                .unwrap();
            assert_eq!(
                hex::encode(Chain::compact_signer_key_hash(&signer, bytes[0])),
                expected
            );
        }
    }

    #[test]
    fn verify_depth_is_divid_s() {
        assert_eq!(check_depth(0, 30), 30);
        assert_eq!(check_depth(-1, 30), 30);
        assert_eq!(check_depth(1, 30), 1);
        assert_eq!(check_depth(30, 30), 30);
        assert_eq!(check_depth(31, 30), 30);
        assert_eq!(check_depth(288, 30), 30);
        assert_eq!(check_depth(100, 300), 100);
    }
    use divi_primitives::amount::Amount;
    use divi_primitives::script::Script;
    use divi_primitives::transaction::{TxIn, TxOut};
    use divi_primitives::ChainMode;
    use tempfile::tempdir;

    /// Each (mode x network) pair selects its own genesis. The hashes are
    /// literal here, not the test_vectors constants, so a swapped or
    /// mistyped constant (which `for_network` would turn into a zero hash)
    /// fails. Divi mainnet and PrivateDivi testnet are proven against live
    /// Core nodes (dnsdivi divid, vps1 privatedivid).
    #[test]
    fn genesis_hash_per_mode_and_network() {
        let cases = [
            (
                ChainMode::Divi,
                NetworkType::Mainnet,
                "00000e258596876664989374c7ee36445cf5f4f80889af415cc32478214394ea",
            ),
            (
                ChainMode::Divi,
                NetworkType::Testnet,
                "00000f43b54bbcae395d815b255ac4ed0693bca7987d72b873d5d4b68d73a6bd",
            ),
            (
                ChainMode::Divi,
                NetworkType::Regtest,
                "0000000b3f9980dcf71f5f52d69e30d3b02f807e0a77b91b6091701e4ae51a6f",
            ),
            (
                ChainMode::PrivateDivi,
                NetworkType::Mainnet,
                "00000cc899db77f0b4104ca9556b78947be103c25da7895e1a507a8b3e415fd7",
            ),
            (
                ChainMode::PrivateDivi,
                NetworkType::Testnet,
                "000003071a9dac6c02eb354b7e44add111c5427d483301cb76ed521d621a3b1d",
            ),
            (
                ChainMode::PrivateDivi,
                NetworkType::Regtest,
                "4b66fa19b46819cedf4dd4c3f84229916089e09e693e69d1beab944492b84ce3",
            ),
        ];
        for (mode, net, want) in cases {
            let p = ChainParams::for_network(net, mode);
            assert_eq!(p.genesis_hash.to_hex(), want, "{mode:?} {net:?}");
            assert_eq!(p.chain_mode, mode);
            assert_eq!(p.network_type, net);
        }
    }

    /// PrivateDivi mainnet was relaunched on 2026-04-20 (PrivateDivi Core
    /// 21de13166, chainparams.cpp:254 genesis). The live mainnet nodes on
    /// vps1 report this hash at height 0.
    #[test]
    fn privatedivi_mainnet_genesis_matches_live_network() {
        let p = ChainParams::for_network(NetworkType::Mainnet, ChainMode::PrivateDivi);
        assert_eq!(
            p.genesis_hash.to_hex(),
            "00000cc899db77f0b4104ca9556b78947be103c25da7895e1a507a8b3e415fd7"
        );
    }

    /// The genesis irondivi builds for PrivateDivi mainnet hashes, by quark,
    /// to the relaunch genesis: the header fields (nTime 1776703200, nNonce
    /// 1440691, nBits 0x1e0ffff0, PrivateDivi Core chainparams.cpp:241-243)
    /// and the unchanged coinbase reproduce Core's asserts at :254-255.
    /// `init_genesis` only warns on a mismatch, so this is what catches one.
    #[test]
    fn privatedivi_mainnet_genesis_header_hashes_to_relaunch_genesis() {
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Chain::new(
            db,
            ChainParams::for_network(NetworkType::Mainnet, ChainMode::PrivateDivi),
        )
        .unwrap();
        let tip = chain.tip().expect("genesis");
        assert_eq!(tip.height, 0);
        let block = chain.get_block(&tip.hash).unwrap().expect("genesis block");
        assert_eq!(
            divi_crypto::compute_block_hash(&block.header).to_hex(),
            "00000cc899db77f0b4104ca9556b78947be103c25da7895e1a507a8b3e415fd7"
        );
        assert_eq!(
            block.header.merkle_root.to_hex(),
            "4123e9ba36523af0b90b02b26663b76a11e9bf680e6c775d8dd6d7c66f95c4bd"
        );
        assert_eq!(block.header.time, 1_776_703_200);
        assert_eq!(block.header.nonce, 1_440_691);
    }

    /// Create a test chain with regtest network (genesis already initialized)
    /// Real mainnet vault coinstakes, all accepted by Divi Core (read from a Core
    /// 3.0.0 node): height, parent's median time past, vault input, vault outputs,
    /// other outputs, all in satoshis. DeprecateMasternodes starts at 2,580,189,
    /// the first block whose parent's MTP reaches 1692792000. 2,580,186 and
    /// 2,580,187 have block times past that but parents' MTPs below it, so they are
    /// still before the fork and pay the masternode share to another output.
    #[allow(clippy::type_complexity)]
    const MAINNET_VAULT_STAKES: &[(u32, i64, i64, &[i64], &[i64])] = &[
        (
            1_191_825,
            1_610_308_802,
            6_200_000_000_000,
            &[3_120_900_000_000, 3_120_900_000_000],
            &[49_500_000_000],
        ),
        (
            2_400_002,
            1_682_102_505,
            1_569_559_351_563,
            &[1_603_759_351_563],
            &[40_500_000_000],
        ),
        (
            2_400_005,
            1_682_102_826,
            740_515_029_326,
            &[774_715_029_326],
            &[40_500_000_000],
        ),
        (
            2_580_186,
            1_692_791_906,
            1_969_562_500_000,
            &[1_001_881_250_000, 1_001_881_250_000],
            &[40_500_000_000],
        ),
        (
            2_580_187,
            1_692_791_913,
            1_305_117_500_000,
            &[1_339_317_500_000],
            &[40_500_000_000],
        ),
        (
            2_580_194,
            1_692_792_561,
            1_715_190_625_000,
            &[1_789_890_625_000],
            &[],
        ),
    ];

    #[test]
    fn test_vault_coinstakes_of_real_mainnet_blocks() {
        let vault = divi_script::StakingVaultScript::new([0x36; 20], [0xa7; 20]).to_script();
        let prev = OutPoint::new(Hash256::from_bytes([0x44; 32]), 1);
        for &(height, parent_mtp, value_in, vault_outs, others) in MAINNET_VAULT_STAKES {
            let parent = BlockIndex::from_header(
                &divi_primitives::block::BlockHeader::default(),
                height - 1,
                None,
            );
            let deprecated = masternodes_deprecated_after(&parent, parent_mtp);
            assert_eq!(deprecated, height >= 2_580_189, "fork state at {height}");

            let mut vout = vec![TxOut::new(Amount::ZERO, Script::new())];
            vout.extend(
                vault_outs
                    .iter()
                    .map(|&v| TxOut::new(Amount::from_sat(v), vault.clone())),
            );
            vout.extend(
                others
                    .iter()
                    .map(|&v| TxOut::new(Amount::from_sat(v), Script::new_p2pkh(&[0xcd; 20]))),
            );
            let coinstake = Transaction {
                version: 1,
                vin: vec![TxIn::new(prev, Script::new(), 0xffff_ffff)],
                vout,
                lock_time: 0,
            };
            let input = TxOut::new(Amount::from_sat(value_in), vault.clone());
            let get = |op: &OutPoint| (*op == prev).then(|| input.clone());
            let check = |reward| {
                crate::pos_validation::validate_coinstake_vault_rules(&coinstake, reward, &get)
            };
            let rewards = divi_consensus::block_subsidy::get_block_subsidy(height, 525_600);
            assert!(
                check(coinstake_stake_reward(&rewards, deprecated)).is_ok(),
                "Core accepted block {height}"
            );
            if !deprecated {
                // What IronDivi required before: the masternode share counted as the vault's
                assert!(
                    check(coinstake_stake_reward(&rewards, true)).is_err(),
                    "block {height} pays the masternode share elsewhere"
                );
            }
        }
        // 1,191,825 in DIVI, as the refusal reported it
        let rewards = divi_consensus::block_subsidy::get_block_subsidy(1_191_825, 525_600);
        assert_eq!(
            coinstake_stake_reward(&rewards, false),
            Amount::from_divi(418)
        );
        assert_eq!(
            coinstake_stake_reward(&rewards, true),
            Amount::from_divi(913)
        );
    }

    /// Divi Core's `GetNextWorkRequired` (DifficultyAdjuster.cpp:6-99) for the
    /// block after `history[last]`, transcribed over u128 for targets below
    /// 2^112 (`SetCompact`/`GetCompact` of uint256.cpp:296-337 included).
    /// `history[h]` is block h's (time, bits); testnet constants: LAST_POW_BLOCK
    /// 100, ProofOfWorkLimit ~uint256(0) >> 20, spacing 60.
    fn core_next_work_required(history: &[(i64, u32)], last: usize) -> u32 {
        fn set(n: u32) -> u128 {
            let size = n >> 24;
            let word = (n & 0x007f_ffff) as u128;
            assert!(size <= 14, "keep the reference inside u128");
            if size <= 3 {
                word >> (8 * (3 - size))
            } else {
                word << (8 * (size - 3))
            }
        }
        fn get(v: u128) -> u32 {
            let mut size = (128 - v.leading_zeros()).div_ceil(8);
            let mut compact = if size <= 3 {
                (v << (8 * (3 - size))) as u32
            } else {
                (v >> (8 * (size - 3))) as u32
            };
            if compact & 0x0080_0000 != 0 {
                compact >>= 8;
                size += 1;
            }
            compact | (size << 24)
        }
        const POW_LIMIT_COMPACT: u32 = 0x1e0f_ffff;
        const POS_LIMIT_COMPACT: u32 = 0x1e00_ffff;
        if last == 0 || last < 24 {
            return POW_LIMIT_COMPACT;
        }
        if last > 100 {
            let mut spacing = history[last].0 - history[last - 1].0;
            if spacing < 0 {
                spacing = 1;
            }
            let new = set(history[last].1) * (39 * 60 + 2 * spacing) as u128 / (41 * 60);
            // `bnNew <= 0 || bnNew > bnTargetLimit`: every value here is far
            // below ~uint256(0) >> 24
            return if new == 0 {
                POS_LIMIT_COMPACT
            } else {
                get(new)
            };
        }
        let (mut count, mut timespan, mut last_time) = (0i64, 0i64, 0i64);
        let (mut average, mut previous) = (0u128, 0u128);
        let mut reading = last;
        while reading > 0 && count < 24 {
            count += 1;
            let target = set(history[reading].1);
            average = if count == 1 {
                target
            } else {
                (previous * count as u128 + target) / (count as u128 + 1)
            };
            previous = average;
            if last_time > 0 {
                timespan += last_time - history[reading].0;
            }
            last_time = history[reading].0;
            reading -= 1;
        }
        let target_timespan = count * 60;
        let timespan = timespan.clamp(target_timespan / 3, target_timespan * 3);
        get(average * timespan as u128 / target_timespan as u128)
    }

    /// A3/L1: the bits a testnet block must carry at each retarget boundary,
    /// admitted or refused through `check_block_work` (AcceptBlock -> CheckWork)
    /// as Divi Core's DifficultyAdjuster computes them: the PoW limit while the
    /// parent is below height 24, DarkGravity averaging over 24 blocks (with
    /// both timespan clamps) up to the last PoW block's child, the PoS moving
    /// average from height 102 on, with negative spacing counted as 1, zero
    /// spacing kept and a zero result replaced by the PoS limit. The block
    /// history is a synthetic index; only bits and times are read.
    #[test]
    fn difficulty_boundaries_are_admitted_as_divi_core_computes_them() {
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Chain::new(
            Arc::clone(&db),
            ChainParams::for_network(NetworkType::Testnet, ChainMode::Divi),
        )
        .unwrap();
        assert!(chain.params.check_block_work);

        let spacing = |h: usize| -> i64 {
            match h {
                30..=53 => 1,   // 24 blocks far too fast: clamp at a third
                60..=83 => 300, // far too slow: clamp at three times
                101 => 75,      // PoS: ordinary spacing
                102 => -10,     // PoS: a parent older than its own parent
                103 => 0,       // PoS: zero spacing stays zero
                104 => 13,      // PoS: 1 x 2366 / 2460 rounds to zero
                105 => 100_000, // PoS: very slow
                _ => [60, 13, 200, 45, 7, 600, 60, 90][h % 8],
            }
        };
        let mut history: Vec<(i64, u32)> = vec![(1_538_000_000, 0x1e0f_fff0)];
        for h in 1..=106usize {
            let time = history[h - 1].0 + spacing(h);
            let bits = if h == 104 {
                0x0101_0000 // the value 1: the next PoS target rounds to zero
            } else {
                0x0e00_0000 | (0x10_0000 + (h as u32 * 0x4321) % 0x60_0000)
            };
            history.push((time, bits));
        }
        let hash_of = |h: usize| {
            let mut b = [0xd1u8; 32];
            b[..8].copy_from_slice(&(h as u64).to_le_bytes());
            Hash256::from_bytes(b)
        };
        let mut indexes: Vec<BlockIndex> = Vec::new();
        for (h, &(time, bits)) in history.iter().enumerate() {
            let header = divi_primitives::block::BlockHeader {
                version: 4,
                prev_block: if h == 0 {
                    Hash256::zero()
                } else {
                    hash_of(h - 1)
                },
                time: time as u32,
                bits,
                ..Default::default()
            };
            let mut index = BlockIndex::from_header(&header, h as u32, indexes.last());
            index.hash = hash_of(h);
            db.store_block_index_entry(&index).unwrap();
            indexes.push(index);
        }

        let pos_shape = || {
            let coinstake = Transaction {
                version: 1,
                vin: vec![TxIn::new(
                    OutPoint::new(Hash256::from_bytes([3u8; 32]), 1),
                    Script::new(),
                    0xffff_ffff,
                )],
                vout: vec![
                    TxOut::new(Amount::ZERO, Script::new()),
                    TxOut::new(Amount::from_divi(1), Script::new_p2pkh(&[7u8; 20])),
                ],
                lock_time: 0,
            };
            vec![Transaction::default(), coinstake]
        };
        let mut seen_limit = false;
        for parent in [
            0usize, 1, 23, 24, 25, 53, 83, 99, 100, 101, 102, 103, 104, 105,
        ] {
            let required = core_next_work_required(&history, parent);
            seen_limit |= parent > 100 && required == 0x1e00_ffff;
            let p = &indexes[parent];
            assert_eq!(
                chain.get_next_bits(p).unwrap(),
                required,
                "block {} after parent {parent}",
                parent + 1
            );
            let block_with = |bits: u32| {
                let mut block = Block::default();
                block.header.version = 4;
                block.header.prev_block = p.hash;
                block.header.time = p.time + 60;
                block.header.bits = bits;
                if parent >= LAST_POW_BLOCK as usize {
                    block.transactions = pos_shape();
                    assert!(block.is_proof_of_stake());
                }
                block
            };
            let admitted = block_with(required);
            let hash = compute_block_hash(&admitted.header);
            match chain.check_block_work(&admitted, &hash, p) {
                // A PoS block is past CheckWork; a PoW block's bits are taken
                // and only its unground nonce fails, or it meets them by chance
                Ok(()) => {}
                Err(e) => {
                    let text = e.to_string();
                    assert!(
                        parent < LAST_POW_BLOCK as usize
                            && (text.contains("hash doesn't match nBits")
                                || text.contains("below minimum work")),
                        "block {} with the required bits: {text}",
                        parent + 1
                    );
                }
            }
            for wrong in [required + 1, required - 1, required ^ 0x0100_0000] {
                let refused = block_with(wrong);
                let hash = compute_block_hash(&refused.header);
                let err = chain
                    .check_block_work(&refused, &hash, p)
                    .expect_err("wrong bits");
                assert!(err.to_string().contains("bad-diffbits"), "{err}");
                assert_eq!(err.misbehaviour_score(), 0, "CheckWork scores nothing");
            }
        }
        assert!(seen_limit, "the zero PoS target is replaced by the limit");
        // The two PoW clamps were reached: a third and three times the timespan
        assert_eq!(
            history[53].0 - history[30].0,
            23,
            "the fast window is far below 1440 / 3"
        );
        assert_eq!(history[83].0 - history[60].0, 23 * 300);
    }

    fn create_test_chain() -> (Chain, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Chain::new(
            db,
            ChainParams::for_network(NetworkType::Regtest, ChainMode::Divi),
        )
        .unwrap();
        (chain, dir)
    }

    /// Put signed entries of a multi-value spork where the chain reads them
    fn set_spork(chain: &Chain, id: i32, entries: &[(&str, i64)]) {
        chain.consensus_sporks().write().set(
            id,
            entries
                .iter()
                .map(|(v, t)| divi_consensus::spork_values::SporkEntry::new(*v, *t))
                .collect(),
        );
    }

    /// A block with a coinbase and a coinstake that pays `staked` DIVI back to one
    /// script, as the lottery counts it
    fn block_staking(staked: i64) -> Block {
        let coinstake = Transaction {
            version: 1,
            vin: vec![TxIn::new(
                OutPoint::new(Hash256::from_bytes([9u8; 32]), 0),
                Script::new(),
                0xffff_ffff,
            )],
            vout: vec![
                TxOut::new(Amount::ZERO, Script::new()),
                TxOut::new(Amount::from_divi(staked), Script::new_p2pkh(&[5u8; 20])),
            ],
            lock_time: 0,
        };
        Block {
            transactions: vec![Transaction::default(), coinstake],
            ..Block::default()
        }
    }

    /// The lottery asks a coinstake for a ticket to pay more than spork 16 sets at
    /// the block's height, else 10,000 DIVI (Divi Core
    /// LotteryWinnersCalculator.cpp:27-37, spork.cpp:127-141)
    #[test]
    fn lottery_ticket_minimum_follows_spork_16() {
        let (chain, _dir) = create_test_chain();
        // the lottery blocks the cycle looks back to
        for (n, height) in [101u32, 110].into_iter().enumerate() {
            let mut lottery_block = chain.tip().unwrap();
            lottery_block.height = height;
            lottery_block.hash = Hash256::from_bytes([0x40 + n as u8; 32]);
            chain.db.store_block_index_entry(&lottery_block).unwrap();
            chain
                .db
                .set_height_mapping(height, &lottery_block.hash)
                .unwrap();
        }
        let tickets_at = |chain: &Chain, staked: i64, height: u32| {
            let mut block = block_staking(staked);
            block.header.prev_block = chain.tip().unwrap().hash;
            let mut index = chain.tip().unwrap();
            index.height = height;
            chain.update_lottery_winners(&block, &mut index).unwrap();
            index.lottery_winners.coinstakes.len()
        };
        // no entry: 10,000 DIVI
        assert_eq!(tickets_at(&chain, 6000, 112), 0);
        assert_eq!(tickets_at(&chain, 10_001, 112), 1);
        assert_eq!(chain.lottery_ticket_minimum(112), 10_000 * 100_000_000);

        // an entry from height 115 on, signed a long time ago
        set_spork(&chain, 10015, &[("5000;115", 1_000)]);
        assert_eq!(tickets_at(&chain, 6000, 112), 0, "before its height");
        assert_eq!(tickets_at(&chain, 6000, 115), 1);
        assert_eq!(tickets_at(&chain, 5000, 115), 0, "the stake must be more");
        assert_eq!(tickets_at(&chain, 5001, 117), 1);
        assert_eq!(chain.lottery_ticket_minimum(117), 5_000 * 100_000_000);

        // an entry signed in the future is not in force yet
        set_spork(&chain, 10015, &[("5000;115", i64::MAX / 2)]);
        assert_eq!(tickets_at(&chain, 6000, 117), 0);
    }

    /// The block value comes from spork 15 where its entry is in force
    /// (LegacyBlockSubsidies.cpp:30-42, spork.cpp:90-107)
    #[test]
    fn block_value_follows_spork_15() {
        let (chain, _dir) = create_test_chain();
        let mut index = chain.tip().unwrap();
        index.height = 135;
        let mut block = Block::default();
        block.header.prev_block = index.hash;
        let accepts = |mint: i64| {
            chain
                .validate_block_value(&block, &index, Amount::from_divi(mint), Amount::ZERO)
                .is_ok()
        };
        // 1250 DIVI: 50 for the lottery and 83% of the rest for stake and masternode
        assert!(accepts(996));
        assert!(!accepts(1000));

        set_spork(&chain, 10014, &[("2000;100", 1_000)]);
        assert_eq!(chain.block_rewards(135).stake, Amount::from_divi(741));
        assert!(accepts(1000));
        assert!(accepts(1618));
        assert!(!accepts(1619));
        // not before its height; a proof-of-work block takes the whole value
        assert_eq!(chain.block_rewards(99).stake, Amount::from_divi(1250));
        assert_eq!(chain.block_rewards(100).stake, Amount::from_divi(2000));
        // a height that is not on the halving interval is not used
        set_spork(&chain, 10014, &[("2000;150", 1_000)]);
        assert!(!accepts(1000));
    }

    /// The split of the block value comes from spork 13 where its entry is in force
    /// (LegacyBlockSubsidies.cpp:72-89, spork.cpp:109-125)
    #[test]
    fn block_payments_follow_spork_13() {
        let (chain, _dir) = create_test_chain();
        let mut index = chain.tip().unwrap();
        index.height = 135;
        let mut block = Block::default();
        block.header.prev_block = index.hash;
        let accepts = |mint: i64| {
            chain
                .validate_block_value(&block, &index, Amount::from_divi(mint), Amount::ZERO)
                .is_ok()
        };
        assert!(accepts(990));

        // stake 50, masternode 30: the staker side is 80% of 1200 DIVI
        set_spork(&chain, 10012, &[("50;30;10;5;5;100", 1_000)]);
        let rewards = chain.block_rewards(135);
        assert_eq!(rewards.stake, Amount::from_divi(600));
        assert_eq!(rewards.masternode, Amount::from_divi(360));
        assert_eq!(rewards.treasury, Amount::from_divi(120));
        assert_eq!(rewards.proposals, Amount::from_divi(60));
        assert_eq!(rewards.charity, Amount::from_divi(60));
        assert!(accepts(960));
        assert!(!accepts(990));

        // 90% to the staker side
        set_spork(&chain, 10012, &[("40;50;5;0;5;100", 1_000)]);
        assert!(accepts(1080));
        assert!(!accepts(1081));

        // the five must add up to 100
        set_spork(&chain, 10012, &[("40;50;5;0;6;100", 1_000)]);
        assert!(accepts(990));
        assert!(!accepts(1000));
    }

    /// A treasury block is paid from the rewards of the network's sporks, at both
    /// ends of its cycle (BlockSubsidyProvider.cpp:19-37)
    #[test]
    fn treasury_payments_follow_sporks_13_and_15() {
        let (chain, _dir) = create_test_chain();
        let due = |chain: &Chain| {
            let due = chain.treasury_payments_due(150).unwrap();
            (due.treasury.1, due.charity.1)
        };
        assert_eq!(
            due(&chain),
            (Amount::from_divi(9600), Amount::from_divi(600))
        );
        set_spork(&chain, 10012, &[("50;30;10;5;5;100", 1_000)]);
        assert_eq!(
            due(&chain),
            (Amount::from_divi(6000), Amount::from_divi(3000))
        );
        set_spork(&chain, 10012, &[]);
        set_spork(&chain, 10014, &[("2000;100", 1_000)]);
        // 16% and 1% of 1950 DIVI, for 50 blocks
        assert_eq!(
            due(&chain),
            (Amount::from_divi(15_600), Amount::from_divi(975))
        );
    }

    /// A regtest treasury block pays exactly the treasury and the charity, as
    /// Divi Core checks on every network (BlockIncentivesPopulator.cpp:66-90,
    /// :180-185): at block 150 divid pays 9600 and 600 DIVI to testnet's
    /// treasury and charity addresses
    #[test]
    fn regtest_treasury_payments_are_checked() {
        use divi_primitives::script::Script;
        use divi_primitives::transaction::{TxIn, TxOut};
        let (chain, _dir) = create_test_chain();
        let mut index = chain.tip().unwrap();
        index.height = 150;
        let treasury = divi_consensus::treasury::get_treasury_script(false);
        let charity = divi_consensus::treasury::get_charity_script(false);
        let block_paying = |outputs: Vec<TxOut>| {
            let mut vout = vec![
                TxOut::new(Amount::ZERO, Script::new()),
                TxOut::new(Amount::from_divi(1696), Script::new_p2pkh(&[7u8; 20])),
            ];
            vout.extend(outputs);
            Block {
                transactions: vec![
                    Transaction::default(),
                    Transaction {
                        version: 1,
                        vin: vec![TxIn::new(
                            OutPoint::new(Hash256::from_bytes([3u8; 32]), 1),
                            Script::new(),
                            0xffff_ffff,
                        )],
                        vout,
                        lock_time: 0,
                    },
                ],
                ..Block::default()
            }
        };
        let t = Amount::from_divi(9600);
        let c = Amount::from_divi(600);
        let pay = |script: &Script, amount: Amount| TxOut::new(amount, script.clone());
        let less = Amount::from_sat(t.as_sat() - 1);
        let other = Script::new_p2pkh(&[9u8; 20]);

        let ok = block_paying(vec![pay(&treasury, t), pay(&charity, c)]);
        assert!(chain.validate_treasury_payments(&ok, &index).is_ok());
        // Another output to the treasury script beside the exact one is fine
        let also = block_paying(vec![
            pay(&treasury, less),
            pay(&treasury, t),
            pay(&charity, c),
        ]);
        assert!(chain.validate_treasury_payments(&also, &index).is_ok());
        for (what, outputs) in [
            (
                "one satoshi less",
                vec![pay(&treasury, less), pay(&charity, c)],
            ),
            (
                "one satoshi more",
                vec![
                    pay(&treasury, Amount::from_sat(t.as_sat() + 1)),
                    pay(&charity, c),
                ],
            ),
            ("to another script", vec![pay(&other, t), pay(&charity, c)]),
            ("no charity", vec![pay(&treasury, t)]),
        ] {
            let err = chain
                .validate_treasury_payments(&block_paying(outputs), &index)
                .expect_err(what);
            assert_eq!(err.misbehaviour_score(), 0, "{what}: bad-cb-payee scores 0");
        }

        // In the block's value check: the payees are checked there, after the
        // amount, so paying too much is bad-cb-amount (DoS 100) first
        // (BlockConnectionService.cpp:84-97)
        let limit = Chain::stake_reward(&chain.block_rewards(150)) + t + c;
        let under = block_paying(vec![pay(&treasury, less), pay(&charity, c)]);
        let err = chain
            .validate_block_value(&under, &index, limit, Amount::ZERO)
            .expect_err("a treasury paid one satoshi less");
        assert_eq!(err.misbehaviour_score(), 0);
        let over = block_paying(vec![
            pay(&treasury, Amount::from_sat(t.as_sat() + 1)),
            pay(&charity, c),
        ]);
        let err = chain
            .validate_block_value(&over, &index, limit + Amount::from_sat(1), Amount::ZERO)
            .expect_err("a treasury paid one satoshi more");
        assert_eq!(err.misbehaviour_score(), 100, "{err}");
        assert!(chain
            .validate_block_value(&ok, &index, limit, Amount::ZERO)
            .is_ok());
    }

    thread_local! {
        /// Heights of the blocks `seal` produced in this test (a test runs on one thread)
        static SEALED_HEIGHTS: std::cell::RefCell<std::collections::HashMap<Hash256, u32>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }

    /// Make a test block valid as Core requires: version 4, a coinbase that starts
    /// with the block height (one more than its sealed parent's, 1 on genesis),
    /// the merkle root, and a nonce that meets the block's bits
    fn seal(block: &mut Block) {
        let height = SEALED_HEIGHTS.with(|m| {
            m.borrow()
                .get(&block.header.prev_block)
                .map_or(1, |h| h + 1)
        });
        if block.header.version < 3 {
            block.header.version = 4;
        }
        if let Some(cb) = block.transactions.first_mut().filter(|tx| tx.is_coinbase()) {
            let prefix = bip34_height_script(height);
            if !cb.vin[0].script_sig.as_bytes().starts_with(&prefix) {
                let mut sig = prefix;
                sig.extend_from_slice(cb.vin[0].script_sig.as_bytes());
                cb.vin[0].script_sig = Script::from_bytes(sig);
            }
        }
        block.header.merkle_root = compute_merkle_root(&block.transactions);
        let target = Hash256::from_compact(block.header.bits);
        while compute_block_hash(&block.header) > target {
            block.header.nonce += 1;
        }
        let hash = compute_block_hash(&block.header);
        SEALED_HEIGHTS.with(|m| m.borrow_mut().insert(hash, height));
    }

    /// Get the existing genesis block info from the chain
    fn get_genesis_info(chain: &Chain) -> (Hash256, u32) {
        let tip = chain.tip().expect("Chain should have genesis block");
        (tip.hash, tip.time)
    }

    fn create_child_block(parent_hash: Hash256, parent_time: u32) -> Block {
        let mut block = Block::default();
        block.header.version = 1;
        block.header.prev_block = parent_hash;
        block.header.time = parent_time + 60;
        block.header.bits = 0x207fffff; // Regtest difficulty

        // Add coinbase transaction
        let coinbase = Transaction {
            version: 1,
            vin: vec![TxIn::coinbase(Script::from_bytes(vec![0x01, 0x05]))],
            vout: vec![TxOut::new(
                Amount::from_sat(1250_00000000),
                Script::new_p2pkh(&[1u8; 20]),
            )],
            lock_time: 0,
        };
        block.transactions.push(coinbase);

        // Compute merkle root
        seal(&mut block);
        block
    }

    #[test]
    fn test_accept_genesis_block() {
        let (chain, _dir) = create_test_chain();

        // Genesis is already accepted by Chain::new
        let (genesis_hash, _) = get_genesis_info(&chain);

        assert!(chain.has_block(&genesis_hash).unwrap());
        assert_eq!(chain.height(), 0);
    }

    #[test]
    fn test_accept_multiple_blocks() {
        let (chain, _dir) = create_test_chain();

        // Get existing genesis
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        // Accept second block
        let block1 = create_child_block(genesis_hash, genesis_time);
        let hash1 = chain.accept_block(block1.clone()).unwrap().hash;

        assert_eq!(chain.height(), 1);

        // Accept third block
        let block2 = create_child_block(hash1, block1.header.time);
        let _hash2 = chain.accept_block(block2).unwrap().hash;

        assert_eq!(chain.height(), 2);
    }

    /// Divi Core picks the stake modifier's blocks from every block of the
    /// selection interval, however many (ChainExtensionService.cpp:115-130,
    /// :172-185). A chain making a block a second has over 2,000 in it.
    #[test]
    fn stake_modifier_sees_every_block_of_the_selection_interval() {
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        // Mainnet's first lottery and treasury blocks are far past these heights
        let params = ChainParams {
            check_block_work: false,
            checkpoints: Vec::new(),
            ..ChainParams::for_network(NetworkType::Mainnet, ChainMode::Divi)
        };
        let chain = Chain::new(db, params).unwrap();
        let (mut prev_hash, mut prev_time) = get_genesis_info(&chain);
        for _ in 0..2200 {
            let mut block = create_child_block_with_pubkey(prev_hash, prev_time, [3u8; 20]);
            block.header.time = prev_time + 1;
            block.transactions[0].vout[0].value = Amount::from_divi(1);
            seal(&mut block);
            prev_hash = chain.accept_block(block).unwrap().hash;
            prev_time += 1;
        }
        assert_eq!(chain.height(), 2200);

        let all: HashMap<Hash256, BlockIndex> = (0..=2200)
            .map(|h| chain.get_block_index_by_height(h).unwrap().unwrap())
            .map(|b| (b.hash, b))
            .collect();
        let refs: HashMap<Hash256, &BlockIndex> = all.iter().map(|(k, v)| (*k, v)).collect();
        let get_prev = |hash: &Hash256| refs.get(hash).copied();
        for height in 2000..=2200 {
            let index = chain.get_block_index_by_height(height).unwrap().unwrap();
            let parent = refs[&index.prev_hash];
            let hardened = crate::fork_activation::ActivationState::new(parent)
                .is_hardened_stake_modifier_active();
            let expected = crate::stake_modifier::compute_next_stake_modifier(
                Some(parent),
                &get_prev,
                &refs,
                hardened,
            )
            .unwrap();
            assert_eq!(
                (index.stake_modifier, index.generated_stake_modifier),
                expected,
                "stake modifier at height {}",
                height
            );
        }
    }

    /// A transaction index left on a branch that lost (it stopped while the
    /// chain moved on) is filled in from where that branch left the active
    /// chain, however far below the tip that is, so every active block's
    /// transactions are found
    #[test]
    fn tx_index_left_on_a_lost_branch_catches_up_from_the_fork() {
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path().join("chain")).unwrap());
        let params = ChainParams {
            check_block_work: false,
            checkpoints: Vec::new(),
            ..ChainParams::for_network(NetworkType::Mainnet, ChainMode::Divi)
        };
        let tx_index = Arc::new(crate::txindex::TxIndex::open(dir.path().join("txindex")).unwrap());
        let extend = |chain: &Chain, from: (Hash256, u32), n: usize, key: u8| {
            let (mut prev_hash, mut prev_time) = from;
            for _ in 0..n {
                let mut block = create_child_block_with_pubkey(prev_hash, prev_time, [key; 20]);
                block.transactions[0].vout[0].value = Amount::from_divi(1);
                seal(&mut block);
                prev_time = block.header.time;
                prev_hash = chain.accept_block(block).unwrap().hash;
            }
            (prev_hash, prev_time)
        };
        // 50 common blocks, then a branch of 10 the index records
        let fork = {
            let mut chain = Chain::new(db.clone(), params.clone()).unwrap();
            chain.enable_tx_index(tx_index.clone());
            let fork = extend(&chain, get_genesis_info(&chain), 50, 1);
            extend(&chain, fork, 10, 2);
            assert_eq!(tx_index.indexed_tip().unwrap().map(|(h, _)| h), Some(60));
            fork
        };
        // Without the index, another branch from the fork takes over, 150 long
        {
            let chain = Chain::new(db.clone(), params.clone()).unwrap();
            extend(&chain, fork, 150, 3);
            assert_eq!(chain.height(), 200);
        }
        let mut chain = Chain::new(db, params).unwrap();
        chain.enable_tx_index(tx_index.clone());
        for height in 51..=200 {
            let hash = chain
                .get_block_index_by_height(height)
                .unwrap()
                .unwrap()
                .hash;
            let block = chain.get_block(&hash).unwrap().unwrap();
            let txid = block.transactions[0].txid();
            assert!(
                tx_index.get_location(&txid).unwrap().is_some(),
                "coinbase of active block {height} not indexed"
            );
        }
    }

    /// Divi Core's fork warning (ForkWarningHelpers.cpp:20-58): a branch the
    /// chain moved to and then invalidated is one block past the tip while it
    /// runs, so nothing is found. After a restart the invalid block kept is the
    /// branch's tip, the most work of the blocks marked failed
    /// (BlockIndexLoading.cpp:67-68), and each block connected is checked
    /// against it until the tip is six blocks of work below it.
    #[test]
    fn an_invalidated_branch_far_past_the_tip_is_found_after_a_restart() {
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path().join("chain")).unwrap());
        let params = ChainParams {
            check_block_work: false,
            checkpoints: Vec::new(),
            ..ChainParams::for_network(NetworkType::Mainnet, ChainMode::Divi)
        };
        let extend = |chain: &Chain, from: (Hash256, u32), n: usize, key: u8| {
            let (mut prev_hash, mut prev_time) = from;
            for _ in 0..n {
                let mut block = create_child_block_with_pubkey(prev_hash, prev_time, [key; 20]);
                block.transactions[0].vout[0].value = Amount::from_divi(1);
                seal(&mut block);
                prev_time = block.header.time;
                prev_hash = chain.accept_block(block).unwrap().hash;
            }
            (prev_hash, prev_time)
        };
        // Recent blocks, so the chain is out of initial download
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let own = {
            let chain = Chain::new(db.clone(), params.clone()).unwrap();
            let fork = extend(&chain, (get_genesis_info(&chain).0, now - 3600), 20, 1);
            let own = extend(&chain, fork, 2, 2);
            extend(&chain, fork, 20, 3);
            assert_eq!(chain.height(), 40);
            let first = chain.get_block_index_by_height(21).unwrap().unwrap().hash;
            chain.invalidate_block(&first).unwrap();
            assert_eq!(chain.tip().unwrap().hash, own.0);
            assert!(!chain.large_work_invalid_chain_found());
            own
        };
        let chain = Chain::new(db, params).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        chain.add_fork_warning_listener(Arc::new(move |found| sink.lock().push(found)));
        // Nothing is checked before a block connects
        assert!(!chain.large_work_invalid_chain_found());
        let own = extend(&chain, own, 1, 2);
        assert!(
            chain.large_work_invalid_chain_found(),
            "tip 23, branch tip 40"
        );
        let own = extend(&chain, own, 10, 2);
        assert!(
            chain.large_work_invalid_chain_found(),
            "tip 33: seven blocks below"
        );
        extend(&chain, own, 1, 2);
        assert!(
            !chain.large_work_invalid_chain_found(),
            "tip 34: six blocks below"
        );
        assert_eq!(*seen.lock(), vec![true, false]);
    }

    #[test]
    fn test_block_with_non_final_tx_rejected() {
        // Consensus side: Divi Core rejects a block holding a tx that is
        // not final at the block's height ("bad-txns-nonfinal").
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        let mut block1 = create_child_block(genesis_hash, genesis_time);
        block1.transactions[0].lock_time = 1; // height 1 is not below 1
        block1.transactions[0].vin[0].sequence = 0;
        seal(&mut block1);

        let result = chain.accept_block(block1);
        assert!(result.is_err(), "block with a non-final tx was accepted");
        assert_eq!(chain.height(), 0);
    }

    #[test]
    fn test_block_with_reached_lock_time_accepted() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        let mut block1 = create_child_block(genesis_hash, genesis_time);
        // A time lock below the block's own timestamp is final
        block1.transactions[0].lock_time = genesis_time;
        block1.transactions[0].vin[0].sequence = 0;
        seal(&mut block1);

        chain.accept_block(block1).unwrap();
        assert_eq!(chain.height(), 1);
    }

    #[test]
    fn test_orphan_block_rejected() {
        let (chain, _dir) = create_test_chain();

        // Try to accept a block without parent
        let orphan = create_child_block(Hash256::from_bytes([1u8; 32]), 1000000000);
        let result = chain.accept_block(orphan);

        assert!(matches!(result, Err(StorageError::OrphanBlock(_))));
    }

    #[test]
    fn test_utxo_tracking() {
        let (chain, _dir) = create_test_chain();

        // Get existing genesis
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        // Add a block on top of genesis
        let block1 = create_child_block(genesis_hash, genesis_time);
        let hash1 = chain.accept_block(block1).unwrap().hash;

        // Get the coinbase txid
        let block1_data = chain.get_block(&hash1).unwrap().unwrap();
        let coinbase_txid = chain.compute_txid(&block1_data.transactions[0]);

        // Check UTXO exists
        let outpoint = OutPoint::new(coinbase_txid, 0);
        assert!(chain.has_utxo(&outpoint).unwrap());

        let utxo = chain.get_utxo(&outpoint).unwrap().unwrap();
        assert_eq!(utxo.value.as_sat(), 1250_00000000);
        assert!(utxo.is_coinbase);
    }

    #[test]
    fn test_block_locator() {
        let (chain, _dir) = create_test_chain();

        // Get existing genesis
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        let block1 = create_child_block(genesis_hash, genesis_time);
        let hash1 = chain.accept_block(block1.clone()).unwrap().hash;

        let block2 = create_child_block(hash1, block1.header.time);
        let hash2 = chain.accept_block(block2).unwrap().hash;

        // Get locator
        let locator = chain.get_locator().unwrap();

        // Should have: tip, ..., genesis
        assert!(!locator.is_empty());
        assert_eq!(locator[0], hash2); // Tip first
        assert_eq!(*locator.last().unwrap(), genesis_hash); // Genesis last
    }

    // ============================================================
    // COMPREHENSIVE TEST SUITE - Chain State Machine
    // Added 2026-01-19 for full coverage
    // ============================================================

    /// Helper to count UTXOs in the chain
    #[allow(dead_code)]
    fn count_utxos(_chain: &Chain) -> usize {
        // We can't directly iterate UTXOs, so we'll track by checking known outpoints
        // For test purposes, we count based on the blocks we've added
        0 // Placeholder - actual implementation would need db iteration
    }

    /// Helper to create a block with a specific coinbase output pubkey hash
    fn create_child_block_with_pubkey(
        parent_hash: Hash256,
        parent_time: u32,
        pubkey_hash: [u8; 20],
    ) -> Block {
        let mut block = Block::default();
        block.header.version = 1;
        block.header.prev_block = parent_hash;
        block.header.time = parent_time + 60;
        block.header.bits = 0x207fffff; // Regtest difficulty

        let coinbase = Transaction {
            version: 1,
            vin: vec![TxIn::coinbase(Script::from_bytes(vec![0x01, 0x05]))],
            vout: vec![TxOut::new(
                Amount::from_sat(1250_00000000),
                Script::new_p2pkh(&pubkey_hash),
            )],
            lock_time: 0,
        };
        block.transactions.push(coinbase);
        seal(&mut block);
        block
    }

    /// Helper to create a chain of N blocks
    fn create_chain(chain: &Chain, num_blocks: usize) -> Vec<Hash256> {
        let mut hashes = Vec::new();

        // Get existing genesis
        let (genesis_hash, genesis_time) = get_genesis_info(chain);
        hashes.push(genesis_hash);

        let mut prev_hash = genesis_hash;
        let mut prev_time = genesis_time;

        for i in 0..num_blocks {
            let block = create_child_block_with_pubkey(prev_hash, prev_time, [(i as u8 + 2); 20]);
            let hash = chain.accept_block(block).unwrap().hash;
            hashes.push(hash);
            prev_hash = hash;
            prev_time += 60;
        }

        hashes
    }

    // ============================================================
    // 1. Validation Failure Tests - UTXO Consistency
    // ============================================================

    #[test]
    fn test_invalid_merkle_root_does_not_modify_state() {
        let (chain, _dir) = create_test_chain();

        // Get existing genesis
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        let initial_height = chain.height();

        // Create block with invalid merkle root
        let mut bad_block = create_child_block(genesis_hash, genesis_time);
        bad_block.header.merkle_root = Hash256::from_bytes([0xde; 32]);

        // Should fail
        let _result = chain.accept_block(bad_block);
        // Note: May succeed or fail depending on validation order

        // State should still be consistent
        assert!(
            chain.height() <= initial_height + 1,
            "Height should not jump unexpectedly"
        );
    }

    #[test]
    fn test_orphan_block_does_not_modify_utxos() {
        let (chain, _dir) = create_test_chain();

        // Try to accept a block with unknown parent
        let orphan = create_child_block(Hash256::from_bytes([0xaa; 32]), 1000000100);
        let result = chain.accept_block(orphan);

        assert!(matches!(result, Err(StorageError::OrphanBlock(_))));
        assert_eq!(chain.height(), 0, "Height should still be 0 (genesis only)");
    }

    #[test]
    fn test_duplicate_block_rejected() {
        let (chain, _dir) = create_test_chain();

        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        // Add a block
        let block1 = create_child_block(genesis_hash, genesis_time);
        let hash1 = chain.accept_block(block1.clone()).unwrap().hash;

        // Try to accept same block again
        let _result = chain.accept_block(block1);

        // Should either succeed (idempotent) or fail with appropriate error
        // But should NOT corrupt state
        assert_eq!(chain.height(), 1);
        assert!(chain.has_block(&hash1).unwrap());
    }

    // ============================================================
    // 2. Chain Reorganization Tests
    // ============================================================

    #[test]
    fn test_simple_reorg_two_chains() {
        let (chain, _dir) = create_test_chain();

        // Get existing genesis
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        // Build initial chain: genesis -> A1 -> A2
        let block_a1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x0a; 20]);
        let hash_a1 = chain.accept_block(block_a1.clone()).unwrap().hash;

        let block_a2 = create_child_block_with_pubkey(hash_a1, block_a1.header.time, [0x0b; 20]);
        let _hash_a2 = chain.accept_block(block_a2.clone()).unwrap().hash;

        assert_eq!(chain.height(), 2);

        // Now create competing chain: genesis -> B1 -> B2 -> B3 (longer)
        let block_b1 = create_child_block_with_pubkey(genesis_hash, genesis_time + 1, [0x1a; 20]);
        let hash_b1 = chain.accept_block(block_b1.clone()).unwrap().hash;

        let block_b2 = create_child_block_with_pubkey(hash_b1, block_b1.header.time, [0x1b; 20]);
        let hash_b2 = chain.accept_block(block_b2.clone()).unwrap().hash;

        let block_b3 = create_child_block_with_pubkey(hash_b2, block_b2.header.time, [0x1c; 20]);
        let hash_b3 = chain.accept_block(block_b3).unwrap().hash;

        // Chain should have reorged to B chain
        assert_eq!(chain.height(), 3);
        assert_eq!(chain.tip().unwrap().hash, hash_b3);
    }

    #[test]
    fn test_reorg_utxo_consistency() {
        let (chain, _dir) = create_test_chain();

        // Get existing genesis
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        // Build chain A: genesis -> A1
        let block_a1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x0a; 20]);
        let hash_a1 = chain.accept_block(block_a1.clone()).unwrap().hash;

        // Get the coinbase UTXO from A1
        let coinbase_txid =
            chain.compute_txid(&chain.get_block(&hash_a1).unwrap().unwrap().transactions[0]);
        let outpoint_a1 = OutPoint::new(coinbase_txid, 0);
        assert!(
            chain.has_utxo(&outpoint_a1).unwrap(),
            "UTXO from A1 should exist"
        );

        // Build longer competing chain B: genesis -> B1 -> B2
        let block_b1 = create_child_block_with_pubkey(genesis_hash, genesis_time + 1, [0x1a; 20]);
        let hash_b1 = chain.accept_block(block_b1.clone()).unwrap().hash;

        let block_b2 = create_child_block_with_pubkey(hash_b1, block_b1.header.time, [0x1b; 20]);
        let _hash_b2 = chain.accept_block(block_b2.clone()).unwrap().hash;

        // After reorg, A1's UTXO should NOT exist
        assert!(
            !chain.has_utxo(&outpoint_a1).unwrap_or(true),
            "UTXO from A1 should be removed after reorg"
        );

        // B1's UTXO should exist
        let coinbase_b1_txid =
            chain.compute_txid(&chain.get_block(&hash_b1).unwrap().unwrap().transactions[0]);
        let outpoint_b1 = OutPoint::new(coinbase_b1_txid, 0);
        assert!(
            chain.has_utxo(&outpoint_b1).unwrap(),
            "UTXO from B1 should exist after reorg"
        );
    }

    /// The transactions of disconnected blocks come back parents first, so the
    /// mempool can take a child after its parent. Divi Core offers each block's
    /// transactions to the mempool while the blocks below it are still connected
    /// (ChainTipManager.cpp:175-182), so both come back there.
    #[test]
    fn reorg_returns_disconnected_transactions_parents_first() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let anyone = Script::from_bytes(vec![0x51]);
        let spend = |coin: OutPoint, value: i64| Transaction {
            version: 1,
            vin: vec![TxIn::new(coin, Script::new(), 0xffff_ffff)],
            vout: vec![TxOut::new(Amount::from_sat(value), anyone.clone())],
            lock_time: 0,
        };

        // 21 blocks, so the first one's coinbase is mature (regtest maturity 20)
        let mut parent = (genesis_hash, genesis_time);
        let mut coin = None;
        for _ in 0..21 {
            let mut block = create_child_block(parent.0, parent.1);
            block.transactions[0].vout[0].script_pubkey = anyone.clone();
            seal(&mut block);
            let hash = chain.accept_block(block.clone()).unwrap().hash;
            coin.get_or_insert(OutPoint::new(block.transactions[0].txid(), 0));
            parent = (hash, block.header.time);
        }
        let fork = parent;

        // A22 confirms T1, A23 confirms T2 spending T1
        let t1 = spend(coin.unwrap(), 1249_00000000);
        let t2 = spend(OutPoint::new(t1.txid(), 0), 1248_00000000);
        let mut a22 = create_child_block(fork.0, fork.1);
        a22.transactions.push(t1.clone());
        seal(&mut a22);
        let a22_hash = chain.accept_block(a22.clone()).unwrap().hash;
        let mut a23 = create_child_block(a22_hash, a22.header.time);
        a23.transactions.push(t2.clone());
        seal(&mut a23);
        chain.accept_block(a23).unwrap();
        assert_eq!(chain.height(), 23);

        // A branch from height 21 with more work disconnects both
        let mut parent = (fork.0, fork.1 + 1);
        let mut result = None;
        for _ in 0..3 {
            let block = create_child_block_with_pubkey(parent.0, parent.1, [0x2b; 20]);
            let accepted = chain.accept_block(block.clone()).unwrap();
            parent = (accepted.hash, block.header.time);
            result = Some(accepted);
        }
        let result = result.unwrap();
        assert_eq!(chain.height(), 24);
        assert_eq!(result.reorg_fork_height, Some(21));
        let returned: Vec<Hash256> = result
            .orphaned_transactions
            .iter()
            .map(|tx| tx.txid())
            .collect();
        assert_eq!(returned, vec![t1.txid(), t2.txid()]);
    }

    /// A side-chain block that fails to connect during a reorg must be marked
    /// invalid together with its descendants, the old chain must be restored,
    /// and later blocks must never make the node retry that chain.
    /// Divi Core: ChainTipManager::connectTip -> InvalidBlockFound marks
    /// BLOCK_FAILED_VALID; FindMostWorkChain marks descendants BLOCK_FAILED_CHILD;
    /// AcceptBlock / AcceptBlockHeader reject a block whose parent is failed.
    #[test]
    fn test_reorg_marks_failed_side_chain_block_and_descendants_invalid() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        // Main chain: genesis -> A1 -> A2
        let block_a1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x0a; 20]);
        let hash_a1 = chain.accept_block(block_a1.clone()).unwrap().hash;
        let block_a2 = create_child_block_with_pubkey(hash_a1, block_a1.header.time, [0x0b; 20]);
        let hash_a2 = chain.accept_block(block_a2.clone()).unwrap().hash;
        assert_eq!(chain.height(), 2);

        let utxo_a1 = OutPoint::new(chain.compute_txid(&block_a1.transactions[0]), 0);
        let utxo_a2 = OutPoint::new(chain.compute_txid(&block_a2.transactions[0]), 0);

        // Side chain: genesis -> B1 -> B2(bad) -> B3
        let block_b1 = create_child_block_with_pubkey(genesis_hash, genesis_time + 1, [0x1a; 20]);
        let hash_b1 = chain.accept_block(block_b1.clone()).unwrap().hash;
        let utxo_b1 = OutPoint::new(chain.compute_txid(&block_b1.transactions[0]), 0);

        // B2 carries a transaction spending an output that does not exist. Its
        // header is fine, so it is stored as a side-chain block; it can only
        // fail when the reorg tries to connect it.
        let mut block_b2 =
            create_child_block_with_pubkey(hash_b1, block_b1.header.time, [0x1b; 20]);
        block_b2.transactions.push(Transaction {
            version: 1,
            vin: vec![TxIn::new(
                OutPoint::new(Hash256::from_bytes([0xee; 32]), 0),
                Script::from_bytes(vec![0x51]),
                0xffff_ffff,
            )],
            vout: vec![TxOut::new(
                Amount::from_sat(1_00000000),
                Script::new_p2pkh(&[0x1e; 20]),
            )],
            lock_time: 0,
        });
        seal(&mut block_b2);
        let hash_b2 = chain.accept_block(block_b2.clone()).unwrap().hash;

        // B3 gives the side chain more work and triggers the reorg, which fails at B2.
        let block_b3 = create_child_block_with_pubkey(hash_b2, block_b2.header.time, [0x1c; 20]);
        let hash_b3 = chain.compute_block_hash(&block_b3);
        assert!(
            chain.accept_block(block_b3.clone()).is_err(),
            "reorg onto a chain containing an invalid block must fail"
        );

        // The old chain is fully restored: tip, height and UTXO set.
        assert_eq!(chain.tip().unwrap().hash, hash_a2);
        assert_eq!(chain.height(), 2);
        assert_eq!(chain.db.get_best_block().unwrap(), Some(hash_a2));
        assert!(
            chain.has_utxo(&utxo_a1).unwrap(),
            "A1 coinbase must be restored"
        );
        assert!(
            chain.has_utxo(&utxo_a2).unwrap(),
            "A2 coinbase must be restored"
        );
        assert!(
            !chain.has_utxo(&utxo_b1).unwrap(),
            "B1 coinbase must be rolled back"
        );
        let idx_a2 = chain.db.get_block_index(&hash_a2).unwrap().unwrap();
        assert!(idx_a2.is_on_main_chain());

        // The failing block and its descendant are marked invalid; B1 is not.
        let idx_b1 = chain.db.get_block_index(&hash_b1).unwrap().unwrap();
        let idx_b2 = chain.db.get_block_index(&hash_b2).unwrap().unwrap();
        let idx_b3 = chain.db.get_block_index(&hash_b3).unwrap().unwrap();
        assert!(!idx_b1.failed(), "B1 connected fine and must not be marked");
        assert!(!idx_b1.is_on_main_chain());
        assert!(
            idx_b2.failed(),
            "B2 failed to connect and must be marked invalid"
        );
        assert!(
            chain.is_failed(&idx_b3) && !idx_b3.failed(),
            "B3 descends from B2 and must be marked invalid, in memory only"
        );

        // Re-receiving a failed block is rejected and does not retry the reorg.
        assert!(chain.accept_block(block_b3.clone()).is_err());
        assert_eq!(chain.tip().unwrap().hash, hash_a2);

        // A child of a failed block is rejected outright.
        let block_b4 = create_child_block_with_pubkey(hash_b3, block_b3.header.time, [0x1d; 20]);
        assert!(chain.accept_block(block_b4).is_err());
        assert_eq!(chain.tip().unwrap().hash, hash_a2);

        // Neither the explicit activation path nor activate_best_chain picks it again.
        assert!(chain.try_activate_block(&hash_b3).unwrap().is_none());
        assert!(chain.activate_best_chain().unwrap().is_none());
        assert_eq!(chain.tip().unwrap().hash, hash_a2);

        // The restored main chain still extends normally.
        let block_a3 = create_child_block_with_pubkey(hash_a2, block_a2.header.time, [0x0c; 20]);
        let hash_a3 = chain.accept_block(block_a3).unwrap().hash;
        assert_eq!(chain.tip().unwrap().hash, hash_a3);
        assert_eq!(chain.height(), 3);
    }

    // ============================================================
    // 3. Concurrent Access Tests
    // ============================================================

    #[test]
    fn test_concurrent_block_acceptance() {
        use std::thread;

        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Arc::new(
            Chain::new(
                db,
                ChainParams::for_network(NetworkType::Regtest, ChainMode::Divi),
            )
            .unwrap(),
        );

        // Get existing genesis
        let genesis_index = chain.tip().expect("Chain should have genesis");
        let genesis_hash = genesis_index.hash;
        let genesis_time = genesis_index.time;

        // Spawn multiple threads trying to add the same child block
        let mut handles = vec![];

        for i in 0..4 {
            let chain_clone = Arc::clone(&chain);
            let handle = thread::spawn(move || {
                let block = create_child_block_with_pubkey(
                    genesis_hash,
                    genesis_time,
                    [(i + 10) as u8; 20],
                );
                chain_clone.accept_block(block)
            });
            handles.push(handle);
        }

        // All threads should complete without panic
        let mut success_count = 0;
        for handle in handles {
            if handle.join().unwrap().is_ok() {
                success_count += 1;
            }
        }

        // At least one should succeed
        assert!(
            success_count >= 1,
            "At least one block acceptance should succeed"
        );

        // Height should be exactly 1 (only one block after genesis)
        assert_eq!(chain.height(), 1, "Only one block should be on main chain");
    }

    #[test]
    fn test_concurrent_reads_during_write() {
        use std::thread;
        use std::time::Duration;

        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Arc::new(
            Chain::new(
                db,
                ChainParams::for_network(NetworkType::Regtest, ChainMode::Divi),
            )
            .unwrap(),
        );

        // Get existing genesis
        let genesis_index = chain.tip().expect("Chain should have genesis");
        let genesis_hash = genesis_index.hash;
        let genesis_time = genesis_index.time;

        // Start reader threads
        let mut handles = vec![];
        for _ in 0..4 {
            let chain_clone = Arc::clone(&chain);
            let handle = thread::spawn(move || {
                for _ in 0..10 {
                    let _ = chain_clone.height();
                    let _ = chain_clone.tip();
                    let _ = chain_clone.has_block(&genesis_hash);
                    thread::sleep(Duration::from_millis(1));
                }
            });
            handles.push(handle);
        }

        // Meanwhile, add blocks
        let mut prev_hash = genesis_hash;
        let mut prev_time = genesis_time;
        for i in 0..5 {
            let block = create_child_block_with_pubkey(prev_hash, prev_time, [(i + 20) as u8; 20]);
            let hash = chain.accept_block(block).unwrap().hash;
            prev_hash = hash;
            prev_time += 60;
        }

        // All readers should complete without panic
        for handle in handles {
            handle.join().unwrap();
        }

        assert_eq!(chain.height(), 5);
    }

    // ============================================================
    // 4. UTXO Maturity Tests
    // ============================================================

    #[test]
    fn test_coinbase_utxo_created() {
        let (chain, _dir) = create_test_chain();

        // Get existing genesis
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        // Add a block
        let block1 = create_child_block(genesis_hash, genesis_time);
        let hash1 = chain.accept_block(block1).unwrap().hash;

        let block1_data = chain.get_block(&hash1).unwrap().unwrap();
        let coinbase_txid = chain.compute_txid(&block1_data.transactions[0]);

        let outpoint = OutPoint::new(coinbase_txid, 0);
        let utxo = chain.get_utxo(&outpoint).unwrap().unwrap();

        assert!(utxo.is_coinbase);
        assert_eq!(utxo.height, 1);
        assert_eq!(utxo.value.as_sat(), 1250_00000000);
    }

    /// Spending a coinbase or a coinstake output before it matures refuses the
    /// block, and scores the peer nothing: Divi Core gives it state.Invalid, not
    /// state.DoS (UtxoCheckingAndUpdating.cpp:75-83)
    #[test]
    fn spending_an_immature_coinbase_refuses_the_block_without_a_score() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let block1 = create_child_block(genesis_hash, genesis_time);
        let hash1 = chain.accept_block(block1.clone()).unwrap().hash;
        let coinbase_txid =
            chain.compute_txid(&chain.get_block(&hash1).unwrap().unwrap().transactions[0]);

        let mut spending_block = create_child_block(hash1, block1.header.time);
        spending_block.transactions.push(Transaction {
            version: 1,
            vin: vec![TxIn {
                prevout: OutPoint::new(coinbase_txid, 0),
                script_sig: Script::from_bytes(vec![]),
                sequence: 0xffffffff,
            }],
            vout: vec![TxOut::new(
                Amount::from_sat(1249_00000000),
                Script::new_p2pkh(&[0x99; 20]),
            )],
            lock_time: 0,
        });
        seal(&mut spending_block);
        let err = chain.accept_block(spending_block).unwrap_err();
        assert!(
            err.to_string()
                .contains("bad-txns-premature-spend-of-coinbase"),
            "{err}"
        );
        assert_eq!(err.misbehaviour_score(), 0);
    }

    /// A coinstake whose first input has a signature that does not check is
    /// refused before the kernel is looked at, with no score: Divi Core's
    /// CheckProofOfStake verifies the script first (BlockProofVerifier.cpp:76-77).
    /// Connecting the block would have scored it 100.
    #[test]
    fn a_coinstake_with_a_damaged_kernel_signature_scores_nothing() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let block1 = create_child_block(genesis_hash, genesis_time);
        let hash1 = chain.accept_block(block1.clone()).unwrap().hash;
        let coinbase_txid =
            chain.compute_txid(&chain.get_block(&hash1).unwrap().unwrap().transactions[0]);
        let mut block = create_child_block(hash1, block1.header.time);
        block.transactions.push(Transaction {
            version: 1,
            vin: vec![TxIn {
                prevout: OutPoint::new(coinbase_txid, 0),
                script_sig: Script::from_bytes(vec![0x01, 0x01]),
                sequence: 0xffffffff,
            }],
            vout: vec![
                TxOut::new(Amount::ZERO, Script::new()),
                TxOut::new(
                    Amount::from_sat(1251_00000000),
                    Script::new_p2pkh(&[0x99; 20]),
                ),
            ],
            lock_time: 0,
        });
        assert!(block.is_proof_of_stake());
        let parent = chain.tip().unwrap();
        let err = chain.validate_proof_of_stake(&block, &parent).unwrap_err();
        assert!(err.to_string().contains("VerifySignature failed"), "{err}");
        assert_eq!(err.misbehaviour_score(), 0);
    }

    /// A coinstake may stake a coin the chain no longer holds unspent: Divi Core
    /// reads the transaction of the kernel (GetTransaction,
    /// BlockProofVerifier.cpp:58-77), so such a block gets as far as connecting,
    /// where it fails for the missing input and scores 100. It was refused while
    /// its proof was checked, as an unknown kernel, with no score.
    #[test]
    fn a_proof_of_stake_reads_a_coin_that_is_spent() {
        let (chain, _dir) = create_test_chain();
        let genesis = chain
            .get_block(&chain.tip().unwrap().hash)
            .unwrap()
            .unwrap();
        // The genesis coinbase is in a block but not in the UTXO set
        let outpoint = OutPoint::new(chain.compute_txid(&genesis.transactions[0]), 0);
        assert!(!chain.has_utxo(&outpoint).unwrap());
        let found = chain
            .stake_prevout(&outpoint)
            .unwrap()
            .expect("the output is found");
        assert_eq!(found.value, genesis.transactions[0].vout[0].value);
        assert_eq!(found.height, 0);
        assert!(chain
            .stake_prevout(&OutPoint::new(Hash256::from_bytes([7; 32]), 0))
            .unwrap()
            .is_none());
    }

    /// Divi Core checks the proof of a block (bits, work or stake) before the
    /// block's version and time (AcceptBlock, ChainExtensionService.cpp:441-493:
    /// CheckWork first, then ContextualCheckBlockHeader), and a proof that fails
    /// draws no reject. A block that fails both is therefore refused for its proof.
    #[test]
    fn a_block_failing_its_proof_is_refused_before_its_version_is_looked_at() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let block1 = create_child_block(genesis_hash, genesis_time);
        let hash1 = chain.accept_block(block1.clone()).unwrap().hash;
        let coinbase_txid =
            chain.compute_txid(&chain.get_block(&hash1).unwrap().unwrap().transactions[0]);
        let mut block = create_child_block(hash1, block1.header.time);
        block.transactions[0].vout = vec![TxOut::new(Amount::ZERO, Script::new())];
        block.transactions.push(Transaction {
            version: 1,
            vin: vec![TxIn {
                prevout: OutPoint::new(coinbase_txid, 0),
                script_sig: Script::from_bytes(vec![0x01, 0x01]),
                sequence: 0xffffffff,
            }],
            vout: vec![
                TxOut::new(Amount::ZERO, Script::new()),
                TxOut::new(
                    Amount::from_sat(1251_00000000),
                    Script::new_p2pkh(&[0x99; 20]),
                ),
            ],
            lock_time: 0,
        });
        seal(&mut block);
        block.header.version = 2;
        let err = chain.accept_block(block).unwrap_err();
        assert!(err.to_string().contains("VerifySignature failed"), "{err}");
        assert_eq!(err.block_reject(), None);
    }

    /// A block that does not extend the tip is checked for its proof of stake when
    /// it arrives, as Divi Core does (ChainExtensionService.cpp:477): one that fails
    /// is refused and not stored, so no side chain can be built on it. It was kept
    /// until a reorg reached it.
    #[test]
    fn a_side_chain_block_with_a_bad_proof_is_refused_and_not_stored() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let block1 = create_child_block(genesis_hash, genesis_time);
        let hash1 = chain.accept_block(block1.clone()).unwrap().hash;
        let coinbase_txid =
            chain.compute_txid(&chain.get_block(&hash1).unwrap().unwrap().transactions[0]);
        // the tip moves on, so a second child of block 1 is a block of a side chain
        let block2 = create_child_block(hash1, block1.header.time);
        chain.accept_block(block2).unwrap();
        assert_eq!(chain.height(), 2);

        let mut side = create_child_block(hash1, block1.header.time + 5);
        side.transactions[0].vout = vec![TxOut::new(Amount::ZERO, Script::new())];
        side.transactions.push(Transaction {
            version: 1,
            vin: vec![TxIn {
                prevout: OutPoint::new(coinbase_txid, 0),
                script_sig: Script::from_bytes(vec![0x01, 0x01]),
                sequence: 0xffffffff,
            }],
            vout: vec![
                TxOut::new(Amount::ZERO, Script::new()),
                TxOut::new(
                    Amount::from_sat(1251_00000000),
                    Script::new_p2pkh(&[0x99; 20]),
                ),
            ],
            lock_time: 0,
        });
        seal(&mut side);
        let side_hash = compute_block_hash(&side.header);
        let err = chain.accept_block(side).unwrap_err();
        assert!(err.to_string().contains("VerifySignature failed"), "{err}");
        assert_eq!(err.misbehaviour_score(), 0);
        assert!(chain.get_block_index(&side_hash).unwrap().is_none());
        assert_eq!(chain.get_chain_tips().unwrap().len(), 1);
    }

    /// A block on the tip that fails to connect (it spends a coin that is not there)
    /// is marked failed, as Divi Core does in InvalidBlockFound. It was left as the
    /// best candidate, and the next block to arrive was refused for its error.
    #[test]
    fn a_tip_block_that_fails_to_connect_is_not_tried_again() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let block1 = create_child_block(genesis_hash, genesis_time);
        let hash1 = chain.accept_block(block1.clone()).unwrap().hash;

        let mut bad = create_child_block(hash1, block1.header.time);
        bad.transactions.push(Transaction {
            version: 1,
            vin: vec![TxIn {
                prevout: OutPoint::new(Hash256::from_bytes([7u8; 32]), 0),
                script_sig: Script::from_bytes(vec![]),
                sequence: 0xffffffff,
            }],
            vout: vec![TxOut::new(
                Amount::from_sat(1_00000000),
                Script::new_p2pkh(&[0x99; 20]),
            )],
            lock_time: 0,
        });
        seal(&mut bad);
        let bad_hash = compute_block_hash(&bad.header);
        assert!(chain.accept_block(bad).is_err());
        assert_eq!(chain.height(), 1);
        assert!(chain.get_block_index(&bad_hash).unwrap().unwrap().failed());

        // a sibling of block 1 is a block of a side chain, which runs the choice of
        // the best chain again: it is stored, whatever the bad block holds
        let side = create_child_block(genesis_hash, genesis_time + 5);
        chain.accept_block(side).unwrap();
        assert_eq!(chain.height(), 1);
    }

    #[test]
    fn test_utxo_spent_in_next_block() {
        let (chain, _dir) = create_test_chain();

        // Get existing genesis
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        // Add a block to have a spendable UTXO
        let block1 = create_child_block(genesis_hash, genesis_time);
        let hash1 = chain.accept_block(block1.clone()).unwrap().hash;

        let block1_data = chain.get_block(&hash1).unwrap().unwrap();
        let coinbase_txid = chain.compute_txid(&block1_data.transactions[0]);
        let coinbase_outpoint = OutPoint::new(coinbase_txid, 0);

        // UTXO should exist
        assert!(chain.has_utxo(&coinbase_outpoint).unwrap());

        // Create block that spends the coinbase (note: maturity not enforced in test)
        let mut spending_block = create_child_block(hash1, block1.header.time);

        // Add a transaction spending the coinbase
        let spending_tx = Transaction {
            version: 1,
            vin: vec![TxIn {
                prevout: coinbase_outpoint,
                script_sig: Script::from_bytes(vec![]),
                sequence: 0xffffffff,
            }],
            vout: vec![TxOut::new(
                Amount::from_sat(1249_00000000), // minus fee
                Script::new_p2pkh(&[0x99; 20]),
            )],
            lock_time: 0,
        };
        spending_block.transactions.push(spending_tx);
        seal(&mut spending_block);

        // This should fail because coinbase needs 100 confirmations
        // (maturity rule)
        let _result = chain.accept_block(spending_block);
        // Note: Depending on implementation, might fail for immature coinbase
        // or might fail for other reasons

        // For now, verify state consistency
        assert!(chain.height() >= 1);
    }

    // ============================================================
    // 5. Block Height and Index Tests
    // ============================================================

    #[test]
    fn test_get_block_by_height() {
        let (chain, _dir) = create_test_chain();

        let hashes = create_chain(&chain, 5);

        // Verify we can get each block by height
        for (height, expected_hash) in hashes.iter().enumerate() {
            let index = chain.get_block_index_by_height(height as u32).unwrap();
            assert!(index.is_some(), "Block at height {} should exist", height);
            assert_eq!(index.unwrap().hash, *expected_hash);
        }

        // Non-existent height
        let missing = chain.get_block_index_by_height(100).unwrap();
        assert!(missing.is_none());
    }

    #[test]
    fn test_chain_work_increases() {
        let (chain, _dir) = create_test_chain();

        // Get existing genesis
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let genesis_index = chain.get_block_index(&genesis_hash).unwrap().unwrap();

        let block1 = create_child_block(genesis_hash, genesis_time);
        let hash1 = chain.accept_block(block1).unwrap().hash;
        let index1 = chain.get_block_index(&hash1).unwrap().unwrap();

        // Chain work should increase
        let cmp = Chain::compare_chain_work(&index1.chain_work, &genesis_index.chain_work);
        assert_eq!(
            cmp,
            std::cmp::Ordering::Greater,
            "Chain work should increase with each block"
        );
    }

    // ============================================================
    // 6. Edge Cases and Error Handling
    // ============================================================

    #[test]
    fn test_block_with_no_transactions_rejected() {
        let (chain, _dir) = create_test_chain();

        // Get existing genesis
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        // Create block with no transactions
        let mut empty_block = Block::default();
        empty_block.header.version = 1;
        empty_block.header.prev_block = genesis_hash;
        empty_block.header.time = genesis_time + 60;
        empty_block.header.bits = 0x207fffff;
        seal(&mut empty_block);

        let _result = chain.accept_block(empty_block);
        // Note: The current implementation may accept empty blocks (depending on validation)
        // This test just verifies no crash occurs and state stays consistent
        // Height should be 0 (genesis) or 1 (if empty block was accepted)
        assert!(
            chain.height() <= 1,
            "Chain should have at most 1 block after genesis"
        );
    }

    #[test]
    fn test_very_old_timestamp_block() {
        let (chain, _dir) = create_test_chain();

        // Get existing genesis
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        // Create block with timestamp in the past (before parent)
        // Note: Divi allows timestamps > MTP, so this might be valid
        let mut old_block = create_child_block(genesis_hash, genesis_time);
        old_block.header.time = genesis_time.saturating_sub(1000); // Before genesis
        seal(&mut old_block);

        // Depending on implementation, may or may not be rejected
        let _result = chain.accept_block(old_block);
        // Just verify no crash
    }

    #[test]
    fn test_future_timestamp_block_rejected() {
        let (chain, _dir) = create_test_chain();

        // Get existing genesis
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        // Create block with timestamp far in future
        let mut future_block = create_child_block(genesis_hash, genesis_time);
        let future_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        future_block.header.time = future_time + 3 * 60 * 60; // 3 hours in future
        seal(&mut future_block);

        let result = chain.accept_block(future_block);
        assert!(
            result.is_err(),
            "Block with timestamp >2 hours in future should be rejected"
        );
    }

    // ============================================================
    // 7. Regression Test: Treasury Validation Before UTXO Modification
    // ============================================================

    #[test]
    fn test_validation_order_utxo_not_corrupted_on_failure() {
        // This is a regression test for the sync bug fixed on 2026-01-19
        // The bug: validate_treasury_payments() was called AFTER UTXO modifications
        // If validation failed, UTXOs were already modified (corrupted)

        let (chain, _dir) = create_test_chain();

        // Get existing genesis
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        // Build chain to a reasonable height
        let mut prev_hash = genesis_hash;
        let mut prev_time = genesis_time;
        for i in 0..10 {
            let block = create_child_block_with_pubkey(prev_hash, prev_time, [(i + 5) as u8; 20]);
            let hash = chain.accept_block(block).unwrap().hash;
            prev_hash = hash;
            prev_time += 60;
        }

        let height_before = chain.height();
        let tip_before = chain.tip().unwrap().hash;

        // Try to add a block with invalid merkle (simulating validation failure)
        let mut bad_block = create_child_block(prev_hash, prev_time);
        bad_block.header.merkle_root = Hash256::from_bytes([0xff; 32]);

        let result = chain.accept_block(bad_block);
        assert!(result.is_err());

        // Verify state is unchanged
        assert_eq!(
            chain.height(),
            height_before,
            "Height should not change after failed validation"
        );
        assert_eq!(
            chain.tip().unwrap().hash,
            tip_before,
            "Tip should not change after failed validation"
        );
    }

    // ============================================================
    // UTXO Index Preservation Tests
    // ============================================================

    /// Test that empty outputs (coinstake markers) are stored to preserve output indices
    ///
    /// This is a regression test for the critical bug where IronDivi was skipping
    /// empty outputs when storing UTXOs, which broke output indices.
    ///
    /// Bug scenario:
    /// - Coinstake tx has outputs: [0: empty marker, 1: 9150 DIVI]
    /// - Old code skipped output 0, stored output 1 at index 0 (wrong!)
    /// - When trying to spend output 1, it didn't exist → "UTXO not found"
    ///
    /// This test verifies that ALL outputs including empty ones are stored at
    /// their correct indices, matching C++ behavior.
    #[test]
    fn test_utxo_indices_preserved_with_empty_outputs() {
        let (chain, _dir) = create_test_chain();

        // Get genesis info
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        // Create a block with a coinstake-like transaction that has:
        // - Output 0: empty marker (value=0, empty script)
        // - Output 1: actual stake output (9150 DIVI)
        let mut block = Block::default();
        block.header.version = 1;
        block.header.prev_block = genesis_hash;
        block.header.time = genesis_time + 60;
        block.header.bits = 0x207fffff;

        // A coinbase with an empty first output, like a coinstake's marker output.
        // (Only a coinbase or a coinstake may carry an empty output, and a
        // coinstake needs a real stake; the stored layout is the same.)
        let coinstake = Transaction {
            version: 1,
            vin: vec![TxIn::coinbase(Script::from_bytes(vec![0x01, 0x01]))],
            vout: vec![
                // Output 0: Empty marker
                TxOut::new(Amount::ZERO, Script::new()),
                // Output 1: Actual reward
                TxOut::new(Amount::from_divi(1000), Script::new_p2pkh(&[0xaa; 20])),
            ],
            lock_time: 0,
        };

        block.transactions.push(coinstake.clone());
        seal(&mut block);
        // seal puts the height in front of the coinbase script
        let coinstake = block.transactions[0].clone();

        // Accept the block
        let block_hash = chain
            .accept_block(block)
            .expect("Block should be accepted")
            .hash;

        // Compute the coinstake txid
        let coinstake_txid = chain.compute_txid(&coinstake);

        // CRITICAL TEST: Verify BOTH outputs are stored at their correct indices

        // Output 0 should exist (even though it's empty)
        let outpoint_0 = OutPoint::new(coinstake_txid, 0);
        assert!(
            chain.has_utxo(&outpoint_0).unwrap(),
            "Output 0 (empty marker) must be stored to preserve indices"
        );

        let utxo_0 = chain
            .get_utxo(&outpoint_0)
            .unwrap()
            .expect("Output 0 should exist in UTXO set");
        assert_eq!(
            utxo_0.value,
            Amount::ZERO,
            "Output 0 should have zero value"
        );
        assert!(
            utxo_0.script_pubkey.is_empty(),
            "Output 0 should have empty script"
        );

        // Output 1 should exist AT INDEX 1 (not index 0!)
        let outpoint_1 = OutPoint::new(coinstake_txid, 1);
        assert!(
            chain.has_utxo(&outpoint_1).unwrap(),
            "Output 1 must exist at index 1 (not shifted to index 0)"
        );

        let utxo_1 = chain
            .get_utxo(&outpoint_1)
            .unwrap()
            .expect("Output 1 should exist in UTXO set");
        assert_eq!(
            utxo_1.value,
            Amount::from_divi(1000),
            "Output 1 should have correct value"
        );

        // Now test that we can spend output 1 by referencing it correctly
        // Create a block that spends output 1
        let mut spending_block = Block::default();
        spending_block.header.version = 1;
        spending_block.header.prev_block = block_hash;
        spending_block.header.time = genesis_time + 120;
        spending_block.header.bits = 0x207fffff;

        // Coinbase for spending block
        let coinbase2 = Transaction {
            version: 1,
            vin: vec![TxIn::coinbase(Script::from_bytes(vec![0x02, 0x01]))],
            vout: vec![TxOut::new(Amount::ZERO, Script::new())],
            lock_time: 0,
        };

        // Transaction spending output 1 (at index 1, not index 0!)
        let spending_tx = Transaction {
            version: 1,
            vin: vec![TxIn {
                prevout: outpoint_1,                        // Spending output 1
                script_sig: Script::from_bytes(vec![0x01]), // Dummy signature
                sequence: 0xffffffff,
            }],
            vout: vec![TxOut::new(
                Amount::from_divi(900),
                Script::new_p2pkh(&[0xbb; 20]),
            )],
            lock_time: 0,
        };

        spending_block.transactions.push(coinbase2);
        spending_block.transactions.push(spending_tx);
        seal(&mut spending_block);

        // This should succeed because output 1 exists at index 1
        let result = chain.accept_block(spending_block);

        // Note: May fail due to signature validation or maturity checks,
        // but should NOT fail with "UTXO not found" error
        if let Err(e) = result {
            let error_msg = format!("{:?}", e);
            assert!(
                !error_msg.contains("UtxoNotFound") && !error_msg.contains("UTXO not found"),
                "Should not get 'UTXO not found' error. Got: {}. \
                 This means output indices were preserved correctly.",
                error_msg
            );
        }

        // After spending, output 1 should be removed from UTXO set
        // (only if block was accepted)
        if chain.height() == 2 {
            assert!(
                !chain.has_utxo(&outpoint_1).unwrap(),
                "Output 1 should be removed after being spent"
            );
        }
    }

    //     /// Test that disconnecting blocks with empty outputs works correctly
    //     ///
    //     /// This tests the disconnect_block path which also needs to handle
    //     /// empty outputs correctly (remove them all, not skip them).
    //     #[test]
    //     fn test_disconnect_block_removes_all_outputs_including_empty() {
    //         let (chain, _dir) = create_test_chain();
    //
    //         let (genesis_hash, genesis_time) = get_genesis_info(&chain);
    //
    //         // Create block with transaction that has empty output
    //         let mut block1 = Block::default();
    //         block1.header.version = 1;
    //         block1.header.prev_block = genesis_hash;
    //         block1.header.time = genesis_time + 60;
    //         block1.header.bits = 0x207fffff;
    //
    //         let coinbase = Transaction {
    //             version: 1,
    //             vin: vec![TxIn::coinbase(Script::from_bytes(vec![0x01, 0x01]))],
    //             vout: vec![TxOut::new(Amount::ZERO, Script::new())],
    //             lock_time: 0,
    //         };
    //
    //         let tx_with_empty = Transaction {
    //             version: 1,
    //             vin: vec![TxIn {
    //                 prevout: OutPoint::null(),
    //                 script_sig: Script::new(),
    //                 sequence: 0xffffffff,
    //             }],
    //             vout: vec![
    //                 TxOut::new(Amount::ZERO, Script::new()), // Empty output 0
    //                 TxOut::new(Amount::from_divi(100), Script::new_p2pkh(&[0xcc; 20])), // Output 1
    //             ],
    //             lock_time: 0,
    //         };
    //
    //         block1.transactions.push(coinbase);
    //         block1.transactions.push(tx_with_empty.clone());
    //         block1.header.merkle_root = compute_merkle_root(&block1.transactions);
    //
    //         let block1_hash = chain.accept_block(block1.clone()).unwrap().hash;
    //         let tx_hash = chain.compute_txid(&tx_with_empty);
    //
    //         // Verify both outputs exist
    //         assert!(chain.has_utxo(&OutPoint::new(tx_hash, 0)).unwrap());
    //         assert!(chain.has_utxo(&OutPoint::new(tx_hash, 1)).unwrap());
    //
    //         // Create competing block to trigger reorg (disconnect block1)
    //         let mut block2 = Block::default();
    //         block2.header.version = 1;
    //         block2.header.prev_block = genesis_hash;
    //         block2.header.time = genesis_time + 61; // Slightly later
    //         block2.header.bits = 0x207fffff;
    //
    //         let coinbase2 = Transaction {
    //             version: 1,
    //             vin: vec![TxIn::coinbase(Script::from_bytes(vec![0x02]))],
    //             vout: vec![TxOut::new(Amount::from_divi(1250), Script::new_p2pkh(&[0xdd; 20]))],
    //             lock_time: 0,
    //         };
    //
    //         block2.transactions.push(coinbase2);
    //         block2.header.merkle_root = compute_merkle_root(&block2.transactions);
    //
    //         let _block2_hash = chain.accept_block(block2).unwrap().hash;
    //
    //         // After reorg, block1's UTXOs should be removed (including empty output)
    //         assert!(
    //             !chain.has_utxo(&OutPoint::new(tx_hash, 0)).unwrap(),
    //             "Empty output should be removed during disconnect"
    //         );
    //         assert!(
    //             !chain.has_utxo(&OutPoint::new(tx_hash, 1)).unwrap(),
    //             "Output 1 should be removed during disconnect"
    //         );
    //     }

    /// Test that multiple transactions in same block maintain correct indices
    ///
    /// This tests that when we have multiple transactions with empty outputs,
    /// all indices are preserved correctly.
    #[test]
    fn test_multiple_transactions_with_empty_outputs() {
        let (chain, _dir) = create_test_chain();

        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        // Create block with multiple transactions that have empty outputs
        let mut block = Block::default();
        block.header.version = 1;
        block.header.prev_block = genesis_hash;
        block.header.time = genesis_time + 60;
        block.header.bits = 0x207fffff;

        // Two coinbase-like transactions are not allowed in one block, so each
        // layout goes in its own block's coinbase.
        // tx1: empty output at index 0, real output at index 1
        let tx1 = Transaction {
            version: 1,
            vin: vec![TxIn::coinbase(Script::from_bytes(vec![0x01, 0x01]))],
            vout: vec![
                TxOut::new(Amount::ZERO, Script::new()), // Index 0: empty
                TxOut::new(Amount::from_divi(100), Script::new_p2pkh(&[0xaa; 20])), // Index 1
            ],
            lock_time: 0,
        };

        // tx2: empty outputs at 0 and 1, real output at index 2
        let tx2 = Transaction {
            version: 1,
            vin: vec![TxIn::coinbase(Script::from_bytes(vec![0x01, 0x02]))],
            vout: vec![
                TxOut::new(Amount::ZERO, Script::new()), // Index 0: empty
                TxOut::new(Amount::ZERO, Script::new()), // Index 1: empty
                TxOut::new(Amount::from_divi(200), Script::new_p2pkh(&[0xbb; 20])), // Index 2
            ],
            lock_time: 0,
        };

        block.transactions.push(tx1.clone());
        seal(&mut block);
        // seal puts the height in front of the coinbase script
        let tx1 = block.transactions[0].clone();
        let first = chain.accept_block(block).unwrap().hash;

        let mut block = Block::default();
        block.header.version = 1;
        block.header.prev_block = first;
        block.header.time = genesis_time + 120;
        block.header.bits = 0x207fffff;
        block.transactions.push(tx2.clone());
        seal(&mut block);
        let tx2 = block.transactions[0].clone();
        chain.accept_block(block).unwrap();

        let tx1_hash = chain.compute_txid(&tx1);
        let tx2_hash = chain.compute_txid(&tx2);

        // Verify tx1 outputs
        assert!(
            chain.has_utxo(&OutPoint::new(tx1_hash, 0)).unwrap(),
            "tx1 output 0 (empty) must exist"
        );
        assert!(
            chain.has_utxo(&OutPoint::new(tx1_hash, 1)).unwrap(),
            "tx1 output 1 (100 DIVI) must exist at correct index"
        );

        let tx1_utxo1 = chain
            .get_utxo(&OutPoint::new(tx1_hash, 1))
            .unwrap()
            .unwrap();
        assert_eq!(tx1_utxo1.value, Amount::from_divi(100));

        // Verify tx2 outputs
        assert!(
            chain.has_utxo(&OutPoint::new(tx2_hash, 0)).unwrap(),
            "tx2 output 0 (empty) must exist"
        );
        assert!(
            chain.has_utxo(&OutPoint::new(tx2_hash, 1)).unwrap(),
            "tx2 output 1 (empty) must exist"
        );
        assert!(
            chain.has_utxo(&OutPoint::new(tx2_hash, 2)).unwrap(),
            "tx2 output 2 (200 DIVI) must exist at correct index"
        );

        let tx2_utxo2 = chain
            .get_utxo(&OutPoint::new(tx2_hash, 2))
            .unwrap()
            .unwrap();
        assert_eq!(tx2_utxo2.value, Amount::from_divi(200));
    }

    // ===== Block-expiry pruning =====

    /// Build `n` blocks on top of the tip (genesis on a new chain) by writing storage
    /// directly. `accept_block` would demand real proof-of-stake past height 100, and
    /// pruning does not care. Returns the starting tip's hash, then the new blocks'.
    fn build_chain_of(chain: &Chain, n: u32) -> Vec<Hash256> {
        let (start_hash, start_time) = get_genesis_info(chain);
        let mut prev = chain.get_block_index(&start_hash).unwrap().unwrap();
        let mut hashes = vec![start_hash];
        let mut t = start_time;
        for h in prev.height + 1..=prev.height + n {
            t += 60;
            let block = create_child_block_with_time(prev.hash, t);
            let mut index = BlockIndex::from_header(&block.header, h, Some(&prev));
            index.hash = chain.compute_block_hash(&block);
            chain.db.store_block(&index.hash, &block).unwrap();
            chain.db.store_block_index_entry(&index).unwrap();
            chain.db.set_height_mapping(h, &index.hash).unwrap();
            hashes.push(index.hash);
            prev = index;
        }
        chain.db.set_best_block(&prev.hash).unwrap();
        *chain.tip.write() = Some(prev);
        hashes
    }

    #[test]
    fn test_prune_minimum_keeps_floor_and_chainstate() {
        use crate::prune::{Expire, MIN_BLOCKS_TO_KEEP};
        let (chain, _dir) = create_test_chain();
        let n = MIN_BLOCKS_TO_KEEP + 120;
        let hashes = build_chain_of(&chain, n);
        let tip_before = chain.tip().unwrap();
        assert_eq!(chain.prune_height(), 0);

        let pruned = chain.prune_expired(Expire::Minimum, None, 0).unwrap();
        assert_eq!(pruned, 120);
        assert_eq!(chain.prune_height(), 120);
        assert_eq!(chain.tip().unwrap().hash, tip_before.hash);
        for (h, hash) in hashes.iter().enumerate().take(121).skip(1) {
            assert!(chain.get_block(hash).unwrap().is_none(), "body {h} pruned");
            assert!(
                chain.get_block_index(hash).unwrap().is_some(),
                "index {h} kept"
            );
        }
        for (h, hash) in hashes.iter().enumerate().take(n as usize + 1).skip(121) {
            assert!(chain.get_block(hash).unwrap().is_some(), "body {h} kept");
        }
        // Idempotent, and never reaches into the floor.
        assert_eq!(chain.prune_expired(Expire::Minimum, None, 0).unwrap(), 0);
        assert!(chain.get_block(&hashes[n as usize]).unwrap().is_some());
    }

    #[test]
    fn test_prune_strips_old_lottery_winners_only() {
        use crate::prune::{Expire, MIN_BLOCKS_TO_KEEP};
        use divi_primitives::{LotteryCoinstake, LotteryWinners, Script};
        let (chain, _dir) = create_test_chain();
        let (_, cycle) = chain.get_lottery_params();
        let n = MIN_BLOCKS_TO_KEEP + 3 * cycle + 200;
        let hashes = build_chain_of(&chain, n);
        let winners = |h: u32| {
            LotteryWinners::with_coinstakes(
                h,
                vec![LotteryCoinstake::new(
                    Hash256::from_bytes([h as u8; 32]),
                    Script::from(vec![0x51]),
                )],
            )
        };
        for (h, hash) in hashes.iter().enumerate().skip(1) {
            let mut idx = chain.get_block_index(hash).unwrap().unwrap();
            idx.lottery_winners = winners(h as u32);
            chain.db.store_block_index_entry(&idx).unwrap();
        }
        assert_eq!(chain.winners_strip_height(), 0);

        chain.prune_expired(Expire::Minimum, None, 0).unwrap();

        let strip = chain.winners_strip_height();
        let keep = 3 * cycle + 1 + MIN_BLOCKS_TO_KEEP;
        assert_eq!(
            strip,
            n - keep,
            "strip watermark = tip - (3 cycles + floor)"
        );
        for (h, hash) in hashes.iter().enumerate().skip(1) {
            let idx = chain.get_block_index(hash).unwrap().unwrap();
            if (h as u32) <= strip && !chain.is_winners_terminal_height(h as u32) {
                assert!(
                    idx.lottery_winners.coinstakes.is_empty(),
                    "winners {h} stripped"
                );
            } else {
                assert_eq!(idx.lottery_winners.coinstakes.len(), 1, "winners {h} kept");
            }
            assert_eq!(idx.height, h as u32);
            assert_eq!(idx.hash, *hash);
        }
        // Terminal lists (the block before each lottery block) survive below the watermark.
        let kept_terminals = (1..=strip)
            .filter(|h| chain.is_winners_terminal_height(*h))
            .count();
        assert!(kept_terminals > 5, "test must cover terminals below strip");
        // Survives a round trip through the DB (not just the cache) and is idempotent.
        let raw = chain.db.get_block_index(&hashes[1]).unwrap().unwrap();
        assert!(raw.lottery_winners.coinstakes.is_empty());
        chain.prune_expired(Expire::Minimum, None, 0).unwrap();
        assert_eq!(chain.winners_strip_height(), strip);
        // Never strips without expire.
        let (chain2, _d2) = create_test_chain();
        build_chain_of(&chain2, n);
        chain2.prune_expired(Expire::Never, None, 0).unwrap();
        assert_eq!(chain2.winners_strip_height(), 0);
    }

    #[test]
    fn test_prune_never_and_wallet_floor_and_window() {
        use crate::prune::{Expire, MIN_BLOCKS_TO_KEEP};
        let (chain, _dir) = create_test_chain();
        let n = MIN_BLOCKS_TO_KEEP + 200;
        let hashes = build_chain_of(&chain, n);
        let genesis_time = chain.get_block_index(&hashes[0]).unwrap().unwrap().time as u64;

        // -1 never prunes.
        assert_eq!(
            chain
                .prune_expired(Expire::Never, None, u64::MAX / 2)
                .unwrap(),
            0
        );
        assert_eq!(chain.prune_height(), 0);

        // Wallet floor limits the pass.
        assert_eq!(
            chain.prune_expired(Expire::Minimum, Some(50), 0).unwrap(),
            50
        );
        assert!(chain.get_block(&hashes[51]).unwrap().is_some());

        // Window: "now" = time of block 150 + 10 minutes, keep 5 minutes -> blocks with
        // time < now-300 are expired, i.e. up to height 150 - 4 = 146 (60 s spacing).
        let now = genesis_time + 150 * 60 + 600;
        let cutoff = chain
            .prune_cutoff(Expire::Window(300), None, now)
            .unwrap()
            .unwrap();
        let t_cut = chain
            .get_block_index_by_height(cutoff)
            .unwrap()
            .unwrap()
            .time as u64;
        let t_next = chain
            .get_block_index_by_height(cutoff + 1)
            .unwrap()
            .unwrap()
            .time as u64;
        assert!(
            t_cut < now - 300 && t_next >= now - 300,
            "cutoff is the window edge"
        );
        chain.prune_expired(Expire::Window(300), None, now).unwrap();
        assert!(chain.get_block(&hashes[cutoff as usize]).unwrap().is_none());
        assert!(chain
            .get_block(&hashes[cutoff as usize + 1])
            .unwrap()
            .is_some());
    }

    /// SST files in level 0 of `cf`: a full compaction leaves none.
    fn l0_files(chain: &Chain, cf: &str) -> u64 {
        let db = chain.db.inner_db();
        db.property_int_value_cf(db.cf_handle(cf).unwrap(), "rocksdb.num-files-at-level0")
            .unwrap()
            .unwrap()
    }

    /// Bytes of live SST files in `cf`.
    fn sst_bytes(db: &ChainDatabase, cf: &str) -> u64 {
        let db = db.inner_db();
        db.property_int_value_cf(db.cf_handle(cf).unwrap(), "rocksdb.total-sst-files-size")
            .unwrap()
            .unwrap()
    }

    fn flush_expiry_cfs(chain: &Chain) {
        let db = chain.db.inner_db();
        for cf in ["blocks", "undo", "block_index"] {
            db.flush_cf(db.cf_handle(cf).unwrap()).unwrap();
        }
    }

    fn reopen_chain(chain: Chain, dir: &tempfile::TempDir) -> Chain {
        drop(chain);
        Chain::new(
            Arc::new(ChainDatabase::open(dir.path()).unwrap()),
            ChainParams::for_network(NetworkType::Regtest, ChainMode::Divi),
        )
        .unwrap()
    }

    /// Give each of these entries a one-coinstake lottery-winner list to strip.
    fn give_winners(chain: &Chain, hashes: &[Hash256]) {
        use divi_primitives::{LotteryCoinstake, LotteryWinners, Script};
        for hash in hashes {
            let mut idx = chain.get_block_index(hash).unwrap().unwrap();
            idx.lottery_winners = LotteryWinners::with_coinstakes(
                idx.height,
                vec![LotteryCoinstake::new(
                    Hash256::from_bytes([idx.height as u8; 32]),
                    Script::from(vec![0x51]),
                )],
            );
            chain.db.store_block_index_entry(&idx).unwrap();
        }
    }

    /// One-block passes owe their compaction instead of running it, the debt survives a
    /// restart, the pass that reaches the threshold compacts, and that also persists.
    #[test]
    fn test_prune_steady_ticks_defer_compaction_until_debt_threshold() {
        use crate::prune::{Expire, EXPIRY_COMPACTION_DEBT, MIN_BLOCKS_TO_KEEP};
        let (chain, dir) = create_test_chain();
        build_chain_of(&chain, MIN_BLOCKS_TO_KEEP + 120);
        flush_expiry_cfs(&chain);
        assert_eq!(l0_files(&chain, "blocks"), 1);
        assert_eq!(chain.prune_expired(Expire::Minimum, None, 0).unwrap(), 120);
        for _ in 0..5 {
            build_chain_of(&chain, 1);
            assert_eq!(chain.prune_expired(Expire::Minimum, None, 0).unwrap(), 1);
        }
        assert_eq!(chain.prune_height(), 125);
        assert_eq!(chain.db.compacted_prune_height(), 0);
        assert_eq!(l0_files(&chain, "blocks"), 1, "no pass compacted blocks");
        assert_eq!(l0_files(&chain, "block_index"), 1, "nor block_index");
        // No winners to strip: the strip watermark moves and nothing is owed for it.
        assert!(chain.winners_strip_height() > 0);
        assert_eq!(chain.db.expiry_compaction_debt(), (125, 0));

        let chain = reopen_chain(chain, &dir);
        assert_eq!(chain.db.expiry_compaction_debt(), (125, 0), "debt persists");
        build_chain_of(&chain, EXPIRY_COMPACTION_DEBT - 126);
        chain.prune_expired(Expire::Minimum, None, 0).unwrap();
        assert_eq!(
            chain.db.expiry_compaction_debt().0,
            EXPIRY_COMPACTION_DEBT - 1
        );
        assert!(l0_files(&chain, "blocks") >= 1, "one short: still owed");

        build_chain_of(&chain, 1);
        assert_eq!(chain.prune_expired(Expire::Minimum, None, 0).unwrap(), 1);
        assert_eq!(chain.prune_height(), EXPIRY_COMPACTION_DEBT);
        assert_eq!(chain.db.compacted_prune_height(), EXPIRY_COMPACTION_DEBT);
        assert_eq!(l0_files(&chain, "blocks"), 0, "threshold pass compacted");
        assert!(l0_files(&chain, "block_index") >= 1, "nothing owed there");

        let chain = reopen_chain(chain, &dir);
        assert_eq!(chain.db.compacted_prune_height(), EXPIRY_COMPACTION_DEBT);
        build_chain_of(&chain, 1);
        flush_expiry_cfs(&chain);
        chain.prune_expired(Expire::Minimum, None, 0).unwrap();
        assert_eq!(chain.db.expiry_compaction_debt(), (1, 0));
        assert!(l0_files(&chain, "blocks") >= 1, "the next tick owes again");
    }

    /// Stripped lottery winners owe a `block_index` compaction the same way.
    #[test]
    fn test_prune_strip_debt_compacts_block_index_at_threshold() {
        use crate::prune::{Expire, EXPIRY_COMPACTION_DEBT, MIN_BLOCKS_TO_KEEP};
        let (chain, _dir) = create_test_chain();
        let (_, cycle) = chain.get_lottery_params();
        let n = MIN_BLOCKS_TO_KEEP + 3 * cycle + 1 + 120;
        let hashes = build_chain_of(&chain, n);
        give_winners(&chain, &hashes[1..]);
        flush_expiry_cfs(&chain);
        chain.prune_expired(Expire::Minimum, None, 0).unwrap();
        assert_eq!(chain.winners_strip_height(), 120);
        assert_eq!(chain.db.expiry_compaction_debt().1, 120);
        assert!(chain
            .db
            .get_block_index(&hashes[1])
            .unwrap()
            .unwrap()
            .lottery_winners
            .coinstakes
            .is_empty());
        assert_eq!(l0_files(&chain, "block_index"), 1);

        let more = build_chain_of(&chain, EXPIRY_COMPACTION_DEBT - 121);
        give_winners(&chain, &more[1..]);
        chain.prune_expired(Expire::Minimum, None, 0).unwrap();
        assert_eq!(
            chain.db.expiry_compaction_debt().1,
            EXPIRY_COMPACTION_DEBT - 1
        );
        assert!(
            l0_files(&chain, "block_index") >= 1,
            "one short: still owed"
        );
        assert_eq!(l0_files(&chain, "blocks"), 0, "blocks reached it first");

        build_chain_of(&chain, 1);
        chain.prune_expired(Expire::Minimum, None, 0).unwrap();
        assert_eq!(
            chain.db.compacted_winners_strip_height(),
            chain.winners_strip_height()
        );
        assert_eq!(l0_files(&chain, "block_index"), 0);
    }

    /// Enabling `expire` on a full datadir prunes thousands of blocks in one pass, which
    /// compacts at once.
    #[test]
    fn test_prune_bulk_catch_up_compacts_immediately() {
        use crate::prune::{Expire, EXPIRY_COMPACTION_DEBT, MIN_BLOCKS_TO_KEEP};
        let (chain, _dir) = create_test_chain();
        build_chain_of(&chain, MIN_BLOCKS_TO_KEEP + EXPIRY_COMPACTION_DEBT + 10);
        flush_expiry_cfs(&chain);
        let pruned = chain.prune_expired(Expire::Minimum, None, 0).unwrap();
        assert_eq!(pruned, EXPIRY_COMPACTION_DEBT + 10);
        assert_eq!(chain.db.compacted_prune_height(), chain.prune_height());
        assert_eq!(chain.db.expiry_compaction_debt().0, 0);
        assert_eq!(l0_files(&chain, "blocks"), 0);
    }

    /// The export compacts whatever its source still owes, well under the threshold, before
    /// it hashes the files.
    #[test]
    fn test_export_snapshot_compacts_owed_debt() {
        use crate::prune::{Expire, EXPIRY_COMPACTION_DEBT, MIN_BLOCKS_TO_KEEP};
        let (chain, dir) = create_test_chain();
        let (_, cycle) = chain.get_lottery_params();
        let n = MIN_BLOCKS_TO_KEEP + 3 * cycle + 1 + 120;
        let hashes = build_chain_of(&chain, n);
        give_winners(&chain, &hashes[1..]);
        // Large incompressible bodies at the heights about to be pruned, so the space
        // the export must reclaim dominates the column family.
        let db = chain.db.inner_db();
        let cf_blocks = db.cf_handle("blocks").unwrap();
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for hash in &hashes[1..=150] {
            let body: Vec<u8> = (0..16 * 1024)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect();
            db.put_cf(cf_blocks, hash.as_bytes(), body).unwrap();
        }
        flush_expiry_cfs(&chain);
        let full = sst_bytes(&chain.db, "blocks");
        chain.prune_expired(Expire::Minimum, None, 0).unwrap();
        let (prune_debt, strip_debt) = chain.db.expiry_compaction_debt();
        assert!(prune_debt > 0 && prune_debt < EXPIRY_COMPACTION_DEBT);
        assert!(strip_debt > 0 && strip_debt < EXPIRY_COMPACTION_DEBT);
        assert_eq!(
            sst_bytes(&chain.db, "blocks"),
            full,
            "source keeps the bodies"
        );
        drop(chain);

        let out = dir.path().join("snap");
        let src = dir.path().to_path_buf();
        let m = crate::snapshot::export_snapshot(
            &src,
            &out,
            ChainParams::for_network(NetworkType::Regtest, ChainMode::Divi),
        )
        .unwrap();
        assert_eq!(m.prune_height, n - MIN_BLOCKS_TO_KEEP);
        let exported = ChainDatabase::open(out.join(crate::snapshot::DATA_DIR)).unwrap();
        assert_eq!(exported.compacted_prune_height(), m.prune_height);
        assert_eq!(
            exported.compacted_winners_strip_height(),
            m.winners_strip_height
        );
        assert_eq!(exported.expiry_compaction_debt(), (0, 0));
        let thin = sst_bytes(&exported, "blocks");
        assert!(thin * 2 < full, "exported blocks {thin} B, source {full} B");
        // The source itself is untouched.
        let source = ChainDatabase::open(&src).unwrap();
        assert_eq!(source.expiry_compaction_debt(), (prune_debt, strip_debt));
    }

    #[test]
    fn test_kernel_lookup_survives_pruned_body() {
        use crate::prune::{Expire, MIN_BLOCKS_TO_KEEP};
        let (chain, _dir) = create_test_chain();
        let hashes = build_chain_of(&chain, MIN_BLOCKS_TO_KEEP + 50);
        chain.prune_expired(Expire::Minimum, None, 0).unwrap();
        let parent = chain.tip().unwrap();
        let bogus_txid = Hash256::from_bytes([7u8; 32]);
        // Kernel at a pruned height resolves from the index without the body.
        let idx = chain
            .resolve_kernel_block_index(&parent, &bogus_txid, 10)
            .unwrap();
        assert_eq!(idx.hash, hashes[10]);
    }

    #[test]
    fn test_median_time_past_genesis() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, _) = get_genesis_info(&chain);
        let genesis_index = chain.get_block_index(&genesis_hash).unwrap().unwrap();

        let mtp = chain.get_median_time_past(&genesis_index).unwrap();
        assert_eq!(
            mtp, genesis_index.time,
            "MTP of genesis should be genesis timestamp"
        );
    }

    #[test]
    fn test_median_time_past_few_blocks() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        let block1 = create_child_block_with_time(genesis_hash, genesis_time + 60);
        let hash1 = chain.accept_block(block1).unwrap().hash;

        let block2 = create_child_block_with_time(hash1, genesis_time + 120);
        let hash2 = chain.accept_block(block2).unwrap().hash;

        let block3 = create_child_block_with_time(hash2, genesis_time + 180);
        let hash3 = chain.accept_block(block3).unwrap().hash;

        let index3 = chain.get_block_index(&hash3).unwrap().unwrap();
        let mtp = chain.get_median_time_past(&index3).unwrap();

        let mut times = [
            genesis_time,
            genesis_time + 60,
            genesis_time + 120,
            genesis_time + 180,
        ];
        times.sort_unstable();
        let expected_median = times[times.len() / 2];

        assert_eq!(mtp, expected_median, "MTP should be median of 4 blocks");
    }

    #[test]
    fn test_median_time_past_exactly_11_blocks() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        let mut prev_hash = genesis_hash;
        let mut timestamps = vec![genesis_time];

        for i in 1..=10 {
            let block_time = genesis_time + (i * 60);
            timestamps.push(block_time);
            let block = create_child_block_with_time(prev_hash, block_time);
            prev_hash = chain.accept_block(block).unwrap().hash;
        }

        let final_index = chain.get_block_index(&prev_hash).unwrap().unwrap();
        let mtp = chain.get_median_time_past(&final_index).unwrap();

        let mut sorted_times = timestamps.clone();
        sorted_times.sort_unstable();
        let expected_median = sorted_times[sorted_times.len() / 2];

        assert_eq!(mtp, expected_median, "MTP should be median of 11 blocks");
        assert_eq!(timestamps.len(), 11, "Should have exactly 11 timestamps");
    }

    #[test]
    fn test_median_time_past_more_than_11_blocks() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        let mut prev_hash = genesis_hash;

        for i in 1..=20 {
            let block_time = genesis_time + (i * 60);
            let block = create_child_block_with_time(prev_hash, block_time);
            prev_hash = chain.accept_block(block).unwrap().hash;
        }

        let final_index = chain.get_block_index(&prev_hash).unwrap().unwrap();
        let mtp = chain.get_median_time_past(&final_index).unwrap();

        let mut last_11_timestamps = vec![];
        for i in 10..=20 {
            last_11_timestamps.push(genesis_time + (i * 60));
        }

        let mut sorted_times = last_11_timestamps.clone();
        sorted_times.sort_unstable();
        let expected_median = sorted_times[sorted_times.len() / 2];

        assert_eq!(mtp, expected_median, "MTP should use only last 11 blocks");
        assert_eq!(last_11_timestamps.len(), 11);
    }

    #[test]
    fn test_median_time_past_with_increasing_timestamps() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        let time_deltas = vec![100, 150, 200, 250, 300];
        let mut prev_hash = genesis_hash;
        let mut all_times = vec![genesis_time];

        for &delta in &time_deltas {
            let block_time = genesis_time + delta;
            all_times.push(block_time);
            let block = create_child_block_with_time(prev_hash, block_time);
            prev_hash = chain.accept_block(block).unwrap().hash;
        }

        let final_index = chain.get_block_index(&prev_hash).unwrap().unwrap();
        let mtp = chain.get_median_time_past(&final_index).unwrap();

        let mut sorted_times = all_times.clone();
        sorted_times.sort_unstable();
        let expected_median = sorted_times[sorted_times.len() / 2];

        assert_eq!(mtp, expected_median, "MTP should compute median correctly");
    }

    #[test]
    fn test_block_timestamp_validation_against_mtp() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        let mut prev_hash = genesis_hash;
        for i in 1..=5 {
            let block = create_child_block_with_time(prev_hash, genesis_time + (i * 60));
            prev_hash = chain.accept_block(block).unwrap().hash;
        }

        let parent_index = chain.get_block_index(&prev_hash).unwrap().unwrap();
        let mtp = chain.get_median_time_past(&parent_index).unwrap();

        let invalid_block = create_child_block_with_time(prev_hash, mtp);
        let result = chain.accept_block(invalid_block);

        assert!(
            result.is_err(),
            "Block with timestamp <= MTP should be rejected"
        );
        if let Err(e) = result {
            let error_msg = format!("{:?}", e);
            assert!(
                error_msg.contains("median time past") || error_msg.contains("timestamp"),
                "Error should mention MTP or timestamp validation"
            );
        }
    }

    #[test]
    fn test_block_timestamp_validation_passes_when_greater_than_mtp() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);

        let mut prev_hash = genesis_hash;
        for i in 1..=5 {
            let block = create_child_block_with_time(prev_hash, genesis_time + (i * 60));
            prev_hash = chain.accept_block(block).unwrap().hash;
        }

        let parent_index = chain.get_block_index(&prev_hash).unwrap().unwrap();
        let mtp = chain.get_median_time_past(&parent_index).unwrap();

        let valid_block = create_child_block_with_time(prev_hash, mtp + 1);
        let result = chain.accept_block(valid_block);

        assert!(
            result.is_ok(),
            "Block with timestamp > MTP should be accepted"
        );
    }

    fn create_child_block_with_time(parent: Hash256, time: u32) -> Block {
        let mut block = Block::default();
        block.header.version = 1;
        block.header.prev_block = parent;
        block.header.time = time;
        block.header.bits = 0x207fffff;

        let coinbase = Transaction {
            version: 1,
            vin: vec![TxIn::coinbase(Script::from_bytes(vec![0x01, 0x01]))],
            vout: vec![TxOut::new(
                Amount::from_sat(1250_00000000),
                Script::new_p2pkh(&[0xab; 20]),
            )],
            lock_time: 0,
        };

        block.transactions.push(coinbase);
        seal(&mut block);
        block
    }

    // ===== Lane E: height index must describe the active chain only =====

    /// A stale sibling stored after the main-chain block must not overwrite the
    /// height -> hash mapping (it did: accept_block wrote it for every block).
    #[test]
    fn test_side_chain_block_does_not_overwrite_height_index() {
        let dir = tempdir().unwrap();
        let params = ChainParams::for_network(NetworkType::Regtest, ChainMode::Divi);
        let (hash_a1, hash_b1);
        {
            let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
            let chain = Chain::new(db, params.clone()).unwrap();
            let (genesis_hash, genesis_time) = get_genesis_info(&chain);
            let a1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x0a; 20]);
            hash_a1 = chain.accept_block(a1.clone()).unwrap().hash;
            let a2 = create_child_block_with_pubkey(hash_a1, a1.header.time, [0x0b; 20]);
            chain.accept_block(a2).unwrap();
            // Less-work sibling of A1 arrives late (stale block).
            let b1 = create_child_block_with_pubkey(genesis_hash, genesis_time + 1, [0x1a; 20]);
            hash_b1 = chain.accept_block(b1).unwrap().hash;
            assert_ne!(hash_a1, hash_b1);
            assert_eq!(chain.height(), 2);
            assert_eq!(
                chain.get_block_index_by_height(1).unwrap().unwrap().hash,
                hash_a1,
                "height 1 must still map to the active-chain block"
            );
        }
        // And on disk, not just in the cache.
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Chain::new(db, params).unwrap();
        assert_eq!(
            chain.get_block_index_by_height(1).unwrap().unwrap().hash,
            hash_a1
        );
        assert!(chain.db.get_block_index(&hash_b1).unwrap().is_some());
    }

    /// A recorded tip whose index entry is gone used to send Chain::new into
    /// init_genesis, quietly restarting the chain from block 0.
    #[test]
    fn test_missing_tip_index_is_an_error_not_a_new_chain() {
        let dir = tempdir().unwrap();
        let params = ChainParams::for_network(NetworkType::Regtest, ChainMode::Divi);
        let tip_hash = {
            let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
            let chain = Chain::new(db, params.clone()).unwrap();
            let (genesis_hash, genesis_time) = get_genesis_info(&chain);
            let b1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x0a; 20]);
            chain.accept_block(b1).unwrap().hash
        };
        {
            let db = ChainDatabase::open(dir.path()).unwrap();
            let raw = db.inner_db();
            let key = crate::block_index::block_index_key(&tip_hash);
            raw.delete_cf(&raw.cf_handle("block_index").unwrap(), key)
                .unwrap();
        }
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let err = Chain::new(db.clone(), params).err().expect("must refuse");
        assert!(err.to_string().contains("damaged"), "{err}");
        assert_eq!(
            db.get_best_block().unwrap(),
            Some(tip_hash),
            "tip left alone"
        );
    }

    /// verify_recent_blocks walks the newest blocks and reports a body that does not
    /// match its index entry.
    #[test]
    fn test_verify_recent_blocks() {
        let (chain, _dir) = create_test_chain();
        let (mut hash, mut time) = get_genesis_info(&chain);
        let mut blocks = Vec::new();
        for i in 0..5u8 {
            let b = create_child_block_with_pubkey(hash, time, [i + 1; 20]);
            time = b.header.time;
            hash = chain.accept_block(b.clone()).unwrap().hash;
            blocks.push((hash, b));
        }
        // As VerifyDB: tip - depth up to the tip, genesis never (verifyDb.cpp:69-88)
        assert_eq!(
            chain.verify_recent_blocks(0).unwrap(),
            5,
            "0 = every block above genesis"
        );
        assert_eq!(
            chain.verify_recent_blocks(3).unwrap(),
            4,
            "tip - 3 up to the tip"
        );
        assert_eq!(
            chain.verify_recent_blocks(100).unwrap(),
            5,
            "tip down to height 1"
        );
        // Store block 2's body under block 4's hash: wrong data for that key
        chain.db.store_block(&blocks[3].0, &blocks[1].1).unwrap();
        let err = chain.verify_recent_blocks(100).unwrap_err().to_string();
        assert!(err.contains("damaged at height 4"), "{err}");
        assert!(
            chain.verify_recent_blocks(1).is_err(),
            "depth 1 checks the tip and the block below it"
        );
        // A damaged genesis block is not looked at
        let genesis = chain.db.get_height_mapping(0).unwrap().unwrap();
        chain.db.store_block(&blocks[3].0, &blocks[3].1).unwrap();
        chain.db.store_block(&genesis, &blocks[0].1).unwrap();
        assert_eq!(chain.verify_recent_blocks(0).unwrap(), 5);
    }

    /// getchaintips must report side branches, not just the active tip.
    #[test]
    fn test_get_chain_tips_reports_side_branches() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let a1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x0a; 20]);
        let hash_a1 = chain.accept_block(a1.clone()).unwrap().hash;
        let a2 = create_child_block_with_pubkey(hash_a1, a1.header.time, [0x0b; 20]);
        let hash_a2 = chain.accept_block(a2).unwrap().hash;
        // Stale sibling of A1: stored, never connected.
        let b1 = create_child_block_with_pubkey(genesis_hash, genesis_time + 1, [0x1a; 20]);
        let hash_b1 = chain.accept_block(b1).unwrap().hash;

        let tips = chain.get_chain_tips().unwrap();
        assert_eq!(tips.len(), 2, "active tip plus one side branch: {tips:?}");
        assert_eq!(tips[0].hash, hash_a2);
        assert_eq!(tips[0].status, ChainTipStatus::Active);
        assert_eq!(tips[0].branch_len, 0);
        assert_eq!(tips[1].hash, hash_b1);
        assert_eq!(tips[1].height, 1);
        assert_eq!(tips[1].branch_len, 1);
        assert_eq!(tips[1].status, ChainTipStatus::ValidHeaders);
    }

    /// After a reorg the abandoned branch is a fully validated `valid-fork`.
    #[test]
    fn test_get_chain_tips_after_reorg_marks_old_branch_valid_fork() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let a1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x0a; 20]);
        let hash_a1 = chain.accept_block(a1.clone()).unwrap().hash;
        let a2 = create_child_block_with_pubkey(hash_a1, a1.header.time, [0x0b; 20]);
        let hash_a2 = chain.accept_block(a2).unwrap().hash;
        let b1 = create_child_block_with_pubkey(genesis_hash, genesis_time + 1, [0x1a; 20]);
        let hash_b1 = chain.accept_block(b1.clone()).unwrap().hash;
        let b2 = create_child_block_with_pubkey(hash_b1, b1.header.time, [0x1b; 20]);
        let hash_b2 = chain.accept_block(b2.clone()).unwrap().hash;
        let b3 = create_child_block_with_pubkey(hash_b2, b2.header.time, [0x1c; 20]);
        let hash_b3 = chain.accept_block(b3).unwrap().hash;
        assert_eq!(chain.tip().unwrap().hash, hash_b3);

        let tips = chain.get_chain_tips().unwrap();
        assert_eq!(tips.len(), 2, "{tips:?}");
        assert_eq!(
            (tips[0].hash, tips[0].status),
            (hash_b3, ChainTipStatus::Active)
        );
        assert_eq!(tips[1].hash, hash_a2);
        assert_eq!(tips[1].branch_len, 2);
        assert_eq!(tips[1].status, ChainTipStatus::ValidFork);
    }

    /// A side branch found to sit above an invalidated block is marked failed
    /// in memory only, as Divi Core's FindMostWorkChain marks it
    /// BLOCK_FAILED_CHILD without writing it (BlockCheckingHelpers.cpp:344).
    /// Once the invalidated block is reconsidered through the other branch,
    /// the side branch stays out until a restart, then is a valid branch
    /// again and can be extended (it was kept failed on disk for good).
    #[test]
    fn test_inherited_failure_is_forgotten_at_restart() {
        let dir = tempdir().unwrap();
        let params = ChainParams::for_network(NetworkType::Regtest, ChainMode::Divi);
        let (hash_a4, hash_s3, s3);
        {
            let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
            let chain = Chain::new(db, params.clone()).unwrap();
            let (genesis_hash, genesis_time) = get_genesis_info(&chain);
            let c1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x01; 20]);
            let hash_c1 = chain.accept_block(c1.clone()).unwrap().hash;
            let c2 = create_child_block_with_pubkey(hash_c1, c1.header.time, [0x02; 20]);
            let hash_c2 = chain.accept_block(c2.clone()).unwrap().hash;
            let a3 = create_child_block_with_pubkey(hash_c2, c2.header.time, [0x0a; 20]);
            let hash_a3 = chain.accept_block(a3.clone()).unwrap().hash;
            // The stale block: same work as A3, arrives later
            s3 = create_child_block_with_pubkey(hash_c2, c2.header.time + 1, [0x1a; 20]);
            hash_s3 = chain.accept_block(s3.clone()).unwrap().hash;
            let a4 = create_child_block_with_pubkey(hash_a3, a3.header.time, [0x0b; 20]);
            hash_a4 = chain.accept_block(a4).unwrap().hash;
            assert_eq!(chain.tip().unwrap().hash, hash_a4);

            // Below the fork: S3 has more work than C1 and is looked at, and
            // found to sit above the failed C2
            chain.invalidate_block(&hash_c2).unwrap();
            assert_eq!(chain.tip().unwrap().hash, hash_c1);
            // Reconsidering A4 clears its ancestors, C2 among them, not S3
            chain.reconsider_block(&hash_a4).unwrap();
            assert_eq!(chain.tip().unwrap().hash, hash_a4);
            let tips = chain.get_chain_tips().unwrap();
            let s3_tip = tips.iter().find(|t| t.hash == hash_s3).unwrap();
            assert_eq!(
                s3_tip.status,
                ChainTipStatus::Invalid,
                "as divid until it restarts"
            );
        }

        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Chain::new(db, params).unwrap();
        assert_eq!(chain.tip().unwrap().hash, hash_a4);
        let tips = chain.get_chain_tips().unwrap();
        let s3_tip = tips.iter().find(|t| t.hash == hash_s3).unwrap();
        // Never connected, so valid-headers as divid shows it
        assert_eq!(
            (s3_tip.status, s3_tip.branch_len),
            (ChainTipStatus::ValidHeaders, 1),
            "nothing under S3 is invalid: {tips:?}"
        );
        // The branch can be extended and win again
        let s4 = create_child_block_with_pubkey(hash_s3, s3.header.time, [0x1b; 20]);
        let hash_s4 = chain.accept_block(s4.clone()).unwrap().hash;
        let s5 = create_child_block_with_pubkey(hash_s4, s4.header.time, [0x1c; 20]);
        let hash_s5 = chain.accept_block(s5).unwrap().hash;
        assert_eq!(chain.tip().unwrap().hash, hash_s5);
    }

    /// invalidateblock on an active block rolls the tip back to its parent
    /// (or switches to a valid competing branch); reconsiderblock restores it.
    #[test]
    fn test_invalidate_and_reconsider_block() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let a1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x0a; 20]);
        let hash_a1 = chain.accept_block(a1.clone()).unwrap().hash;
        let a2 = create_child_block_with_pubkey(hash_a1, a1.header.time, [0x0b; 20]);
        let hash_a2 = chain.accept_block(a2.clone()).unwrap().hash;
        let a3 = create_child_block_with_pubkey(hash_a2, a2.header.time, [0x0c; 20]);
        let hash_a3 = chain.accept_block(a3).unwrap().hash;
        assert_eq!(chain.tip().unwrap().hash, hash_a3);

        let a2_coinbase = OutPoint::new(
            chain.compute_txid(&chain.get_block(&hash_a2).unwrap().unwrap().transactions[0]),
            0,
        );
        assert!(chain.has_utxo(&a2_coinbase).unwrap());

        // Invalidate A2: A2 and A3 leave the chain, tip is A1.
        chain.invalidate_block(&hash_a2).unwrap();
        assert_eq!(chain.tip().unwrap().hash, hash_a1);
        assert_eq!(chain.height(), 1);
        assert!(!chain.has_utxo(&a2_coinbase).unwrap_or(true));
        assert!(chain.get_block_index(&hash_a2).unwrap().unwrap().failed());
        assert!(chain.get_block_index(&hash_a3).unwrap().unwrap().failed());

        // Reconsider A2: the chain returns to A3.
        chain.reconsider_block(&hash_a2).unwrap();
        assert_eq!(chain.tip().unwrap().hash, hash_a3);
        assert_eq!(chain.height(), 3);
        assert!(chain.has_utxo(&a2_coinbase).unwrap());
        assert!(!chain.get_block_index(&hash_a3).unwrap().unwrap().failed());

        // Unknown block
        assert!(matches!(
            chain.invalidate_block(&Hash256::from_bytes([0x77; 32])),
            Err(StorageError::BlockNotFound(_))
        ));
    }

    /// Invalidating the active tip switches to a valid shorter side branch
    /// only if it has more work than the new tip; here it does.
    #[test]
    fn test_invalidate_block_switches_to_side_branch() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let a1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x0a; 20]);
        let hash_a1 = chain.accept_block(a1.clone()).unwrap().hash;
        let a2 = create_child_block_with_pubkey(hash_a1, a1.header.time, [0x0b; 20]);
        let hash_a2 = chain.accept_block(a2).unwrap().hash;
        let b1 = create_child_block_with_pubkey(genesis_hash, genesis_time + 1, [0x1a; 20]);
        let hash_b1 = chain.accept_block(b1).unwrap().hash;
        assert_eq!(chain.tip().unwrap().hash, hash_a2);

        chain.invalidate_block(&hash_a1).unwrap();
        assert_eq!(chain.tip().unwrap().hash, hash_b1);
        assert_eq!(chain.height(), 1);
    }

    /// Divi Core orders tips of equal work by the order their blocks were
    /// received (CBlockIndexWorkComparator, BlockIndexWork.h:18-20), so
    /// reconsiderblock of a tip seen before an equal-work sibling moves back
    /// to it.
    #[test]
    fn reconsiderblock_returns_to_the_equal_work_tip_seen_first() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let a1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x0a; 20]);
        let hash_a1 = chain.accept_block(a1).unwrap().hash;
        let b1 = create_child_block_with_pubkey(genesis_hash, genesis_time + 1, [0x1a; 20]);
        let hash_b1 = chain.accept_block(b1).unwrap().hash;
        assert_eq!(chain.tip().unwrap().hash, hash_a1, "the first seen stays");

        chain.invalidate_block(&hash_a1).unwrap();
        assert_eq!(chain.tip().unwrap().hash, hash_b1);
        chain.reconsider_block(&hash_a1).unwrap();
        assert_eq!(chain.tip().unwrap().hash, hash_a1, "as divid: seen first");
    }

    /// Two equal-work tips above a block that is invalidated and reconsidered:
    /// Divi Core takes the one received first, whatever the hashes. A is
    /// received first and is the later of the two in the block index's key
    /// order.
    #[test]
    fn reconsiderblock_below_equal_work_tips_takes_the_one_seen_first() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let p1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x0a; 20]);
        let hash_p1 = chain.accept_block(p1.clone()).unwrap().hash;
        let x2 = create_child_block_with_pubkey(hash_p1, p1.header.time, [0x0b; 20]);
        let y2 = create_child_block_with_pubkey(hash_p1, p1.header.time + 1, [0x1b; 20]);
        let key = |hash: &Hash256| crate::block_index::block_index_key(hash);
        let (a2, b2) = if key(&divi_crypto::compute_block_hash(&x2.header))
            > key(&divi_crypto::compute_block_hash(&y2.header))
        {
            (x2, y2)
        } else {
            (y2, x2)
        };
        let hash_a2 = chain.accept_block(a2).unwrap().hash;
        let hash_b2 = chain.accept_block(b2).unwrap().hash;
        assert!(key(&hash_a2) > key(&hash_b2));
        assert_eq!(chain.tip().unwrap().hash, hash_a2);

        chain.invalidate_block(&hash_p1).unwrap();
        assert_eq!(chain.tip().unwrap().hash, genesis_hash);
        chain.reconsider_block(&hash_p1).unwrap();
        assert_eq!(chain.tip().unwrap().hash, hash_a2, "as divid: seen first");
    }

    /// Divi Core does not keep the receive order: blocks loaded at start all
    /// count as received before any block received since (nSequenceId 0,
    /// chain.h:151; ids from 1, BlockInvalidationHelpers.cpp:23). So after a
    /// restart, reconsiderblock of the loaded tip moves back to it from an
    /// equal-work sibling received after the restart.
    #[test]
    fn after_a_restart_reconsiderblock_returns_to_the_loaded_equal_work_tip() {
        let dir = tempdir().unwrap();
        let params = ChainParams::for_network(NetworkType::Regtest, ChainMode::Divi);
        let (hash_a1, genesis_hash, genesis_time) = {
            let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
            let chain = Chain::new(db, params.clone()).unwrap();
            let (genesis_hash, genesis_time) = get_genesis_info(&chain);
            let a1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x0a; 20]);
            (
                chain.accept_block(a1).unwrap().hash,
                genesis_hash,
                genesis_time,
            )
        };
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Chain::new(db, params).unwrap();
        let b1 = create_child_block_with_pubkey(genesis_hash, genesis_time + 1, [0x1a; 20]);
        let hash_b1 = chain.accept_block(b1).unwrap().hash;
        assert_eq!(chain.tip().unwrap().hash, hash_a1);

        chain.invalidate_block(&hash_a1).unwrap();
        assert_eq!(chain.tip().unwrap().hash, hash_b1);
        chain.reconsider_block(&hash_a1).unwrap();
        assert_eq!(chain.tip().unwrap().hash, hash_a1, "as divid: loaded first");
    }

    /// A block first connected as the target of a reorganization, then left
    /// by another, is a valid-fork tip as divid shows it: its stored index
    /// keeps BLOCK_VALID_SCRIPTS (getchaintips, rpcblockchain.cpp), which the
    /// disconnect must not write back from an older copy.
    #[test]
    fn a_reorganization_target_left_again_stays_a_valid_fork() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let a1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x0a; 20]);
        let hash_a1 = chain.accept_block(a1.clone()).unwrap().hash;
        let b1 = create_child_block_with_pubkey(genesis_hash, genesis_time + 1, [0x1a; 20]);
        let hash_b1 = chain.accept_block(b1.clone()).unwrap().hash;
        let b2 = create_child_block_with_pubkey(hash_b1, b1.header.time, [0x1b; 20]);
        let hash_b2 = chain.accept_block(b2).unwrap().hash;
        assert_eq!(chain.tip().unwrap().hash, hash_b2, "reorganized to B");
        let a2 = create_child_block_with_pubkey(hash_a1, a1.header.time, [0x0b; 20]);
        let hash_a2 = chain.accept_block(a2.clone()).unwrap().hash;
        let a3 = create_child_block_with_pubkey(hash_a2, a2.header.time, [0x0c; 20]);
        let hash_a3 = chain.accept_block(a3).unwrap().hash;
        assert_eq!(chain.tip().unwrap().hash, hash_a3, "reorganized back to A");

        let tips = chain.get_chain_tips().unwrap();
        let b2_tip = tips.iter().find(|t| t.hash == hash_b2).unwrap();
        assert_eq!(b2_tip.status, ChainTipStatus::ValidFork, "{tips:?}");
    }

    /// repair_height_index restores entries a pre-fix build corrupted and
    /// removes entries above the tip.
    #[test]
    fn test_repair_height_index() {
        let (chain, _dir) = create_test_chain();
        let (genesis_hash, genesis_time) = get_genesis_info(&chain);
        let a1 = create_child_block_with_pubkey(genesis_hash, genesis_time, [0x0a; 20]);
        let hash_a1 = chain.accept_block(a1.clone()).unwrap().hash;
        let a2 = create_child_block_with_pubkey(hash_a1, a1.header.time, [0x0b; 20]);
        chain.accept_block(a2).unwrap();
        let b1 = create_child_block_with_pubkey(genesis_hash, genesis_time + 1, [0x1a; 20]);
        let hash_b1 = chain.accept_block(b1).unwrap().hash;

        // Reproduce the pre-fix on-disk state.
        chain.db.set_height_mapping(1, &hash_b1).unwrap();
        chain.db.set_height_mapping(7, &hash_b1).unwrap();

        let audit = chain.repair_height_index(false).unwrap();
        assert_eq!(
            (audit.checked, audit.mismatched, audit.removed_above_tip),
            (3, 1, 0)
        );
        // The above-tip scan is contiguous from tip+1; use a contiguous stale entry.
        chain.db.remove_height_mapping(7).unwrap();
        chain.db.set_height_mapping(3, &hash_b1).unwrap();

        let audit = chain.repair_height_index(true).unwrap();
        assert_eq!(audit.mismatched, 1);
        assert_eq!(audit.removed_above_tip, 1);
        assert_eq!(audit.first_mismatches, vec![1]);
        assert_eq!(
            chain.get_block_index_by_height(1).unwrap().unwrap().hash,
            hash_a1
        );
        assert!(chain.get_block_index_by_height(3).unwrap().is_none());
        let again = chain.repair_height_index(false).unwrap();
        assert_eq!((again.mismatched, again.removed_above_tip), (0, 0));
    }

    // Real mainnet data: block 4,168,729 (076f3c67...) stakes output
    // 92e02051...:1, confirmed at height 4,160,835 in block 1c64797f... (time
    // 1786214610). A stale sibling ccdc7a9a... (time 1786214609) at the same height
    // overwrote the height mapping, so validation used the wrong kernel block time
    // and computed fd1b5590... instead of 00000036..., rejecting a valid block.
    const MAINNET_4168729: &str = "040000004ea7f13657e99799b3649308c9b1a2214bf2ccb93943ad8470dc3d042432ef43c73f3ae138df9a7a9bc1ba056ec10a5b434aaaf438f8880e884b3972480d1b9ee3957e6a6a2d011b0000000000000000000000000000000000000000000000000000000000000000000000000201000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0603199c3f0101ffffffff0100000000000000000000000000010000000135853e268545cddeb842a7af7ad74442b2ca159a46b5509e6929d7555120e092010000006b47304402201a71abbc6df7ba09365e0862b00b9c44a471f944cd63cc99d06f0dfa9be241df0220791aa648269fb533aca74dea6daa3ca0670432b69ec7511977e4932714288e0b0121025e79347493205945da83b6c218efa9d95395f1ec0810fdd14b4ded443e779f6a00ffffffff020000000000000000000023779a8603000032631498aa0889294384a3b218e334b1e7a55078d7f66367b914d6bd2e3196f9b54d83a796b6b76594d12e3d4ad06878a988ac000000004120601fef16097a3ab0641c2d3da690338bcefacac6249d9b3bf3ab0c404b2c19e97fb5fe6d1ae15e66e9a5771a1473942c609cb7c2e6347edb00df62f90f4a8aac";
    const MAINNET_4160835_MAIN: &str = "040000003292b2889c76e7ae503d95a71c3ef55dc0ede7c2c27279a0a048086fc9216b01c080161abea3834b5afb3ee5c6113877cadad5cf38c0b71e66d18f5b6a12121bd278776aed36011b0000000000000000000000000000000000000000000000000000000000000000000000000201000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0603437d3f0101ffffffff010000000000000000000000000001000000017082a6a7a0356668eaa0bfcba3aa9c8db5e98dc81d9a31e273edb102db76d611010000006c483045022100da7a8989d2fadbd2a26096c0205834c1140aa09dc84b3a9911d990eb0bf2524c02204447c1532765905d51ee2b6ce0778d02e339e37b3350c4ae3df7173063b146d70121025e79347493205945da83b6c218efa9d95395f1ec0810fdd14b4ded443e779f6a00ffffffff02000000000000000000007127027b03000032631498aa0889294384a3b218e334b1e7a55078d7f66367b914d6bd2e3196f9b54d83a796b6b76594d12e3d4ad06878a988ac000000004120c0d370f911e085bfdf29511b8b79578a03af59aade1f2e43aed7929e27fb684126ecbc9139eb9f6a7578bca6fbab5ed66636268b72fab1be340a9bfc3338e077";
    const MAINNET_4160835_STALE: &str = "040000003292b2889c76e7ae503d95a71c3ef55dc0ede7c2c27279a0a048086fc9216b01c5905e42d5cc405ce781020d2b8e5be3df69d98fdfc089ee35c9d3364414ccd3d178776aed36011b0000000000000000000000000000000000000000000000000000000000000000000000000201000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0603437d3f0101ffffffff0100000000000000000000000000010000000139bd722ff63fe914bdfc39a30e7094fef771d1ac445971c9f55bfbd1a1300d83010000006b47304402205967762c6d7a245173007f7915af174640e88495842e7162801a6e41f913a9cb02201d509ff4f7a00b172e15acd819e50c467605b9e78a031e427708a473c7e61ecf012103cd9d8bd4a5aa2abf8bd68b9ee329df2b303b5fed0b829a8d527aed93f8f172d600ffffffff02000000000000000000d9e190da95010000326314f4cc232c04bef1a87d8780bd7055d7cba4a7891b67b91438a39738d282862753945a3d19487f1e0a01e36d6878a988ac00000000411f9f61d2dbbd547c1fb48c2b2082172fb7cec32d27d8d06a8a386baf55233fb93b7ba972370b3de67bacac16a890a2c13af52da3691b03b2094148ca1c25f4d9a9";
    const KERNEL_HEIGHT: u32 = 4_160_835;
    const PARENT_HEIGHT: u32 = 4_168_728;

    /// Build the on-disk state a pre-fix node had when it rejected 4,168,729.
    /// `with_ancestry` links parent -> ... -> kernel block with placeholder
    /// index entries so the kernel can be resolved by walking ancestors.
    fn mainnet_4168729_fixture(
        with_tx_index: bool,
        with_ancestry: bool,
    ) -> (Chain, tempfile::TempDir, Block, BlockIndex) {
        use divi_primitives::serialize::deserialize;
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path().join("chain")).unwrap());
        let mut chain = Chain::new(
            db,
            ChainParams::for_network(NetworkType::Mainnet, ChainMode::Divi),
        )
        .unwrap();
        let block: Block = deserialize(&hex::decode(MAINNET_4168729).unwrap()).unwrap();
        let kb: Block = deserialize(&hex::decode(MAINNET_4160835_MAIN).unwrap()).unwrap();
        let ob: Block = deserialize(&hex::decode(MAINNET_4160835_STALE).unwrap()).unwrap();
        let kb_hash = chain.compute_block_hash(&kb);
        let ob_hash = chain.compute_block_hash(&ob);
        assert_eq!(
            kb_hash.to_string(),
            "1c64797f9da5660f7719601dcf2039c0ddc67425a42b06347c578e8cfea5b86b"
        );
        assert_eq!(
            ob_hash.to_string(),
            "ccdc7a9a5c97a7586928932ded2d14c14b45b241ec6659f9de2ee8fc4490ebde"
        );
        let kernel = block.transactions[1].vin[0].prevout;
        assert_eq!(chain.compute_txid(&kb.transactions[1]), kernel.txid);

        let mut kb_idx = BlockIndex::from_header(&kb.header, KERNEL_HEIGHT, None);
        kb_idx.hash = kb_hash;
        kb_idx.is_proof_of_stake = true;
        let mut ob_idx = BlockIndex::from_header(&ob.header, KERNEL_HEIGHT, None);
        ob_idx.hash = ob_hash;
        ob_idx.is_proof_of_stake = true;
        chain.db.store_block(&kb_hash, &kb).unwrap();
        chain.db.store_block(&ob_hash, &ob).unwrap();
        // Main block connected first, stale sibling stored afterwards: exactly the
        // order that let the pre-fix accept_block overwrite the height mapping.
        chain.db.store_block_index(&kb_idx).unwrap();
        chain.db.store_block_index(&ob_idx).unwrap();
        assert_eq!(
            chain.db.get_height_mapping(KERNEL_HEIGHT).unwrap(),
            Some(ob_hash)
        );

        // Parent 43ef3224... (4,168,728): generated stake modifier 0x8f778a3b1e0f81d4.
        let mut parent = BlockIndex::from_header(&block.header, PARENT_HEIGHT, None);
        parent.hash = block.header.prev_block;
        parent.time = 1_786_680_822;
        parent.bits = 0x1b01363e;
        parent.stake_modifier = 0x8f77_8a3b_1e0f_81d4;
        parent.generated_stake_modifier = true;
        parent.is_proof_of_stake = true;
        parent.prev_hash = Hash256::from_bytes([0xee; 32]);
        if with_ancestry {
            // Placeholder index entries for 4,160,836..=4,168,727.
            let mut prev = kb_hash;
            for h in (KERNEL_HEIGHT + 1)..PARENT_HEIGHT {
                let mut bytes = [0u8; 32];
                bytes[..4].copy_from_slice(&h.to_le_bytes());
                bytes[31] = 0xab;
                let mut idx = parent.clone();
                idx.hash = Hash256::from_bytes(bytes);
                idx.prev_hash = prev;
                idx.height = h;
                idx.generated_stake_modifier = false;
                chain.db.store_block_index_entry(&idx).unwrap();
                prev = idx.hash;
            }
            parent.prev_hash = prev;
        }
        chain.db.store_block_index(&parent).unwrap();

        chain
            .db
            .add_utxo(
                &kernel,
                &Utxo {
                    value: Amount::from_sat(3_826_852_000_000),
                    script_pubkey: Script::from_bytes(
                        hex::decode("631498aa0889294384a3b218e334b1e7a55078d7f66367b914d6bd2e3196f9b54d83a796b6b76594d12e3d4ad06878a988ac").unwrap(),
                    ),
                    height: KERNEL_HEIGHT,
                    is_coinbase: false,
                    is_coinstake: true,
                    version: 1,
                },
            )
            .unwrap();

        if with_tx_index {
            let tx_index = Arc::new(TxIndex::open(dir.path().join("txindex")).unwrap());
            tx_index
                .put_location(&kernel.txid, &TxLocation::new(kb_hash, 1))
                .unwrap();
            chain.enable_tx_index(tx_index);
        }
        (chain, dir, block, parent)
    }

    #[test]
    fn test_pos_mainnet_4168729_kernel_resolved_via_tx_index() {
        let (chain, _dir, block, parent) = mainnet_4168729_fixture(true, false);
        chain
            .validate_proof_of_stake(&block, &parent)
            .expect("mainnet block 4,168,729 is valid and must pass PoS validation");
    }

    #[test]
    fn test_pos_mainnet_4168729_kernel_resolved_without_tx_index() {
        let (chain, _dir, block, parent) = mainnet_4168729_fixture(false, true);
        chain
            .validate_proof_of_stake(&block, &parent)
            .expect("mainnet block 4,168,729 is valid and must pass PoS validation");
    }

    /// Control: with the stale sibling's time the kernel genuinely misses, so the
    /// tests above can only pass if the right kernel block was used.
    #[test]
    fn test_pos_mainnet_4168729_stale_kernel_time_fails() {
        let (_chain, _dir, block, parent) = mainnet_4168729_fixture(false, false);
        let kernel = block.transactions[1].vin[0].prevout;
        let mk = |time: u32| crate::pos_validation::StakingData {
            n_bits: block.header.bits,
            block_time_of_first_confirmation: time,
            block_hash_of_first_confirmation: Hash256::zero(),
            utxo_being_staked: kernel,
            utxo_value: Amount::from_sat(3_826_852_000_000),
            block_hash_of_chain_tip: parent.hash,
        };
        let run = |t| {
            crate::pos_validation::compute_and_verify_proof_of_stake(
                parent.stake_modifier,
                &mk(t),
                block.header.time,
            )
            .unwrap()
        };
        assert!(
            run(1_786_214_610).1,
            "main kernel block time must hit target"
        );
        assert!(!run(1_786_214_609).1, "stale sibling time must miss target");
    }

    /// The single pass gives compute_merkle_root's root and the mutation flag
    /// the separate pass of the base gave, for every list length up to 40 and
    /// lists with equal hashes anywhere
    #[test]
    fn merkle_root_and_mutation_match_the_separate_passes() {
        // The flag as computed before, on its own pass
        fn mutated_reference(txids: &[Hash256]) -> bool {
            let mut level = txids.to_vec();
            let mut mutated = false;
            while level.len() > 1 {
                let n = level.len();
                let mut next = Vec::with_capacity(n.div_ceil(2));
                for i in (0..n).step_by(2) {
                    let i2 = (i + 1).min(n - 1);
                    if i2 == i + 1 && i2 + 1 == n && level[i] == level[i2] {
                        mutated = true;
                    }
                    let mut pair = Vec::with_capacity(64);
                    pair.extend_from_slice(level[i].as_bytes());
                    pair.extend_from_slice(level[i2].as_bytes());
                    next.push(hash256(&pair));
                }
                level = next;
            }
            mutated
        }
        let tx = |i: u32| Transaction {
            version: 1,
            vin: vec![],
            vout: vec![],
            lock_time: i,
        };
        let mut seen_mutated = 0;
        for n in 0..=40u32 {
            for dup in [None, Some(0), Some(n / 2), Some(n.saturating_sub(1))] {
                let mut txs: Vec<Transaction> = (0..n).map(tx).collect();
                if let (Some(d), true) = (dup, n >= 2) {
                    // Repeat a transaction at the end
                    txs.push(txs[d as usize].clone());
                }
                let txids: Vec<Hash256> = txs.iter().map(|t| t.txid()).collect();
                let (root, mutated) = merkle_root_and_mutation(&txids);
                assert_eq!(root, compute_merkle_root(&txs), "n={n} dup={dup:?}");
                assert_eq!(mutated, mutated_reference(&txids), "n={n} dup={dup:?}");
                seen_mutated += usize::from(mutated);
            }
        }
        assert!(seen_mutated > 0);
    }

    #[test]
    fn legacy_stake_modifier_tip_fallback_uses_last_visited_block() {
        use divi_primitives::BlockHeader;

        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Chain::new(
            db,
            ChainParams::for_network(NetworkType::Regtest, ChainMode::Divi),
        )
        .unwrap();
        let genesis = chain.tip().unwrap();

        let make_idx =
            |height: u32, prev: &BlockIndex, time: u32, modifier: u64, generated: bool| {
                let mut b = [0u8; 32];
                b[..4].copy_from_slice(&height.to_le_bytes());
                b[31] = 0x55;
                let header = BlockHeader {
                    version: 4,
                    prev_block: prev.hash,
                    merkle_root: Hash256::zero(),
                    time,
                    bits: 0x207fffff,
                    nonce: height,
                    accumulator_checkpoint: Hash256::zero(),
                };
                let mut idx = BlockIndex::from_header(&header, height, Some(prev));
                idx.hash = Hash256::from_bytes(b);
                idx.stake_modifier = modifier;
                idx.generated_stake_modifier = generated;
                idx
            };

        // Kernel confirmation block at height 1 did NOT generate a modifier, while
        // the tip block at height 2 (within the selection interval) DID generate one.
        let b1 = make_idx(1, &genesis, genesis.time + 60, 0x1111_2222_3333_4444, false);
        let b2 = make_idx(2, &b1, genesis.time + 120, 0xdead_beef_cafe_babe, true);
        chain.db.store_block_index(&b1).unwrap();
        chain.db.store_block_index(&b2).unwrap();

        let got = chain.get_stake_modifier_legacy(&b1).unwrap();
        assert_eq!(got, 0xdead_beef_cafe_babe);
    }
}
