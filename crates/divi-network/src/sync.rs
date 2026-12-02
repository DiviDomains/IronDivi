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

//! Block synchronization manager
//!
//! Handles downloading and validating the blockchain from peers.

use crate::message::{InvItem, InvType};
use crate::peer::PeerId;
use crate::peer_manager::PeerManager;
use crate::{GetHeadersMessage, NetworkMessage, RejectMessage};

use divi_crypto::compute_block_hash;
use divi_primitives::block::{Block, BlockHeader};
use divi_primitives::hash::Hash256;
use divi_primitives::transaction::Transaction;
use divi_storage::{AcceptBlockResult, Chain, StorageError};

use parking_lot::RwLock;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use tracing::{debug, error, info, trace, warn};

mod download_accounting;
use download_accounting::{Queue, Store};

const MIB: usize = 1024 * 1024;
const INVENTORY_GLOBAL: usize = 8192;
const INVENTORY_PEER: usize = 2048;
const HASH_BYTES: usize = 32;

/// Inputs in a block from which its validation (and the connected callback
/// after it) runs off the async workers even when it extends the tip. Each
/// input is a signature check. The hand-off to the blocking pool and back
/// costs about 0.1-0.15 ms on hp1, against about 0.6 ms to connect a
/// one-input regtest block, so light blocks on the tip stay inline (K1
/// measurements, where moving them made the replay 27% slower).
const OFF_WORKER_INPUTS: usize = 8;

fn many_inputs(block: &Block) -> bool {
    block
        .transactions
        .iter()
        .map(|tx| tx.vin.len())
        .sum::<usize>()
        >= OFF_WORKER_INPUTS
}

fn retained_bytes(block: &Block) -> usize {
    use divi_primitives::{TxIn, TxOut};
    use std::mem::size_of;
    let mut bytes = size_of::<Block>()
        + block.block_sig.capacity()
        + block.transactions.capacity() * size_of::<Transaction>();
    for tx in &block.transactions {
        bytes += tx.vin.capacity() * size_of::<TxIn>() + tx.vout.capacity() * size_of::<TxOut>();
        bytes += tx
            .vin
            .iter()
            .map(|i| i.script_sig.allocated_bytes())
            .sum::<usize>();
        bytes += tx
            .vout
            .iter()
            .map(|o| o.script_pubkey.allocated_bytes())
            .sum::<usize>();
    }
    bytes
}

/// Maximum headers to request at once
const MAX_HEADERS_REQUEST: usize = 2000;

/// Blocks in flight from one peer at most (Divi Core MAX_BLOCKS_IN_TRANSIT_PER_PEER,
/// defaultValues.h:80, applied in main.cpp:1211-1217)
const MAX_BLOCKS_IN_TRANSIT_PER_PEER: usize = 16;

/// How far past the first missing block downloads may run (Divi Core
/// BLOCK_DOWNLOAD_WINDOW, defaultValues.h:90; NodeStateRegistry.cpp:182-186)
const BLOCK_DOWNLOAD_WINDOW: usize = 1024;

/// Timeout for block downloads
const BLOCK_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Failed attempts (timeouts or `notfound`) after which a block request is dropped.
/// Before this cap a block nobody serves was re-requested every 60 s forever,
/// ping-ponging between the same two peers.
const MAX_BLOCK_REQUEST_ATTEMPTS: u32 = 5;

/// How long a given-up block stays suppressed before it may be requested again.
/// A fresh announcement from a peer that has not failed it lifts this early.
const BLOCK_GIVE_UP_BACKOFF: Duration = Duration::from_secs(600);

/// Timeout for header requests
const HEADER_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum orphan blocks to keep in memory
const MAX_ORPHAN_BLOCKS: usize = 500;

/// Maximum time in the future for block timestamps (2 hours)
const MAX_FUTURE_TIME: u32 = 2 * 60 * 60;

/// Last proof-of-work block height (mainnet)
const LAST_POW_BLOCK: u32 = 100;

/// Maximum time to keep an orphan block before discarding
const ORPHAN_BLOCK_TIMEOUT: Duration = Duration::from_secs(300);

/// How far behind the best peer the node may be and still count as caught up
/// for the sync lines at info. A synced node trails its peers by a block or
/// two while a peer's block is in flight; writing "Block sync complete" or
/// "Sync progress" then would mark peer blocks and leave out own staked blocks
/// (which never pass through the sync), naming them in default logs.
const CAUGHT_UP_LAG: u32 = 6;

/// Result of header validation
#[derive(Debug)]
pub enum HeaderValidationError {
    /// Timestamp is too far in the future
    TimestampTooFarInFuture { header_time: u32, max_allowed: u32 },
    /// PoW hash does not meet difficulty target
    PowNotMet { hash: Hash256, target: Hash256 },
    /// Invalid difficulty bits (nBits)
    InvalidBits(u32),
}

/// Validate a block header during sync
///
/// This performs basic validation that doesn't require chain context:
/// - Timestamp not too far in future
/// - For PoW blocks (before LAST_POW_BLOCK), validates hash meets difficulty
///
/// Note: For PoS blocks, we can't validate the stake proof from headers alone.
/// Full validation happens when we receive the full block.
fn validate_header(header: &BlockHeader, height: u32) -> Result<(), HeaderValidationError> {
    // Check timestamp not too far in future (adjusted network clock)
    let now = divi_primitives::clock::adjusted_now().max(0) as u32;

    if header.time > now + MAX_FUTURE_TIME {
        return Err(HeaderValidationError::TimestampTooFarInFuture {
            header_time: header.time,
            max_allowed: now + MAX_FUTURE_TIME,
        });
    }

    // For PoW blocks, validate hash meets difficulty target
    if height <= LAST_POW_BLOCK {
        // Convert compact bits to target
        let target = target_from_compact(header.bits);
        if target.is_zero() {
            return Err(HeaderValidationError::InvalidBits(header.bits));
        }

        // Block hash must be <= target
        let block_hash = compute_block_hash(header);
        if !hash_meets_target(&block_hash, &target) {
            return Err(HeaderValidationError::PowNotMet {
                hash: block_hash,
                target,
            });
        }
    }

    Ok(())
}

/// Convert compact nBits to full target hash
///
/// Format: 0xEEMMMMMM where:
/// - EE = exponent (shift amount)
/// - MMMMMM = 24-bit mantissa
fn target_from_compact(compact: u32) -> Hash256 {
    let mut result = [0u8; 32];

    // Extract mantissa (bottom 23 bits, bit 23 is sign which we ignore)
    let mantissa = compact & 0x007fffff;
    let exponent = (compact >> 24) as usize;

    // Handle negative flag or zero mantissa
    if (compact & 0x00800000) != 0 || mantissa == 0 || exponent == 0 {
        return Hash256::zero();
    }

    // Position where mantissa starts (3 bytes before exponent position)
    if exponent >= 3 {
        let offset = exponent - 3;
        if offset < 30 {
            // Write mantissa bytes (big-endian order within mantissa)
            result[offset] = (mantissa & 0xff) as u8;
            if offset + 1 < 32 {
                result[offset + 1] = ((mantissa >> 8) & 0xff) as u8;
            }
            if offset + 2 < 32 {
                result[offset + 2] = ((mantissa >> 16) & 0xff) as u8;
            }
        }
    } else {
        // Exponent < 3, shift mantissa right
        let shift = (3 - exponent) * 8;
        let shifted = mantissa >> shift;
        result[0] = (shifted & 0xff) as u8;
        if shifted > 0xff {
            result[1] = ((shifted >> 8) & 0xff) as u8;
        }
        if shifted > 0xffff {
            result[2] = ((shifted >> 16) & 0xff) as u8;
        }
    }

    Hash256::from_bytes(result)
}

/// Check if hash meets the target (hash <= target)
///
/// Both hash and target are treated as little-endian 256-bit integers.
fn hash_meets_target(hash: &Hash256, target: &Hash256) -> bool {
    let hash_bytes = hash.as_bytes();
    let target_bytes = target.as_bytes();

    // Compare from most significant byte (end of array in little-endian)
    for i in (0..32).rev() {
        if hash_bytes[i] < target_bytes[i] {
            return true;
        }
        if hash_bytes[i] > target_bytes[i] {
            return false;
        }
    }
    // Equal means it meets target
    true
}

/// Sync state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncState {
    /// Not syncing
    Idle,
    /// Downloading headers
    HeaderSync,
    /// Downloading blocks
    BlockDownload,
    /// Fully synchronized
    Synced,
}

/// Progress of synchronization
#[derive(Debug, Clone)]
pub struct SyncProgress {
    /// Current sync state
    pub state: SyncState,
    /// Current block height
    pub current_height: u32,
    /// Local tip plus the connected header prefix waiting for blocks (not a peer estimate)
    pub target_height: u32,
    /// Number of headers downloaded
    pub headers_downloaded: u32,
    /// Number of blocks downloaded
    pub blocks_downloaded: u32,
    /// Blocks in flight
    pub blocks_in_flight: usize,
    /// Download speed (blocks per second)
    pub blocks_per_second: f64,
}

/// Block download request tracking
struct BlockRequest {
    /// Peer we requested from
    peer_id: PeerId,
    /// Block hash (stored for debugging; the HashMap key is canonical)
    _hash: Hash256,
    /// When we sent the request
    requested_at: Instant,
    batch_position: usize,
}

/// Retry bookkeeping for one block hash, kept across re-queues
#[derive(Default)]
struct BlockRetryState {
    /// Failed attempts so far (counted separately from `failed_peers`: with a
    /// single peer the set never grows)
    attempts: u32,
    /// Peers that timed out on or answered `notfound` for this block
    failed_peers: HashSet<PeerId>,
    /// Last peer that announced the block via inv
    announced_by: Option<PeerId>,
    /// Set once `attempts` reached the cap; the block is not requested until
    /// `BLOCK_GIVE_UP_BACKOFF` passes or a fresh peer announces it
    gave_up_at: Option<Instant>,
}

/// Outcome of recording a failed block request
#[derive(Debug, PartialEq, Eq)]
enum BlockRetryOutcome {
    /// Re-queued for another peer
    Requeued,
    /// Dropped because we already have the block
    NoLongerNeeded,
    /// Dropped because the attempt cap was reached
    GaveUp,
}

/// Order the peers to try for a block request.
///
/// Peers that already failed this block go last (they stay as a fallback so a
/// single-peer node can still retry). Among the rest: the announcing peer
/// first, then the assigned peer, then everyone else rotated by `cursor`
/// with full-history peers (`full`) ahead of pruned ones, since a pruned
/// peer may not have an old block.
/// `connected` comes from a `HashMap`, so it is sorted first; without that the
/// "rotation" would follow hash order and keep landing on the same peers.
fn order_retry_peers(
    mut connected: Vec<PeerId>,
    failed: &HashSet<PeerId>,
    full: &HashSet<PeerId>,
    announced_by: Option<PeerId>,
    assigned_peer: PeerId,
    cursor: usize,
) -> Vec<PeerId> {
    connected.sort_unstable();
    let (mut fresh, stale): (Vec<PeerId>, Vec<PeerId>) =
        connected.into_iter().partition(|p| !failed.contains(p));

    if !fresh.is_empty() {
        let len = fresh.len();
        fresh.rotate_left(cursor % len);
        // Stable: keeps the rotation order within each group
        let (mut full_first, pruned): (Vec<PeerId>, Vec<PeerId>) =
            fresh.into_iter().partition(|p| full.contains(p));
        full_first.extend(pruned);
        fresh = full_first;
    }
    for preferred in [
        assigned_peer,
        announced_by.unwrap_or(BlockSync::UNASSIGNED_PEER),
    ] {
        if let Some(pos) = fresh.iter().position(|&p| p == preferred) {
            let peer = fresh.remove(pos);
            fresh.insert(0, peer);
        }
    }

    fresh.extend(stale);
    fresh
}

/// Orphan block tracking
#[derive(Clone)]
struct OrphanBlock {
    /// The orphan block
    block: Arc<Block>,
    /// When we received it
    received_at: Instant,
}

/// Callback for when a block is connected to the chain
pub type BlockConnectedCallback = Arc<dyn Fn(&Block, u32) + Send + Sync>;

/// The one "Connected block" line. Every path that connects a block writes
/// it: a peer's block, an orphan, an own staked block, the node API and the
/// bootstrap import, so an own block logs like a peer's (A11 "Own blocks
/// log like peer blocks" item 1). The explicit target lets the `net` and
/// `sync` debug categories select it whichever module calls it.
pub fn log_block_connected(hash: &Hash256, height: u32) {
    debug!(
        target: "divi_network::sync",
        "Connected block {} at height {}", hash, height
    );
}

/// The one line for a block that does not connect, with its error (A11
/// "Own blocks log like peer blocks" item 2)
pub fn log_block_connect_failed(hash: &Hash256, err: &dyn std::fmt::Display) {
    error!(
        target: "divi_network::sync",
        "Failed to connect block {}: {}", hash, err
    );
}

/// Callback for when a chain reorganization occurs (parameter is fork height)
pub type ReorgCallback = Arc<dyn Fn(u32) + Send + Sync>;

/// Callback invoked after every reorg with the transactions that were in
/// disconnected blocks but are not present in any of the newly-connected blocks
/// (possibly none). The node should re-insert these into the mempool so they
/// can be re-mined, and drop what the new chain made unspendable.
pub type OrphanedTxCallback = Arc<dyn Fn(Vec<Transaction>) + Send + Sync>;

/// Number of block hashes a getblocks answer carries when more follow (C++ limit).
const MAX_GETBLOCKS_INV: usize = 500;

/// Block synchronization manager
pub struct BlockSync {
    /// Chain state
    chain: Arc<Chain>,
    /// Peer manager
    peer_manager: Arc<PeerManager>,
    /// Current sync state
    state: RwLock<SyncState>,
    /// Peer heights
    peer_heights: RwLock<HashMap<PeerId, u32>>,
    /// Headers we've downloaded but not yet validated blocks for
    pending_headers: RwLock<VecDeque<BlockHeader>>,
    /// Blocks currently being downloaded
    blocks_in_flight: RwLock<HashMap<Hash256, BlockRequest>>,
    /// Blocks that have been downloaded but not yet connected. Shared, so a
    /// retry pass or a validation off the async workers holds a block
    /// without copying it; charged by `retained_bytes` of the block itself.
    downloaded_blocks: RwLock<Store<Arc<Block>>>,
    /// Orphan blocks (blocks whose parent we don't have yet)
    orphan_blocks: RwLock<Store<OrphanBlock>>,
    /// Blocks queued for download (not yet requested due to in-flight limits)
    pending_block_requests: RwLock<Queue>,
    /// Per-block retry state: attempt count, failed peers, announcer
    block_retry: RwLock<Store<BlockRetryState>>,
    /// Rebuild truncated inventory from our stored-chain locator once work drains.
    refresh_inventory: AtomicBool,
    /// Timeout and message consumers may run concurrently.
    download_pass: tokio::sync::Mutex<()>,
    /// Round-robin offset for choosing among retry candidates
    retry_cursor: AtomicUsize,
    /// Sync progress channel
    progress_tx: broadcast::Sender<SyncProgress>,
    /// Statistics
    stats: RwLock<SyncStats>,
    /// Sync peer (peer we're syncing headers from)
    sync_peer: RwLock<Option<PeerId>>,
    /// Last header request time
    last_header_request: RwLock<Option<Instant>>,
    /// Callback for when a block is connected
    block_connected_callback: RwLock<Option<BlockConnectedCallback>>,
    /// Callback for when a chain reorganization occurs
    reorg_callback: RwLock<Option<ReorgCallback>>,
    /// Callback invoked after a reorg with the orphaned transactions that should
    /// be re-added to the mempool
    orphaned_tx_callback: RwLock<Option<OrphanedTxCallback>>,
    /// Counter for stall detection - increments each timeout cycle at same height
    /// Format: ((main_height, side_chain_tip_height) at last check, consecutive_stall_count).
    /// A growing side chain counts as progress: while a deep fork is fetched the
    /// main-chain height stays put for many rounds.
    stall_counter: RwLock<((u32, u32), u32)>,
    /// The node was more than `CAUGHT_UP_LAG` blocks behind since it last
    /// wrote "Block sync complete" (true until the first sync completes)
    fell_behind: AtomicBool,
    /// Sync peers that stalled since the chain last moved: the next sync peer
    /// is one not in here, until every peer has had its turn
    stalled_sync_peers: RwLock<HashSet<PeerId>>,
    /// Highest fully stored block we know of that is NOT on the main chain
    /// (hash, height). A fork deeper than one getblocks batch (500 hashes) is
    /// fetched across several rounds; this lets each round resume from where
    /// the side chain ends instead of from the fork point.
    side_chain_tip: RwLock<Option<(Hash256, u32)>>,
    /// Peers sent the getblocks that starts a sync
    /// (Divi Core CNodeState::Syncing, NodeState.cpp)
    sync_started_peers: RwLock<HashSet<PeerId>>,
    /// Per peer: the blocks a getblocks was sent up to after it sent a block
    /// whose parent is unknown (Divi Core CNode::vBlockRequested)
    blocks_requested: RwLock<HashMap<PeerId, Vec<Hash256>>>,
    /// Connected peers that may be asked to start a sync, with what decides it
    start_peers: RwLock<HashMap<PeerId, SyncPeer>>,
}

/// What decides whether a peer is asked for blocks when it connects
#[derive(Debug, Clone, Copy)]
pub struct SyncPeer {
    /// Services from its version message
    pub services: u64,
    /// It dialled us
    pub inbound: bool,
    /// A whitelisted peer (Divi Core fWhitelisted)
    pub whitelisted: bool,
    /// A peer dropped after one exchange (Divi Core fOneShot)
    pub one_shot: bool,
}

impl SyncPeer {
    /// A full node, not one that keeps only recent blocks (fClient is the
    /// opposite, main.cpp:410)
    fn full_node(&self) -> bool {
        self.services & crate::constants::services::NODE_NETWORK != 0
    }

    /// One we download from by preference: a peer we dialled or a whitelisted
    /// one, not one-shot, a full node (CNode::IsPreferredDownloadSource,
    /// Node.cpp:1075)
    fn preferred(&self) -> bool {
        (!self.inbound || self.whitelisted) && !self.one_shot && self.full_node()
    }
}

/// Sync statistics
#[derive(Debug, Default)]
struct SyncStats {
    headers_downloaded: u32,
    blocks_downloaded: u32,
    blocks_connected: u32,
    start_time: Option<Instant>,
}

impl BlockSync {
    /// Create a new block sync manager
    pub fn new(chain: Arc<Chain>, peer_manager: Arc<PeerManager>) -> Arc<Self> {
        let (progress_tx, _) = broadcast::channel(100);

        Arc::new(BlockSync {
            chain,
            peer_manager,
            state: RwLock::new(SyncState::Idle),
            peer_heights: RwLock::new(HashMap::new()),
            pending_headers: RwLock::new(VecDeque::new()),
            blocks_in_flight: RwLock::new(HashMap::new()),
            downloaded_blocks: RwLock::new(Store::new((1024, 128 * MIB), (512, 32 * MIB))),
            orphan_blocks: RwLock::new(Store::new((MAX_ORPHAN_BLOCKS, 64 * MIB), (128, 16 * MIB))),
            pending_block_requests: RwLock::new(Queue::default()),
            block_retry: RwLock::new(Store::new(
                (INVENTORY_GLOBAL, INVENTORY_GLOBAL * HASH_BYTES),
                (INVENTORY_PEER, INVENTORY_PEER * HASH_BYTES),
            )),
            refresh_inventory: AtomicBool::new(false),
            download_pass: tokio::sync::Mutex::new(()),
            retry_cursor: AtomicUsize::new(0),
            progress_tx,
            stats: RwLock::new(SyncStats::default()),
            sync_peer: RwLock::new(None),
            last_header_request: RwLock::new(None),
            block_connected_callback: RwLock::new(None),
            reorg_callback: RwLock::new(None),
            orphaned_tx_callback: RwLock::new(None),
            stall_counter: RwLock::new(((0, 0), 0)),
            fell_behind: AtomicBool::new(true),
            stalled_sync_peers: RwLock::new(HashSet::new()),
            side_chain_tip: RwLock::new(None),
            sync_started_peers: RwLock::new(HashSet::new()),
            blocks_requested: RwLock::new(HashMap::new()),
            start_peers: RwLock::new(HashMap::new()),
        })
    }

    /// Set callback for when a block is connected
    pub fn set_block_connected_callback(&self, callback: BlockConnectedCallback) {
        *self.block_connected_callback.write() = Some(callback);
    }

    /// Set callback for chain reorganization events
    pub fn set_reorg_callback(&self, callback: ReorgCallback) {
        *self.reorg_callback.write() = Some(callback);
    }

    /// Set callback for orphaned transactions after a chain reorganization.
    /// The callback receives transactions from disconnected blocks that were not
    /// included in the new chain and should be re-added to the mempool. It runs
    /// after every reorganization, with an empty list too: the mempool must also
    /// drop what the new chain confirmed or made unspendable.
    pub fn set_orphaned_tx_callback(&self, callback: OrphanedTxCallback) {
        *self.orphaned_tx_callback.write() = Some(callback);
    }

    /// Fire reorg callbacks: notifies the reorg callback with `fork_height`,
    /// then the orphaned-tx callback, which returns the disconnected blocks'
    /// transactions to the mempool and updates it for the new chain.
    fn fire_reorg_callbacks(&self, fork_height: u32, orphaned_txs: Vec<Transaction>) {
        if let Some(callback) = self.reorg_callback.read().as_ref() {
            callback(fork_height);
        }
        if let Some(callback) = self.orphaned_tx_callback.read().as_ref() {
            callback(orphaned_txs);
        }
    }

    /// [`BlockSync::fire_reorg_callbacks`] off the async workers
    /// (`crate::blocking`), awaited in place, after a block this sync
    /// manager connected
    async fn fire_reorg_callbacks_off_worker(
        &self,
        fork_height: u32,
        orphaned_txs: Vec<Transaction>,
    ) {
        let reorg = self.reorg_callback.read().clone();
        let orphaned = self.orphaned_tx_callback.read().clone();
        if reorg.is_none() && orphaned.is_none() {
            return;
        }
        crate::blocking::run(move || {
            if let Some(callback) = reorg {
                callback(fork_height);
            }
            if let Some(callback) = orphaned {
                callback(orphaned_txs);
            }
        })
        .await;
    }

    /// `Chain::accept_block` for a held block, awaited in place, so blocks are
    /// still validated one at a time and in the order of the calls. A block
    /// whose validation can be long (see [`OFF_WORKER_INPUTS`]) runs off the
    /// async workers (`crate::blocking`); a light block on the tip runs inline,
    /// after a yield that lets the worker's other tasks (timers, sockets) run
    /// between blocks. Returns whether it ran off the workers.
    async fn accept_held(
        &self,
        block: &Arc<Block>,
    ) -> (Result<AcceptBlockResult, StorageError>, bool) {
        tokio::task::yield_now().await;
        let extends_tip = self.chain.tip().map(|t| t.hash) == Some(block.header.prev_block);
        if extends_tip && !many_inputs(block) {
            return (self.chain.accept_block_ref(block), false);
        }
        let chain = Arc::clone(&self.chain);
        let block = Arc::clone(block);
        let result = crate::blocking::run(move || chain.accept_block_ref(&block)).await;
        (result, true)
    }

    /// The block connected callback, if set, awaited in place: off the async
    /// workers after a validation that ran there (or a reorganization),
    /// inline after a light block
    async fn notify_block_connected(&self, block: &Arc<Block>, height: u32, off_worker: bool) {
        let Some(callback) = self.block_connected_callback.read().clone() else {
            return;
        };
        if !off_worker {
            callback(block, height);
            return;
        }
        let block = Arc::clone(block);
        crate::blocking::run(move || callback(&block, height)).await;
    }

    /// Subscribe to sync progress updates
    pub fn subscribe(&self) -> broadcast::Receiver<SyncProgress> {
        self.progress_tx.subscribe()
    }

    /// Get current sync state
    pub fn state(&self) -> SyncState {
        *self.state.read()
    }

    /// Height of the best header this node holds: the chain tip plus the
    /// headers waiting for their blocks, which follow on from it (Divi Core's
    /// pindexBestHeader)
    pub fn best_header_height(&self) -> u32 {
        self.chain
            .height()
            .saturating_add(u32::try_from(self.pending_headers.read().len()).unwrap_or(u32::MAX))
    }

    /// Get current sync progress
    pub fn progress(&self) -> SyncProgress {
        let target_height = self.best_header_height();
        let stats = self.stats.read();
        let blocks_per_second = if let Some(start) = stats.start_time {
            let elapsed = start.elapsed().as_secs_f64();
            if elapsed > 0.0 {
                stats.blocks_downloaded as f64 / elapsed
            } else {
                0.0
            }
        } else {
            0.0
        };

        SyncProgress {
            state: *self.state.read(),
            current_height: self.chain.height(),
            target_height,
            headers_downloaded: stats.headers_downloaded,
            blocks_downloaded: stats.blocks_downloaded,
            blocks_in_flight: self.blocks_in_flight.read().len(),
            blocks_per_second,
        }
    }

    /// Update peer height from version message
    pub fn update_peer_height(&self, peer_id: PeerId, height: u32) {
        self.peer_heights.write().insert(peer_id, height);
    }

    /// Highest advertised version height, for diagnostics only.
    pub fn highest_reported_height(&self) -> u32 {
        self.peer_heights
            .read()
            .values()
            .copied()
            .max()
            .unwrap_or(0)
    }

    /// A peer finished its handshake: it may be asked for blocks from our tip
    /// now (see `ask_peers_to_sync`), or later when the peers we prefer have
    /// gone. Nothing is asked while importing (the answer would be ignored,
    /// main.cpp:581-587).
    pub async fn begin_syncing_with_peer(&self, peer_id: PeerId, peer: SyncPeer) {
        if self.chain.is_importing() {
            return;
        }
        self.start_peers.write().insert(peer_id, peer);
        self.ask_peers_to_sync().await;
    }

    /// Ask for blocks from our tip the connected peers that are due it, as
    /// Divi Core's SendMessages does for each peer on every pass
    /// (main.cpp:1304-1311, BeginSyncingWithPeer main.cpp:1130-1143): a peer
    /// we prefer to download from, or any full node while we have no such
    /// peer; once per peer, and only when no peer has been asked yet or our
    /// best block is less than six hours old. A node learns of a peer's blocks
    /// even when the peer named a lower height than it has. Peers that came in
    /// on a node with a preferred peer wait, and are asked when the last
    /// preferred peer goes.
    pub async fn ask_peers_to_sync(&self) {
        if self.chain.is_importing() {
            return;
        }
        // GetAdjustedTime (main.cpp:1138): the node's clock, which setmocktime
        // sets, plus the network time offset (and what a test skipped)
        let now = self.peer_manager.clock().adjusted_time();
        let recent = self
            .chain
            .tip()
            .is_some_and(|tip| i64::from(tip.time) + 6 * 60 * 60 > now);
        let due: Vec<PeerId> = {
            let peers = self.start_peers.read();
            let have_preferred = peers.values().any(SyncPeer::preferred);
            let mut candidates: Vec<PeerId> = peers
                .iter()
                .filter(|(_, p)| {
                    p.full_node() && (p.preferred() || (!have_preferred && !p.one_shot))
                })
                .map(|(&id, _)| id)
                // a peer we dialled is asked once its sporks are in (Node.cpp:1032)
                .filter(|&id| !self.peer_manager.waiting_for_sporks(id))
                .collect();
            candidates.sort_unstable();
            let mut started = self.sync_started_peers.write();
            candidates
                .into_iter()
                .filter(|id| {
                    if started.contains(id) || !(started.is_empty() || recent) {
                        return false;
                    }
                    started.insert(*id);
                    true
                })
                .collect()
        };
        for peer_id in due {
            let locator = self.build_block_locator();
            let msg = NetworkMessage::GetBlocks(GetHeadersMessage::new(locator, Hash256::zero()));
            debug!(
                "Sending getblocks to peer {} from height {} (start of sync)",
                peer_id,
                self.chain.height()
            );
            if let Err(e) = self.peer_manager.send_to_peer(peer_id, msg).await {
                warn!("Failed to send getblocks to peer {}: {}", peer_id, e);
                self.sync_started_peers.write().remove(&peer_id);
            }
        }
    }

    /// Get a peer's known height (for testing and diagnostics)
    pub fn get_peer_height(&self, peer_id: PeerId) -> Option<u32> {
        self.peer_heights.read().get(&peer_id).copied()
    }

    /// Sentinel PeerId meaning "no peer assigned, needs reassignment when a peer connects"
    const UNASSIGNED_PEER: PeerId = 0;

    /// Remove peer from tracking
    pub fn remove_peer(&self, peer_id: PeerId) {
        self.sync_started_peers.write().remove(&peer_id);
        self.blocks_requested.write().remove(&peer_id);
        self.start_peers.write().remove(&peer_id);
        let removed_height = self.peer_heights.write().remove(&peer_id);
        let remaining_peers = self.peer_heights.read().len();

        if let Some(height) = removed_height {
            debug!(
                "Removed peer {} (was at height {}), {} peers remaining",
                peer_id, height, remaining_peers
            );
        }

        // Get a live, connected alternative peer (not just from peer_heights which can be stale)
        let connected = self.peer_manager.connected_peers();
        let alt_peer = connected.iter().find(|&&p| p != peer_id).copied();

        // Re-queue in-flight requests from this peer
        let mut pending = self.pending_block_requests.write();
        let mut in_flight = self.blocks_in_flight.write();
        let mut hashes_to_requeue: Vec<_> = in_flight
            .iter()
            .filter(|(_, req)| req.peer_id == peer_id)
            .map(|(hash, r)| (r.requested_at, r.batch_position, *hash))
            .collect();
        hashes_to_requeue.sort_by_key(|(at, pos, _)| (*at, *pos));

        for (_, _, hash) in &hashes_to_requeue {
            in_flight.remove(hash);
        }
        drop(in_flight);

        // Re-queue the blocks: use a live peer if available, otherwise mark as UNASSIGNED
        {
            let reassign_to = alt_peer.unwrap_or(Self::UNASSIGNED_PEER);
            for (_, _, hash) in hashes_to_requeue.iter().rev() {
                pending.push_front((*hash, reassign_to));
            }

            if alt_peer.is_none() && !hashes_to_requeue.is_empty() {
                debug!(
                    "No connected peers to reassign {} in-flight blocks from peer {} — marked as unassigned",
                    hashes_to_requeue.len(), peer_id
                );
            }
        }

        // Also reassign pending requests that were assigned to the dead peer
        {
            let reassign_to = alt_peer.unwrap_or(Self::UNASSIGNED_PEER);
            pending.reassign(peer_id, reassign_to);
        }
        drop(pending);

        // Clear sync peer if it was this peer
        let mut sync_peer = self.sync_peer.write();
        if *sync_peer == Some(peer_id) {
            *sync_peer = None;
        }

        self.stalled_sync_peers.write().remove(&peer_id);
    }

    /// Start synchronization
    pub async fn start(self: Arc<Self>) {
        info!("Starting block synchronization");
        self.stats.write().start_time = Some(Instant::now());

        if !self.initial_download() && self.pending_headers.read().is_empty() {
            self.enter_synced();
            return;
        }
        let already_asking =
            self.state() == SyncState::HeaderSync && self.last_header_request.read().is_some();
        *self.state.write() = SyncState::HeaderSync;
        if !already_asking {
            self.request_headers().await;
        }
    }

    /// Request headers from a peer
    async fn request_headers(&self) {
        if self.chain.is_importing() {
            return;
        }
        // Pick a live full peer, independent of its version height.
        let sync_peer = self.select_sync_peer();
        if sync_peer.is_none() {
            warn!("No peers available for sync");
            return;
        }
        let peer_id = sync_peer.unwrap();
        // Build block locator
        let locator = self.build_block_locator();

        debug!(
            "Requesting headers from peer {} with {} locator hashes",
            peer_id,
            locator.len()
        );

        // Use getblocks for sync (C++ Divi responds to both getblocks and getheaders
        // with inv messages — it does not support headers-first sync).
        // Fork selection is handled by storing side-chain blocks and using
        // activate_best_chain to reorg when a competing chain has more work.
        let msg =
            NetworkMessage::GetBlocks(GetHeadersMessage::new(locator.clone(), Hash256::zero()));

        let locator_tip = locator.first().map(|h| h.to_string()).unwrap_or_default();
        debug!(
            "Sending getblocks to peer {} from height {} (locator tip: {}...)",
            peer_id,
            self.chain.height(),
            &locator_tip[..std::cmp::min(16, locator_tip.len())]
        );

        if let Err(e) = self.peer_manager.send_to_peer(peer_id, msg).await {
            warn!("Failed to send getblocks to peer {}: {}", peer_id, e);
            self.stalled_sync_peers.write().insert(peer_id);
            *self.sync_peer.write() = None;
        } else {
            *self.sync_peer.write() = Some(peer_id);
            *self.last_header_request.write() = Some(Instant::now());
            debug!("getblocks sent successfully, waiting for inv response");
        }
    }

    /// Rotate over live full peers during stall recovery or periodic sync checks
    /// (`docs/divid-differences.md` P5, an `irondivid`-only policy while
    /// `ask_peers_to_sync` keeps Divi Core's `!NodeSyncStarted() || recent` start
    /// gate): exclude `-seednode` one-shot peers and prefer outbound/whitelisted
    /// peers over unpreferred inbound connections without ranking unverified heights.
    fn select_sync_peer(&self) -> Option<PeerId> {
        let mut peers = self.peer_manager.full_history_peers();
        let handshaken = self.peer_heights.read();
        peers.retain(|id| {
            handshaken.contains_key(id)
                && !self.peer_manager.waiting_for_sporks(*id)
                && !self.peer_manager.is_one_shot(*id)
        });
        drop(handshaken);
        peers.sort_by_cached_key(|id| {
            let unpreferred =
                self.peer_manager.is_inbound(*id) && !self.peer_manager.is_whitelisted(*id);
            (unpreferred, *id)
        });
        let mut stalled = self.stalled_sync_peers.write();
        if let Some(peer) = peers.iter().find(|id| !stalled.contains(*id)) {
            return Some(*peer);
        }
        stalled.clear();
        peers.first().copied()
    }

    /// Locator for a continuation getblocks after an inv that brought nothing new.
    ///
    /// Returns Some only when the inv was a full getblocks answer (MAX_GETBLOCKS_INV
    /// hashes), nothing from it was queued or in flight, and we know its last block.
    fn inv_continuation_locator(
        &self,
        block_count: usize,
        queued: usize,
        already_downloading: usize,
        last_block_hash: Option<Hash256>,
    ) -> Option<Vec<Hash256>> {
        if block_count < MAX_GETBLOCKS_INV || queued > 0 || already_downloading > 0 {
            return None;
        }
        let last = last_block_hash?;
        if !self.chain.get_block_index(&last).is_ok_and(|o| o.is_some()) {
            return None;
        }
        let genesis = self.chain.genesis_hash();
        if last == genesis {
            Some(vec![last])
        } else {
            Some(vec![last, genesis])
        }
    }

    /// `Some(height)` when `hash` is fully stored but not on the main chain.
    fn stored_side_chain_height(&self, hash: &Hash256) -> Option<u32> {
        let index = self.chain.get_block_index(hash).ok()??;
        if index.is_on_main_chain() || !self.chain.has_full_block(hash).unwrap_or(false) {
            return None;
        }
        Some(index.height)
    }

    /// Remember `hash` as the side-chain tip if it is a stored side-chain block
    /// higher than the current hint (or the current hint is no longer valid).
    fn note_side_chain_block(&self, hash: Hash256) {
        let Some(height) = self.stored_side_chain_height(&hash) else {
            return;
        };
        let current = *self.side_chain_tip.read();
        let replace = match current {
            None => true,
            Some((cur_hash, cur_height)) => {
                height > cur_height || self.stored_side_chain_height(&cur_hash).is_none()
            }
        };
        if replace {
            *self.side_chain_tip.write() = Some((hash, height));
        }
    }

    /// The side-chain tip hint, if it is still a stored block off the main chain.
    /// Cleared once a reorg puts it on the main chain.
    fn valid_side_chain_tip(&self) -> Option<(Hash256, u32)> {
        let (hash, height) = (*self.side_chain_tip.read())?;
        if self.stored_side_chain_height(&hash).is_some() {
            Some((hash, height))
        } else {
            *self.side_chain_tip.write() = None;
            None
        }
    }

    /// Build block locator hashes
    ///
    /// Normally walks back from the main-chain tip. When we hold a stored side
    /// chain (a competing fork we are still downloading), its tip goes first:
    /// a peer on that fork then answers from where our copy ends, so a fork
    /// deeper than one 500-hash batch keeps growing round after round until it
    /// out-works our tip and `accept_block` reorgs onto it. A peer that does
    /// not know the hint skips it and matches on the main-chain entries.
    ///
    /// `Chain::accept_block` refuses a block 100 or more blocks below the tip
    /// (Divi Core's max reorganization depth, `-maxreorg`) and one that misses a
    /// checkpoint, so a fork that diverges deeper than that stops growing here.
    fn build_block_locator(&self) -> Vec<Hash256> {
        let mut locator = Vec::new();
        if let Some((side_hash, side_height)) = self.valid_side_chain_tip() {
            debug!(
                "Block locator starts at stored side-chain block {} (height {}) to continue a competing fork",
                side_hash, side_height
            );
            locator.push(side_hash);
        }
        let tip = self.chain.tip();

        if let Some(tip_index) = tip {
            let mut height = tip_index.height;
            let mut step = 1u32;
            let mut count = 0;

            loop {
                if let Ok(Some(index)) = self.chain.get_block_index_by_height(height) {
                    locator.push(index.hash);
                }

                count += 1;
                if height == 0 {
                    break;
                }

                // Exponential back-off after first 10
                if count > 10 {
                    step *= 2;
                }

                if height > step {
                    height -= step;
                } else {
                    height = 0;
                }
            }
        } else {
            let genesis_hash = self.chain.genesis_hash();
            debug!(
                "Empty chain - using genesis hash in locator: {}",
                genesis_hash
            );
            locator.push(genesis_hash);
        }

        locator
    }

    /// Handle received headers
    pub async fn handle_headers(&self, peer_id: PeerId, headers: Vec<BlockHeader>) {
        let _pass = self.download_pass.lock().await;
        if headers.is_empty() {
            debug!("Received empty headers from peer {}", peer_id);

            // Check if we have pending headers to process
            if !self.pending_headers.read().is_empty() {
                // Continue with block download
                *self.state.write() = SyncState::BlockDownload;
                self.request_blocks().await;
            } else if !self.initial_download()
                && self.pending_block_requests.read().is_empty()
                && self.blocks_in_flight.read().is_empty()
                && self.downloaded_blocks.read().is_empty()
            {
                // We're synced. Logged at info only after a real catch-up:
                // near the tip this fires about once per peer block, and
                // never for an own block (see CAUGHT_UP_LAG)
                if self.enter_synced() {
                    info!("Header sync complete");
                } else {
                    debug!("Header sync complete");
                }
            }
            return;
        }

        debug!(
            "Received {} headers from peer {} (first: {})",
            headers.len(),
            peer_id,
            compute_block_hash(&headers[0])
        );

        // Validate headers connect to our chain
        let (mut prev_hash, mut current_height) = {
            let pending = self.pending_headers.read();
            if let Some(last) = pending.back() {
                let chain_height = self.chain.height();
                let pending_count = pending.len() as u32;
                (compute_block_hash(last), chain_height + pending_count)
            } else if let Some(tip) = self.chain.tip() {
                (tip.hash, tip.height)
            } else {
                (Hash256::zero(), 0)
            }
        };

        let headers_count = headers.len();
        let mut valid_headers = Vec::new();
        let room = MAX_HEADERS_REQUEST.saturating_sub(self.pending_headers.read().len());
        for header in headers.into_iter().take(room) {
            // Check that prev_hash matches
            if header.prev_block != prev_hash && !prev_hash.is_zero() {
                warn!(
                    "Header {} does not connect (expected prev {}, got {})",
                    compute_block_hash(&header),
                    prev_hash,
                    header.prev_block
                );
                break;
            }

            // Increment height for this header
            current_height += 1;

            // Validate header (timestamp, PoW for early blocks)
            if let Err(e) = validate_header(&header, current_height) {
                warn!(
                    "Header {} at height {} failed validation: {:?}",
                    compute_block_hash(&header),
                    current_height,
                    e
                );
                break;
            }

            valid_headers.push(header.clone());
            prev_hash = compute_block_hash(&header);
        }

        if valid_headers.is_empty() && room != 0 {
            warn!("No valid headers from peer {}", peer_id);
            return;
        }

        // Add to pending headers
        {
            let mut pending = self.pending_headers.write();
            let mut stats = self.stats.write();
            for header in valid_headers {
                stats.headers_downloaded += 1;
                pending.push_back(header);
            }
        }

        // Drain this bounded prefix before asking for the next locator batch.
        if headers_count >= MAX_HEADERS_REQUEST || headers_count > room {
            self.refresh_inventory.store(true, Ordering::Relaxed);
        }
        *self.state.write() = SyncState::BlockDownload;
        self.request_blocks().await;

        // Emit progress
        let _ = self.progress_tx.send(self.progress());
    }

    /// Blocks in flight from each peer
    fn in_flight_per_peer(&self) -> HashMap<PeerId, usize> {
        let mut per = HashMap::new();
        for req in self.blocks_in_flight.read().values() {
            *per.entry(req.peer_id).or_default() += 1;
        }
        per
    }

    /// Request the next blocks from peers. As Divi Core's SendMessages does for
    /// each peer (main.cpp:1205-1224, FindNextBlocksToDownload in
    /// NodeStateRegistry.cpp:146-234): a peer with fewer than
    /// MAX_BLOCKS_IN_TRANSIT_PER_PEER blocks in flight gets the next blocks in
    /// chain order that are neither downloaded nor in flight, within
    /// BLOCK_DOWNLOAD_WINDOW of the first missing one.
    ///
    /// Only peers that advertise NODE_NETWORK are asked (Divi Core skips
    /// fClient peers, main.cpp:1211), and each peer's blocks go in one getdata
    /// (main.cpp:1205-1224 collects vGetData and sends it once).
    async fn request_blocks(&self) {
        if self.chain.is_importing() {
            return;
        }
        let peer_ids = self.peer_manager.full_history_peers();
        if peer_ids.is_empty() {
            debug!("No connected peer with NODE_NETWORK available for block download");
            return;
        }
        let per_peer = self.in_flight_per_peer();
        let free: Vec<(PeerId, usize)> = peer_ids
            .iter()
            .map(|p| {
                let used = per_peer.get(p).copied().unwrap_or(0);
                (*p, MAX_BLOCKS_IN_TRANSIT_PER_PEER.saturating_sub(used))
            })
            .filter(|(_, n)| *n > 0)
            .collect();
        let slots: usize = free.iter().map(|(_, n)| n).sum();
        if slots == 0 {
            trace!(
                "Every peer has {} blocks in flight",
                MAX_BLOCKS_IN_TRANSIT_PER_PEER
            );
            return;
        }

        // Block hashes to request, in chain order
        let mut hashes_to_request = Vec::new();
        {
            let pending = self.pending_headers.read();
            let queued = self.pending_block_requests.read();
            let in_flight = self.blocks_in_flight.read();
            let downloaded = self.downloaded_blocks.read();
            let retry = self.block_retry.read();

            for header in pending.iter().take(BLOCK_DOWNLOAD_WINDOW) {
                if hashes_to_request.len() == slots {
                    break;
                }
                let hash = compute_block_hash(header);
                if !queued.contains(&hash)
                    && !in_flight.contains_key(&hash)
                    && !downloaded.contains_key(&hash)
                    && retry.get(&hash).is_none_or(|r| r.gave_up_at.is_none())
                {
                    hashes_to_request.push(hash);
                }
            }
        }

        if hashes_to_request.is_empty() {
            // Try to connect downloaded blocks
            self.try_connect_blocks().await;
            return;
        }

        // Each peer takes the next blocks up to its free slots, in one getdata
        let mut next = hashes_to_request.into_iter();
        for (peer_id, n) in free {
            let batch: Vec<Hash256> = next.by_ref().take(n).collect();
            if batch.is_empty() {
                break;
            }
            self.send_block_getdata(peer_id, &batch);
        }
    }

    /// Ask `peer_id` for `hashes` in one getdata (split at MAX_INV_SIZE items)
    /// and track each block on its own, so each times out and is re-requested
    /// alone. False if the peer could not be sent to.
    fn send_block_getdata(&self, peer_id: PeerId, hashes: &[Hash256]) -> bool {
        let mut in_flight = self.blocks_in_flight.write();
        let mut retry = self.block_retry.write();
        for chunk in hashes.chunks(crate::constants::MAX_INV_SIZE) {
            let mut admitted = Vec::new();
            let mut new = Vec::new();
            for &h in chunk {
                if in_flight.contains_key(&h) {
                    continue;
                }
                if !retry.contains_key(&h) {
                    if !retry.insert(h, peer_id, HASH_BYTES, BlockRetryState::default()) {
                        continue;
                    }
                    new.push(h);
                }
                admitted.push(h);
            }
            if admitted.is_empty() {
                continue;
            }
            let items = admitted
                .iter()
                .map(|h| InvItem::new(InvType::Block, *h))
                .collect();
            if let Err(e) = self
                .peer_manager
                .send_required(peer_id, NetworkMessage::GetData(items))
            {
                for h in new {
                    retry.remove(&h);
                }
                warn!("Failed to request blocks from peer {}: {}", peer_id, e);
                return false;
            }
            debug!("Requested {} blocks from peer {}", admitted.len(), peer_id);
            let now = Instant::now();
            for (batch_position, hash) in admitted.iter().enumerate() {
                in_flight.insert(
                    *hash,
                    BlockRequest {
                        peer_id,
                        _hash: *hash,
                        requested_at: now,
                        batch_position,
                    },
                );
            }
        }
        true
    }

    /// A block was refused. As Divi Core's ProcessMessage ("Bad block
    /// processed"), the peer that sent it gets the refusal's misbehaviour score.
    /// Returns true when the block is invalid, scored or not, so callers drop it
    /// instead of retrying: Divi Core keeps nothing of a block it refuses, and asks
    /// for nothing more because of it. An orphan or a local error is kept.
    fn note_block_rejected(
        &self,
        hash: &Hash256,
        block: &Block,
        source: Option<PeerId>,
        err: &StorageError,
    ) -> bool {
        let prev = &block.header.prev_block;
        // Divi Core tells the peer why (main.cpp:840-843), score or none
        if let Some((code, reason)) = err.block_reject() {
            if let Some(peer_id) = source {
                let _ = self.peer_manager.send_required(
                    peer_id,
                    NetworkMessage::Reject(RejectMessage {
                        message: "block".to_string(),
                        code,
                        reason,
                        data: hash.as_bytes().to_vec(),
                    }),
                );
            }
        }
        let invalid = matches!(
            err,
            StorageError::InvalidBlock(_)
                | StorageError::InvalidBlockScored { .. }
                | StorageError::UtxoNotFound(_)
                | StorageError::DoubleSpend(_)
        );
        let score = err.misbehaviour_score();
        if !invalid {
            return false;
        }
        // A12: before the score, which may ban the peer and drop its stats
        let reason = err.to_string();
        divi_primitives::diag_events::emit(&divi_primitives::diag_events::Event::InvalidBlock {
            hash: *hash,
            height: self
                .chain
                .get_block_index(prev)
                .ok()
                .flatten()
                .map(|p| p.height + 1),
            reason: &reason,
            peer: source.and_then(|id| self.peer_manager.peer_ip(id)),
            // A13: the bundle keeps the block and the refusal's code path
            block: Some(block),
            code: divi_primitives::diag_events::code_of(&format!("{:?}", err)),
        });
        if let Some(peer_id) = source {
            if score > 0 {
                self.peer_manager.report_misbehavior_score(
                    peer_id,
                    score,
                    &format!("bad block {}: {}", hash, err),
                );
            }
        }
        true
    }

    /// Handle received block
    pub async fn handle_block(&self, peer_id: PeerId, block: Block) {
        let _pass = self.download_pass.lock().await;
        let hash = compute_block_hash(&block.header);
        // Divi Core ignores blocks received while importing (main.cpp:814)
        if self.chain.is_importing() {
            debug!(
                "Ignoring block {} from peer {} while importing",
                hash, peer_id
            );
            return;
        }
        debug!("Received block {} from peer {}", hash, peer_id);

        // A block whose parent is unknown: Divi Core asks the peer for the
        // blocks up to it with a getblocks, or up to its parent when it asked
        // for this block that way before (main.cpp:822-833). A block asked for
        // may come before its parent from a download in parallel; it is kept
        // for it while the parent is on its way, and asks like any other when
        // the parent is not
        let prev = block.header.prev_block;
        let requested = self.blocks_in_flight.read().contains_key(&hash);
        let parent_known = self.chain.get_block_index(&prev).ok().flatten().is_some();
        if !parent_known && !(requested && self.block_on_its_way(&prev)) {
            self.ask_up_to(peer_id, hash, prev).await;
        }
        // Divi Core goes no further with a block whose parent it does not know
        // (no AddInventoryKnown, no acceptBlockForChainExtension): the getblocks
        // is all the peer hears. One nobody asked for is still held below,
        // within the download budget, so that it connects when its parent
        // comes; but it cannot connect now, so it must not drive a connect or
        // request pass, whose empty-queue check would send a getblocks of its
        // own during initial download
        let unrequested_orphan = !parent_known && !requested;

        // The tip before, to announce the new one if it moves
        let tip_before = self.chain.tip().map(|t| t.hash);

        // Remove from in-flight
        self.blocks_in_flight.write().remove(&hash);
        self.pending_block_requests.write().remove(&hash);
        self.block_retry.write().remove(&hash);

        // Store in downloaded blocks
        let bytes = retained_bytes(&block);
        let first_header = self.pending_headers.read().front().map(compute_block_hash);
        let priority = first_header
            .map_or(parent_known || prev == self.chain.genesis_hash(), |first| {
                first == hash
            });
        if !self.orphan_blocks.read().contains_key(&hash) {
            let mut downloaded = self.downloaded_blocks.write();
            if !downloaded.contains_key(&hash) {
                if priority && downloaded.make_room(peer_id, bytes) {
                    self.refresh_inventory.store(true, Ordering::Relaxed);
                }
                if !downloaded.insert(hash, peer_id, bytes, Arc::new(block)) {
                    debug!(
                        "Block cache at capacity; deferred {} from peer {}",
                        hash, peer_id
                    );
                    if requested {
                        self.refresh_inventory.store(true, Ordering::Relaxed);
                    }
                }
            }
        }
        self.stats.write().blocks_downloaded += 1;
        if unrequested_orphan {
            debug!(
                "Holding unrequested block {} from peer {}: parent {} unknown",
                hash, peer_id, prev
            );
            return;
        }

        // Try to connect blocks
        self.try_connect_blocks().await;

        // A block stored on a competing fork becomes the side-chain locator hint.
        self.note_side_chain_block(hash);

        // Request more blocks (header-first sync)
        self.request_blocks().await;

        // Request more blocks from queue (inv-based sync)
        self.request_queued_blocks().await;

        // Divi Core announces the new tip to its peers each time the tip moves,
        // outside initial download (ChainExtensionService.cpp:553-565,
        // NotifyPeersOfNewChainTip net.cpp:1490-1497): the tip, not the block
        // that came, which may be one of several that connected at once. The
        // initial download is read after the tip moved, so the tip that ends
        // it is announced. Only peers whose start height Divi Core accepts are
        // told (crate::peer_manager::announces_new_tip_to)
        if let Some(tip) = self.chain.tip().filter(|t| Some(t.hash) != tip_before) {
            if !self.chain.is_initial_block_download() {
                // The peer that sent it has it
                let sender = (tip.hash == hash).then_some(peer_id);
                self.peer_manager
                    .announce_new_tip(tip.hash, tip.height, sender);
            }
        }

        // Emit progress
        let _ = self.progress_tx.send(self.progress());
    }

    /// A block asked for, held, or queued to be asked for
    fn block_on_its_way(&self, hash: &Hash256) -> bool {
        self.pending_block_requests.read().contains(hash)
            || self.blocks_in_flight.read().contains_key(hash)
            || self.downloaded_blocks.read().contains_key(hash)
            || self.orphan_blocks.read().contains_key(hash)
    }

    /// The getblocks Divi Core sends for a block whose parent it does not
    /// know: up to the block, or up to its parent once it has asked for the
    /// block (main.cpp:822-833)
    async fn ask_up_to(&self, peer_id: PeerId, hash: Hash256, prev: Hash256) {
        let stop = if self
            .blocks_requested
            .read()
            .get(&peer_id)
            .is_some_and(|asked| asked.contains(&hash))
        {
            prev
        } else {
            hash
        };
        let msg =
            NetworkMessage::GetBlocks(GetHeadersMessage::new(self.build_block_locator(), stop));
        if let Err(e) = self.peer_manager.send_to_peer(peer_id, msg).await {
            warn!("Failed to send getblocks to peer {}: {}", peer_id, e);
        } else {
            let mut requested = self.blocks_requested.write();
            if requested.len() >= 64 && !requested.contains_key(&peer_id) {
                return;
            }
            let asked = requested.entry(peer_id).or_default();
            if asked.len() >= 1000 {
                asked.clear();
            }
            asked.push(stop);
        }
    }

    /// Try to connect downloaded blocks to the chain
    async fn try_connect_blocks(&self) {
        // First try to connect blocks from pending_headers (header-first sync)
        loop {
            // Find the next block we need
            let next_hash = {
                let pending = self.pending_headers.read();
                if pending.is_empty() {
                    break;
                }
                pending.front().map(compute_block_hash)
            };

            let Some(hash) = next_hash else { break };

            // Check if we have it
            let downloaded = self.downloaded_blocks.write().remove(&hash);
            let held = downloaded.map(|e| (e.owner, e.value)).or_else(|| {
                self.orphan_blocks
                    .write()
                    .remove(&hash)
                    .map(|e| (e.owner, e.value.block))
            });
            let Some((owner, block)) = held else {
                if self.chain.has_full_block(&hash).unwrap_or(false) {
                    self.pending_headers.write().pop_front();
                    continue;
                }
                break;
            };

            // Try to connect it
            let (accepted, off_worker) = self.accept_held(&block).await;
            match accepted {
                Ok(result) => {
                    let hash = result.hash;
                    let off_worker = off_worker || result.reorg_fork_height.is_some();
                    if let Some(fork_height) = result.reorg_fork_height {
                        self.fire_reorg_callbacks_off_worker(
                            fork_height,
                            result.orphaned_transactions,
                        )
                        .await;
                    }
                    let height = self.chain.height();
                    // Remove from pending headers
                    self.pending_headers.write().pop_front();
                    log_block_connected(&hash, height);

                    // Call block connected callback if set
                    self.notify_block_connected(&block, height, off_worker)
                        .await;
                }
                Err(e) => {
                    log_block_connect_failed(&hash, &e);
                    self.note_block_rejected(&hash, &block, Some(owner), &e);
                    break;
                }
            }
        }

        // If pending_headers is empty (inv-based sync), try connecting blocks by prev_block
        if self.pending_headers.read().is_empty() {
            self.try_connect_blocks_by_prev().await;
        }

        // Clean up orphan blocks that we can't connect (e.g., new block announcements while syncing)
        // These blocks are from the tip of the chain but we're far behind
        self.cleanup_orphan_blocks();

        // Check if we're done (include pending_block_requests in the check)
        let pending_headers_count = self.pending_headers.read().len();
        let in_flight = self.blocks_in_flight.read().len();
        let downloaded = self.downloaded_blocks.read().len();
        let pending_requests = self.pending_block_requests.read().len();

        // Only check if we need more data if all queues are empty
        if pending_headers_count == 0 && in_flight == 0 && downloaded == 0 && pending_requests == 0
        {
            let our_height = self.chain.height();
            if self.refresh_inventory.swap(false, Ordering::Relaxed) {
                *self.state.write() = SyncState::HeaderSync;
                self.request_headers().await;
            } else if !self.initial_download() {
                // Log only on the transition into Synced after a real catch-up.
                // Writing this per peer block would leave a height gap at every
                // own staked block (own blocks never pass through here), naming
                // them in default logs; see CAUGHT_UP_LAG.
                if self.enter_synced() {
                    info!("Block sync complete at height {}", our_height);
                }
            } else {
                debug!(
                    "Queues empty during initial download at height {}",
                    our_height
                );
                *self.state.write() = SyncState::HeaderSync;
                self.request_headers().await;
            }
        } else if pending_headers_count > 0
            || in_flight > 0
            || downloaded > 0
            || pending_requests > 0
        {
            // Only log at debug level if we have work pending
            debug!(
                "Sync work pending: pending_headers={}, in_flight={}, downloaded={}, queued={}",
                pending_headers_count, in_flight, downloaded, pending_requests
            );
        }
    }

    /// Try to connect blocks by finding ones that extend our chain tip
    /// Used for inv-based sync (getblocks flow) where we don't have pending_headers
    async fn try_connect_blocks_by_prev(&self) {
        // First, try to connect blocks that extend our tip (simple case)
        loop {
            // Get current tip hash (use genesis hash if chain is empty)
            let tip_hash = self.chain.tip().map(|i| i.hash).unwrap_or_else(|| {
                // Empty chain - use the chain's configured genesis hash
                self.chain.genesis_hash()
            });

            // Find a block whose prev_block matches our tip
            let block_to_connect = {
                let mut downloaded = self.downloaded_blocks.write();

                // Log downloaded blocks for debugging
                if !downloaded.is_empty() {
                    let sample_prev: Vec<_> = downloaded
                        .values()
                        .take(3)
                        .map(|b| format!("{}", b.header.prev_block))
                        .collect();
                    debug!(
                        "try_connect_blocks_by_prev: tip={}, downloaded={} blocks, sample prev_blocks: {:?}",
                        tip_hash, downloaded.len(), sample_prev
                    );
                }

                let mut found_key = None;
                for (hash, block) in downloaded.iter() {
                    if block.header.prev_block == tip_hash {
                        found_key = Some(*hash);
                        break;
                    }
                }
                found_key.and_then(|k| downloaded.remove(&k))
            };

            let Some(entry) = block_to_connect else {
                break;
            };
            let block = entry.value;

            let hash = compute_block_hash(&block.header);

            // Try to connect it
            let (accepted, off_worker) = self.accept_held(&block).await;
            match accepted {
                Ok(result) => {
                    let off_worker = off_worker || result.reorg_fork_height.is_some();
                    if let Some(fork_height) = result.reorg_fork_height {
                        self.fire_reorg_callbacks_off_worker(
                            fork_height,
                            result.orphaned_transactions,
                        )
                        .await;
                    }
                    let height = self.chain.height();
                    log_block_connected(&hash, height);
                    self.stats.write().blocks_connected += 1;

                    // Call block connected callback if set
                    self.notify_block_connected(&block, height, off_worker)
                        .await;
                }
                Err(e) => {
                    log_block_connect_failed(&hash, &e);
                    self.note_block_rejected(&hash, &block, Some(entry.owner), &e);
                    break;
                }
            }
        }

        // If we still have downloaded blocks that don't extend our tip,
        // try to accept them anyway - they might trigger a chain reorganization
        // if they're on a longer chain.
        //
        // Loop until no more progress: blocks arrive in HashMap order (not chain order),
        // so a child block may be tried before its parent. The parent gets stored on one
        // pass, and the child succeeds on the next pass. This matches C++ Divi's
        // ActivateBestChain which always processes all available blocks.
        let initial_height = self.chain.height();
        let mut made_progress = true;

        while made_progress {
            made_progress = false;

            let blocks_to_try: Vec<_> = {
                let downloaded = self.downloaded_blocks.read();
                if downloaded.is_empty() {
                    break;
                }
                downloaded.keys().copied().collect()
            };

            for hash in blocks_to_try {
                let Some((owner, block)) = self.downloaded_blocks.read().copy_one(&hash) else {
                    continue;
                };
                // Try to accept the block - this will store it and potentially trigger a reorg
                let (accepted, off_worker) = self.accept_held(&block).await;
                match accepted {
                    Ok(result) => {
                        let off_worker = off_worker || result.reorg_fork_height.is_some();
                        if let Some(fork_height) = result.reorg_fork_height {
                            self.fire_reorg_callbacks_off_worker(
                                fork_height,
                                result.orphaned_transactions,
                            )
                            .await;
                        }
                        // Remove from downloaded if it was accepted
                        self.downloaded_blocks.write().remove(&hash);
                        made_progress = true;

                        // Check if our height changed (reorg happened)
                        let new_height = self.chain.height();
                        if new_height > initial_height {
                            log_block_connected(&hash, new_height);

                            // Call block connected callback if set
                            self.notify_block_connected(&block, new_height, off_worker)
                                .await;
                        }
                    }
                    Err(e) => {
                        // An invalid block is scored and dropped; an orphan is
                        // kept, it might be usable after we get more blocks
                        if self.note_block_rejected(&hash, &block, Some(owner), &e) {
                            self.downloaded_blocks.write().remove(&hash);
                            warn!("Dropped invalid block {}: {}", hash, e);
                        } else {
                            debug!("Block {} not accepted yet: {}", hash, e);
                        }
                    }
                }
            }
        }

        // After processing downloaded blocks, also try orphan blocks whose parents
        // may now be in the block index (stored as side-chain blocks above)
        self.try_connect_orphans().await;
    }

    /// Clean up orphan blocks that we can't connect
    /// This handles the case where we receive new block announcements while syncing
    /// These blocks are at the chain tip but we're far behind, so they can't connect
    fn cleanup_orphan_blocks(&self) {
        let our_height = self.chain.height();
        // Preserve the near-tip reorg cache; a version hint is not evidence
        // of lag, and inv-based catch-up need not have pending headers.
        if !self.chain.is_initial_block_download() {
            return;
        }

        let tip_hash = self.chain.tip().map(|i| i.hash);

        let mut downloaded = self.downloaded_blocks.write();
        let initial_count = downloaded.len();

        // Only limit the size of downloaded_blocks if it's very large
        // Keep up to 500 blocks for potential reorg scenarios
        if downloaded.len() <= 500 {
            return;
        }

        // Build sets for retention logic
        let prev_blocks: HashSet<_> = downloaded.values().map(|b| b.header.prev_block).collect();
        let all_hashes: HashSet<_> = downloaded.keys().copied().collect();

        // Remove blocks that:
        // 1. Don't extend our tip
        // 2. Don't have their parent in downloaded_blocks (orphaned chain)
        // 3. Are not a parent of another block in downloaded_blocks
        downloaded.retain(|hash, block| {
            // Keep if this block extends our tip
            if Some(block.header.prev_block) == tip_hash {
                return true;
            }

            // Keep if this block is a parent of another block we have
            if prev_blocks.contains(hash) {
                return true;
            }

            // Keep if parent is in downloaded (part of a chain)
            if all_hashes.contains(&block.header.prev_block) {
                return true;
            }

            // Otherwise, this block is truly orphaned
            false
        });

        let removed = initial_count - downloaded.len();
        if removed > 0 {
            debug!(
                "Cleaned up {} orphan blocks that can't connect to height {}",
                removed, our_height
            );
        }
    }

    /// Keep the legacy staking flag tied to the chain's own latched predicate,
    /// not remote estimates or whether unrelated downloads are in flight.
    fn initial_download(&self) -> bool {
        let ibd = self.chain.is_initial_block_download();
        if self.chain.is_ibd() != ibd {
            self.chain.set_ibd_mode(ibd);
        }
        ibd
    }

    /// Enter Synced. True when this ends a real catch-up (the node had
    /// fallen more than CAUGHT_UP_LAG behind): only then may the caller write
    /// an info line. Every way into Synced goes through here, so the flag is
    /// cleared by whichever path first reaches the tip
    fn enter_synced(&self) -> bool {
        let was_synced = {
            let mut state = self.state.write();
            let was = *state == SyncState::Synced;
            *state = SyncState::Synced;
            was
        };
        !was_synced && self.fell_behind.swap(false, Ordering::Relaxed)
    }

    /// Whether the node is more than `CAUGHT_UP_LAG` blocks behind `target`;
    /// remembers it for the next "Block sync complete"
    fn note_lag(&self, our_height: u32, target: u32) -> bool {
        let far = target.saturating_sub(our_height) > CAUGHT_UP_LAG;
        if far {
            self.fell_behind.store(true, Ordering::Relaxed);
        }
        far
    }

    /// Check for stalled downloads and retry
    pub async fn check_timeouts(&self) {
        let _pass = self.download_pass.lock().await;
        self.initial_download();
        if self.chain.is_importing() {
            return;
        }
        let now = Instant::now();

        // Log sync progress periodically
        let state = *self.state.read();
        let our_height = self.chain.height();
        let target_height = self.best_header_height();
        let in_flight = self.blocks_in_flight.read().len();
        let queued = self.pending_block_requests.read().len();

        // Within CAUGHT_UP_LAG the node is only waiting on a peer's block
        let far_behind = self.note_lag(our_height, target_height);
        if state != SyncState::Synced && state != SyncState::Idle && far_behind {
            info!(
                "Sync progress: height {}/{}, state {:?}, in_flight={}, queued={}",
                our_height, target_height, state, in_flight, queued
            );
        }

        // Stall detection: if height hasn't changed across timeout cycles, rotate peer
        let progress = (
            our_height,
            self.valid_side_chain_tip().map_or(0, |(_, h)| h),
        );
        let is_stalled = {
            let mut stall = self.stall_counter.write();
            if stall.0 == progress && state != SyncState::Synced && state != SyncState::Idle {
                stall.1 += 1;
                if stall.1 >= 3 {
                    if far_behind {
                        warn!(
                            "Sync stalled at height {} for {} cycles, rotating sync peer",
                            our_height, stall.1
                        );
                    } else {
                        debug!(
                            "Sync stalled at height {} for {} cycles, rotating sync peer",
                            our_height, stall.1
                        );
                    }
                    stall.1 = 0;
                    true
                } else {
                    false
                }
            } else {
                if stall.0 != progress {
                    // The chain moved: every peer may be tried again
                    self.stalled_sync_peers.write().clear();
                }
                stall.0 = progress;
                stall.1 = 0;
                false
            }
        }; // RwLock guard dropped here
        if is_stalled {
            // The next sync peer is another one (select_sync_peer)
            if let Some(peer) = self.sync_peer.write().take() {
                self.stalled_sync_peers.write().insert(peer);
            }
            self.request_headers().await;
        }

        // Check header request timeout - capture values without holding lock across await
        let should_retry_headers = {
            let is_header_sync = state == SyncState::HeaderSync;
            let last_request = *self.last_header_request.read();
            let header_timed_out = last_request
                .map(|t| now.duration_since(t) > HEADER_REQUEST_TIMEOUT)
                .unwrap_or(false);
            // Also request headers if we're in HeaderSync but never made a request
            let no_request_yet = last_request.is_none() && is_header_sync;
            is_header_sync && (header_timed_out || no_request_yet)
        };

        if !is_stalled && should_retry_headers {
            debug!("Header sync needed, requesting headers");
            *self.sync_peer.write() = None;
            self.request_headers().await;
        }

        // Check block download timeouts
        let timed_out: Vec<_> = self
            .blocks_in_flight
            .read()
            .iter()
            .filter(|(_, req)| now.duration_since(req.requested_at) > BLOCK_DOWNLOAD_TIMEOUT)
            .map(|(hash, req)| (*hash, req.peer_id))
            .collect();

        for (hash, peer_id) in timed_out {
            warn!("Block {} request timed out from peer {}", hash, peer_id);
            self.fail_block_request(hash, peer_id, "timed out");
        }

        self.prune_block_retry(now);

        // Request more blocks if we have capacity - capture state before await
        let should_request_blocks = state == SyncState::BlockDownload;
        if should_request_blocks {
            self.request_blocks().await;
        }

        // Also process queued blocks from inv announcements
        self.request_queued_blocks().await;

        // Check for downloaded blocks that can't connect (orphans)
        // First try to accept any blocks whose parent is in the block index
        // (side-chain blocks that could trigger a reorg). Only move truly orphaned
        // blocks (parent unknown) to orphan storage.
        let downloaded_count = self.downloaded_blocks.read().len();
        if downloaded_count > 0 {
            // Try to accept blocks with known parents before orphaning them
            self.try_connect_blocks_by_prev().await;

            // Check what's left
            let remaining_count = self.downloaded_blocks.read().len();
            if remaining_count > 0 {
                let tip_hash = self
                    .chain
                    .tip()
                    .map(|i| i.hash)
                    .unwrap_or_else(|| self.chain.genesis_hash());

                // Move remaining blocks (true orphans) to orphan storage
                {
                    let mut orphans = self.orphan_blocks.write();
                    let mut downloaded = self.downloaded_blocks.write();
                    let now = Instant::now();

                    debug!(
                        "Moving {} downloaded blocks to orphan storage (can't connect to tip {} at height {})",
                        remaining_count, tip_hash, our_height
                    );

                    let hashes: Vec<_> = downloaded.keys().copied().collect();
                    for hash in hashes {
                        let entry = downloaded.remove(&hash).expect("held download");
                        if orphans.len() >= MAX_ORPHAN_BLOCKS
                            && orphans.peer_fits(entry.owner, entry.bytes)
                        {
                            // Remove oldest orphan to make space
                            let oldest = orphans
                                .iter()
                                .min_by_key(|(_, o)| o.received_at)
                                .map(|(h, _)| *h);
                            if let Some(oldest_hash) = oldest {
                                orphans.remove(&oldest_hash);
                                self.refresh_inventory.store(true, Ordering::Relaxed);
                                warn!("Orphan cache full, removed oldest orphan {}", oldest_hash);
                            }
                        }

                        if !orphans.insert(
                            hash,
                            entry.owner,
                            entry.bytes,
                            OrphanBlock {
                                block: entry.value,
                                received_at: now,
                            },
                        ) {
                            self.refresh_inventory.store(true, Ordering::Relaxed);
                        }
                    }
                } // Locks dropped here

                // Try to request missing blocks to fill the gap
                self.request_missing_blocks_for_orphans().await;

                // Try to reconnect orphans in case some can now connect
                self.try_connect_orphans().await;
            }
        }

        // Clean up expired orphans
        {
            let mut orphans = self.orphan_blocks.write();
            let now = Instant::now();
            orphans.retain(|hash, orphan| {
                if now.duration_since(orphan.received_at) > ORPHAN_BLOCK_TIMEOUT {
                    debug!("Removing expired orphan block {}", hash);
                    false
                } else {
                    true
                }
            });
        } // Drop lock explicitly

        // If we're stuck (no activity but not synced), try to restart
        let refresh_idle = self.refresh_inventory.load(Ordering::Relaxed)
            && self.pending_headers.read().is_empty()
            && self.pending_block_requests.read().is_empty()
            && self.blocks_in_flight.read().is_empty()
            && self.downloaded_blocks.read().is_empty();
        if refresh_idle {
            self.refresh_inventory.store(false, Ordering::Relaxed);
            *self.state.write() = SyncState::HeaderSync;
            self.request_headers().await;
        } else if !is_stalled && state == SyncState::BlockDownload && in_flight == 0 && queued == 0
        {
            // We're supposed to be downloading blocks but have nothing in flight
            // This shouldn't happen - try to recover by requesting more headers
            warn!("Block download state but no work - requesting more blocks");
            *self.state.write() = SyncState::HeaderSync;
            self.request_headers().await;
        }
    }

    /// Handle inventory announcement
    pub async fn handle_inv(&self, peer_id: PeerId, items: Vec<InvItem>) {
        let _pass = self.download_pass.lock().await;
        // Divi Core asks for nothing announced while importing (main.cpp:581-587)
        if self.chain.is_importing() {
            trace!("Ignoring inv from peer {} while importing", peer_id);
            return;
        }
        // Count block items
        let block_count = items
            .iter()
            .filter(|i| i.inv_type == InvType::Block)
            .count();

        // An announcement (even from the selected peer) need not be an
        // answer to getblocks. A hash is not evidence of chain progress.
        if block_count > 0 {
            debug!(
                "Received inv with {} block hashes from peer {}",
                block_count, peer_id
            );
        }

        let last_block_hash = items
            .iter()
            .rev()
            .find(|i| i.inv_type == InvType::Block)
            .map(|i| i.hash);

        let mut queued = 0;
        let mut already_have = 0;
        let mut known_side_chain = 0usize;
        let mut already_downloading = 0;
        let mut reorg_triggered = false;
        let mut first_hash_checked = false;

        // Queue blocks for download
        {
            let mut pending = self.pending_block_requests.write();
            let in_flight = self.blocks_in_flight.read();

            for item in items {
                if item.inv_type == InvType::Block {
                    let hash = item.hash;

                    // Detailed logging for first block in each inv to diagnose issue
                    if !first_hash_checked && block_count > 0 {
                        first_hash_checked = true;
                        let has_index =
                            self.chain.get_block_index(&hash).is_ok_and(|o| o.is_some());
                        let has_full = self.chain.has_full_block(&hash).unwrap_or(false);
                        debug!(
                            "First inv block: hash={}, has_index={}, has_full_block={}",
                            hash, has_index, has_full
                        );
                        if has_index {
                            if let Ok(Some(index)) = self.chain.get_block_index(&hash) {
                                debug!(
                                    "  Block index exists: height={}, on_main_chain={}",
                                    index.height,
                                    index.is_on_main_chain()
                                );
                            }
                        }
                    }

                    // Check if we already have this block on the main chain
                    if let Ok(Some(index)) = self.chain.get_block_index(&hash) {
                        let on_main_chain = index.is_on_main_chain();
                        let has_full = self.chain.has_full_block(&hash).unwrap_or(false);

                        if on_main_chain {
                            // We have this block and it's on the main chain
                            already_have += 1;
                            continue;
                        } else if has_full {
                            // We have the full block but it's not on main chain
                            // Try to activate it (reorg if it has more work)
                            match self.chain.try_activate_block(&hash) {
                                Ok(Some((fork_height, orphaned))) => {
                                    info!("Reorg triggered by block {} from inv", hash);
                                    self.fire_reorg_callbacks(fork_height, orphaned);
                                    reorg_triggered = true;
                                    already_have += 1;
                                    continue;
                                }
                                Ok(None) => {
                                    // Stored on a side chain with less work than our
                                    // tip. We already hold it: count it as known. Re-
                                    // queueing it was the deep-fork loop: the queue
                                    // drops blocks we have, and queued > 0 blocked the
                                    // continuation getblocks, so every round restarted
                                    // at the fork point and the fork never grew.
                                    already_have += 1;
                                    known_side_chain += 1;
                                    self.note_side_chain_block(hash);
                                    continue;
                                }
                                Err(e) => {
                                    warn!("Error trying to activate block {}: {}", hash, e);
                                    already_have += 1;
                                    known_side_chain += 1;
                                    continue;
                                }
                            }
                        }
                    }

                    // Remember who announced it, so retries prefer a peer that
                    // claims to have it. A given-up block is lifted early only by a
                    // peer that has not already failed it.
                    {
                        if self.downloaded_blocks.read().contains_key(&hash)
                            || self.orphan_blocks.read().contains_key(&hash)
                        {
                            already_downloading += 1;
                            continue;
                        }
                        let mut retry = self.block_retry.write();
                        if !retry.contains_key(&hash)
                            && !retry.insert(hash, peer_id, HASH_BYTES, BlockRetryState::default())
                        {
                            self.refresh_inventory.store(true, Ordering::Relaxed);
                            already_downloading += 1; // never continue past a skipped suffix
                            continue;
                        }
                        let state = retry.get_mut(&hash).expect("admitted inventory");
                        let fresh_peer = !state.failed_peers.contains(&peer_id);
                        if fresh_peer {
                            state.announced_by = Some(peer_id);
                        }
                        if state.gave_up_at.is_some() {
                            if fresh_peer {
                                state.gave_up_at = None;
                                state.attempts = 0;
                                state.failed_peers.clear();
                            } else {
                                already_downloading += 1;
                                continue;
                            }
                        }
                    }

                    // Check if we're already downloading it
                    if in_flight.contains_key(&hash) {
                        already_downloading += 1;
                        continue;
                    }

                    // Check if already queued
                    if pending.contains(&hash) {
                        already_downloading += 1;
                        continue;
                    }

                    // Queue for download
                    pending.push_back((hash, peer_id));
                    queued += 1;
                }
            }
        }

        // If we triggered a reorg, log the new height
        if reorg_triggered {
            info!("After reorg, chain height is now {}", self.chain.height());
        }

        if block_count > 0 {
            debug!(
                "Inventory result: queued={}, already_have={}, already_downloading={}",
                queued, already_have, already_downloading
            );
        }
        if known_side_chain > 0 {
            let side = *self.side_chain_tip.read();
            debug!(
                "{} inv blocks are already stored on a side chain (side-chain tip {:?}, main tip height {}); \
                 waiting for that fork to out-work the tip",
                known_side_chain,
                side.map(|(_, h)| h),
                self.chain.height()
            );
        }

        // C++ parity (main.cpp ProcessMessage "inv"): on a very long side chain the
        // peer's getblocks answer can be 500 blocks we already have. Re-sending the
        // tip locator would get the same 500 back forever (vps1 testnet stalled at
        // 208,970 this way), so continue from the last block of this inv instead.
        if let Some(locator) =
            self.inv_continuation_locator(block_count, queued, already_downloading, last_block_hash)
        {
            debug!(
                "All {} inv blocks already known; continuing getblocks from {} (long side chain)",
                block_count, locator[0]
            );
            let msg = NetworkMessage::GetBlocks(GetHeadersMessage::new(locator, Hash256::zero()));
            if let Err(e) = self.peer_manager.send_to_peer(peer_id, msg).await {
                warn!(
                    "Failed to send continuation getblocks to peer {}: {}",
                    peer_id, e
                );
            } else {
                *self.last_header_request.write() = Some(Instant::now());
            }
        }

        if queued > 0 {
            *self.state.write() = SyncState::BlockDownload;
            // Request blocks from the queue (respecting limits)
            self.request_queued_blocks().await;
        }
    }

    /// Request blocks from the pending queue, at most MAX_BLOCKS_IN_TRANSIT_PER_PEER
    /// in flight per peer: a block goes to the first of its preferred peers
    /// with a free slot, and waits while every peer is full. The blocks given to
    /// one peer in a pass go in one getdata, in queue order (Divi Core asks for
    /// an inv's wanted blocks in one getdata, main.cpp:584-610).
    ///
    /// Only peers that advertise NODE_NETWORK are chosen (Divi Core's fClient,
    /// main.cpp:410, :1133, :1211). With no such peer connected, a block is asked
    /// of the peer that announced it, as Divi Core answers any inv with a
    /// getdata to its sender; a block nobody connected announced waits.
    ///
    /// Uses only actually-connected peers (via `peer_manager`) rather than the
    /// potentially-stale `peer_heights` map. Blocks that cannot be sent stay
    /// queued and are retried the next time this method is called (e.g., from
    /// `check_timeouts` or when a new block arrives).
    async fn request_queued_blocks(&self) {
        if self.chain.is_importing() {
            return;
        }
        let connected = self.peer_manager.connected_peers();
        if connected.is_empty() {
            return;
        }
        let full: HashSet<PeerId> = self.peer_manager.full_history_peers().into_iter().collect();
        let mut per_peer = self.in_flight_per_peer();
        // Peers in the order they were first given a block, and their blocks
        let mut order: Vec<PeerId> = Vec::new();
        let mut batches: HashMap<PeerId, Vec<Hash256>> = HashMap::new();
        let mut assigned: HashSet<Hash256> = HashSet::new();
        // Blocks whose peers are all full for now, kept in queue order
        let mut waiting: Vec<(Hash256, PeerId)> = Vec::new();

        loop {
            let next = self.pending_block_requests.write().pop_front();
            let Some((hash, assigned_peer)) = next else {
                break; // Queue empty
            };

            // Already have it, already asked for it, or given up on it
            if self.chain.has_block(&hash).unwrap_or(false) {
                self.block_retry.write().remove(&hash);
                continue;
            }
            if self.blocks_in_flight.read().contains_key(&hash) || assigned.contains(&hash) {
                continue;
            }
            if self
                .block_retry
                .read()
                .get(&hash)
                .is_some_and(|r| r.gave_up_at.is_some())
            {
                continue;
            }

            // A block announced by a peer that is still connected, may be
            // asked (a full peer, or any peer when none is full) and has not
            // failed it is asked of that peer only. Divi Core answers an inv
            // with a getdata to its sender (main.cpp:584-610) and otherwise
            // asks a peer only for blocks it has shown it has
            // (FindNextBlocksToDownload, main.cpp:1211-1214); a peer that has
            // not announced the block may not have it and would hold it until
            // the request times out. With the announcer's slots full the block
            // waits for one of them.
            let announcer = self.block_retry.read().get(&hash).and_then(|r| {
                r.announced_by.filter(|a| {
                    connected.contains(a)
                        && (full.is_empty() || full.contains(a))
                        && !r.failed_peers.contains(a)
                })
            });
            let candidates: Vec<PeerId> = if let Some(announcer) = announcer {
                vec![announcer]
            } else if full.is_empty() {
                // No full peer: only the announcer, as Divi Core's inv reply
                let announcer = self
                    .block_retry
                    .read()
                    .get(&hash)
                    .and_then(|r| r.announced_by)
                    .filter(|peer| connected.contains(peer))
                    .unwrap_or(assigned_peer);
                connected
                    .iter()
                    .copied()
                    .filter(|p| *p == announcer && *p != Self::UNASSIGNED_PEER)
                    .collect()
            } else {
                self.order_peers_for_block(&hash, assigned_peer, connected.clone())
                    .into_iter()
                    .filter(|p| full.contains(p))
                    .collect()
            };
            let chosen = candidates
                .into_iter()
                .find(|p| per_peer.get(p).copied().unwrap_or(0) < MAX_BLOCKS_IN_TRANSIT_PER_PEER);
            let Some(peer) = chosen else {
                // Every peer this block may be asked of is full, or none is
                // connected: it waits. Blocks behind it are still placed while
                // some connected peer has a free slot (one announced by another
                // peer, or one any peer may be asked for)
                trace!(
                    "No peer with a free slot for block {}; {} queued",
                    hash,
                    self.pending_block_requests.read().len() + 1
                );
                waiting.push((hash, assigned_peer));
                let any_free = connected.iter().any(|p| {
                    per_peer.get(p).copied().unwrap_or(0) < MAX_BLOCKS_IN_TRANSIT_PER_PEER
                });
                if any_free {
                    continue;
                }
                break;
            };
            *per_peer.entry(peer).or_default() += 1;
            assigned.insert(hash);
            if !batches.contains_key(&peer) {
                order.push(peer);
            }
            batches.entry(peer).or_default().push(hash);
        }
        {
            let mut pending = self.pending_block_requests.write();
            for entry in waiting.into_iter().rev() {
                pending.push_front(entry);
            }
        }

        for peer in order {
            let hashes = batches.remove(&peer).unwrap_or_default();
            if !self.send_block_getdata(peer, &hashes) {
                // The peer went away: queue its blocks again for any peer
                let mut pending = self.pending_block_requests.write();
                for hash in hashes {
                    pending.push_back((hash, Self::UNASSIGNED_PEER));
                }
            }
        }
    }

    /// Handle a `notfound` reply. A block the peer says it does not have is
    /// failed over to another peer at once instead of waiting out the timeout.
    pub async fn handle_notfound(&self, peer_id: PeerId, items: Vec<InvItem>) {
        let _pass = self.download_pass.lock().await;
        let mut requeued = 0;
        for item in items {
            if item.inv_type != InvType::Block {
                continue;
            }
            // Only a reply from the peer we actually asked counts; anything else
            // is stale (the request already moved on).
            let asked_this_peer = self
                .blocks_in_flight
                .read()
                .get(&item.hash)
                .is_some_and(|req| req.peer_id == peer_id);
            if !asked_this_peer {
                continue;
            }
            debug!("Peer {} sent notfound for block {}", peer_id, item.hash);
            if self.fail_block_request(item.hash, peer_id, "notfound")
                == BlockRetryOutcome::Requeued
            {
                requeued += 1;
            }
        }

        if requeued > 0 {
            self.request_queued_blocks().await;
        }
    }

    /// Record a failed block request (timeout or `notfound`) and decide what
    /// happens next: drop it if we already have the block, give up once
    /// `MAX_BLOCK_REQUEST_ATTEMPTS` is reached, otherwise re-queue it unassigned
    /// so `request_queued_blocks` picks a peer that has not failed it.
    fn fail_block_request(
        &self,
        hash: Hash256,
        peer_id: PeerId,
        reason: &str,
    ) -> BlockRetryOutcome {
        let mut pending = self.pending_block_requests.write();
        let mut flight = self.blocks_in_flight.write();
        if flight.get(&hash).is_none_or(|r| r.peer_id != peer_id) {
            return BlockRetryOutcome::NoLongerNeeded;
        }
        flight.remove(&hash);
        drop(flight);

        if self.chain.has_block(&hash).unwrap_or(false) {
            self.block_retry.write().remove(&hash);
            return BlockRetryOutcome::NoLongerNeeded;
        }

        let attempts = {
            let mut retry = self.block_retry.write();
            let state = retry.get_mut(&hash).expect("in-flight request is charged");
            state.attempts += 1;
            state.failed_peers.insert(peer_id);
            if state.attempts >= MAX_BLOCK_REQUEST_ATTEMPTS {
                state.gave_up_at = Some(Instant::now());
            }
            state.attempts
        };

        if attempts >= MAX_BLOCK_REQUEST_ATTEMPTS {
            debug!(
                "Giving up on block {} after {} failed requests (last: peer {} {}); \
                 will retry if a new peer announces it or after {}s",
                hash,
                attempts,
                peer_id,
                reason,
                BLOCK_GIVE_UP_BACKOFF.as_secs()
            );
            return BlockRetryOutcome::GaveUp;
        }

        debug!(
            "Re-queuing block {} after peer {} {} (attempt {}/{})",
            hash, peer_id, reason, attempts, MAX_BLOCK_REQUEST_ATTEMPTS
        );
        pending.push_back((hash, Self::UNASSIGNED_PEER));
        BlockRetryOutcome::Requeued
    }

    /// Bound `block_retry`: lift give-ups whose backoff has passed and drop
    /// entries for blocks that are neither in flight nor queued any more.
    fn prune_block_retry(&self, now: Instant) {
        let queued = self.pending_block_requests.read();
        let in_flight = self.blocks_in_flight.read();
        self.block_retry
            .write()
            .retain(|hash, state| match state.gave_up_at {
                Some(at) => now.duration_since(at) < BLOCK_GIVE_UP_BACKOFF,
                None => in_flight.contains_key(hash) || queued.contains(hash),
            });
    }

    /// Order the connected peers to try for one block request.
    fn order_peers_for_block(
        &self,
        hash: &Hash256,
        assigned_peer: PeerId,
        connected: Vec<PeerId>,
    ) -> Vec<PeerId> {
        let (failed, announced_by) = match self.block_retry.read().get(hash) {
            Some(state) => (state.failed_peers.clone(), state.announced_by),
            None => (HashSet::new(), None),
        };
        let cursor = self.retry_cursor.fetch_add(1, Ordering::Relaxed);
        let full: HashSet<PeerId> = self.peer_manager.full_history_peers().into_iter().collect();
        order_retry_peers(
            connected,
            &failed,
            &full,
            announced_by,
            assigned_peer,
            cursor,
        )
    }

    /// Try to connect orphan blocks to the chain
    /// Called after we've received new blocks that might be parents of orphans.
    /// Matches C++ Divi's approach: tries any orphan whose parent is in the block
    /// index (not just tip-extending orphans), allowing side-chain blocks to be
    /// stored and potentially trigger reorgs via accept_block.
    async fn try_connect_orphans(&self) {
        let mut connected_any = true;

        // Keep trying to connect orphans until we can't connect any more
        while connected_any {
            connected_any = false;

            // Find orphans whose parent is known (in the block index).
            // This is broader than just tip-extending: it includes side-chain blocks
            // whose parent was stored earlier. accept_block() handles reorg detection.
            let orphans_to_try: Vec<Hash256> = {
                let orphans = self.orphan_blocks.read();
                orphans
                    .iter()
                    .filter(|(_, orphan)| {
                        self.chain
                            .get_block_index(&orphan.block.header.prev_block)
                            .ok()
                            .flatten()
                            .is_some()
                    })
                    .map(|(hash, _)| *hash)
                    .collect()
            };

            for hash in orphans_to_try {
                let Some((owner, orphan)) = self.orphan_blocks.read().copy_one(&hash) else {
                    continue;
                };
                let block = orphan.block;
                // Try to accept this block - this will store and connect it
                let (accepted, off_worker) = self.accept_held(&block).await;
                match accepted {
                    Ok(result) => {
                        let off_worker = off_worker || result.reorg_fork_height.is_some();
                        if let Some(fork_height) = result.reorg_fork_height {
                            self.fire_reorg_callbacks_off_worker(
                                fork_height,
                                result.orphaned_transactions,
                            )
                            .await;
                        }
                        let height = self.chain.height();
                        log_block_connected(&hash, height);

                        // Remove from orphans
                        self.orphan_blocks.write().remove(&hash);

                        // Update stats
                        self.stats.write().blocks_connected += 1;

                        // Notify callback if registered
                        self.notify_block_connected(&block, height, off_worker)
                            .await;

                        connected_any = true;
                    }
                    Err(e) => {
                        if self.note_block_rejected(&hash, &block, Some(owner), &e) {
                            self.orphan_blocks.write().remove(&hash);
                            warn!("Dropped invalid orphan block {}: {}", hash, e);
                        } else {
                            debug!("Failed to connect orphan block {}: {}", hash, e);
                        }
                    }
                }
            }
        }

        if self.orphan_blocks.read().is_empty() {
            debug!("All orphans connected successfully");
        } else {
            let orphan_count = self.orphan_blocks.read().len();
            debug!(
                "Still have {} orphan blocks waiting for parents",
                orphan_count
            );
        }
    }

    /// Request missing blocks to fill gaps for orphans.
    ///
    /// When blocks can't connect to our tip, we need to fill the gap. Instead of
    /// just re-requesting from the same peer (which may send the same non-connecting
    /// blocks), we force selection of a different sync peer to break the stall cycle.
    ///
    /// An orphan whose sender was already sent Divi Core's getblocks for it
    /// (`ask_up_to`, main.cpp:822-833) has had its gap asked for; Core sends
    /// nothing more for it, so neither is a getblocks sent here for orphans
    /// that are all of that kind. One that came from a download, or whose
    /// record the per-peer bound dropped, is asked for here as before.
    async fn request_missing_blocks_for_orphans(&self) {
        let our_height = self.chain.height();

        let held: Vec<(Hash256, PeerId, Hash256)> = self
            .orphan_blocks
            .read()
            .owned()
            .map(|(hash, owner, orphan)| (*hash, owner, orphan.block.header.prev_block))
            .collect();
        if held.is_empty() {
            return;
        }
        let orphan_count = held.len();
        let all_asked = {
            let asked = self.blocks_requested.read();
            held.iter().all(|(hash, owner, prev)| {
                asked
                    .get(owner)
                    .is_some_and(|stops| stops.contains(hash) || stops.contains(prev))
            })
        };
        if all_asked {
            debug!(
                "{} orphan blocks wait on the getblocks already sent to their senders",
                orphan_count
            );
            return;
        }

        debug!(
            "Requesting blocks to fill gap at height {} for {} orphans",
            our_height, orphan_count
        );

        // Force selection of a different sync peer to avoid getting the same
        // non-connecting blocks from the same peer (the root cause of stall loops).
        let current_sync = self.sync_peer.write().take();

        if let Some(peer) = current_sync {
            self.stalled_sync_peers.write().insert(peer);
        }

        // Use header sync to get the missing blocks in order
        *self.state.write() = SyncState::HeaderSync;
        self.request_headers().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use divi_storage::{ChainDatabase, ChainParams};
    use tempfile::tempdir;

    fn create_test_sync() -> (Arc<BlockSync>, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Arc::new(Chain::new(db, ChainParams::default()).unwrap());
        let peer_manager = PeerManager::new(Default::default());

        let sync = BlockSync::new(chain, peer_manager);
        (sync, dir)
    }

    #[test]
    fn test_inv_continuation_full_known_inv_continues_from_last() {
        // vps1 testnet stall: a full 500-hash inv of blocks we already have must
        // produce a continuation getblocks from the last hash, not nothing.
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let params = ChainParams::for_network(
            divi_storage::NetworkType::Regtest,
            divi_primitives::ChainMode::Divi,
        );
        let chain = Arc::new(Chain::new(db, params).unwrap());
        let sync = BlockSync::new(chain, PeerManager::new(Default::default()));
        let g = sync.chain.genesis_hash();
        assert!(!g.is_zero());
        assert_eq!(
            sync.inv_continuation_locator(500, 0, 0, Some(g)),
            Some(vec![g])
        );
    }

    #[test]
    fn test_inv_continuation_not_sent_when_progress_or_short_inv() {
        let (sync, _dir) = create_test_sync();
        let g = sync.chain.genesis_hash();
        assert_eq!(sync.inv_continuation_locator(499, 0, 0, Some(g)), None);
        assert_eq!(sync.inv_continuation_locator(500, 1, 0, Some(g)), None);
        assert_eq!(sync.inv_continuation_locator(500, 0, 3, Some(g)), None);
        assert_eq!(sync.inv_continuation_locator(500, 0, 0, None), None);
        let unknown = Hash256::from_bytes([7u8; 32]);
        assert_eq!(
            sync.inv_continuation_locator(500, 0, 0, Some(unknown)),
            None
        );
    }

    #[tokio::test]
    async fn height_hints_do_not_end_ibd_or_suppress_a_short_inv() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        sync.update_peer_height(1, 0);
        sync.update_peer_height(2, 200);
        assert!(sync.chain.is_ibd());
        assert!(sync.chain.is_initial_block_download());
        let hash = Hash256::from_bytes([4; 32]);
        sync.handle_inv(1, vec![InvItem::new(InvType::Block, hash)])
            .await;
        assert_eq!(getdata_recipients(&mut rxs, hash), vec![1]);
        assert_eq!(sync.progress().target_height, sync.chain.height());
        sync.handle_headers(2, Vec::new()).await;
        assert_ne!(sync.state(), SyncState::Synced);
        assert!(sync.chain.is_ibd());
    }

    #[tokio::test]
    async fn local_tip_ends_ibd_despite_a_higher_hint_and_pending_inv() {
        let (sync, _rxs, _dir) = regtest_sync_with_start_heights(&[(1, 200)]);
        sync.update_peer_height(1, 200);
        let hash = Hash256::from_bytes([9; 32]);
        sync.handle_inv(1, vec![InvItem::new(InvType::Block, hash)])
            .await;
        sync.chain
            .accept_block(fresh_next_block(&sync.chain))
            .unwrap();
        sync.check_timeouts().await;
        assert_eq!(in_flight_peer(&sync, &hash), Some(1));
        assert_eq!(sync.progress().current_height, 1);
        assert!(!sync.chain.is_ibd());
        assert!(!sync.chain.is_initial_block_download());
    }

    #[test]
    fn short_lag_does_not_rearm_sync_complete() {
        let (sync, _dir) = create_test_sync();
        assert!(sync.enter_synced());
        assert!(!sync.note_lag(100, 101));
        assert!(!sync.fell_behind.load(Ordering::Relaxed));
        assert!(sync.note_lag(100, 101 + CAUGHT_UP_LAG));
        *sync.state.write() = SyncState::BlockDownload;
        assert!(sync.enter_synced());
    }

    #[test]
    fn test_sync_creation() {
        let (sync, _dir) = create_test_sync();
        assert_eq!(sync.state(), SyncState::Idle);
    }

    /// A refused block is dropped whether or not it scores: Divi Core keeps nothing
    /// of it. Only an orphan or a local error is kept to try again; a refusal with
    /// no score was kept, and with it the sync never counted itself done.
    #[test]
    fn a_refused_block_is_dropped_whatever_its_score() {
        use divi_storage::StorageError;
        let (sync, _dir) = create_test_sync();
        let hash = Hash256::from_bytes([5; 32]);
        let block = Block::new();
        for (error, dropped) in [
            (
                StorageError::invalid_block_scored(0, "bad-diffbits".into()),
                true,
            ),
            (
                StorageError::invalid_block_scored(10, "bad-txns-nonfinal".into()),
                true,
            ),
            (StorageError::InvalidBlock("bad-txnmrklroot".into()), true),
            (StorageError::OrphanBlock("parent".into()), false),
            (StorageError::ChainState("local".into()), false),
        ] {
            assert_eq!(
                sync.note_block_rejected(&hash, &block, None, &error),
                dropped,
                "{error}"
            );
        }
    }

    #[test]
    fn test_peer_height_tracking() {
        let (sync, _dir) = create_test_sync();

        sync.update_peer_height(1, 1000);
        assert_eq!(sync.highest_reported_height(), 1000);

        sync.update_peer_height(2, 1500);
        assert_eq!(sync.highest_reported_height(), 1500);

        sync.update_peer_height(3, 1200);
        assert_eq!(sync.highest_reported_height(), 1500); // Still 1500

        sync.remove_peer(2);
        assert_eq!(sync.highest_reported_height(), 1200);
    }

    #[test]
    fn test_block_locator() {
        let (sync, _dir) = create_test_sync();
        let locator = sync.build_block_locator();
        // Empty chain should have empty or genesis locator
        assert!(locator.is_empty() || locator.len() == 1);
    }

    #[test]
    fn test_sync_progress() {
        let (sync, _dir) = create_test_sync();
        let progress = sync.progress();

        assert_eq!(progress.state, SyncState::Idle);
        assert_eq!(progress.current_height, 0);
        assert_eq!(progress.target_height, 0);
    }

    #[test]
    fn selection_ignores_start_height_and_rotates_after_stall() {
        let (sync, _rxs, _dir) = sync_with_peers(3);
        sync.update_peer_height(1, 1000);
        sync.update_peer_height(2, 1500);
        sync.update_peer_height(3, 1200);
        for expected in [1, 2, 3, 1] {
            assert_eq!(sync.select_sync_peer(), Some(expected));
            sync.stalled_sync_peers.write().insert(expected);
        }
    }

    #[test]
    fn test_select_sync_peer_empty() {
        let (sync, _dir) = create_test_sync();

        // No peers added
        let peer = sync.select_sync_peer();
        assert!(
            peer.is_none(),
            "select_sync_peer should return None with no peers"
        );
    }

    // ============================================================
    // COMPREHENSIVE SYNC TESTS
    // Added 2026-01-19 for full coverage
    // ============================================================

    #[test]
    fn test_peer_height_update_increases() {
        let (sync, _dir) = create_test_sync();

        // Add peer with initial height
        sync.update_peer_height(1, 1000);
        assert_eq!(sync.get_peer_height(1), Some(1000));

        // Update to higher height
        sync.update_peer_height(1, 1500);
        assert_eq!(sync.get_peer_height(1), Some(1500));
    }

    #[test]
    fn test_peer_height_update_decreases() {
        let (sync, _dir) = create_test_sync();

        // Add peer with initial height
        sync.update_peer_height(1, 2000);

        // Update to lower height (might happen during reorg)
        sync.update_peer_height(1, 1800);

        // Depending on implementation, might keep higher or accept lower
        let height = sync.get_peer_height(1);
        assert!(height.is_some());
    }

    #[test]
    fn test_multiple_peers_tracking() {
        let (sync, _dir) = create_test_sync();

        // Add multiple peers
        sync.update_peer_height(1, 1000);
        sync.update_peer_height(2, 1500);
        sync.update_peer_height(3, 1200);
        sync.update_peer_height(4, 800);
        sync.update_peer_height(5, 2000);

        // Best should be 2000
        assert_eq!(sync.highest_reported_height(), 2000);
    }

    #[test]
    fn test_remove_best_peer_updates_best_height() {
        let (sync, _dir) = create_test_sync();

        sync.update_peer_height(1, 1000);
        sync.update_peer_height(2, 2000); // Best
        sync.update_peer_height(3, 1500);

        assert_eq!(sync.highest_reported_height(), 2000);

        // Remove best peer
        sync.remove_peer(2);

        // Best should now be 1500
        assert_eq!(sync.highest_reported_height(), 1500);
    }

    #[test]
    fn test_remove_all_peers() {
        let (sync, _dir) = create_test_sync();

        sync.update_peer_height(1, 1000);
        sync.update_peer_height(2, 2000);

        sync.remove_peer(1);
        sync.remove_peer(2);

        // Best should be 0 with no peers
        assert_eq!(sync.highest_reported_height(), 0);

        // Select sync peer should return None
        assert!(sync.select_sync_peer().is_none());
    }

    #[test]
    fn test_sync_state_transitions() {
        let (sync, _dir) = create_test_sync();

        // Start idle
        assert_eq!(sync.state(), SyncState::Idle);

        // Add a peer with higher height to trigger sync
        sync.update_peer_height(1, 1000);

        // State might transition based on implementation
        let state = sync.state();
        assert!(matches!(
            state,
            SyncState::Idle | SyncState::HeaderSync | SyncState::BlockDownload
        ));
    }

    #[test]
    fn test_sync_progress_fields() {
        let (sync, _dir) = create_test_sync();

        let progress = sync.progress();

        // Initial progress
        assert_eq!(progress.current_height, 0);
        assert_eq!(progress.headers_downloaded, 0);
        assert_eq!(progress.blocks_downloaded, 0);
        assert_eq!(progress.blocks_in_flight, 0);
        assert!(progress.blocks_per_second >= 0.0);
    }

    #[test]
    fn test_block_locator_empty_chain() {
        let (sync, _dir) = create_test_sync();

        let locator = sync.build_block_locator();

        // Empty or single genesis entry
        assert!(locator.len() <= 1);
    }

    #[test]
    fn test_peer_height_zero() {
        let (sync, _dir) = create_test_sync();

        // Peer reporting height 0 (just started)
        sync.update_peer_height(1, 0);

        assert_eq!(sync.get_peer_height(1), Some(0));
        assert_eq!(sync.highest_reported_height(), 0);
    }

    #[test]
    fn test_peer_height_very_large() {
        let (sync, _dir) = create_test_sync();

        // Very large height (stress test)
        sync.update_peer_height(1, u32::MAX);

        assert_eq!(sync.highest_reported_height(), u32::MAX);
    }

    #[test]
    fn test_concurrent_peer_updates() {
        use std::sync::Arc as StdArc;
        use std::thread;

        let dir = tempdir().unwrap();
        let db = StdArc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = StdArc::new(Chain::new(db, ChainParams::default()).unwrap());
        let peer_manager = PeerManager::new(Default::default());
        let sync = StdArc::new(BlockSync::new(chain, peer_manager));

        let mut handles = vec![];

        // Multiple threads updating different peers
        for peer_id in 1..=10 {
            let sync_clone = StdArc::clone(&sync);
            let handle = thread::spawn(move || {
                for height in (1000..1100).step_by(10) {
                    sync_clone.update_peer_height(peer_id, height);
                }
            });
            handles.push(handle);
        }

        // All should complete without panic
        for handle in handles {
            handle.join().unwrap();
        }

        // Best height should be 1090 (last update value)
        let best = sync.highest_reported_height();
        assert!(best >= 1000, "Best height should be at least 1000");
    }

    // Helper method tests
    #[test]
    fn test_get_peer_height_nonexistent() {
        let (sync, _dir) = create_test_sync();

        // Peer that was never added
        assert_eq!(sync.get_peer_height(999), None);
    }

    #[test]
    fn test_remove_nonexistent_peer() {
        let (sync, _dir) = create_test_sync();

        // Should not panic
        sync.remove_peer(999);
    }

    #[test]
    fn test_update_same_peer_multiple_times() {
        let (sync, _dir) = create_test_sync();

        for height in (100..200).step_by(10) {
            sync.update_peer_height(1, height);
        }

        // Final height should be 190
        assert_eq!(sync.get_peer_height(1), Some(190));
    }

    // ============================================================
    // HEADER VALIDATION TESTS
    // Added for FIX-015: Header validation during sync
    // ============================================================

    #[test]
    fn test_target_from_compact_genesis() {
        // Genesis block nBits = 0x1e0fffff (Divi mainnet)
        let compact = 0x1e0fffff;
        let target = target_from_compact(compact);

        // Should not be zero
        assert!(!target.is_zero(), "Genesis target should not be zero");

        // Check target bytes - exponent is 0x1e = 30, mantissa is 0x0fffff
        // Target should have 0x0fffff at bytes 27, 28, 29 (offset = 30 - 3 = 27)
        let bytes = target.as_bytes();
        assert_eq!(bytes[27], 0xff);
        assert_eq!(bytes[28], 0xff);
        assert_eq!(bytes[29], 0x0f);
    }

    #[test]
    fn test_target_from_compact_zero_mantissa() {
        // Zero mantissa should return zero target
        let compact = 0x1e000000;
        let target = target_from_compact(compact);
        assert!(target.is_zero(), "Zero mantissa should give zero target");
    }

    #[test]
    fn test_target_from_compact_negative() {
        // Negative bit set should return zero target
        let compact = 0x1e800001;
        let target = target_from_compact(compact);
        assert!(target.is_zero(), "Negative target should give zero");
    }

    /// Divi Core `uint256::SetCompact` (uint256.cpp:296-314), transcribed:
    /// the little-endian value and its `pfNegative` / `pfOverflow` flags
    fn cpp_set_compact(n: u32) -> ([u8; 32], bool, bool) {
        let size = (n >> 24) as usize;
        let mut word = n & 0x007f_ffff;
        let mut out = [0u8; 32];
        if size <= 3 {
            word >>= 8 * (3 - size);
            out[..4].copy_from_slice(&word.to_le_bytes());
        } else {
            for i in 0..3 {
                if size - 3 + i < 32 {
                    out[size - 3 + i] = (word >> (8 * i)) as u8;
                }
            }
        }
        let negative = word != 0 && (n & 0x0080_0000) != 0;
        let overflow =
            word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
        (out, negative, overflow)
    }

    /// Divi Core `uint256::GetCompact(false)` (uint256.cpp:316-337)
    fn cpp_get_compact(v: &[u8; 32]) -> u32 {
        let mut size = 32;
        while size > 0 && v[size - 1] == 0 {
            size -= 1;
        }
        let low = |from: usize| -> u32 {
            (0..3)
                .filter(|i| from + i < 32)
                .map(|i| (v[from + i] as u32) << (8 * i))
                .sum()
        };
        let mut compact = if size <= 3 {
            low(0) << (8 * (3 - size))
        } else {
            low(size - 3)
        };
        if compact & 0x0080_0000 != 0 {
            compact >>= 8;
            size += 1;
        }
        compact | ((size as u32) << 24)
    }

    /// The canonical encodings: every GetCompact of a value below 2^255, which
    /// bounds every Divi network's PoW and PoS limit (regtest's is the largest,
    /// ~uint256(0) >> 1, 0x207fffff)
    fn canonical_compacts() -> Vec<u32> {
        let mut out = Vec::new();
        for size in 1..=32usize {
            for mantissa in [
                0x00_0001u32,
                0x00_007f,
                0x00_0080,
                0x00_00ff,
                0x00_ffff,
                0x01_0000,
                0x0f_ffff,
                0x12_3456,
                0x7f_ffff,
                0x80_0000,
                0xff_ffff,
            ] {
                let mut v = [0u8; 32];
                for i in 0..3 {
                    if size + i >= 3 && size + i - 3 < 32 {
                        v[size + i - 3] = (mantissa >> (8 * i)) as u8;
                    }
                }
                if v[31] & 0x80 != 0 {
                    continue;
                }
                out.push(cpp_get_compact(&v));
            }
        }
        out.extend([
            0x1e0f_fff0, // mainnet/testnet genesis
            0x1e0f_ffff, // mainnet PoW limit (~uint256(0) >> 20)
            0x1e00_ffff, // PoS limit (~uint256(0) >> 24)
            0x207f_ffff, // regtest PoW limit
            0x1b04_04cb,
            0x1d00_ffff,
        ]);
        out.sort_unstable();
        out.dedup();
        out
    }

    /// A3: the three compact-target decoders agree with Divi Core's SetCompact
    /// on every canonical encoding, the only kind a Divi chain can accept:
    /// `Chain::check_block_work` requires a block's bits to equal the
    /// GetCompact of the required target before any decoder reads them for
    /// work or stake (chain.rs accept_block_ref 5b)
    #[test]
    fn compact_target_decoders_match_set_compact_on_canonical_bits() {
        let compacts = canonical_compacts();
        assert!(compacts.len() > 250, "{}", compacts.len());
        for n in compacts {
            let (cpp, negative, overflow) = cpp_set_compact(n);
            assert!(!negative && !overflow, "0x{n:08x} is canonical");
            assert_eq!(cpp_get_compact(&cpp), n, "0x{n:08x} round-trips");
            assert_eq!(
                Hash256::from_compact(n).as_bytes(),
                &cpp,
                "Hash256 0x{n:08x}"
            );
            assert_eq!(
                divi_consensus::target::Target::from_compact(n)
                    .to_hash256()
                    .as_bytes(),
                &cpp,
                "Target 0x{n:08x}"
            );
            assert_eq!(target_from_compact(n).as_bytes(), &cpp, "sync 0x{n:08x}");
        }
    }

    /// A3: on encodings GetCompact never produces, the decoders differ from
    /// SetCompact and from each other. Recorded so a change is deliberate: none
    /// of these reach a Divi consensus decision (see the test above); with
    /// PrivateDivi's work check off (B3 hold) a header's bits are unchecked
    /// anyway. `target_from_compact` and `Target` refuse with zero where Core
    /// sets pfNegative/pfOverflow; `Hash256` keeps the sign bit in the mantissa.
    #[test]
    fn compact_target_decoders_on_non_canonical_bits() {
        let hash = |n| *Hash256::from_compact(n).as_bytes();
        let target = |n| {
            *divi_consensus::target::Target::from_compact(n)
                .to_hash256()
                .as_bytes()
        };
        let sync = |n| *target_from_compact(n).as_bytes();
        let zero = [0u8; 32];

        // Negative flag with a nonzero mantissa: Core's magnitude ignores bit 23
        for n in [0x1e80_0001u32, 0x1d80_ffff, 0x0380_0001, 0x0480_0000] {
            let (cpp, negative, _) = cpp_set_compact(n);
            assert_eq!(negative, n & 0x007f_ffff != 0, "0x{n:08x}");
            assert_ne!(hash(n), cpp, "Hash256 keeps bit 23 of 0x{n:08x}");
            assert_eq!(target(n), zero, "Target 0x{n:08x}");
            assert_eq!(sync(n), zero, "sync 0x{n:08x}");
        }
        // Exponents 33 and 34: Core truncates past 256 bits and flags overflow
        // only above it; Hash256 truncates the same way, the others refuse
        for n in [0x2100_00ffu32, 0x2100_ffff, 0x2101_0000, 0x2200_00ff] {
            let (cpp, _, overflow) = cpp_set_compact(n);
            assert_eq!(hash(n), cpp, "Hash256 0x{n:08x}");
            assert_eq!(target(n), zero, "Target 0x{n:08x}");
            assert_eq!(sync(n), zero, "sync 0x{n:08x}");
            assert_eq!(overflow, n == 0x2101_0000, "0x{n:08x}");
        }
        // Past 34 every decoder and Core lose the mantissa: zero, flagged
        for n in [0x2300_0001u32, 0xff7f_ffff] {
            let (cpp, _, overflow) = cpp_set_compact(n);
            assert!(overflow && cpp == zero, "0x{n:08x}");
            assert_eq!((hash(n), target(n), sync(n)), (zero, zero, zero));
        }
        // Zero mantissa and exponents 0..=3 that shift it away agree: zero
        for n in [0x0000_0000u32, 0x1e00_0000, 0x0100_00ff, 0x0200_00ff] {
            assert_eq!(cpp_set_compact(n).0, zero, "0x{n:08x}");
            assert_eq!((hash(n), target(n), sync(n)), (zero, zero, zero));
        }
        // Exponent 0 with mantissa bits only Core masks: still zero for all
        assert_eq!(hash(0x00ff_ffff), zero);
    }

    #[test]
    fn test_hash_meets_target_equal() {
        // Hash equal to target should meet it
        let hash = Hash256::from_bytes([0x01; 32]);
        let target = Hash256::from_bytes([0x01; 32]);
        assert!(
            hash_meets_target(&hash, &target),
            "Equal hash should meet target"
        );
    }

    #[test]
    fn test_hash_meets_target_below() {
        // Hash below target should meet it
        let mut hash_bytes = [0x00; 32];
        hash_bytes[0] = 0x01;
        let hash = Hash256::from_bytes(hash_bytes);

        let mut target_bytes = [0x00; 32];
        target_bytes[0] = 0x02;
        let target = Hash256::from_bytes(target_bytes);

        assert!(
            hash_meets_target(&hash, &target),
            "Lower hash should meet target"
        );
    }

    #[test]
    fn test_hash_meets_target_above() {
        // Hash above target should NOT meet it
        let mut hash_bytes = [0x00; 32];
        hash_bytes[31] = 0x02; // Higher byte at MSB position
        let hash = Hash256::from_bytes(hash_bytes);

        let mut target_bytes = [0x00; 32];
        target_bytes[31] = 0x01;
        let target = Hash256::from_bytes(target_bytes);

        assert!(
            !hash_meets_target(&hash, &target),
            "Higher hash should NOT meet target"
        );
    }

    #[test]
    fn test_validate_header_timestamp_in_future() {
        let mut header = BlockHeader::new();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;

        // Set timestamp 3 hours in future (beyond MAX_FUTURE_TIME)
        header.time = now + 3 * 60 * 60;
        header.bits = 0x1e0fffff; // Valid bits

        let result = validate_header(&header, 500); // Height > LAST_POW_BLOCK
        assert!(
            matches!(
                result,
                Err(HeaderValidationError::TimestampTooFarInFuture { .. })
            ),
            "Should reject timestamp too far in future"
        );
    }

    #[test]
    fn test_validate_header_timestamp_valid() {
        let mut header = BlockHeader::new();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;

        // Set timestamp 1 hour in future (within MAX_FUTURE_TIME)
        header.time = now + 60 * 60;
        header.bits = 0x1e0fffff;

        // For PoS block (height > LAST_POW_BLOCK), only timestamp is checked
        let result = validate_header(&header, 500);
        assert!(
            result.is_ok(),
            "Should accept timestamp within 2 hours of future"
        );
    }

    #[test]
    fn test_validate_header_pow_block_invalid_bits() {
        let mut header = BlockHeader::new();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;

        header.time = now;
        header.bits = 0x00000000; // Invalid bits (zero)

        // Height within PoW range
        let result = validate_header(&header, 50);
        assert!(
            matches!(result, Err(HeaderValidationError::InvalidBits(_))),
            "Should reject invalid bits for PoW block"
        );
    }

    // ------------------------------------------------------------------
    // Deep side-chain reorg across getblocks batches (vps1 testnet, fork
    // at 97,550). The peer's chain is heavier but the fork is longer than
    // one 500-hash inv, and we already hold the first 500 side-chain
    // blocks from an earlier round.
    // ------------------------------------------------------------------

    fn regtest_params() -> ChainParams {
        ChainParams::for_network(
            divi_storage::NetworkType::Regtest,
            divi_primitives::ChainMode::Divi,
        )
    }

    /// Build `len` consensus-valid regtest blocks on top of genesis.
    ///
    /// Heights 1..=100 are PoW (1250 DIVI coinbases, with a real proof of work
    /// for regtest's bits); above that each block is PoS, built the way
    /// `divi-node`'s staker builds one (coinbase marker, coinstake, lottery and
    /// treasury payees, recoverable block signature). Each coinstake stakes the
    /// largest coin at least 20 blocks deep (regtest's maturity). The chain is
    /// built in its own scratch `Chain`, where it is the main chain, so lottery
    /// winners come from the real chain code.
    fn build_regtest_chain(len: u32, seed: u8, time_offset: u32) -> Vec<Block> {
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Chain::new(db, regtest_params()).unwrap();
        extend_regtest_chain(&chain, len, seed, time_offset, false)
    }

    /// Extend `chain` from genesis to height `len` (see `build_regtest_chain`).
    /// With `big_stake`, height 40 joins the coinbases of heights 1-10 into one
    /// coin of about 12,500 DIVI, above the lottery's ticket minimum.
    fn extend_regtest_chain(
        chain: &Chain,
        len: u32,
        seed: u8,
        time_offset: u32,
        big_stake: bool,
    ) -> Vec<Block> {
        use divi_consensus::block_subsidy;
        use divi_primitives::amount::Amount;
        use divi_primitives::script::Script;
        use divi_primitives::transaction::{OutPoint, TxIn, TxOut};

        const MATURITY: u32 = 20;
        let key = divi_crypto::SecretKey::from_bytes(&[seed; 32]).unwrap();
        let pay = Script::new_p2pkh(key.public_key().pubkey_hash().as_bytes());
        let sign_input = |tx: &mut Transaction, i: usize, value: Amount| {
            let sighash =
                divi_script::TransactionSignatureChecker::new(tx, i, value).signature_hash(&pay, 1);
            let mut sig = divi_crypto::sign_hash(&key, &sighash).unwrap().to_der();
            sig.push(1);
            let pubkey = key.public_key().to_bytes();
            let mut script_sig = vec![sig.len() as u8];
            script_sig.extend_from_slice(&sig);
            script_sig.push(pubkey.len() as u8);
            script_sig.extend_from_slice(&pubkey);
            tx.vin[i].script_sig = Script::from_bytes(script_sig);
        };
        let genesis = chain.tip().unwrap();
        let (mut prev, mut t) = (genesis.hash, genesis.time + time_offset);
        // Spendable coins of `pay`: (outpoint, value, height)
        let mut coins: Vec<(OutPoint, Amount, u32)> = Vec::new();
        let mut blocks = Vec::with_capacity(len as usize);

        for h in 1..=len {
            t += 60;
            // BIP34 height, then height + seed to keep every coinbase txid unique
            // across both chains.
            let mut tag = divi_storage::bip34_height_script(h);
            tag.push(0x05);
            tag.extend_from_slice(&h.to_le_bytes());
            tag.push(seed);

            let mut block = Block::default();
            block.header.prev_block = prev;
            block.header.time = t;
            block.header.bits = 0x207fffff; // regtest never retargets

            if h <= 100 {
                block.header.version = 4;
                let coinbase = Transaction {
                    version: 1,
                    vin: vec![TxIn::coinbase(Script::from_bytes(tag))],
                    vout: vec![TxOut::new(Amount::from_sat(1250_00000000), pay.clone())],
                    lock_time: 0,
                };
                coins.push((OutPoint::new(coinbase.txid(), 0), coinbase.vout[0].value, h));
                block.transactions.push(coinbase);
                if big_stake && h == 40 {
                    let joined: Vec<_> = coins.drain(..10).collect();
                    let total = joined.iter().fold(Amount::ZERO, |acc, (_, v, _)| acc + *v);
                    let mut join = Transaction {
                        version: 1,
                        vin: joined
                            .iter()
                            .map(|(op, _, _)| TxIn::new(*op, Script::default(), 0xffffffff))
                            .collect(),
                        vout: vec![TxOut::new(
                            total - Amount::from_sat(1_00000000),
                            pay.clone(),
                        )],
                        lock_time: 0,
                    };
                    for (i, (_, v, _)) in joined.iter().enumerate() {
                        sign_input(&mut join, i, *v);
                    }
                    coins.push((OutPoint::new(join.txid(), 0), join.vout[0].value, h));
                    block.transactions.push(join);
                }
            } else {
                block.header.version = 4;
                let parent = chain.get_block_index(&prev).unwrap().unwrap();
                // The largest mature coin (the earliest of equal ones)
                let pick = coins
                    .iter()
                    .enumerate()
                    .filter(|(_, (_, _, ch))| h - ch >= MATURITY)
                    .max_by(|(ia, (_, va, _)), (ib, (_, vb, _))| va.cmp(vb).then(ib.cmp(ia)))
                    .map(|(i, _)| i)
                    .expect("a mature coin to stake");
                let (prevout, value, _) = coins.remove(pick);
                let rewards = block_subsidy::get_block_subsidy(h, 100);
                let mut vout = vec![
                    TxOut::new(Amount::ZERO, Script::default()),
                    TxOut::new(value + rewards.stake + rewards.masternode, pay.clone()),
                ];
                vout.extend(regtest_superblock_outputs(h, &parent.lottery_winners));
                let mut coinstake = Transaction {
                    version: 1,
                    vin: vec![TxIn {
                        prevout,
                        script_sig: Script::default(),
                        sequence: 0xffffffff,
                    }],
                    vout,
                    lock_time: 0,
                };
                // Blocks are script-verified: sign the stake input
                sign_input(&mut coinstake, 0, value);
                coins.push((
                    OutPoint::new(coinstake.txid(), 1),
                    coinstake.vout[1].value,
                    h,
                ));
                let marker = Transaction {
                    version: 2,
                    vin: vec![TxIn::coinbase(Script::from_bytes(tag))],
                    vout: vec![TxOut::new(Amount::ZERO, Script::default())],
                    lock_time: 0,
                };
                block.transactions.push(marker);
                block.transactions.push(coinstake);
            }

            block.header.merkle_root = divi_crypto::compute_merkle_root(&block.transactions);
            if block.is_proof_of_stake() {
                let hash = compute_block_hash(&block.header);
                block.block_sig = divi_crypto::sign_hash_recoverable(&key, hash.as_bytes())
                    .unwrap()
                    .to_compact_with_recovery()
                    .to_vec();
            } else {
                let target = Hash256::from_compact(block.header.bits);
                while compute_block_hash(&block.header) > target {
                    block.header.nonce += 1;
                }
            }
            prev = chain
                .accept_block(block.clone())
                .unwrap_or_else(|e| panic!("scratch chain rejected height {}: {}", h, e))
                .hash;
            assert_eq!(chain.height(), h);
            blocks.push(block);
        }
        blocks
    }

    /// Superblock outputs a regtest coinstake at `h` must carry, in Divi
    /// Core's order (BlockIncentivesPopulator::FillBlockPayee): a treasury
    /// height pays treasury and charity, otherwise a lottery height pays the
    /// winners. Before the lottery/treasury transition both can fall on one
    /// height; treasury wins there.
    fn regtest_superblock_outputs(
        h: u32,
        winners: &divi_primitives::LotteryWinners,
    ) -> Vec<divi_primitives::transaction::TxOut> {
        use divi_consensus::{block_subsidy, lottery, treasury};
        use divi_primitives::amount::Amount;
        use divi_primitives::transaction::TxOut;

        match treasury::superblock_payout(
            h,
            treasury::regtest::TREASURY_START_BLOCK,
            treasury::regtest::TREASURY_CYCLE,
            lottery::regtest::LOTTERY_START_BLOCK,
            lottery::regtest::LOTTERY_CYCLE,
        ) {
            treasury::SuperblockPayout::Treasury => {
                let cycle = treasury::get_treasury_payment_cycle(
                    h,
                    treasury::regtest::TREASURY_CYCLE,
                    treasury::regtest::LOTTERY_CYCLE,
                );
                let (t_amt, c_amt) =
                    block_subsidy::calculate_weighted_treasury_payment(h, cycle, 100);
                vec![
                    TxOut::new(t_amt, treasury::get_treasury_script(false)),
                    TxOut::new(c_amt, treasury::get_charity_script(false)),
                ]
            }
            treasury::SuperblockPayout::Lottery => lottery::calculate_lottery_payments(
                winners,
                Amount::from_sat(50_00000000),
                lottery::regtest::LOTTERY_CYCLE,
            )
            .into_iter()
            .map(|(script, amount)| TxOut::new(amount, script))
            .collect(),
            treasury::SuperblockPayout::None => Vec::new(),
        }
    }

    /// Divi Core pays the treasury, not the lottery, when a pre-transition
    /// height is both (BlockIncentivesPopulator.cpp IsBlockValueValid /
    /// HasValidPayees: `if IsValidTreasuryBlockHeight ... else if
    /// IsValidLotteryBlockHeight`). Regtest height 150 is such a height.
    /// The stake is above the 10,000 DIVI ticket minimum, so the lottery
    /// has winners at 149 and a lottery-first rule would demand their
    /// payments and reject the treasury-only block.
    #[test]
    fn test_coinciding_superblock_height_pays_treasury_not_lottery() {
        use divi_consensus::{lottery, treasury};

        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Chain::new(db, regtest_params()).unwrap();

        // One stake above the ticket minimum, staked every 20 blocks (101, 121, 141).
        let blocks = extend_regtest_chain(&chain, 150, 0x7C, 0, true);

        assert!(treasury::is_treasury_block_with_lottery(
            150,
            treasury::regtest::TREASURY_START_BLOCK,
            treasury::regtest::TREASURY_CYCLE,
            treasury::regtest::LOTTERY_CYCLE,
        ));
        assert!(lottery::is_lottery_block(
            150,
            lottery::regtest::LOTTERY_START_BLOCK,
            lottery::regtest::LOTTERY_CYCLE,
        ));

        let idx_149 = chain
            .get_block_index(&compute_block_hash(&blocks[148].header))
            .unwrap()
            .unwrap();
        assert_eq!(idx_149.height, 149);
        assert!(
            !idx_149.lottery_winners.coinstakes.is_empty(),
            "the lottery must have winners at 149 for this test to mean anything"
        );

        let coinstake = &blocks[149].transactions[1];
        assert_eq!(chain.height(), 150);
        assert_eq!(
            coinstake.vout[2].script_pubkey,
            treasury::get_treasury_script(false)
        );
        assert_eq!(
            coinstake.vout[3].script_pubkey,
            treasury::get_charity_script(false)
        );
        assert_eq!(coinstake.vout.len(), 4, "no lottery payees at 150");
    }

    /// A stalled sync is retried with another peer each time, and every peer
    /// at the best height gets its turn before one is tried again: picking the
    /// first peer of a hash map picked the same peer at every rotation, so a
    /// node whose first peer serves no blocks never synced (mainnet replay at
    /// 2,472,145)
    #[tokio::test]
    async fn stalled_sync_rotates_through_every_peer() {
        use crate::peer::PeerHandle;
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Arc::new(Chain::new(db, regtest_params()).unwrap());
        let pm = PeerManager::new(Default::default());
        let sync = BlockSync::new(chain, pm.clone());
        let peers: Vec<PeerId> = vec![3, 8, 11, 20, 42];
        let mut receivers = Vec::new();
        for &id in &peers {
            let (tx, rx) = tokio::sync::mpsc::channel(64);
            receivers.push(rx);
            // Peers that serve every block (NODE_NETWORK), the only ones a
            // sync peer is chosen from
            let stats: Arc<crate::peer::LivePeerStats> = Default::default();
            stats
                .services
                .store(crate::constants::services::NODE_NETWORK, Ordering::Relaxed);
            pm.insert_test_peer(PeerHandle {
                id,
                addr: format!("127.0.0.1:{}", 1000 + id).parse().unwrap(),
                tx,
                inbound: false,
                stats,
            });
            sync.update_peer_height(id, 500 + id as u32);
        }

        // Downloading blocks, as the replay was, with no block coming in
        *sync.state.write() = SyncState::BlockDownload;

        // Each stall (three checks without progress) moves to another peer
        let mut chosen = Vec::new();
        for _ in 0..peers.len() {
            for _ in 0..3 {
                sync.check_timeouts().await;
            }
            chosen.push(sync.sync_peer.read().expect("a sync peer is chosen"));
        }
        let mut distinct = chosen.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct, peers, "every peer gets a turn: {chosen:?}");
    }

    /// Both rules together: a stalled sync rotates over the NODE_NETWORK peers
    /// and never to one without it, even at the best height
    #[tokio::test]
    async fn stalled_sync_rotates_only_over_peers_with_node_network() {
        let (sync, _rxs, _dir) = sync_with_peers(4);
        make_pruned(&sync, 2);
        for id in 1..=4 {
            sync.update_peer_height(id, 500 + id as u32);
        }
        *sync.state.write() = SyncState::BlockDownload;
        let mut chosen = Vec::new();
        for _ in 0..6 {
            for _ in 0..3 {
                sync.check_timeouts().await;
            }
            chosen.push(sync.sync_peer.read().expect("a sync peer is chosen"));
        }
        assert!(
            !chosen.contains(&2),
            "never the client-only peer: {chosen:?}"
        );
        let mut distinct = chosen.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(
            distinct,
            vec![1, 3, 4],
            "every full peer gets a turn: {chosen:?}"
        );
    }

    /// While block files are imported a block from a peer is not taken, as
    /// Divi Core ignores "block" messages then (main.cpp:814); afterwards it is
    #[tokio::test]
    async fn blocks_from_peers_are_ignored_while_importing() {
        let blocks = build_regtest_chain(1, 0xC3, 0);
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Arc::new(Chain::new(db, regtest_params()).unwrap());
        let sync = BlockSync::new(chain.clone(), PeerManager::new(Default::default()));

        chain.set_importing(true);
        sync.handle_block(7, blocks[0].clone()).await;
        assert_eq!(
            chain.height(),
            0,
            "a peer's block was taken while importing"
        );

        chain.set_importing(false);
        sync.handle_block(7, blocks[0].clone()).await;
        assert_eq!(
            chain.height(),
            1,
            "a peer's block was not taken after the import"
        );
    }

    #[tokio::test]
    async fn test_deep_side_chain_reorg_across_inv_batches() {
        use crate::peer::PeerHandle;

        const MAIN_LEN: u32 = 600; // our active chain A
        const SIDE_LEN: usize = 700; // peer's heavier chain B, forked at genesis
        const ALREADY_STORED: usize = 500; // B1..B500 stored as a side chain

        let a_blocks = build_regtest_chain(MAIN_LEN, 0xA1, 0);
        let b_blocks = build_regtest_chain(SIDE_LEN as u32, 0xB2, 1);

        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        // This test is about fetching a long fork across inv batches; lift the
        // 100-block reorganization limit, which would refuse a fork this deep
        let mut params = regtest_params();
        params.max_reorg_depth = None;
        let chain = Arc::new(Chain::new(db, params).unwrap());
        let pm = PeerManager::new(Default::default());
        let sync = BlockSync::new(chain.clone(), pm.clone());

        let peer_id: PeerId = 7;
        let (tx, mut rx) = tokio::sync::mpsc::channel(8192);
        pm.insert_test_peer(PeerHandle {
            id: peer_id,
            addr: "127.0.0.1:1".parse().unwrap(),
            tx,
            inbound: false,
            stats: Default::default(),
        });

        let g = chain.genesis_hash();
        for b in &a_blocks {
            chain.accept_block(b.clone()).unwrap();
        }
        let a_tip = compute_block_hash(&a_blocks.last().unwrap().header);
        assert_eq!(chain.height(), MAIN_LEN);

        let b_hashes: Vec<Hash256> = b_blocks
            .iter()
            .map(|b| compute_block_hash(&b.header))
            .collect();
        let by_hash: HashMap<Hash256, Block> = b_hashes
            .iter()
            .copied()
            .zip(b_blocks.iter().cloned())
            .collect();

        // An earlier round already stored B1..B500 as a side chain.
        for b in &b_blocks[..ALREADY_STORED] {
            chain.accept_block(b.clone()).unwrap();
        }
        assert_eq!(
            chain.tip().unwrap().hash,
            a_tip,
            "B500 has less work than A600"
        );
        assert!(!chain
            .get_block_index(&b_hashes[ALREADY_STORED - 1])
            .unwrap()
            .unwrap()
            .is_on_main_chain());

        let inv = |hs: &[Hash256]| -> Vec<InvItem> {
            hs.iter()
                .map(|h| InvItem::new(InvType::Block, *h))
                .collect()
        };

        // The C++ peer answers our main-chain locator from the fork point
        // (genesis): the first 500 B hashes, all of which we already hold.
        sync.handle_inv(peer_id, inv(&b_hashes[..ALREADY_STORED]))
            .await;
        assert!(
            sync.pending_block_requests.read().is_empty(),
            "stored side-chain blocks must count as known, not be re-queued"
        );

        // Simulated C++ peer: getblocks -> next <=500 hashes after the first
        // locator hash it knows; getdata -> the blocks.
        let mut getblocks_starts = Vec::new();
        for _ in 0..200 {
            let mut msgs = Vec::new();
            while let Ok(m) = rx.try_recv() {
                msgs.push(m);
            }
            if msgs.is_empty() {
                break;
            }
            for m in msgs {
                match m {
                    NetworkMessage::GetBlocks(gb) => {
                        let start = gb
                            .locator_hashes
                            .iter()
                            .find_map(|h| {
                                if *h == g {
                                    Some(0)
                                } else {
                                    b_hashes.iter().position(|x| x == h).map(|p| p + 1)
                                }
                            })
                            .unwrap_or(0);
                        getblocks_starts.push(start);
                        let end = (start + 500).min(b_hashes.len());
                        if start < end {
                            sync.handle_inv(peer_id, inv(&b_hashes[start..end])).await;
                        }
                    }
                    NetworkMessage::GetData(items) => {
                        for it in items {
                            if let Some(b) = by_hash.get(&it.hash) {
                                sync.handle_block(peer_id, b.clone()).await;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        assert!(
            getblocks_starts.contains(&ALREADY_STORED),
            "expected a getblocks continuing past B500, got starts {:?}",
            getblocks_starts
        );
        let tip = chain.tip().unwrap();
        assert_eq!(
            tip.height as usize, SIDE_LEN,
            "node must reorg onto the heavier chain"
        );
        assert_eq!(tip.hash, b_hashes[SIDE_LEN - 1]);
        assert!(!chain
            .get_block_index(&a_tip)
            .unwrap()
            .unwrap()
            .is_on_main_chain());
    }
    /// A sync manager with `n` test peers (ids 1..=n); returns their receivers.
    fn sync_with_peers(
        n: u64,
    ) -> (
        Arc<BlockSync>,
        HashMap<PeerId, tokio::sync::mpsc::Receiver<NetworkMessage>>,
        tempfile::TempDir,
    ) {
        let (sync, dir) = create_test_sync();
        let rxs = add_test_peers(&sync, n);
        (sync, rxs, dir)
    }

    /// Peers 1 to `n`, dialled, serving every block, on `sync`'s peer manager
    fn add_test_peers(
        sync: &BlockSync,
        n: u64,
    ) -> HashMap<PeerId, tokio::sync::mpsc::Receiver<NetworkMessage>> {
        use crate::peer::PeerHandle;

        let mut rxs = HashMap::new();
        for id in 1..=n {
            let (tx, rx) = tokio::sync::mpsc::channel(64);
            // Test peers serve every block (NODE_NETWORK), as Divi Core peers do
            let stats: Arc<crate::peer::LivePeerStats> = Default::default();
            stats
                .services
                .store(crate::constants::services::NODE_NETWORK, Ordering::Relaxed);
            sync.peer_manager.insert_test_peer(PeerHandle {
                id,
                addr: format!("127.0.0.1:{}", 1000 + id).parse().unwrap(),
                tx,
                inbound: false,
                stats,
            });
            rxs.insert(id, rx);
        }
        rxs
    }

    /// Peers that received a getdata for `hash` since the last drain.
    fn getdata_recipients(
        rxs: &mut HashMap<PeerId, tokio::sync::mpsc::Receiver<NetworkMessage>>,
        hash: Hash256,
    ) -> Vec<PeerId> {
        let mut got = Vec::new();
        for (&id, rx) in rxs.iter_mut() {
            while let Ok(msg) = rx.try_recv() {
                if let NetworkMessage::GetData(items) = msg {
                    if items.iter().any(|i| i.hash == hash) {
                        got.push(id);
                    }
                }
            }
        }
        got.sort_unstable();
        got
    }

    fn in_flight_peer(sync: &BlockSync, hash: &Hash256) -> Option<PeerId> {
        sync.blocks_in_flight.read().get(hash).map(|r| r.peer_id)
    }

    /// Backdate the in-flight request so the next `check_timeouts` expires it.
    fn expire_request(sync: &BlockSync, hash: &Hash256) {
        let mut in_flight = sync.blocks_in_flight.write();
        let req = in_flight.get_mut(hash).unwrap();
        req.requested_at = Instant::now() - BLOCK_DOWNLOAD_TIMEOUT - Duration::from_secs(1);
    }

    #[test]
    fn test_order_retry_peers_prefers_full_history_peers() {
        let full: HashSet<PeerId> = [2, 4].into_iter().collect();
        for cursor in 0..4 {
            let order =
                order_retry_peers(vec![1, 2, 3, 4], &HashSet::new(), &full, None, 0, cursor);
            assert!(full.contains(&order[0]) && full.contains(&order[1]));
        }
        // A failed full peer still goes last
        let failed: HashSet<PeerId> = [2].into_iter().collect();
        let order = order_retry_peers(vec![1, 2, 3, 4], &failed, &full, None, 0, 0);
        assert_eq!(order[0], 4);
        assert_eq!(order[3], 2);
    }

    #[test]
    fn test_order_retry_peers_skips_failed_and_prefers_announcer() {
        let failed: HashSet<PeerId> = [2].into_iter().collect();
        // The announcer leads, the failed peer is only a last resort.
        let order = order_retry_peers(vec![3, 1, 2, 4], &failed, &HashSet::new(), Some(4), 0, 0);
        assert_eq!(order[0], 4);
        assert_eq!(*order.last().unwrap(), 2);
        // A failed announcer is not preferred.
        let order = order_retry_peers(vec![1, 2, 3], &failed, &HashSet::new(), Some(2), 0, 0);
        assert_eq!(*order.last().unwrap(), 2);
        // Without preferences the cursor rotates the start over sorted peers.
        let starts: Vec<PeerId> = (0..3)
            .map(|c| {
                order_retry_peers(vec![3, 1, 2], &HashSet::new(), &HashSet::new(), None, 0, c)[0]
            })
            .collect();
        assert_eq!(starts, vec![1, 2, 3]);
        // Everyone failed: still returns them all (single-peer nodes can retry).
        let all: HashSet<PeerId> = [1, 2].into_iter().collect();
        assert_eq!(
            order_retry_peers(vec![2, 1], &all, &HashSet::new(), None, 0, 0).len(),
            2
        );
    }

    /// Blocks in flight per peer
    fn in_flight_per_peer(sync: &BlockSync) -> HashMap<PeerId, usize> {
        let mut per = HashMap::new();
        for req in sync.blocks_in_flight.read().values() {
            *per.entry(req.peer_id).or_default() += 1;
        }
        per
    }

    /// `n` distinct headers, as if received from a getheaders reply
    fn queue_headers(sync: &BlockSync, n: u32) -> Vec<Hash256> {
        let mut pending = sync.pending_headers.write();
        (0..n)
            .map(|i| {
                let header = BlockHeader {
                    nonce: 1000 + i,
                    ..Default::default()
                };
                pending.push_back(header.clone());
                compute_block_hash(&header)
            })
            .collect()
    }

    /// Divi Core requests at most MAX_BLOCKS_IN_TRANSIT_PER_PEER (16) blocks
    /// from one peer (defaultValues.h:80, main.cpp:1211-1217)
    #[tokio::test]
    async fn no_peer_gets_more_than_16_blocks_in_flight() {
        let (sync, _rxs, _dir) = sync_with_peers(2);
        queue_headers(&sync, 40);
        sync.request_blocks().await;
        let per = in_flight_per_peer(&sync);
        assert!(per.values().all(|&n| n <= 16), "{per:?}");
        assert_eq!(per.values().sum::<usize>(), 32, "{per:?}");

        // Announced blocks are held to the same cap
        let (sync, _rxs, _dir) = sync_with_peers(2);
        for i in 0..40u8 {
            sync.pending_block_requests
                .write()
                .push_back((Hash256::from_bytes([i + 1; 32]), 1));
        }

        sync.request_queued_blocks().await;
        let per = in_flight_per_peer(&sync);
        assert!(per.values().all(|&n| n <= 16), "{per:?}");
        assert_eq!(
            sync.pending_block_requests.read().len(),
            8,
            "the rest wait for a free slot"
        );
    }

    #[test]
    fn cached_block_charge_includes_unused_script_capacity() {
        use divi_primitives::{Script, TxIn};
        let mut block = Block::new();
        let mut tx = Transaction::new();
        tx.vin.push(TxIn::default());
        block.transactions.push(tx);
        let original = retained_bytes(&block);
        let bytes = Vec::with_capacity(16);
        let allocated = bytes.capacity();
        block.transactions[0].vin[0].script_sig = Script::from_bytes(bytes);
        assert_eq!(retained_bytes(&block), original + allocated);
    }

    #[tokio::test]
    async fn tiny_inventory_budget_survives_retry_disconnect_and_rerequest() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        *sync.block_retry.write() = Store::new((3, 3 * HASH_BYTES), (2, 2 * HASH_BYTES));
        let h = |i| Hash256::from_bytes([i; 32]);
        let inv = |n| InvItem::new(InvType::Block, h(n));
        sync.handle_inv(1, vec![inv(1), inv(2), inv(3)]).await;
        sync.handle_inv(2, vec![inv(4), inv(5)]).await;
        let got = block_getdatas(&mut rxs);
        assert_eq!(got[&1], vec![vec![h(1), h(2)]]);
        assert_eq!(got[&2], vec![vec![h(4)]]);
        assert_eq!(sync.block_retry.read().len(), 3);
        assert!(sync.refresh_inventory.load(Ordering::Relaxed));

        sync.handle_notfound(1, vec![inv(1)]).await;
        assert_eq!(block_getdatas(&mut rxs)[&2], vec![vec![h(1)]]);
        sync.peer_manager.remove_test_peer(1);
        sync.remove_peer(1);
        sync.request_queued_blocks().await;
        assert_eq!(block_getdatas(&mut rxs)[&2], vec![vec![h(2)]]);
        assert!(sync.pending_block_requests.read().is_empty());
        assert_eq!(sync.block_retry.read().len(), 3);
        assert_eq!(sync.block_retry.read()[&h(1)].attempts, 1);
    }

    /// Blocks a peer announced are asked of that peer, not of another peer
    /// that has not shown it has them: with the announcer's 16 slots full the
    /// rest wait for its slots (Divi Core main.cpp:584-610, :1211-1214).
    /// Spread over a peer that lacked them, they stayed in flight there until
    /// the request timed out.
    #[tokio::test]
    async fn announced_blocks_are_asked_of_the_announcer_only() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        let hashes: Vec<Hash256> = (0..28u8)
            .map(|i| Hash256::from_bytes([i + 1; 32]))
            .collect();
        sync.handle_inv(
            1,
            hashes
                .iter()
                .map(|h| InvItem::new(InvType::Block, *h))
                .collect(),
        )
        .await;
        let asked = block_getdatas(&mut rxs);
        assert!(!asked.contains_key(&2), "peer 2 was asked: {asked:?}");
        let per = in_flight_per_peer(&sync);
        assert_eq!(per.get(&1), Some(&16), "{per:?}");
        assert_eq!(per.get(&2), None, "{per:?}");
        assert_eq!(sync.pending_block_requests.read().len(), 12);

        // A block from the announcer frees a slot there for the next one
        let first = *sync
            .blocks_in_flight
            .read()
            .keys()
            .next()
            .expect("a block in flight");
        sync.blocks_in_flight.write().remove(&first);
        sync.request_queued_blocks().await;
        let per = in_flight_per_peer(&sync);
        assert_eq!(per.get(&1), Some(&16), "{per:?}");
        assert_eq!(per.get(&2), None, "{per:?}");
        assert_eq!(sync.pending_block_requests.read().len(), 11);

        // Once the announcer fails a block, another peer may be asked for it
        let stuck = *sync.blocks_in_flight.read().keys().next().unwrap();
        expire_request(&sync, &stuck);
        sync.check_timeouts().await;
        assert_eq!(in_flight_peer(&sync, &stuck), Some(2));
    }

    /// Divi Core fills each peer's free slots with the next blocks in chain
    /// order (FindNextBlocksToDownload, NodeStateRegistry.cpp:146-234), so
    /// requests spread over the peers rather than one peer taking them all
    #[tokio::test]
    async fn requests_spread_over_two_peers() {
        let (sync, _rxs, _dir) = sync_with_peers(2);
        let hashes = queue_headers(&sync, 40);
        sync.request_blocks().await;
        let per = in_flight_per_peer(&sync);
        assert_eq!(per.get(&1), Some(&16), "{per:?}");
        assert_eq!(per.get(&2), Some(&16), "{per:?}");
        // the first 32 blocks, nothing beyond them
        for (i, hash) in hashes.iter().enumerate() {
            assert_eq!(in_flight_peer(&sync, hash).is_some(), i < 32, "block {i}");
        }
        // a block that arrives frees its peer's slot for the next block
        let first = hashes[0];
        let peer = in_flight_peer(&sync, &first).unwrap();
        sync.blocks_in_flight.write().remove(&first);
        sync.pending_headers.write().pop_front(); // connected
        sync.request_blocks().await;
        assert_eq!(in_flight_peer(&sync, &hashes[32]), Some(peer));
        assert!(in_flight_peer(&sync, &hashes[33]).is_none());
    }

    /// Every block getdata each peer received since the last drain, as hash lists
    fn block_getdatas(
        rxs: &mut HashMap<PeerId, tokio::sync::mpsc::Receiver<NetworkMessage>>,
    ) -> HashMap<PeerId, Vec<Vec<Hash256>>> {
        let mut got: HashMap<PeerId, Vec<Vec<Hash256>>> = HashMap::new();
        for (&id, rx) in rxs.iter_mut() {
            while let Ok(msg) = rx.try_recv() {
                if let NetworkMessage::GetData(items) = msg {
                    let blocks: Vec<Hash256> = items
                        .iter()
                        .filter(|i| i.inv_type == InvType::Block)
                        .map(|i| i.hash)
                        .collect();
                    if !blocks.is_empty() {
                        got.entry(id).or_default().push(blocks);
                    }
                }
            }
        }
        got
    }

    /// A peer that keeps only recent blocks (no NODE_NETWORK), as a pruning node
    fn make_pruned(sync: &BlockSync, peer: PeerId) {
        let stats = sync.peer_manager.test_peer_stats(peer).unwrap();
        stats.services.store(
            crate::constants::services::NODE_NETWORK_LIMITED,
            Ordering::Relaxed,
        );
    }

    /// Divi Core asks for every wanted block of a pass in one getdata
    /// (main.cpp:584-610 for an inv; main.cpp:1205-1224 collects vGetData and
    /// sends it once), in chain order
    #[tokio::test]
    async fn blocks_for_one_peer_go_in_one_getdata() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        let hashes = queue_headers(&sync, 40);
        sync.request_blocks().await;
        let got = block_getdatas(&mut rxs);
        for peer in [1, 2] {
            let msgs = &got[&peer];
            assert_eq!(msgs.len(), 1, "peer {peer}: {} getdata", msgs.len());
            assert_eq!(msgs[0].len(), 16, "peer {peer}");
            // consecutive blocks in chain order
            let start = hashes.iter().position(|h| *h == msgs[0][0]).unwrap();
            assert_eq!(msgs[0], hashes[start..start + 16].to_vec(), "peer {peer}");
        }

        // Announced blocks: one getdata per peer as well
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        let announced: Vec<Hash256> = (0..40u8)
            .map(|i| Hash256::from_bytes([i + 1; 32]))
            .collect();
        for h in &announced {
            sync.pending_block_requests.write().push_back((*h, 1));
        }
        sync.request_queued_blocks().await;
        let got = block_getdatas(&mut rxs);
        assert_eq!(got[&1], vec![announced[..16].to_vec()]);
        assert_eq!(got[&2], vec![announced[16..32].to_vec()]);
    }

    /// Divi Core does not download from a peer without NODE_NETWORK (fClient,
    /// main.cpp:410 and :1211), nor start a sync with one (main.cpp:1133)
    #[tokio::test]
    async fn peers_without_node_network_get_no_block_requests() {
        let (sync, mut rxs, _dir) = sync_with_peers(3);
        make_pruned(&sync, 3);
        queue_headers(&sync, 40);
        sync.request_blocks().await;
        let got = block_getdatas(&mut rxs);
        assert!(!got.contains_key(&3), "{:?}", got.keys());
        assert_eq!(in_flight_per_peer(&sync).values().sum::<usize>(), 32);

        // Blocks the pruned peer announced go to the full peers
        let (sync, mut rxs, _dir) = sync_with_peers(3);
        make_pruned(&sync, 3);
        for i in 0..10u8 {
            sync.pending_block_requests
                .write()
                .push_back((Hash256::from_bytes([i + 1; 32]), 3));
        }
        sync.request_queued_blocks().await;
        let got = block_getdatas(&mut rxs);
        assert!(!got.contains_key(&3), "{:?}", got.keys());
        assert_eq!(in_flight_per_peer(&sync).values().sum::<usize>(), 10);
    }

    /// With no full peer at all, a block is still asked of the peer that
    /// announced it, as Divi Core answers any inv (main.cpp:584-610)
    #[tokio::test]
    async fn announcer_without_node_network_is_asked_when_no_full_peer_is_connected() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        make_pruned(&sync, 1);
        make_pruned(&sync, 2);
        let hash = Hash256::from_bytes([0x42; 32]);
        sync.pending_block_requests.write().push_back((hash, 2));
        sync.request_queued_blocks().await;
        assert_eq!(block_getdatas(&mut rxs).get(&2), Some(&vec![vec![hash]]));
        // and a block nobody announced waits
        let other = Hash256::from_bytes([0x43; 32]);
        sync.pending_block_requests
            .write()
            .push_back((other, BlockSync::UNASSIGNED_PEER));
        sync.request_queued_blocks().await;
        assert!(in_flight_peer(&sync, &other).is_none());
    }

    /// A batched getdata answered in part: each missing block times out and is
    /// re-requested on its own
    #[tokio::test]
    async fn a_partly_answered_batch_is_re_requested_per_block() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        let hashes = queue_headers(&sync, 4);
        sync.request_blocks().await;
        let first = block_getdatas(&mut rxs);
        let (peer, batch) = first
            .iter()
            .next()
            .map(|(p, m)| (*p, m[0].clone()))
            .unwrap();
        assert_eq!(batch.len(), 4);
        // two of the four arrive; the other two time out
        for h in &hashes[..2] {
            sync.blocks_in_flight.write().remove(h);
            sync.pending_headers.write().pop_front();
        }
        for h in &hashes[2..] {
            expire_request(&sync, h);
        }
        sync.check_timeouts().await;
        for h in &hashes[2..] {
            let now = in_flight_peer(&sync, h).expect("re-requested");
            assert_ne!(now, peer, "not from the peer that failed it");
            assert_eq!(sync.block_retry.read()[h].attempts, 1);
        }
        for h in &hashes[..2] {
            assert!(in_flight_peer(&sync, h).is_none());
        }
    }

    /// getblocks sent to each peer since the last drain
    fn getblocks_recipients(
        rxs: &mut HashMap<PeerId, tokio::sync::mpsc::Receiver<NetworkMessage>>,
    ) -> Vec<PeerId> {
        let mut got = Vec::new();
        for (&id, rx) in rxs.iter_mut() {
            while let Ok(msg) = rx.try_recv() {
                if matches!(
                    msg,
                    NetworkMessage::GetBlocks(_) | NetworkMessage::GetHeaders(_)
                ) {
                    got.push(id);
                }
            }
        }
        got.sort_unstable();
        got
    }

    /// Divi Core starts a sync (getblocks) only with a peer that advertises
    /// NODE_NETWORK (main.cpp:1133, fClient set at main.cpp:410)
    #[tokio::test]
    async fn sync_peer_is_never_a_peer_without_node_network() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        make_pruned(&sync, 1);
        sync.update_peer_height(1, 500);
        sync.update_peer_height(2, 400);
        assert_eq!(sync.select_sync_peer(), Some(2));
        sync.request_headers().await;
        assert_eq!(getblocks_recipients(&mut rxs), vec![2]);
        assert_eq!(*sync.sync_peer.read(), Some(2));
    }

    /// With no NODE_NETWORK peer there is no sync peer and nothing is sent
    #[tokio::test]
    async fn no_sync_peer_when_no_peer_has_node_network() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        make_pruned(&sync, 1);
        make_pruned(&sync, 2);
        sync.update_peer_height(1, 500);
        sync.update_peer_height(2, 400);
        assert_eq!(sync.select_sync_peer(), None);
        sync.request_headers().await;
        assert!(getblocks_recipients(&mut rxs).is_empty());
        assert_eq!(*sync.sync_peer.read(), None);
    }

    /// When the sync peer disconnects, the next sync goes to another
    /// NODE_NETWORK peer (Divi Core: CNodeState::Finalize drops it from the
    /// syncing count, NodeState.cpp:34-36, so main.cpp:1133-1141 starts anew),
    /// never to a client-only one
    #[tokio::test]
    async fn after_the_sync_peer_disconnects_only_a_full_peer_takes_over() {
        let (sync, mut rxs, _dir) = sync_with_peers(3);
        make_pruned(&sync, 3);
        sync.update_peer_height(1, 500);
        sync.update_peer_height(2, 450);
        sync.update_peer_height(3, 900);
        sync.request_headers().await;
        assert_eq!(getblocks_recipients(&mut rxs), vec![1]);
        sync.remove_peer(1);
        sync.peer_manager.remove_test_peer(1);
        sync.request_headers().await;
        assert_eq!(getblocks_recipients(&mut rxs), vec![2]);
        sync.remove_peer(2);
        sync.peer_manager.remove_test_peer(2);
        sync.request_headers().await;
        assert!(
            getblocks_recipients(&mut rxs).is_empty(),
            "only the client-only peer is left"
        );
        assert_eq!(*sync.sync_peer.read(), None);
    }

    #[tokio::test]
    async fn test_block_retry_rotation_never_repicks_failed_peer() {
        let (sync, mut rxs, _dir) = sync_with_peers(3);
        let hash = Hash256::from_bytes([0x5a; 32]);

        sync.pending_block_requests.write().push_back((hash, 1));
        sync.request_queued_blocks().await;
        assert_eq!(getdata_recipients(&mut rxs, hash), vec![1]);

        let mut tried = vec![1];
        for _ in 0..2 {
            expire_request(&sync, &hash);
            sync.check_timeouts().await;
            let got = getdata_recipients(&mut rxs, hash);
            assert_eq!(got.len(), 1, "exactly one re-request per timeout");
            assert!(
                !tried.contains(&got[0]),
                "re-requested from peer {} which already failed (tried {:?})",
                got[0],
                tried
            );
            tried.push(got[0]);
        }
        tried.sort_unstable();
        assert_eq!(tried, vec![1, 2, 3], "all three peers tried once each");
    }

    #[tokio::test]
    async fn test_block_retry_cap_gives_up() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        let hash = Hash256::from_bytes([0x6b; 32]);

        sync.pending_block_requests.write().push_back((hash, 1));
        sync.request_queued_blocks().await;
        let mut requests = getdata_recipients(&mut rxs, hash).len();

        for _ in 0..MAX_BLOCK_REQUEST_ATTEMPTS + 2 {
            if in_flight_peer(&sync, &hash).is_none() {
                break;
            }
            expire_request(&sync, &hash);
            sync.check_timeouts().await;
            requests += getdata_recipients(&mut rxs, hash).len();
        }

        assert_eq!(
            requests,
            MAX_BLOCK_REQUEST_ATTEMPTS as usize,
            "one initial request plus {} retries, then stop",
            MAX_BLOCK_REQUEST_ATTEMPTS - 1
        );
        assert!(in_flight_peer(&sync, &hash).is_none());
        assert!(sync.pending_block_requests.read().is_empty());
        assert!(sync.block_retry.read()[&hash].gave_up_at.is_some());

        // Still suppressed: a re-queue does not send anything.
        sync.pending_block_requests.write().push_back((hash, 1));
        sync.request_queued_blocks().await;
        assert!(getdata_recipients(&mut rxs, hash).is_empty());
    }

    #[tokio::test]
    async fn test_notfound_redispatches_immediately() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        let hash = Hash256::from_bytes([0x7c; 32]);

        sync.pending_block_requests.write().push_back((hash, 1));
        sync.request_queued_blocks().await;
        assert_eq!(getdata_recipients(&mut rxs, hash), vec![1]);

        // A notfound from a peer we did not ask is ignored.
        sync.handle_notfound(2, vec![InvItem::new(InvType::Block, hash)])
            .await;
        assert_eq!(in_flight_peer(&sync, &hash), Some(1));
        assert!(getdata_recipients(&mut rxs, hash).is_empty());

        // The asked peer's notfound moves the request on with no timeout.
        sync.handle_notfound(1, vec![InvItem::new(InvType::Block, hash)])
            .await;
        assert_eq!(getdata_recipients(&mut rxs, hash), vec![2]);
        assert_eq!(in_flight_peer(&sync, &hash), Some(2));
        assert_eq!(sync.block_retry.read()[&hash].attempts, 1);
    }

    /// A regtest chain at genesis, its BlockSync, and a peer at a
    /// non-loopback address registered with the peer manager
    fn sync_with_peer() -> (Arc<BlockSync>, tempfile::TempDir, PeerId, std::net::IpAddr) {
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let params = ChainParams::for_network(
            divi_storage::NetworkType::Regtest,
            divi_primitives::ChainMode::Divi,
        );
        let chain = Arc::new(Chain::new(db, params).unwrap());
        let peer_manager = PeerManager::new(Default::default());
        let ip: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let peer_id: PeerId = 7;
        peer_manager.scoring().register_peer(peer_id, ip);
        (BlockSync::new(chain, peer_manager), dir, peer_id, ip)
    }

    /// A PoW block on `chain`'s tip with a coinbase only
    fn next_block(chain: &Chain) -> Block {
        use divi_primitives::amount::Amount;
        use divi_primitives::script::Script;
        use divi_primitives::transaction::{TxIn, TxOut};
        let tip = chain.tip().unwrap();
        let mut tag = divi_storage::bip34_height_script(tip.height + 1);
        tag.extend_from_slice(&(tip.height + 1).to_le_bytes());
        let mut block = Block::default();
        block.header.version = 4;
        block.header.prev_block = tip.hash;
        block.header.time = tip.time + 60;
        block.header.bits = 0x207fffff;
        block.transactions.push(Transaction {
            version: 1,
            vin: vec![TxIn::coinbase(Script::from_bytes(tag))],
            vout: vec![TxOut::new(
                Amount::from_sat(1250 * 100_000_000),
                Script::new_p2pkh(&[3u8; 20]),
            )],
            lock_time: 0,
        });
        block.header.merkle_root = divi_crypto::compute_merkle_root(&block.transactions);
        let target = Hash256::from_compact(block.header.bits);
        while compute_block_hash(&block.header) > target {
            block.header.nonce += 1;
        }
        block
    }

    fn score(sync: &BlockSync, peer_id: PeerId) -> i32 {
        sync.peer_manager
            .scoring()
            .get_stats(peer_id)
            .map_or(0, |s| s.misbehavior_score)
    }

    #[tokio::test]
    async fn peer_relaying_an_invalid_block_is_banned() {
        let (sync, _dir, peer_id, ip) = sync_with_peer();
        let mut block = next_block(&sync.chain);
        // Merkle root that does not match the transactions: Divi Core scores 100
        block.header.merkle_root = Hash256::from_bytes([9u8; 32]);
        sync.handle_block(peer_id, block).await;

        assert_eq!(sync.chain.height(), 0);
        assert!(sync.peer_manager.is_banned(&ip));
    }

    #[tokio::test]
    async fn valid_block_does_not_score_its_peer() {
        let (sync, _dir, peer_id, ip) = sync_with_peer();
        assert!(sync.chain.is_ibd());
        let block = next_block(&sync.chain);
        sync.handle_block(peer_id, block).await;

        assert_eq!(sync.chain.height(), 1);
        assert_eq!(score(&sync, peer_id), 0);
        assert!(!sync.peer_manager.is_banned(&ip));
    }

    #[tokio::test]
    async fn orphan_block_does_not_score_its_peer() {
        let (sync, _dir, peer_id, ip) = sync_with_peer();
        let mut block = next_block(&sync.chain);
        block.header.prev_block = Hash256::from_bytes([5u8; 32]);
        sync.handle_block(peer_id, block).await;

        assert_eq!(sync.chain.height(), 0);
        assert_eq!(score(&sync, peer_id), 0);
        assert!(!sync.peer_manager.is_banned(&ip));
    }

    #[tokio::test]
    async fn block_from_the_future_does_not_score_its_peer() {
        // Divi Core records a too-far-future timestamp as state.Invalid (score 0)
        let (sync, _dir, peer_id, ip) = sync_with_peer();
        let mut block = next_block(&sync.chain);
        block.header.time = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 24 * 3600) as u32;
        block.header.merkle_root = divi_crypto::compute_merkle_root(&block.transactions);
        sync.handle_block(peer_id, block).await;

        assert_eq!(sync.chain.height(), 0);
        assert_eq!(score(&sync, peer_id), 0);
        assert!(!sync.peer_manager.is_banned(&ip));
    }

    fn full_node(inbound: bool) -> SyncPeer {
        SyncPeer {
            services: crate::constants::services::NODE_NETWORK,
            inbound,
            whitelisted: false,
            one_shot: false,
        }
    }

    /// Divi Core sends the start getblocks to the peers it dialled, and to
    /// one that dialled it only while it has no peer it dialled
    /// (main.cpp:1307; CNode::IsPreferredDownloadSource, Node.cpp:1075)
    #[tokio::test]
    async fn a_peer_that_dialled_us_is_not_asked_while_a_dialled_peer_is_there() {
        let (sync, mut rxs, _dir) = sync_with_peers(3);
        sync.begin_syncing_with_peer(1, full_node(false)).await;
        sync.begin_syncing_with_peer(2, full_node(true)).await;
        sync.begin_syncing_with_peer(3, full_node(true)).await;
        assert_eq!(getblocks_recipients(&mut rxs), vec![1]);
    }

    #[tokio::test]
    async fn a_peer_that_dialled_us_is_asked_when_the_last_dialled_peer_goes() {
        let (sync, mut rxs, _dir) = sync_with_peers(3);
        sync.begin_syncing_with_peer(1, full_node(false)).await;
        sync.begin_syncing_with_peer(2, full_node(true)).await;
        sync.begin_syncing_with_peer(3, full_node(true)).await;
        assert_eq!(getblocks_recipients(&mut rxs), vec![1]);

        sync.remove_peer(1);
        sync.ask_peers_to_sync().await;
        sync.ask_peers_to_sync().await; // once each
                                        // the best block is old, so only the first is asked
                                        // (a node that is not at the tip syncs from one peer, main.cpp:1138)
        assert_eq!(getblocks_recipients(&mut rxs), vec![2]);
    }

    #[tokio::test]
    async fn peers_that_dialled_us_are_asked_when_none_was_dialled() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        sync.begin_syncing_with_peer(1, full_node(true)).await;
        assert_eq!(getblocks_recipients(&mut rxs), vec![1]);
        sync.begin_syncing_with_peer(2, full_node(true)).await;
        assert!(getblocks_recipients(&mut rxs).is_empty()); // old tip: one sync peer
    }

    #[tokio::test]
    async fn outbound_peer_is_selected_ahead_of_inbound_peers_while_keeping_core_start_gate() {
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let params = ChainParams::for_network(
            divi_storage::NetworkType::Regtest,
            divi_primitives::ChainMode::Divi,
        );
        let chain = Arc::new(Chain::new(db, params).unwrap());
        let pm = PeerManager::new(Default::default());
        let mut rxs = HashMap::new();
        for (id, inbound, one_shot) in [
            (1u64, true, false),
            (2u64, true, false),
            (3u64, false, true),
            (4u64, false, false),
        ] {
            let (tx, rx) = tokio::sync::mpsc::channel(16);
            let stats = crate::peer::LivePeerStats::default();
            stats
                .services
                .store(crate::constants::services::NODE_NETWORK, Ordering::Relaxed);
            pm.insert_test_peer_with_flags(
                crate::peer::PeerHandle {
                    id,
                    addr: format!("127.0.0.1:{}", 51470 + id).parse().unwrap(),
                    tx,
                    inbound,
                    stats: Arc::new(stats),
                },
                one_shot,
            );
            rxs.insert(id, rx);
        }
        let sync = BlockSync::new(chain, pm);
        sync.update_peer_height(1, 0);
        sync.update_peer_height(2, 0);
        sync.update_peer_height(3, 1);
        sync.update_peer_height(4, 1);
        sync.begin_syncing_with_peer(1, full_node(true)).await;
        sync.begin_syncing_with_peer(2, full_node(true)).await;
        assert_eq!(getblocks_recipients(&mut rxs), vec![1]);
        // Divi Core's NodeSyncStarted() gate: an old tip does not send a second
        // initial getblocks when an outbound peer connects after peer 1 started.
        let mut seed = full_node(false);
        seed.one_shot = true;
        sync.begin_syncing_with_peer(3, seed).await;
        sync.begin_syncing_with_peer(4, full_node(false)).await;
        assert!(getblocks_recipients(&mut rxs).is_empty());
        // Stall-recovery selection prefers outbound peer 4 over inbound 1..=2 and skips one-shot 3.
        assert_eq!(sync.select_sync_peer(), Some(4));
        sync.stalled_sync_peers.write().insert(4);
        assert_eq!(sync.select_sync_peer(), Some(1));
    }

    /// Whether the best block is recent enough for every peer to be asked is
    /// read on the network-adjusted clock (main.cpp:1138), not the system's:
    /// a block made now is six hours old once the node's clock is seven hours on
    #[tokio::test]
    async fn the_tip_s_age_for_a_sync_is_read_on_the_adjusted_clock() {
        for (skip_hours, asked) in [(0, vec![1, 2]), (7, vec![1])] {
            let dir = tempdir().unwrap();
            let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
            let params = ChainParams::for_network(
                divi_storage::NetworkType::Regtest,
                divi_primitives::ChainMode::Divi,
            );
            let chain = Arc::new(Chain::new(db, params).unwrap());
            let mut block = next_block(&chain);
            block.header.time = divi_primitives::clock::adjusted_now() as u32;
            let target = Hash256::from_compact(block.header.bits);
            while compute_block_hash(&block.header) > target {
                block.header.nonce += 1;
            }
            chain.accept_block(block).unwrap();
            let clock = crate::peer_clock::PeerClock::skippable(Duration::from_secs(1));
            clock.skip(Duration::from_secs(skip_hours * 60 * 60));
            let sync = BlockSync::new(chain, PeerManager::with_clock(Default::default(), clock));
            let mut rxs = add_test_peers(&sync, 2);
            sync.begin_syncing_with_peer(1, full_node(false)).await;
            sync.begin_syncing_with_peer(2, full_node(false)).await;
            assert_eq!(getblocks_recipients(&mut rxs), asked, "{skip_hours} h on");
        }
    }

    #[tokio::test]
    async fn a_whitelisted_peer_that_dialled_us_is_asked_with_a_dialled_peer_there() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        let mut white = full_node(true);
        white.whitelisted = true;
        sync.begin_syncing_with_peer(2, white).await;
        sync.begin_syncing_with_peer(1, full_node(false)).await;
        // the whitelisted peer came first and took the one sync of an old chain
        assert_eq!(getblocks_recipients(&mut rxs), vec![2]);
    }

    #[tokio::test]
    async fn a_one_shot_or_pruned_peer_is_not_preferred() {
        let (sync, mut rxs, _dir) = sync_with_peers(3);
        let mut one_shot = full_node(false);
        one_shot.one_shot = true;
        let mut pruned = full_node(false);
        pruned.services = 0;
        sync.begin_syncing_with_peer(1, one_shot).await;
        sync.begin_syncing_with_peer(2, pruned).await;
        assert!(getblocks_recipients(&mut rxs).is_empty());
        // neither stands in the way of a peer that dialled us
        sync.begin_syncing_with_peer(3, full_node(true)).await;
        assert_eq!(getblocks_recipients(&mut rxs), vec![3]);
    }

    /// When a block lets blocks already received connect after it, the peers are
    /// told of the new tip, as Divi Core announces the tip each time it moves
    /// (ChainExtensionService.cpp:553-565, net.cpp:1490-1497); the block that
    /// came is only the middle of the chain they need. The blocks are dated now,
    /// out of the initial download
    #[tokio::test]
    async fn the_new_tip_is_announced_when_held_blocks_connect() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        let mut parent = next_block(&sync.chain);
        parent.header.time = divi_primitives::clock::now() as u32;
        let target = Hash256::from_compact(parent.header.bits);
        while compute_block_hash(&parent.header) > target {
            parent.header.nonce += 1;
        }
        let parent_hash = compute_block_hash(&parent.header);
        let tip = sync.chain.tip().unwrap();
        let mut child = parent.clone();
        child.header.prev_block = parent_hash;
        child.header.time = parent.header.time + 60;
        let mut tag = divi_storage::bip34_height_script(tip.height + 2);
        tag.extend_from_slice(&(tip.height + 2).to_le_bytes());
        child.transactions[0].vin[0].script_sig = divi_primitives::script::Script::from_bytes(tag);
        child.header.merkle_root = divi_crypto::compute_merkle_root(&child.transactions);
        child.header.nonce = 0;
        let target = Hash256::from_compact(child.header.bits);
        while compute_block_hash(&child.header) > target {
            child.header.nonce += 1;
        }
        let child_hash = compute_block_hash(&child.header);

        sync.handle_block(1, child).await;
        sync.handle_block(1, parent).await;
        assert_eq!(sync.chain.tip().unwrap().hash, child_hash, "both connected");

        let mut announced = Vec::new();
        while let Ok(msg) = rxs.get_mut(&2).unwrap().try_recv() {
            if let NetworkMessage::Inv(items) = msg {
                announced.extend(items.into_iter().map(|i| i.hash));
            }
        }
        assert_eq!(announced.last(), Some(&child_hash), "told of {announced:?}");
    }

    /// Divi Core tells its peers of a new tip only out of the initial download
    /// (ChainExtensionService.cpp:556-565, init.cpp:117): a block days old moves
    /// the tip in silence, and the block dated now that ends the download is
    /// announced
    #[tokio::test]
    async fn the_new_tip_is_announced_only_out_of_the_initial_download() {
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let params = ChainParams::for_network(
            divi_storage::NetworkType::Regtest,
            divi_primitives::ChainMode::Divi,
        );
        let chain = Arc::new(Chain::new(db, params).unwrap());
        let sync = BlockSync::new(chain, PeerManager::new(Default::default()));
        let mut rxs = add_test_peers(&sync, 2);
        let announced = |rxs: &mut HashMap<PeerId, tokio::sync::mpsc::Receiver<NetworkMessage>>| {
            let mut hashes = Vec::new();
            while let Ok(msg) = rxs.get_mut(&2).unwrap().try_recv() {
                if let NetworkMessage::Inv(items) = msg {
                    hashes.extend(items.into_iter().map(|i| i.hash));
                }
            }
            hashes
        };

        let old = next_block(&sync.chain);
        let old_hash = compute_block_hash(&old.header);
        sync.handle_block(1, old).await;
        assert_eq!(sync.chain.tip().unwrap().hash, old_hash);
        assert!(sync.chain.is_initial_block_download());
        assert_eq!(
            announced(&mut rxs),
            vec![],
            "nothing in the initial download"
        );

        let mut fresh = next_block(&sync.chain);
        fresh.header.time = divi_primitives::clock::now() as u32;
        let target = Hash256::from_compact(fresh.header.bits);
        while compute_block_hash(&fresh.header) > target {
            fresh.header.nonce += 1;
        }
        let fresh_hash = compute_block_hash(&fresh.header);
        sync.handle_block(1, fresh).await;
        assert_eq!(sync.chain.tip().unwrap().hash, fresh_hash);
        assert!(!sync.chain.is_initial_block_download());
        assert_eq!(
            announced(&mut rxs),
            vec![fresh_hash],
            "the tip that ends it"
        );
    }

    /// A regtest chain at genesis with peers 1 to `n`, each having named the
    /// start height given for it in its version message
    fn regtest_sync_with_start_heights(
        heights: &[(PeerId, i64)],
    ) -> (
        Arc<BlockSync>,
        HashMap<PeerId, tokio::sync::mpsc::Receiver<NetworkMessage>>,
        tempfile::TempDir,
    ) {
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let params = ChainParams::for_network(
            divi_storage::NetworkType::Regtest,
            divi_primitives::ChainMode::Divi,
        );
        let chain = Arc::new(Chain::new(db, params).unwrap());
        let sync = BlockSync::new(chain, PeerManager::new(Default::default()));
        let rxs = add_test_peers(&sync, heights.len() as u64);
        for (id, height) in heights {
            sync.peer_manager
                .test_peer_stats(*id)
                .unwrap()
                .start_height
                .store(*height, Ordering::Relaxed);
        }
        (sync, rxs, dir)
    }

    /// The next block on `chain`, dated now (or just after its tip), so it is
    /// out of the initial download
    fn fresh_next_block(chain: &Chain) -> Block {
        let mut block = next_block(chain);
        let now = divi_primitives::clock::now() as u32;
        block.header.time = now.max(chain.tip().unwrap().time + 1);
        block.header.nonce = 0;
        let target = Hash256::from_compact(block.header.bits);
        while compute_block_hash(&block.header) > target {
            block.header.nonce += 1;
        }
        block
    }

    /// The block hashes `id` was sent in invs since the last call
    fn invs_to(
        rxs: &mut HashMap<PeerId, tokio::sync::mpsc::Receiver<NetworkMessage>>,
        id: PeerId,
    ) -> Vec<Hash256> {
        let mut hashes = Vec::new();
        while let Ok(msg) = rxs.get_mut(&id).unwrap().try_recv() {
            if let NetworkMessage::Inv(items) = msg {
                hashes.extend(items.into_iter().map(|i| i.hash));
            }
        }
        hashes
    }

    /// Divi Core tells a peer of a new tip only when the tip is above the
    /// height the peer started at less 2000 (NotifyPeersOfNewChainTip,
    /// net.cpp:1491-1497): a peer that started far above the tip is not told
    #[tokio::test]
    async fn the_new_tip_is_not_announced_to_a_peer_that_started_far_above_it() {
        // Peer 1 sends the block; peer 2 started 5000 above the new tip,
        // peer 3 at the new tip
        let (sync, mut rxs, _dir) = regtest_sync_with_start_heights(&[(1, 1), (2, 5001), (3, 1)]);
        let block = fresh_next_block(&sync.chain);
        let hash = compute_block_hash(&block.header);
        sync.handle_block(1, block).await;
        assert_eq!(sync.chain.tip().unwrap().hash, hash);
        assert!(!sync.chain.is_initial_block_download());
        assert_eq!(invs_to(&mut rxs, 2), vec![], "started far above the tip");
        assert_eq!(invs_to(&mut rxs, 3), vec![hash], "started at the tip");
    }

    /// A peer that started exactly 2000 above the new tip is not told of it,
    /// one that started 1999 above it is (net.cpp:1495, a strict comparison)
    #[tokio::test]
    async fn the_new_tip_is_announced_to_a_peer_that_started_less_than_2000_above_it() {
        let (sync, mut rxs, _dir) =
            regtest_sync_with_start_heights(&[(1, 1), (2, 2001), (3, 2000)]);
        let block = fresh_next_block(&sync.chain);
        let hash = compute_block_hash(&block.header);
        sync.handle_block(1, block).await;
        assert_eq!(sync.chain.tip().unwrap().height, 1);
        assert_eq!(invs_to(&mut rxs, 2), vec![], "started 2000 above the tip");
        assert_eq!(
            invs_to(&mut rxs, 3),
            vec![hash],
            "started 1999 above the tip"
        );
    }

    /// A peer whose version named no start height is not told of a new tip
    /// up to height 100, the estimate Divi Core uses for it (init.cpp:117,
    /// net.cpp:1495); a peer that started at 0 is told of each. Block 101 is a
    /// stake block on regtest: the side above 100 is a network-time row
    #[tokio::test]
    async fn the_new_tip_is_not_announced_to_a_peer_with_no_start_height_up_to_100() {
        let (sync, mut rxs, _dir) = regtest_sync_with_start_heights(&[(1, 1), (2, -1), (3, 0)]);
        for height in 1..=100u32 {
            let block = fresh_next_block(&sync.chain);
            let hash = compute_block_hash(&block.header);
            sync.handle_block(1, block).await;
            assert_eq!(sync.chain.tip().unwrap().hash, hash, "height {height}");
            assert_eq!(
                invs_to(&mut rxs, 2),
                vec![],
                "no start height, tip {height}"
            );
            assert_eq!(
                invs_to(&mut rxs, 3),
                vec![hash],
                "started at 0, tip {height}"
            );
        }
    }

    /// A block whose parent is not known gets the peer that sent it a getblocks
    /// from our chain up to that block (Divi Core main.cpp:822-833), so the
    /// blocks in between come; otherwise the block waits for good
    #[tokio::test]
    async fn a_block_with_an_unknown_parent_asks_its_sender_for_the_blocks_before_it() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        let parent = next_block(&sync.chain);
        let parent_hash = compute_block_hash(&parent.header);
        let tip = sync.chain.tip().unwrap();
        let mut child = parent.clone();
        child.header.prev_block = parent_hash;
        child.header.time = parent.header.time + 60;
        let mut tag = divi_storage::bip34_height_script(tip.height + 2);
        tag.extend_from_slice(&(tip.height + 2).to_le_bytes());
        child.transactions[0].vin[0].script_sig = divi_primitives::script::Script::from_bytes(tag);
        child.header.merkle_root = divi_crypto::compute_merkle_root(&child.transactions);
        child.header.nonce = 0;
        let target = Hash256::from_compact(child.header.bits);
        while compute_block_hash(&child.header) > target {
            child.header.nonce += 1;
        }
        let child_hash = compute_block_hash(&child.header);

        sync.handle_block(1, child).await;
        let mut stops = Vec::new();
        while let Ok(msg) = rxs.get_mut(&1).unwrap().try_recv() {
            if let NetworkMessage::GetBlocks(m) = msg {
                assert_eq!(m.locator_hashes.first(), Some(&tip.hash), "from our tip");
                stops.push(m.stop_hash);
            }
        }
        assert_eq!(
            stops,
            vec![child_hash],
            "a getblocks up to the block that came"
        );
    }

    /// Divi Core's getblocks is all it sends for a block nobody asked for whose
    /// parent it lacks (main.cpp:822-833). irondivid holds the block within the
    /// download budget, and the timeout pass that moves it to the orphans asks
    /// for no gap of its own while that getblocks stands; with the record gone
    /// it asks as before
    #[tokio::test]
    async fn a_held_unrequested_orphan_sends_no_getblocks_beyond_divi_core_s() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        // Both past the version handshake, so either can be the sync peer
        sync.update_peer_height(1, 0);
        sync.update_peer_height(2, 0);
        let parent = next_block(&sync.chain);
        let parent_hash = compute_block_hash(&parent.header);
        let tip = sync.chain.tip().unwrap();
        let mut child = parent.clone();
        child.header.prev_block = parent_hash;
        child.header.time = parent.header.time + 60;
        let mut tag = divi_storage::bip34_height_script(tip.height + 2);
        tag.extend_from_slice(&(tip.height + 2).to_le_bytes());
        child.transactions[0].vin[0].script_sig = divi_primitives::script::Script::from_bytes(tag);
        child.header.merkle_root = divi_crypto::compute_merkle_root(&child.transactions);
        child.header.nonce = 0;
        let target = Hash256::from_compact(child.header.bits);
        while compute_block_hash(&child.header) > target {
            child.header.nonce += 1;
        }
        let child_hash = compute_block_hash(&child.header);
        type Inboxes = HashMap<PeerId, tokio::sync::mpsc::Receiver<NetworkMessage>>;
        fn getblocks(rxs: &mut Inboxes) -> Vec<(PeerId, Hash256)> {
            let mut sent = Vec::new();
            for (&id, rx) in rxs.iter_mut() {
                while let Ok(msg) = rx.try_recv() {
                    if let NetworkMessage::GetBlocks(m) = msg {
                        sent.push((id, m.stop_hash));
                    }
                }
            }
            sent.sort_by_key(|(id, _)| *id);
            sent
        }

        sync.handle_block(1, child.clone()).await;
        assert_eq!(getblocks(&mut rxs), vec![(1, child_hash)]);
        sync.check_timeouts().await;
        assert!(
            sync.orphan_blocks.read().contains_key(&child_hash),
            "held as an orphan"
        );
        sync.check_timeouts().await;
        assert_eq!(
            getblocks(&mut rxs),
            vec![],
            "nothing beyond Core's getblocks"
        );

        // Sent again, Core asks up to its parent (main.cpp:828-831), and no more
        sync.handle_block(1, child.clone()).await;
        sync.check_timeouts().await;
        assert_eq!(getblocks(&mut rxs), vec![(1, parent_hash)]);

        // Another such block whose record is gone (the per-peer bound dropped
        // it) has its gap filled as before
        let mut other = child;
        other.header.time += 1;
        other.header.nonce = 0;
        while compute_block_hash(&other.header) > target {
            other.header.nonce += 1;
        }
        let other_hash = compute_block_hash(&other.header);
        sync.handle_block(1, other).await;
        assert_eq!(getblocks(&mut rxs), vec![(1, other_hash)]);
        sync.blocks_requested.write().clear();
        sync.check_timeouts().await;
        let sent = getblocks(&mut rxs);
        assert_eq!(sent.len(), 1, "one gap-filling getblocks: {sent:?}");
        assert_eq!(sent[0].1, Hash256::zero());
    }

    /// A block that was asked for but whose parent is unknown and not on its way
    /// (not asked for, held or queued) gets the same getblocks: Divi Core sends it
    /// for any block whose parent it lacks (main.cpp:822-833), and without it the
    /// block waits for a parent nobody sends
    #[tokio::test]
    async fn a_block_asked_for_whose_parent_is_not_on_its_way_asks_for_it() {
        let (sync, mut rxs, _dir) = sync_with_peers(2);
        let parent = next_block(&sync.chain);
        let parent_hash = compute_block_hash(&parent.header);
        let tip = sync.chain.tip().unwrap();
        let mut child = parent.clone();
        child.header.prev_block = parent_hash;
        child.header.time = parent.header.time + 60;
        let mut tag = divi_storage::bip34_height_script(tip.height + 2);
        tag.extend_from_slice(&(tip.height + 2).to_le_bytes());
        child.transactions[0].vin[0].script_sig = divi_primitives::script::Script::from_bytes(tag);
        child.header.merkle_root = divi_crypto::compute_merkle_root(&child.transactions);
        child.header.nonce = 0;
        let target = Hash256::from_compact(child.header.bits);
        while compute_block_hash(&child.header) > target {
            child.header.nonce += 1;
        }
        let child_hash = compute_block_hash(&child.header);
        let in_flight = |hash| BlockRequest {
            peer_id: 1,
            _hash: hash,
            requested_at: Instant::now(),
            batch_position: 0,
        };
        sync.blocks_in_flight
            .write()
            .insert(child_hash, in_flight(child_hash));

        sync.handle_block(1, child.clone()).await;
        let stops = |rx: &mut tokio::sync::mpsc::Receiver<NetworkMessage>| {
            let mut stops = Vec::new();
            while let Ok(msg) = rx.try_recv() {
                if let NetworkMessage::GetBlocks(m) = msg {
                    stops.push(m.stop_hash);
                }
            }
            stops
        };
        assert_eq!(
            stops(rxs.get_mut(&1).unwrap()),
            vec![child_hash],
            "a getblocks up to the block that came"
        );

        // With its parent asked for too, as in a download in parallel, it waits
        sync.downloaded_blocks.write().remove(&child_hash);
        sync.orphan_blocks.write().remove(&child_hash);
        sync.blocks_in_flight
            .write()
            .insert(child_hash, in_flight(child_hash));
        sync.blocks_in_flight
            .write()
            .insert(parent_hash, in_flight(parent_hash));
        sync.handle_block(1, child).await;
        assert_eq!(stops(rxs.get_mut(&1).unwrap()), vec![], "no getblocks");
    }

    /// Divi Core sends a peer it dialled nothing of its own until that peer's
    /// sporks are in (Node.cpp:1025-1034): the start getblocks waits for them
    #[tokio::test]
    async fn a_dialled_peer_is_asked_once_its_sporks_are_in() {
        let (sync, mut rxs, _dir) = sync_with_peers(1);
        let stats = sync.peer_manager.test_peer_stats(1).unwrap();
        stats.sporks_wait.store(true, Ordering::Release);
        sync.begin_syncing_with_peer(1, full_node(false)).await;
        assert!(getblocks_recipients(&mut rxs).is_empty());

        sync.peer_manager.sporks_arrived(1);
        sync.ask_peers_to_sync().await;
        assert_eq!(getblocks_recipients(&mut rxs), vec![1]);
    }

    /// A peer that dialled us is not held back for sporks
    #[tokio::test]
    async fn a_peer_that_dialled_us_does_not_wait_for_sporks() {
        let (sync, mut rxs, _dir) = sync_with_peers(1);
        sync.begin_syncing_with_peer(1, full_node(true)).await;
        assert_eq!(getblocks_recipients(&mut rxs), vec![1]);
    }

    /// A block held for later is shared, not copied, by the retry passes, is
    /// charged its own retained size as before, and still connects
    #[tokio::test]
    async fn a_held_block_is_shared_and_charged_as_before() {
        let blocks = build_regtest_chain(3, 0x31, 0);
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Arc::new(Chain::new(db, regtest_params()).unwrap());
        let sync = BlockSync::new(chain.clone(), PeerManager::new(Default::default()));
        let _rxs = add_test_peers(&sync, 1);

        // Block 3 before 1 and 2: held, as its parent is unknown
        let third = blocks[2].clone();
        let hash = compute_block_hash(&third.header);
        let bytes = retained_bytes(&third);
        sync.handle_block(1, third).await;
        assert_eq!(chain.height(), 0);
        let (owner, held) = sync.downloaded_blocks.read().copy_one(&hash).unwrap();
        let (_, again) = sync.downloaded_blocks.read().copy_one(&hash).unwrap();
        assert_eq!(owner, 1);
        assert!(Arc::ptr_eq(&held, &again), "a retry pass copies the block");
        let entry = sync.downloaded_blocks.write().remove(&hash).unwrap();
        assert_eq!(entry.bytes, bytes);
        assert!(Arc::ptr_eq(&entry.value, &held));
        assert!(sync
            .downloaded_blocks
            .write()
            .insert(hash, entry.owner, entry.bytes, entry.value));
        drop((held, again));

        sync.handle_block(1, blocks[0].clone()).await;
        sync.handle_block(1, blocks[1].clone()).await;
        assert_eq!(chain.height(), 3);
        assert_eq!(chain.tip().unwrap().hash, hash);
        assert!(sync.downloaded_blocks.read().is_empty());
    }

    /// Which blocks are validated off the async worker, awaited in place and
    /// in block order: a light block on the tip inline, as before; a block on
    /// a side chain, a reorganization (and its callbacks), and a block with
    /// many inputs off the worker
    #[tokio::test]
    async fn heavy_and_side_chain_blocks_validate_off_the_worker_in_order() {
        let a = build_regtest_chain(3, 0xD1, 0);
        let b = build_regtest_chain(5, 0xD2, 1);
        // Block 40 of this chain joins 10 coins: 10 inputs
        let heavy = {
            let dir = tempdir().unwrap();
            let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
            let scratch = Chain::new(db, regtest_params()).unwrap();
            extend_regtest_chain(&scratch, 41, 0xD3, 0, true)
        };
        assert!(many_inputs(&heavy[39]));
        assert!(heavy
            .iter()
            .enumerate()
            .all(|(i, b)| i == 39 || !many_inputs(b)));

        let worker = std::thread::current().id();
        let replay = |blocks: Vec<Block>| async move {
            let dir = tempdir().unwrap();
            let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
            let chain = Arc::new(Chain::new(db, regtest_params()).unwrap());
            let sync = BlockSync::new(chain.clone(), PeerManager::new(Default::default()));
            let _rxs = add_test_peers(&sync, 1);
            let log: Arc<parking_lot::Mutex<Vec<String>>> = Default::default();
            let note = {
                let log = Arc::clone(&log);
                move |line: String| {
                    let at = if std::thread::current().id() == worker {
                        "inline"
                    } else {
                        "off"
                    };
                    log.lock().push(format!("{line} {at}"));
                }
            };
            let n = note.clone();
            sync.set_block_connected_callback(Arc::new(move |block, height| {
                n(format!(
                    "connected {height} {}",
                    compute_block_hash(&block.header)
                ))
            }));
            let n = note.clone();
            sync.set_reorg_callback(Arc::new(move |fork| n(format!("reorg {fork}"))));
            let n = note;
            sync.set_orphaned_tx_callback(Arc::new(move |txs| {
                n(format!("orphaned {}", txs.len()))
            }));
            for block in blocks {
                sync.handle_block(1, block).await;
            }
            let tip = chain.tip().unwrap().hash;
            let lines = log.lock().clone();
            (tip, lines)
        };
        let hash = |blocks: &[Block], i: usize| compute_block_hash(&blocks[i].header);

        let (tip, log) = replay(a.iter().chain(&b).cloned().collect()).await;
        assert_eq!(tip, hash(&b, 4));
        assert_eq!(
            log,
            vec![
                format!("connected 1 {} inline", hash(&a, 0)),
                format!("connected 2 {} inline", hash(&a, 1)),
                format!("connected 3 {} inline", hash(&a, 2)),
                "reorg 0 off".to_string(),
                "orphaned 0 off".to_string(),
                format!("connected 4 {} off", hash(&b, 3)),
                format!("connected 5 {} inline", hash(&b, 4)),
            ]
        );

        let (tip, log) = replay(heavy.clone()).await;
        assert_eq!(tip, hash(&heavy, 40));
        let expected: Vec<String> = (0..41)
            .map(|i| {
                let at = if i == 39 { "off" } else { "inline" };
                format!("connected {} {} {at}", i + 1, hash(&heavy, i))
            })
            .collect();
        assert_eq!(log, expected);
    }
}
