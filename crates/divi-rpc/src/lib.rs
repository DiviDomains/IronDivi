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

//! divi-rpc - JSON-RPC server for Divi node
//!
//! This crate provides a JSON-RPC 2.0 server for interacting with the Divi node.
//! It supports standard Bitcoin/Divi RPC methods for querying blockchain state.
//!
//! # Example
//!
//! ```
//! use divi_rpc::{RpcConfig, RpcServer, Request, Params, RequestId};
//! use divi_storage::{Chain, ChainDatabase, ChainParams};
//! use std::sync::Arc;
//!
//! // Create a temporary data directory
//! let temp_dir = std::env::temp_dir().join(format!("divi_rpc_doctest_{}", std::process::id()));
//!
//! // Initialize database and chain
//! let db = Arc::new(ChainDatabase::open(&temp_dir).unwrap());
//! let chain = Arc::new(Chain::new(db, ChainParams::default()).unwrap());
//!
//! // Create RPC server
//! let server = RpcServer::new(chain);
//!
//! // Make an RPC request
//! let request = Request {
//!     jsonrpc: "2.0".to_string(),
//!     id: RequestId::Number(1),
//!     method: "getblockcount".to_string(),
//!     params: Params::None,
//! };
//! let response = server.handle_request(request);
//!
//! // Verify response (block count is 0 at genesis)
//! assert!(response.error.is_none());
//! assert_eq!(response.result, Some(serde_json::json!(0)));
//!
//! // Clean up
//! let _ = std::fs::remove_dir_all(&temp_dir);
//! ```

/// The call recorder (diag A15), for the transports built on this crate
pub use divi_primitives::diag_rpc;
pub mod access;
pub mod auth_cookie;
pub mod blockchain;
pub mod conn_policy;
pub mod core_help;
pub mod error;
mod flat_file;
pub mod http;
pub mod json_spirit_text;
pub mod lite_wallet;
pub mod logctl;
pub mod masternode;
pub mod mn_broadcast;
pub mod mn_list;
pub mod mn_votes;
pub mod network;
pub mod protocol;
pub mod rest;
pub mod server;
pub mod spork;
pub mod staking;
pub mod wallet;
mod wallet_history;
pub mod warnings;
pub mod websocket;

pub use access::{AccessConfig, RpcAccess};
pub use auth_cookie::{resolve_rpc_auth, AuthCookie, COOKIE_AUTH_USER};
pub use blockchain::{BlockFetcher, BlockchainRpc};
pub use error::{Error, RpcError};
pub use lite_wallet::LiteWalletRpc;
pub use masternode::MasternodeRpc;
pub use network::NetworkRpc;
pub use protocol::{Params, Request, RequestId, Response};
pub use rest::{REST_ENDPOINTS, REST_INTERNAL_RPCS};
pub use server::{
    create_router_with_auth, rpc_access, start_server, start_server_with_peer_manager,
    start_server_with_peer_manager_and_setup, start_server_with_wallet_and_peer_manager,
    start_server_with_wallet_peer_and_staker, Caller, CallerTransport, DiagInfoCallback,
    LogConfigInfo, LogLevelsCallback, RpcConfig, RpcServer, ShutdownCallback, Subnet,
    REGISTERED_METHODS, SAFE_MODE_FORBIDDEN_METHODS, WALLET_METHODS,
};
pub use staking::{StakingInfo, StakingRpc};
pub use wallet::{TxSubmitError, WalletRpc};
pub use websocket::{ws_handler, Notification, NotificationHub, WsState};
