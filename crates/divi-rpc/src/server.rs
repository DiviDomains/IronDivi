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

//! JSON-RPC server
//!
//! HTTP server for handling JSON-RPC requests using axum.

use crate::blockchain::BlockchainRpc;
use crate::error::{codes, Error, RpcError};
use crate::lite_wallet::LiteWalletRpc;
use crate::masternode::MasternodeRpc;
use crate::network::NetworkRpc;
use crate::protocol::{Params, Request, Response};
use crate::spork::SporkRpc;
use crate::staking::StakingRpc;
use crate::wallet::WalletRpc;
use divi_network::PeerManager;
use divi_storage::{AddressIndex, Chain};
use divi_wallet::WalletDb;

use crate::access::{AccessConfig, Denial, MethodGrant, RpcAccess};
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Path, Request as HttpRequest, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode, Version},
    middleware::{self, Next},
    response::IntoResponse,
    routing::post,
    Extension, Router,
};
use parking_lot::RwLock;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tracing::{debug, error, info, warn};

/// RPC server configuration
#[derive(Debug, Clone)]
pub struct RpcConfig {
    /// Listen address
    pub bind_address: SocketAddr,
    /// More addresses to listen on, as Divi Core binds each -rpcbind, and ::1
    /// beside 127.0.0.1 (rpcserver.cpp:683-750)
    pub also_bind: Vec<SocketAddr>,
    /// RPC username (optional)
    pub username: Option<String>,
    /// RPC password (optional)
    pub password: Option<String>,
    /// Who may connect besides the local host (Divi Core's -rpcallowip, read
    /// as its CSubNet); [`AccessConfig::allow_ips`] adds to them
    pub allowed: Vec<Subnet>,
    /// Keep a connection open after a reply when the request asks for it
    /// (Divi Core's -rpckeepalive, default on)
    pub keep_alive: bool,
    /// Serve the REST interface (Divi Core's -rest, default off)
    pub rest: bool,
    /// Connections served at once (Divi Core's -rpcthreads, default 4); none
    /// at 0 or below
    pub threads: i64,
    /// Peer (-rpcallowip), host, origin, rpcauth and whitelist settings
    pub access: AccessConfig,
    /// Largest request body accepted, in bytes; a bigger one gets HTTP 413
    pub max_request_size: usize,
}

/// Default for [`RpcConfig::max_request_size`]: room for submitblock with a
/// full 2 MB block in hex
pub const DEFAULT_MAX_REQUEST_SIZE: usize = 10 * 1024 * 1024;

/// Most calls one batch may hold; a bigger batch is refused whole
pub const MAX_BATCH_CALLS: usize = 100;

/// Most requests run at once. Handlers block (RocksDB, signing, scans), so
/// they run on the blocking pool, and a flood of requests waits here instead
/// of starving the runtime that drives P2P, staking and masternode pings.
pub(crate) const MAX_CONCURRENT_REQUESTS: usize = 16;

impl Default for RpcConfig {
    fn default() -> Self {
        RpcConfig {
            bind_address: "127.0.0.1:9998".parse().unwrap(),
            also_bind: Vec::new(),
            username: None,
            password: None,
            allowed: Vec::new(),
            keep_alive: true,
            rest: false,
            threads: 4,
            access: AccessConfig::default(),
            max_request_size: DEFAULT_MAX_REQUEST_SIZE,
        }
    }
}

/// A network an RPC client may connect from (-rpcallowip), as Divi Core's
/// CSubNet reads it
pub use divi_network::Subnet;

/// Check the bind addresses against the access configuration, then serve
/// `app` on the configured addresses with the peer address available to the
/// access checks of [`build_router`] (connections from outside the local host
/// and the -rpcallowip networks get HTTP 403, as Divi Core), until `stopped`:
/// then no connection is taken, the calls under way are answered and the
/// server returns once their connections close
async fn serve(
    config: &RpcConfig,
    app: Router,
    stopped: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), Error> {
    let access = rpc_access(config)?;
    for addr in std::iter::once(config.bind_address).chain(config.also_bind.iter().copied()) {
        access
            .check_bind(addr)
            .map_err(|e| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, e)))?;
    }
    info!("Starting RPC server on {}", config.bind_address);
    // Divi Core goes on with the addresses it could bind and fails only
    // when it has none (rpcserver.cpp:713-753)
    let mut listeners = Vec::new();
    let mut failure = None;
    for addr in std::iter::once(config.bind_address).chain(config.also_bind.iter().copied()) {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => listeners.push(listener),
            Err(e) => {
                error!("Binding RPC on address {addr} failed: {e}");
                failure.get_or_insert(e);
            }
        }
    }
    if let Some(e) = failure.filter(|_| listeners.is_empty()) {
        return Err(e.into());
    }
    let access = Arc::new(access);
    let policy = ConnectionPolicy {
        admit: Some(Arc::new(move |peer| access.peer_allowed(peer))),
        ..ConnectionPolicy::default()
    };
    serve_listener_with(listeners, app, config.threads, policy, stopped).await;
    Ok(())
}

/// How long a connection may wait for the next request, or for the rest of a
/// request's headers; a kept connection that stays idle longer is closed.
/// Divi Core sets no limit (its thread waits in the stream, rpcserver.cpp:1000-1013)
/// so a client that sends nothing holds one of the -rpcthreads for good.
/// 30 s is hyper's own default for the header wait.
const HEADER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// How long a request body or a reply may make no progress
const STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// How long a connection waits for a free slot before it is closed unread
const SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
/// How long a peer that -rpcallowip does not admit may take to be refused
const REFUSED_HEADER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Most refusals (HTTP 403) written at once; further such peers are dropped
const MAX_REFUSALS: usize = 64;
/// Fewest connections (running or waiting for a slot) taken in all
const MIN_QUEUED_CONNECTIONS: usize = 256;

/// The limits one RPC connection is served under
#[derive(Clone)]
pub(crate) struct ConnectionPolicy {
    /// Whether a peer may be served at all: a peer that may not is answered
    /// with HTTP 403 at once, without taking a slot (as Divi Core's
    /// ClientAllowed runs before its thread does, rpcserver.cpp:906-912).
    /// None admits every peer; the router's checks still apply.
    pub admit: Option<Arc<dyn Fn(std::net::IpAddr) -> bool + Send + Sync>>,
    pub header_timeout: std::time::Duration,
    pub stall_timeout: std::time::Duration,
    pub slot_wait: std::time::Duration,
}

impl Default for ConnectionPolicy {
    fn default() -> Self {
        ConnectionPolicy {
            admit: None,
            header_timeout: HEADER_TIMEOUT,
            stall_timeout: STALL_TIMEOUT,
            slot_wait: SLOT_WAIT,
        }
    }
}

/// What the table of connections allows for `threads` slots: a peer other
/// than the local host holds at most half the slots (two at least), so that
/// one cannot starve the rest; connections waiting for a slot count
pub(crate) fn rpc_peer_limits(threads: usize) -> crate::conn_policy::PeerLimits {
    crate::conn_policy::PeerLimits {
        total: threads.saturating_mul(4).max(MIN_QUEUED_CONNECTIONS),
        per_peer: (threads / 2).max(2),
        reserved: 0,
        reserved_peer_max: 0,
    }
}

/// Serve `app` on `listeners` with the default [`ConnectionPolicy`]; see
/// [`serve_listener_with`]. Only the tests serve this way.
#[cfg(test)]
pub(crate) async fn serve_listener(
    listeners: Vec<tokio::net::TcpListener>,
    app: Router,
    threads: i64,
    stopped: impl std::future::Future<Output = ()> + Send + 'static,
) {
    serve_listener_with(
        listeners,
        app,
        threads,
        ConnectionPolicy::default(),
        stopped,
    )
    .await
}

/// Serve `app` on `listeners`, each connection with hyper's HTTP/1 as Divi
/// Core's ServiceConnection serves it (rpcserver.cpp:1000-1033), on one of
/// `threads` slots, until `stopped`.
///
/// Divi Core serves each RPC connection to its end on one of its -rpcthreads
/// threads, idle keep-alive waits included (rpcserver.cpp:755-757, :1000-1010),
/// with no time limit on any wait: a connection past them waits, accepted but
/// unread, until one closes. Each connection here takes a slot before it is
/// served and gives it back when it closes, with these bounds added:
///
/// - a peer the policy does not admit is refused at once, without a slot;
/// - a peer other than the local host holds a limited share of the
///   connections ([`rpc_peer_limits`]), so that it cannot take every slot;
/// - a connection waits for a slot for `slot_wait` at most, and the accept
///   loop never waits for one;
/// - the headers of a request, an idle keep-alive wait included, take
///   `header_timeout` at most, a body or a reply that makes no progress
///   `stall_timeout`.
///
/// A call under way is never cut short: the bounds apply to waiting for the
/// client, not to the node working.
///
/// Once `stopped` resolves no connection is taken (one waiting for a slot is
/// closed unread), each connection under way ends after the call it is
/// answering (hyper's graceful shutdown), and this returns once they have
/// closed, as axum's graceful shutdown did.
pub(crate) async fn serve_listener_with(
    listeners: Vec<tokio::net::TcpListener>,
    app: Router,
    threads: i64,
    policy: ConnectionPolicy,
    stopped: impl std::future::Future<Output = ()> + Send + 'static,
) {
    let threads = threads.clamp(0, tokio::sync::Semaphore::MAX_PERMITS as i64) as usize;
    let slots = Arc::new(tokio::sync::Semaphore::new(threads));
    let peers = crate::conn_policy::PeerTable::new(rpc_peer_limits(threads));
    let refusals = Arc::new(tokio::sync::Semaphore::new(MAX_REFUSALS));
    // `stop` is closed once `stopped` resolves; each connection holds an
    // `open` receiver until it has closed
    let (stop, stop_rx) = tokio::sync::watch::channel(());
    let stop = Arc::new(stop);
    tokio::spawn(async move {
        stopped.await;
        drop(stop_rx);
    });
    let (open, open_rx) = tokio::sync::watch::channel(());
    loop {
        // A connection on any of the addresses
        let accept = std::future::poll_fn(|cx| {
            listeners
                .iter()
                .find_map(|l| match l.poll_accept(cx) {
                    std::task::Poll::Ready(r) => Some(std::task::Poll::Ready(r)),
                    std::task::Poll::Pending => None,
                })
                .unwrap_or(std::task::Poll::Pending)
        });
        let accepted = tokio::select! {
            accepted = accept => accepted,
            _ = stop.closed() => break,
        };
        let (stream, peer) = match accepted {
            Ok(conn) => conn,
            Err(e) => {
                // As axum's own loop: a connection that went away is no
                // error; any other (such as no file left) waits a second
                if !matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::ConnectionReset
                ) {
                    error!("RPC accept error: {e}");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
                continue;
            }
        };
        let app = app.clone();
        let stop = stop.clone();
        let open = open_rx.clone();
        let policy = policy.clone();
        if let Some(admit) = &policy.admit {
            if !admit(peer.ip()) {
                // Refused with HTTP 403 by the router, without a slot, and
                // only a few at a time
                let Ok(refusal) = refusals.clone().try_acquire_owned() else {
                    debug!("RPC: dropping {peer}: too many refusals under way");
                    continue;
                };
                let timeouts = ConnectionPolicy {
                    header_timeout: REFUSED_HEADER_TIMEOUT,
                    ..policy.clone()
                };
                tokio::spawn(async move {
                    serve_connection(stream, peer, app, stop, open, timeouts).await;
                    drop(refusal);
                });
                continue;
            }
        }
        let guard = match peers.admit(peer.ip()) {
            Ok(guard) => guard,
            Err(refusal) => {
                debug!("RPC: dropping {peer}: {refusal}");
                continue;
            }
        };
        let slots = slots.clone();
        tokio::spawn(async move {
            let _guard = guard;
            // The semaphore is never closed
            let slot = match slots.clone().try_acquire_owned() {
                Ok(slot) => slot,
                Err(_) => {
                    let waited = tokio::select! {
                        waited = tokio::time::timeout(policy.slot_wait, slots.acquire_owned()) => waited,
                        _ = stop.closed() => return,
                    };
                    match waited {
                        Ok(Ok(slot)) => slot,
                        _ => {
                            debug!("RPC: closing {peer}: no free slot");
                            return;
                        }
                    }
                }
            };
            serve_connection(stream, peer, app, stop, open, policy).await;
            drop(slot);
        });
    }
    drop(open_rx);
    drop(listeners);
    open.closed().await;
}

/// One connection. A reply the router marks [`crate::http::RawReply`] is not
/// hyper's to write: the service fails, so hyper writes nothing and lets the
/// socket go, and [`Socket`] then writes the raw bytes, if any, and closes.
/// Once `stop` is closed the connection ends after the call under way.
async fn serve_connection(
    mut stream: tokio::net::TcpStream,
    peer: SocketAddr,
    app: Router,
    stop: Arc<tokio::sync::watch::Sender<()>>,
    _open: tokio::sync::watch::Receiver<()>,
    policy: ConnectionPolicy,
) {
    let raw: Arc<parking_lot::Mutex<Option<Vec<u8>>>> = Arc::default();
    let socket = Socket {
        stream: &mut stream,
        stall_timeout: policy.stall_timeout,
        write_stall: None,
    };
    let body_stall = policy.stall_timeout;
    let pending_reply = raw.clone();
    let service = hyper::service::service_fn(move |req: HttpRequest<hyper::body::Incoming>| {
        let mut app = app.clone();
        let raw = raw.clone();
        async move {
            let mut req = req.map(|body| axum::body::Body::new(StallBody::new(body, body_stall)));
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo(peer));
            // A Router is always ready (axum's poll_ready never waits)
            let res = tower::Service::call(&mut app, req)
                .await
                .unwrap_or_else(|e| match e {});
            match res.extensions().get::<crate::http::RawReply>() {
                Some(reply) => {
                    *raw.lock() = reply.0.clone();
                    Err(std::io::Error::other(
                        "a reply written as Divi Core writes it",
                    ))
                }
                None => Ok(res),
            }
        }
    });
    {
        let conn = hyper::server::conn::http1::Builder::new()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(policy.header_timeout)
            .serve_connection(hyper_util::rt::TokioIo::new(socket), service);
        tokio::pin!(conn);
        let mut stopping = std::pin::pin!(stop.closed());
        let mut stop_asked = false;
        loop {
            tokio::select! {
                _ = conn.as_mut() => break,
                // once: the shutdown is asked for, then the connection runs out
                _ = &mut stopping, if !stop_asked => {
                    stop_asked = true;
                    conn.as_mut().graceful_shutdown();
                }
            }
        }
    }
    let reply = pending_reply.lock().take();
    if let Some(reply) = reply {
        use tokio::io::AsyncWriteExt;
        let write = async {
            stream.write_all(&reply).await?;
            stream.shutdown().await
        };
        match tokio::time::timeout(policy.stall_timeout, write).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => debug!("RPC: raw reply to {peer} failed: {e}"),
            Err(_) => debug!("RPC: raw reply to {peer} timed out"),
        }
    }
}

struct Socket<'a> {
    stream: &'a mut tokio::net::TcpStream,
    /// How long a write may make no progress before the connection fails
    stall_timeout: std::time::Duration,
    /// Runs while a write is pending
    write_stall: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl Socket<'_> {
    fn stream(&mut self) -> std::pin::Pin<&mut tokio::net::TcpStream> {
        std::pin::Pin::new(&mut *self.stream)
    }

    /// The outcome of a write that was not ready: it waits, unless the client
    /// has not taken any bytes for `stall_timeout`
    fn write_pending<T>(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<T>> {
        use std::future::Future;
        let limit = self.stall_timeout;
        let sleep = self
            .write_stall
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        if sleep.as_mut().poll(cx).is_ready() {
            self.write_stall = None;
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the client stopped reading",
            )))
        } else {
            std::task::Poll::Pending
        }
    }
}

/// A request body that fails when the client sends nothing for `limit`, so
/// that a slow body cannot hold its slot for good. The time it takes the
/// router to answer, once the body is read, is not counted.
struct StallBody {
    inner: std::pin::Pin<Box<hyper::body::Incoming>>,
    sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
    limit: std::time::Duration,
}

impl StallBody {
    fn new(inner: hyper::body::Incoming, limit: std::time::Duration) -> Self {
        StallBody {
            inner: Box::pin(inner),
            sleep: Box::pin(tokio::time::sleep(limit)),
            limit,
        }
    }
}

impl hyper::body::Body for StallBody {
    type Data = hyper::body::Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        use std::future::Future;
        let this = &mut *self;
        match this.inner.as_mut().poll_frame(cx) {
            std::task::Poll::Ready(frame) => {
                this.sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + this.limit);
                std::task::Poll::Ready(frame.map(|frame| frame.map_err(Into::into)))
            }
            std::task::Poll::Pending => {
                if this.sleep.as_mut().poll(cx).is_ready() {
                    std::task::Poll::Ready(Some(Err("the request body stopped coming".into())))
                } else {
                    std::task::Poll::Pending
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl tokio::io::AsyncRead for Socket<'_> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.stream().poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Socket<'_> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.stream().poll_write(cx, buf) {
            std::task::Poll::Ready(result) => {
                self.write_stall = None;
                std::task::Poll::Ready(result)
            }
            std::task::Poll::Pending => self.write_pending(cx),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.stream().poll_flush(cx) {
            std::task::Poll::Ready(result) => {
                self.write_stall = None;
                std::task::Poll::Ready(result)
            }
            std::task::Poll::Pending => self.write_pending(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.stream().poll_shutdown(cx) {
            std::task::Poll::Ready(result) => {
                self.write_stall = None;
                std::task::Poll::Ready(result)
            }
            std::task::Poll::Pending => self.write_pending(cx),
        }
    }
}

/// Log configuration for RPC queries
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LogConfigInfo {
    /// Maximum size of each log file in bytes
    pub max_file_size: u64,
    /// Number of log files to keep
    pub max_files: u32,
    /// Whether any category writes debug or trace lines
    pub debug: bool,
    /// The levels, as a `loglevel` value (e.g. `info,sync:debug`)
    #[serde(default)]
    pub levels: String,
    /// Whether logging to console instead of file
    pub print_to_console: bool,
}

/// Callback that starts a clean node shutdown (the same path as SIGTERM)
pub type ShutdownCallback = Arc<dyn Fn() + Send + Sync>;

/// Changes the log levels of the running node: takes a `loglevel` value
/// (or `debug` / `default`) and returns the levels now in force
pub type LogLevelsCallback = Arc<dyn Fn(&str) -> Result<String, String> + Send + Sync>;

/// Extra node-level diagnostic state supplied by `irondivid` for `getdiaginfo` (A10):
/// `(base_diaginfo_json, sent_txid_hex_list)`.
pub type DiagInfoCallback = Arc<dyn Fn() -> (serde_json::Value, Vec<String>) + Send + Sync>;

/// Transport on which a call entered [`RpcServer`] (diag plan A10)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerTransport {
    JsonRpc,
    WebUi,
    Electrum,
    Internal,
    Unknown,
}

/// Caller identity for gating local-only diagnostics (`known_values`, A10 V2/W5)
/// and recording A15 JSON-RPC calls without double-counting Web UI or Electrum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caller {
    pub transport: CallerTransport,
    pub peer: Option<std::net::IpAddr>,
    pub proxied: bool,
    pub authenticated: bool,
}

impl Caller {
    /// HTTP JSON-RPC caller from `peer`
    pub fn json_rpc(peer: std::net::IpAddr, proxied: bool, authenticated: bool) -> Self {
        Caller {
            transport: CallerTransport::JsonRpc,
            peer: Some(peer),
            proxied,
            authenticated,
        }
    }

    /// In-process Web UI caller (recorded separately under `Transport::WebUi`)
    pub fn webui() -> Self {
        Caller {
            transport: CallerTransport::WebUi,
            peer: None,
            proxied: false,
            authenticated: true,
        }
    }

    /// In-process Electrum backend caller (recorded separately under `Transport::Electrum`)
    pub fn electrum() -> Self {
        Caller {
            transport: CallerTransport::Electrum,
            peer: None,
            proxied: false,
            authenticated: false,
        }
    }

    /// Internal / unit-test caller
    pub fn internal() -> Self {
        Caller {
            transport: CallerTransport::Internal,
            peer: None,
            proxied: false,
            authenticated: false,
        }
    }

    /// Missing caller extension on a route mounted without the access middleware (W5)
    pub fn unknown() -> Self {
        Caller {
            transport: CallerTransport::Unknown,
            peer: None,
            proxied: false,
            authenticated: false,
        }
    }

    /// Whether `peer` is a loopback IPv4, IPv6, or IPv4-mapped IPv6 address
    pub fn is_loopback_peer(&self) -> bool {
        match self.peer {
            Some(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
            Some(std::net::IpAddr::V6(v6)) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
            None => false,
        }
    }

    /// V2 & W5: `known_values` is served only on unproxied loopback JSON-RPC
    pub fn allows_known_values(&self) -> bool {
        self.transport == CallerTransport::JsonRpc && self.is_loopback_peer() && !self.proxied
    }
}

fn has_proxy_header(headers: &HeaderMap) -> bool {
    headers.contains_key("forwarded")
        || headers.contains_key("x-forwarded-for")
        || headers.contains_key("x-real-ip")
}

fn siphash24(k0: u64, k1: u64, data: &[u8; 8]) -> u64 {
    let mut v0 = k0 ^ 0x736f6d6570736575u64;
    let mut v1 = k1 ^ 0x646f72616e646f6du64;
    let mut v2 = k0 ^ 0x6c7967656e657261u64;
    let mut v3 = k1 ^ 0x7465646279746573u64;

    macro_rules! sipround {
        () => {
            v0 = v0.wrapping_add(v1);
            v1 = v1.rotate_left(13) ^ v0;
            v0 = v0.rotate_left(32);
            v2 = v2.wrapping_add(v3);
            v3 = v3.rotate_left(16) ^ v2;
            v0 = v0.wrapping_add(v3);
            v3 = v3.rotate_left(21) ^ v0;
            v2 = v2.wrapping_add(v1);
            v1 = v1.rotate_left(17) ^ v2;
            v2 = v2.rotate_left(32);
        };
    }

    let m = u64::from_le_bytes(*data);
    v3 ^= m;
    sipround!();
    sipround!();
    v0 ^= m;

    let b = (data.len() as u64) << 56;
    v3 ^= b;
    sipround!();
    sipround!();
    v0 ^= b;

    v2 ^= 0xff;
    sipround!();
    sipround!();
    sipround!();
    sipround!();
    v0 ^ v1 ^ v2 ^ v3
}

/// N1 rolling-hash + SipHash-2-4 tag for secret-named environment values (diag plan A10):
/// computes `k2 = HMAC_SHA256(diag_key, "tag")`, polynomial rolling hash `R_b(value) mod (2^61 - 1)`
/// with base `b` derived from `k2[0..8]`, and returns `(R_b, SipHash24(k2[16..32], le_bytes(R_b)) as u16)`.
/// Only the 16-bit SipHash output is ever emitted by `getdiaginfo`.
pub fn compute_n1_secret_tag(diag_key: &[u8; 32], value: &[u8]) -> (u64, u16) {
    use hmac::{Hmac, Mac};
    const M61: u64 = (1u64 << 61) - 1;

    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(diag_key).expect("32-byte HMAC key");
    mac.update(b"tag");
    let k2 = zeroize::Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));

    let raw_b = u64::from_le_bytes(k2[0..8].try_into().unwrap()) & M61;
    let b = (raw_b % M61).max(257);

    let mut acc: u64 = 0;
    for &byte in value {
        let prod = (acc as u128) * (b as u128) + (byte as u128);
        let folded = ((prod & (M61 as u128)) + (prod >> 61)) as u64;
        acc = if folded >= M61 { folded - M61 } else { folded };
    }

    let k0 = u64::from_le_bytes(k2[16..24].try_into().unwrap());
    let k1 = u64::from_le_bytes(k2[24..32].try_into().unwrap());
    let sip = siphash24(k0, k1, &acc.to_le_bytes());
    (acc, (sip & 0xffff) as u16)
}

fn is_secret_env_name(name: &str, value: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("pass")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("key")
        || lower.contains("auth")
        || lower.contains("cookie")
        || lower.contains("seed")
        || lower.contains("mnemonic")
        || lower.contains("wif")
        || lower.contains("priv")
        || lower == "rpcuser"
        || lower == "database_url"
        || (lower.ends_with("_url") && value.contains("://") && value.contains('@'))
}

fn is_excluded_env_name(name: &str) -> bool {
    matches!(
        name,
        "PATH"
            | "TERM"
            | "SHELL"
            | "SHLVL"
            | "LANG"
            | "TZ"
            | "PWD"
            | "OLDPWD"
            | "_"
            | "RUST_LOG"
            | "RUST_BACKTRACE"
            | "COLORTERM"
            | "LS_COLORS"
    ) || name.starts_with("LC_")
}

/// RPC server state
pub struct RpcServer {
    blockchain: BlockchainRpc,
    network: RwLock<NetworkRpc>,
    wallet: WalletRpc,
    staking: StakingRpc,
    lite_wallet: RwLock<LiteWalletRpc>,
    masternode: MasternodeRpc,
    spork: SporkRpc,
    log_config: RwLock<Option<LogConfigInfo>>,
    shutdown: RwLock<Option<ShutdownCallback>>,
    /// Set once `stop` has begun the node's stop: the server then takes no
    /// new connection
    stopping: tokio::sync::watch::Sender<bool>,
    log_levels: RwLock<Option<LogLevelsCallback>>,
    diag_info: RwLock<Option<DiagInfoCallback>>,
}

impl RpcServer {
    /// Create a new RPC server
    pub fn new(chain: Arc<Chain>) -> Self {
        RpcServer {
            blockchain: BlockchainRpc::new(chain.clone()),
            network: RwLock::new(NetworkRpc::new()),
            wallet: WalletRpc::with_chain(chain.clone()),
            staking: StakingRpc::new(),
            lite_wallet: RwLock::new(LiteWalletRpc::for_chain(chain.clone())),
            masternode: MasternodeRpc::new(),
            spork: SporkRpc::new(),
            log_config: RwLock::new(None),
            shutdown: RwLock::new(None),
            stopping: tokio::sync::watch::channel(false).0,
            log_levels: RwLock::new(None),
            diag_info: RwLock::new(None),
        }
    }

    /// Create a new RPC server with wallet
    pub fn with_wallet(chain: Arc<Chain>, wallet: Arc<WalletDb>) -> Self {
        RpcServer {
            blockchain: BlockchainRpc::new(chain.clone()),
            network: RwLock::new(NetworkRpc::new()),
            wallet: WalletRpc::with_wallet_and_chain(wallet, chain.clone()),
            staking: StakingRpc::new(),
            lite_wallet: RwLock::new(LiteWalletRpc::for_chain(chain.clone())),
            masternode: MasternodeRpc::new(),
            spork: SporkRpc::new(),
            log_config: RwLock::new(None),
            shutdown: RwLock::new(None),
            stopping: tokio::sync::watch::channel(false).0,
            log_levels: RwLock::new(None),
            diag_info: RwLock::new(None),
        }
    }

    /// Create an [`RpcServer`] backed by a temporary chain in `dir` and `wallet`.
    pub fn new_regtest_with_wallet(dir: &std::path::Path, wallet: Arc<WalletDb>) -> Self {
        use divi_storage::{ChainDatabase, ChainParams};
        let chain_db =
            Arc::new(ChainDatabase::open(dir.join("chain")).expect("open test chain db"));
        let chain =
            Arc::new(Chain::new(chain_db, ChainParams::default()).expect("init test chain"));
        Self::with_wallet(chain, wallet)
    }

    /// Create a new RPC server with peer manager
    pub fn with_peer_manager(chain: Arc<Chain>, peer_manager: Arc<PeerManager>) -> Self {
        RpcServer {
            blockchain: BlockchainRpc::new(chain.clone()),
            network: RwLock::new(NetworkRpc::with_peer_manager(peer_manager)),
            wallet: WalletRpc::with_chain(chain.clone()),
            staking: StakingRpc::new(),
            lite_wallet: RwLock::new(LiteWalletRpc::for_chain(chain.clone())),
            masternode: MasternodeRpc::new(),
            spork: SporkRpc::new(),
            log_config: RwLock::new(None),
            shutdown: RwLock::new(None),
            stopping: tokio::sync::watch::channel(false).0,
            log_levels: RwLock::new(None),
            diag_info: RwLock::new(None),
        }
    }

    /// Create a new RPC server with wallet and peer manager
    pub fn with_wallet_and_peer_manager(
        chain: Arc<Chain>,
        wallet: Arc<WalletDb>,
        peer_manager: Arc<PeerManager>,
    ) -> Self {
        RpcServer {
            blockchain: BlockchainRpc::new(chain.clone()),
            network: RwLock::new(NetworkRpc::with_peer_manager(peer_manager)),
            wallet: WalletRpc::with_wallet_and_chain(wallet, chain.clone()),
            staking: StakingRpc::new(),
            lite_wallet: RwLock::new(LiteWalletRpc::for_chain(chain.clone())),
            masternode: MasternodeRpc::new(),
            spork: SporkRpc::new(),
            log_config: RwLock::new(None),
            shutdown: RwLock::new(None),
            stopping: tokio::sync::watch::channel(false).0,
            log_levels: RwLock::new(None),
            diag_info: RwLock::new(None),
        }
    }

    /// Set the address index for lite wallet services
    pub fn set_address_index(&self, chain: Arc<Chain>, index: Arc<AddressIndex>) {
        let mut lite_wallet = self.lite_wallet.write();
        lite_wallet.set_chain(chain);
        lite_wallet.set_address_index(index);
    }

    /// Get a reference to the staking RPC handler
    pub fn staking(&self) -> &StakingRpc {
        &self.staking
    }

    /// Get a reference to the wallet RPC handler
    pub fn wallet(&self) -> &WalletRpc {
        &self.wallet
    }

    /// Set the wallet
    pub fn set_wallet(&self, wallet: Arc<WalletDb>) {
        self.wallet.set_wallet(wallet);
    }

    /// Set the peer manager
    pub fn set_peer_manager(&self, peer_manager: Arc<PeerManager>) {
        self.network.write().set_peer_manager(peer_manager);
    }

    pub fn set_mempool(&self, mempool: Arc<dyn crate::blockchain::MempoolProvider>) {
        self.blockchain.set_mempool(mempool.clone());
        self.wallet.set_mempool(mempool.clone());
        self.lite_wallet.write().set_mempool(mempool);
    }

    /// Set what invalidateblock and its family do to the mempool
    pub fn set_reorg_hook(&self, hook: crate::blockchain::ReorgHook) {
        self.blockchain.set_reorg_hook(hook);
    }

    /// Let `getblock` fetch pruned blocks from full-history peers
    pub fn set_block_fetcher(&self, fetcher: Arc<dyn crate::blockchain::BlockFetcher>) {
        self.wallet.set_block_fetcher(fetcher.clone());
        self.blockchain.set_block_fetcher(fetcher);
    }

    /// Let `getblockchaininfo` report real headers and sync progress
    pub fn set_block_sync(&self, sync: Arc<divi_network::BlockSync>) {
        self.blockchain.set_block_sync(sync);
    }

    /// Set the spork manager that backs the `spork` RPC
    pub fn set_spork_manager(&self, sporks: Arc<divi_network::SporkManager>) {
        self.spork.set_manager(sporks);
    }

    /// Set the masternode manager
    /// The masternodes the network announced (Core's list), read by
    /// listmasternodes and getmasternodecount
    pub fn set_masternode_list(&self, list: Arc<crate::mn_list::MasternodeList>) {
        self.masternode.set_network_list(list);
    }

    /// The node's masternode sync, read and reset by mnsync
    pub fn set_masternode_sync(&self, sync: divi_masternode::mnsync::SharedMasternodeSync) {
        self.masternode.set_sync(sync);
    }

    /// The masternodes' payment votes, read by getmasternodewinners
    pub fn set_masternode_votes(&self, votes: Arc<crate::mn_votes::MasternodeVotes>) {
        self.masternode.set_votes(votes);
    }

    pub fn set_masternode_manager(&self, manager: divi_masternode::MasternodeManager) {
        self.masternode.set_manager(manager);
    }

    /// Set the datadir used by the masternode RPCs (`masternode.conf`, stored broadcasts)
    pub fn set_masternode_datadir(&self, dir: std::path::PathBuf) {
        self.masternode.set_datadir(dir);
    }

    /// The masternode.conf -mnconf names, read by startmasternode
    pub fn set_masternode_conf(&self, path: std::path::PathBuf) {
        self.masternode.set_conf_path(path);
    }

    /// Set the hook that relays raw masternode broadcasts to peers
    pub fn set_masternode_relay(&self, relay: crate::mn_broadcast::BroadcastRelay) {
        self.masternode.set_broadcast_relay(relay);
    }

    /// Update chain height (for wallet confirmations)
    pub fn set_height(&self, height: u32) {
        self.wallet.set_height(height);
    }

    /// Resolves once `stop` has begun the node's stop
    pub fn stopped(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut stopping = self.stopping.subscribe();
        async move {
            let _ = stopping.wait_for(|s| *s).await;
        }
    }

    /// Set the hook that the `stop` RPC uses to shut the node down
    pub fn set_shutdown_callback(&self, callback: ShutdownCallback) {
        *self.shutdown.write() = Some(callback);
    }

    /// Set the hook that the `setlogconfig` RPC uses to change log levels
    pub fn set_log_levels_callback(&self, callback: LogLevelsCallback) {
        *self.log_levels.write() = Some(callback);
    }

    /// Set the log configuration for RPC queries
    pub fn set_log_config(&self, config: LogConfigInfo) {
        *self.log_config.write() = Some(config);
    }

    /// Set the node diagnostic callback used by `getdiaginfo` (diag plan A10)
    pub fn set_diag_info_callback(&self, callback: DiagInfoCallback) {
        *self.diag_info.write() = Some(callback);
    }

    /// Get current log configuration
    fn get_log_config(&self, _params: &Params) -> Result<serde_json::Value, Error> {
        let config = self.log_config.read();
        let Some(c) = &*config else {
            return Ok(serde_json::json!({
                "error": "Log configuration not available"
            }));
        };
        let mut out = serde_json::json!({
            "max_file_size": c.max_file_size,
            "max_file_size_mb": c.max_file_size / 1_048_576,
            "max_files": c.max_files,
            "debug": c.debug,
            "levels": c.levels,
            "print_to_console": c.print_to_console
        });
        if let Some(live) = crate::logctl::control() {
            let st = live.state();
            let spec = st.spec();
            let debug = !st.categories.is_empty() || st.level == "debug" || st.level == "trace";
            out["debug"] = serde_json::json!(debug);
            // Keep `c.levels` when it holds per-category non-debug levels set via
            // 1-arg `setlogconfig`; otherwise reflect live WebUI updates too
            if !c.levels.contains(':') || st.categories.iter().any(|cat| !c.levels.contains(cat)) {
                out["levels"] = serde_json::json!(spec);
            }
            out["level"] = serde_json::json!(st.level);
            out["categories"] = serde_json::json!(st.categories);
            out["env_override"] = serde_json::json!(st.env_override);
        }
        Ok(out)
    }

    /// Change the log levels of the running node: `true` is every category
    /// at debug, `false` the start-up default, a single string is a `loglevel`
    /// value (`"default"`, `"info,sync:debug"`), or `"<level>" ["<category>",...]`
    /// sets the overall level and debug categories (a list or comma-separated string).
    fn set_log_config_rpc(&self, params: &Params) -> Result<serde_json::Value, Error> {
        let usage = || {
            Error::from(RpcError::invalid_params(
                "setlogconfig needs true, false, a loglevel value such as \"info,sync:debug\", or \"<level>\" [\"<category>\",...]",
            ))
        };
        let two_arg_cats: Option<Vec<String>> = match params.get(1) {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Array(a)) => Some(
                a.iter()
                    .map(|v| v.as_str().map(str::to_string).ok_or_else(usage))
                    .collect::<Result<_, _>>()?,
            ),
            Some(serde_json::Value::String(c)) => Some(
                c.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect(),
            ),
            _ => return Err(usage()),
        };

        let spec = match (params.get_bool(0), params.get_str(0), &two_arg_cats) {
            (Some(true), _, None) => "debug".to_string(),
            (Some(false), _, None) => "default".to_string(),
            (None, Some(level), Some(cats)) => {
                let norm = crate::logctl::normalize(cats);
                if norm.iter().any(|c| c == "all") {
                    "debug".to_string()
                } else if norm.is_empty() {
                    level.trim().to_string()
                } else {
                    let mut s = level.trim().to_string();
                    for c in &norm {
                        s.push(',');
                        s.push_str(c);
                        s.push_str(":debug");
                    }
                    s
                }
            }
            (None, Some(s), None) => s.to_string(),
            _ => return Err(usage()),
        };

        if let Some(callback) = self.log_levels.read().clone() {
            let levels = callback(&spec).map_err(RpcError::invalid_params)?;
            let debug = levels.split(',').any(|l| {
                let lvl = l.rsplit(':').next().unwrap_or(l);
                lvl == "debug" || lvl == "trace"
            });
            if let Some(c) = self.log_config.write().as_mut() {
                c.levels = levels.clone();
                c.debug = debug;
            }
            let mut out = serde_json::json!({
                "success": true,
                "message": "Log filter changed. File size and count settings require restart.",
                "levels": levels,
                "debug": debug,
            });
            if let Some(live) = crate::logctl::control() {
                let st = live.state();
                out["level"] = serde_json::json!(st.level);
                out["categories"] = serde_json::json!(st.categories);
            }
            return Ok(out);
        }

        if let Some(live) = crate::logctl::control() {
            let (lvl, cats) = match (params.get_bool(0), params.get_str(0)) {
                (Some(on), _) => (None, Some(vec![if on { "all" } else { "0" }.to_string()])),
                (None, Some("default")) => (Some("info"), Some(vec!["0".to_string()])),
                (None, Some(s)) => (Some(s), two_arg_cats),
                _ => return Err(usage()),
            };
            let st = live
                .set(lvl, cats.as_deref())
                .map_err(RpcError::invalid_params)?;
            let debug = !st.categories.is_empty() || st.level == "debug" || st.level == "trace";
            let levels = st.spec();
            if let Some(c) = self.log_config.write().as_mut() {
                c.levels = levels.clone();
                c.debug = debug;
            }
            return Ok(serde_json::json!({
                "success": true,
                "message": "Log filter changed. File size and count settings require restart.",
                "levels": levels,
                "debug": debug,
                "level": st.level,
                "categories": st.categories,
            }));
        }

        Err(RpcError::internal_error("log levels cannot be changed in this node").into())
    }

    /// Composite getinfo handler that pulls data from all subsystems.
    ///
    /// Unlike the old BlockchainRpc::get_info() which only had access to Chain,
    /// this method composes data from blockchain, network, wallet, and staking.
    fn get_info(&self, _params: &Params) -> Result<serde_json::Value, Error> {
        use divi_consensus::bits_to_difficulty;
        use divi_storage::chain::NetworkType;

        let chain = self.blockchain.chain();
        let tip = chain.tip();
        let (height, difficulty) = match &tip {
            Some(t) => (t.height, bits_to_difficulty(t.bits)),
            None => (0, 1.0),
        };

        let network_type = chain.network_type();

        // Connection count from network subsystem
        let connections = self
            .network
            .read()
            .get_connection_count(&Params::None)
            .ok()
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        // Wallet data, none without a wallet: getwalletinfo's balance and
        // keypool members, without the members getinfo leaves out. The balance
        // is getbalance's, matured at the scan height whatever the height given;
        // the one pass over the coins costs less than get_balance's copy of them.
        let wallet_info = self.wallet.wallet_db().map(|wallet| {
            (
                wallet.balance_summary(height).balance.as_sat() as f64 / 100_000_000.0,
                wallet.keypool_oldest(),
                wallet.keypool_size(),
            )
        });

        // Staking status from staking subsystem
        // Divi Core: "Staking Active" when the node tried to stake lately
        // (rpcmisc.cpp:154-155), the bool getstakingstatus reports
        let staking_status_text = match self.staking.get_staking_status(&Params::None) {
            Ok(info) if info["staking status"] == serde_json::Value::Bool(true) => "Staking Active",
            _ => "Staking Not Active",
        }
        .to_string();

        // Divi Core's members in its order (rpcmisc.cpp:138-157): the wallet's
        // only with a wallet
        let mut info = serde_json::json!({
            "version": "3.0.0.0",
            "protocolversion": divi_network::constants::protocol_version(),
        });
        if let Some((balance, _, _)) = wallet_info {
            info["walletversion"] = serde_json::json!(120200);
            info["balance"] = serde_json::json!(balance);
        }
        info["blocks"] = serde_json::json!(height);
        // GetTimeOffset (rpcmisc.cpp:147)
        info["timeoffset"] = serde_json::json!(divi_primitives::clock::time_offset());
        info["connections"] = serde_json::json!(connections);
        info["proxy"] = serde_json::json!("");
        info["difficulty"] = serde_json::json!(difficulty);
        info["testnet"] = serde_json::json!(matches!(network_type, NetworkType::Testnet));
        info["moneysupply"] = serde_json::json!(self.blockchain.money_supply());
        info["relayfee"] = serde_json::json!(self.blockchain.relay_fee());
        info["staking status"] = serde_json::json!(staking_status_text);
        info["errors"] = serde_json::json!(crate::warnings::status_bar());
        // irondivid's own members, after divid's
        if let Some((_, keypool_oldest, keypool_size)) = wallet_info {
            info["keypoololdest"] = serde_json::json!(keypool_oldest);
            info["keypoolsize"] = serde_json::json!(keypool_size);
            info["paytxfee"] = serde_json::json!(0.0);
        }
        Ok(info)
    }

    /// setmocktime - sets the node's clock on regtest; 0 goes back to the
    /// system time (Divi Core rpcmisc.cpp:526-541, utiltime.cpp)
    fn set_mock_time(&self, params: &Params) -> Result<serde_json::Value, Error> {
        use divi_storage::chain::NetworkType;

        let time = params
            .get_i64(0)
            .ok_or_else(|| RpcError::invalid_params("setmocktime timestamp"))?;
        if !matches!(self.blockchain.chain().network_type(), NetworkType::Regtest) {
            return Err(RpcError::new(
                codes::MISC_ERROR,
                "setmocktime for regression testing (-regtest mode) only",
            )
            .into());
        }
        divi_primitives::clock::set_mock_time(time);
        Ok(serde_json::Value::Null)
    }

    /// setgenerate - mines blocks to the wallet at once (Divi Core
    /// rpcmining.cpp:52-118): exactly one argument, regtest only
    fn set_generate(&self, params: &Params) -> Result<serde_json::Value, Error> {
        use divi_storage::chain::NetworkType;

        if !matches!(self.blockchain.chain().network_type(), NetworkType::Regtest) {
            return Err(RpcError::new(
                codes::METHOD_NOT_FOUND,
                "Method disabled: invalid networks setting (regtest only)",
            )
            .into());
        }
        self.staking.set_generate(params)
    }

    /// generateblock - one block with Divi Core's test options
    /// (rpcmining.cpp:121-210); regtest only, as setgenerate
    fn generate_block(&self, params: &Params) -> Result<serde_json::Value, Error> {
        use divi_storage::chain::NetworkType;

        if !matches!(self.blockchain.chain().network_type(), NetworkType::Regtest) {
            return Err(RpcError::new(
                codes::METHOD_NOT_FOUND,
                "Method disabled: invalid networks setting (regtest only)",
            )
            .into());
        }
        self.staking.generate_block(params)
    }

    /// `getdiaginfo` (diag plan A10): returns node diagnostic state, a safe wallet
    /// summary (counts and magnitude buckets only), optional `pseudonym_map` under a
    /// per-call 32-byte `diag_key`, and optional local-only `known_values` pages (1000/page)
    /// gated by [`Caller::allows_known_values`] (V2, W2, W5).
    fn get_diag_info(&self, params: &Params, caller: Caller) -> Result<serde_json::Value, Error> {
        use hmac::{Hmac, Mac};
        use serde_json::{json, Map, Value};
        use std::collections::BTreeSet;

        let opts: Option<&Map<String, Value>> = match params {
            Params::None => None,
            Params::Object(m) => Some(m),
            Params::Array(a) if a.is_empty() => None,
            Params::Array(a) if a.len() == 1 => match &a[0] {
                Value::Null => None,
                Value::Object(m) => Some(m),
                _ => {
                    return Err(RpcError::invalid_params(
                        "getdiaginfo takes an optional options object",
                    )
                    .into());
                }
            },
            Params::Array(_) => {
                return Err(RpcError::invalid_params(
                    "getdiaginfo takes at most one options object",
                )
                .into());
            }
        };

        let mut diag_key: Option<zeroize::Zeroizing<[u8; 32]>> = None;
        let mut known_values_page: Option<u64> = None;

        if let Some(m) = opts {
            for k in m.keys() {
                if k != "diag_key" && k != "known_values" {
                    return Err(RpcError::invalid_params("unknown getdiaginfo option").into());
                }
            }
            if let Some(v) = m.get("diag_key") {
                if !v.is_null() {
                    // Never echo or log the caller's diag_key value on error
                    let Some(hex_str) = v.as_str() else {
                        return Err(RpcError::invalid_params("invalid diag_key").into());
                    };
                    if hex_str.len() != 64 {
                        return Err(RpcError::invalid_params("invalid diag_key").into());
                    }
                    let mut raw = zeroize::Zeroizing::new([0u8; 32]);
                    if hex::decode_to_slice(hex_str, &mut *raw).is_err() {
                        return Err(RpcError::invalid_params("invalid diag_key").into());
                    }
                    diag_key = Some(raw);
                }
            }
            if let Some(v) = m.get("known_values") {
                if !v.is_null() {
                    let Some(page) = v.as_u64() else {
                        return Err(RpcError::invalid_params("invalid known_values page").into());
                    };
                    known_values_page = Some(page);
                }
            }
        }

        // V2 & W5: check caller locality BEFORE touching known_values or requiring diag_key
        if known_values_page.is_some() && !caller.allows_known_values() {
            return Err(RpcError::invalid_params("known_values is local only").into());
        }

        let (mut base, sent_txids) = match self.diag_info.read().clone() {
            Some(cb) => cb(),
            None => (
                json!({
                    "version": 1,
                    "rpc_in_flight": divi_primitives::diag_rpc::in_flight()
                        .into_iter()
                        .map(|c| json!({
                            "method": c.method,
                            "transport": c.transport.as_str(),
                            "for_ms": c.for_ms,
                        }))
                        .collect::<Vec<_>>(),
                }),
                Vec::new(),
            ),
        };

        let Some(out) = base.as_object_mut() else {
            return Err(RpcError::internal_error("invalid diaginfo payload").into());
        };

        // Safe wallet summary (B2.9: counts, flags, and magnitude buckets only)
        let wallet_section = match self.wallet.wallet_db() {
            Some(w) => {
                let tx_count = w.history_count() as u64;
                let tx_bucket = if tx_count == 0 {
                    "count-0".to_string()
                } else {
                    format!("count-1e{}", tx_count.ilog10())
                };
                json!({
                    "loaded": true,
                    "encrypted": w.is_encrypted(),
                    "encryption_status": w.encryption_status(),
                    "address_count": w.address_count(),
                    "utxo_count": w.utxo_count(),
                    "tx_count_bucket": tx_bucket,
                    "mempool_tx_count": w.mempool_tx_count(),
                    "keypool_size": w.keypool_size(),
                })
            }
            None => json!({ "loaded": false }),
        };
        out.insert("wallet".into(), wallet_section);

        if let Some(Value::Array(not_inc)) = out.get_mut("not_included") {
            not_inc.retain(|v| {
                v.as_str() != Some("wallet section, diag_key pseudonym map, known_values pages")
            });
        }

        if let Some(ref key) = diag_key {
            match divi_primitives::redact::pseudonym_hmacs(key) {
                Some(pmap) => {
                    out.insert(
                        "pseudonym_map".into(),
                        serde_json::to_value(pmap).unwrap_or_else(|_| json!({})),
                    );
                }
                None => {
                    out.insert("pseudonym_map".into(), json!("busy"));
                }
            }
        }

        if let Some(page) = known_values_page {
            let Some(ref key) = diag_key else {
                return Err(RpcError::invalid_params("invalid diag_key").into());
            };
            let mut entries: Vec<Value> = Vec::new();

            if let Some(w) = self.wallet.wallet_db() {
                let mut addrs = BTreeSet::new();
                for a in w.get_addresses() {
                    addrs.insert(a.to_string());
                }
                let mut labels = BTreeSet::new();
                for (a, l) in w.address_book() {
                    if !a.is_empty() {
                        addrs.insert(a);
                    }
                    if !l.is_empty() {
                        labels.insert(l);
                    }
                }
                for (acct, acct_addrs) in w.list_accounts() {
                    if !acct.is_empty() {
                        labels.insert(acct);
                    }
                    for a in acct_addrs {
                        if !a.is_empty() {
                            addrs.insert(a);
                        }
                    }
                }
                for a in addrs {
                    entries.push(json!({ "kind": "address", "value": a }));
                }
                for l in labels {
                    entries.push(json!({ "kind": "label", "value": l }));
                }

                let mut txids = BTreeSet::new();
                let mut own_blocks = BTreeSet::new();
                for tx in w.history_records() {
                    txids.insert(tx.txid.to_string());
                    if matches!(tx.category.as_str(), "stake" | "generate" | "immature") {
                        if let Some(bh) = tx.block_hash {
                            own_blocks.insert(bh.to_string());
                        }
                    }
                }
                for tx in w.unconfirmed_transactions() {
                    txids.insert(tx.txid().to_string());
                }
                for (txid, _) in w.detached_transactions() {
                    txids.insert(txid.to_string());
                }
                for t in txids {
                    entries.push(json!({ "kind": "txid", "value": t }));
                }

                let mut outpoints = BTreeSet::new();
                for u in w.get_utxos() {
                    outpoints.insert(format!("{}:{}", u.txid, u.vout));
                }
                for u in w.received_outputs() {
                    outpoints.insert(format!("{}:{}", u.txid, u.vout));
                }
                for op in outpoints {
                    entries.push(json!({ "kind": "outpoint", "value": op }));
                }

                for bh in own_blocks {
                    entries.push(json!({ "kind": "own_block", "value": bh }));
                }

                let mut vault_vals = BTreeSet::new();
                for v in w.get_all_vaults() {
                    if !v.owner_address.is_empty() {
                        vault_vals.insert(v.owner_address);
                    }
                    if !v.manager_address.is_empty() {
                        vault_vals.insert(v.manager_address);
                    }
                    vault_vals.insert(divi_primitives::hash::Hash256(v.funding_txid).to_string());
                    if !v.vault_script.is_empty() {
                        vault_vals.insert(hex::encode(&v.vault_script));
                    }
                }
                for vv in vault_vals {
                    entries.push(json!({ "kind": "vault", "value": vv }));
                }
            }

            if let Ok(mn) = self.masternode.get_masternode_status(&Params::None) {
                if let (Some(txh), Some(idx)) = (
                    mn.get("txhash").and_then(Value::as_str),
                    mn.get("outputidx").and_then(Value::as_u64),
                ) {
                    if !txh.is_empty() && !txh.bytes().all(|b| b == b'0') {
                        entries.push(json!({
                            "kind": "mn_collateral",
                            "value": format!("{txh}:{idx}"),
                        }));
                    }
                }
            }

            for txid in sent_txids {
                entries.push(json!({ "kind": "sent_txid", "value": txid }));
            }

            let mut env_vars: Vec<(String, String)> = std::env::vars().collect();
            env_vars.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, val) in env_vars {
                if is_excluded_env_name(&name) || val.is_empty() {
                    continue;
                }
                if is_secret_env_name(&name, &val) {
                    let val_bytes = zeroize::Zeroizing::new(val.into_bytes());
                    if val_bytes.len() < 8 {
                        entries.push(json!({
                            "kind": "short_secret_env",
                            "name": name,
                        }));
                    } else {
                        let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&**key)
                            .expect("32-byte HMAC key");
                        mac.update(&val_bytes);
                        let hmac_hex = hex::encode(mac.finalize().into_bytes());
                        let (_, tag) = compute_n1_secret_tag(key, &val_bytes);
                        entries.push(json!({
                            "kind": "secret_env",
                            "name": name,
                            "len": val_bytes.len(),
                            "hmac": hmac_hex,
                            "tag": tag,
                        }));
                    }
                } else if val.len() >= 4 {
                    entries.push(json!({
                        "kind": "env",
                        "name": name,
                        "value": val,
                    }));
                }
            }

            const PAGE_SIZE: usize = 1000;
            let start = (page as usize).saturating_mul(PAGE_SIZE).min(entries.len());
            let end = (start + PAGE_SIZE).min(entries.len());
            let has_more = end < entries.len();
            out.insert(
                "known_values".into(),
                json!({
                    "page": page,
                    "values": &entries[start..end],
                    "has_more": has_more,
                }),
            );
        }

        drop(diag_key);
        Ok(base)
    }

    /// Handle a single RPC request (internal caller)
    pub fn handle_request(&self, request: Request) -> Response {
        self.handle_request_from(request, Caller::internal())
    }

    /// Handle a single RPC request with an explicit [`Caller`] (used by Web UI and Electrum)
    pub fn handle_request_from(&self, request: Request, caller: Caller) -> Response {
        let id = request.id.clone();

        match self.dispatch(&request.method, &request.params, None, caller) {
            Ok(result) => Response::success(id, result),
            Err(Error::Rpc(rpc_err)) => Response::error(id, rpc_err),
            Err(e) => Response::error(id, RpcError::internal_error(e.to_string())),
        }
    }

    /// Dispatch a method call; `amounts` is sendmany's or fundvault's amounts
    /// object with every pair as the request wrote it, when it came as JSON text
    fn dispatch(
        &self,
        method: &str,
        params: &Params,
        amounts: Option<&[(String, serde_json::Value)]>,
        caller: Caller,
    ) -> Result<serde_json::Value, Error> {
        // Divi Core's dispatcher refuses a wallet call without a wallet before
        // the call runs (rpcserver.cpp:1043-1047)
        if WALLET_METHODS.contains(&method) && self.wallet.wallet_db().is_none() {
            return Err(RpcError::new(
                codes::METHOD_NOT_FOUND,
                "Method unavailable due to manually disabled wallet",
            )
            .into());
        }
        // Then safe mode, for the calls Divi Core's table does not mark
        // okSafeMode (rpcserver.cpp:329-465, :1049-1054)
        if SAFE_MODE_FORBIDDEN_METHODS.contains(&method) {
            if let Some(refusal) = crate::warnings::safe_mode_refusal() {
                return Err(RpcError::new(codes::FORBIDDEN_BY_SAFE_MODE, refusal).into());
            }
        }
        // Then the call's own `if (fHelp || params.size() ...)`: a wrong
        // argument count answers -1 with the call's help text
        let encrypted = self.wallet.wallet_db().map(|w| w.is_encrypted());
        if crate::core_help::usage_refused(method, params, encrypted) {
            let help = self.help(&Params::Array(vec![serde_json::json!(method)]))?;
            return Err(RpcError::new(codes::MISC_ERROR, help.as_str().unwrap_or_default()).into());
        }
        // signmessage and setupmasternode check that the wallet is unlocked
        // before they read an argument (rpcwallet.cpp:1385, rpcmasternode.cpp:204)
        if matches!(method, "signmessage" | "setupmasternode") {
            if let Some(wallet) = self.wallet.wallet_db() {
                crate::wallet::ensure_fully_unlocked(&wallet)?;
            }
        }
        rpc_type_check(method, params)?;
        // The wallet passphrase calls check the encryption state before they
        // read an argument (rpcwallet.cpp:2596, :2642, :2715)
        let encrypted = self.wallet.wallet_db().map(|w| w.is_encrypted());
        let state_first = match method {
            "walletpassphrase" | "walletpassphrasechange" => encrypted == Some(false),
            "encryptwallet" => encrypted == Some(true),
            _ => false,
        };
        if !state_first {
            json_spirit_getter_check(method, params)?;
        }
        let cut = cut_int_arguments(method, params);
        let params = cut.as_ref().unwrap_or(params);
        match method {
            // Blockchain methods
            "getblockcount" => self.blockchain.get_block_count(params),
            "getbestblockhash" => self.blockchain.get_best_block_hash(params),
            "getblockhash" => self.blockchain.get_block_hash(params),
            "getblock" => self.blockchain.get_block(params),
            "getblockheader" => self.blockchain.get_block_header(params),
            "getblockchaininfo" => self.blockchain.get_blockchain_info(params),
            "getinfo" => self.get_info(params),
            "getchaintips" => self.blockchain.get_chain_tips(params),
            "invalidateblock" | "reconsiderblock" | "reverseblocktransactions" => {
                let result = self.blockchain.invalidate_block_family(method, params);
                // The active chain may have changed without a block notification
                self.wallet.sync_with_chain();
                result
            }
            "getdifficulty" => self.blockchain.get_difficulty(params),
            "gettxoutsetinfo" => self.blockchain.get_txout_set_info(params),
            "getrawmempool" => self.blockchain.get_raw_mempool(params),
            "prioritisetransaction" => self.blockchain.prioritise_transaction(params),
            "gettxout" => self.blockchain.get_tx_out(params),
            "decodescript" => self.blockchain.decode_script(params),
            "verifychain" => self.blockchain.verifychain(params),
            "getmininginfo" => self.blockchain.getmininginfo(params),

            // Address index methods
            "getaddressdeltas" => self.blockchain.get_address_deltas(params),
            "getaddresstxids" => self.blockchain.get_address_txids(params),
            "getspentinfo" => self.blockchain.get_spent_info(params),
            "getaddressbalance" => self.blockchain.get_address_balance(params),
            "getaddressutxos" => self.blockchain.get_address_utxos(params),

            // Mining/generation methods
            "generateblock" => self.generate_block(params),
            "setgenerate" => self.set_generate(params),

            // Network methods
            "getnetworkinfo" => self
                .network
                .read()
                .get_network_info(params)
                .map(|mut info| {
                    info["relayfee"] = serde_json::json!(self.blockchain.relay_fee());
                    info
                }),
            "getpeerinfo" => self.network.read().get_peer_info(params),
            "getconnectioncount" => self.network.read().get_connection_count(params),
            "ping" => self.network.read().ping(params),
            "getnettotals" => self.network.read().get_net_totals(params),
            "addnode" => self.network.read().add_node(params),
            "getaddednodeinfo" => self.network.read().get_added_node_info(params),
            "setban" => self.network.read().set_ban(params),
            "ban" => self.network.read().ban(params),
            "setmocktime" => self.set_mock_time(params),
            "getinvalid" => self.blockchain.get_invalid(params),
            "listbanned" => self.network.read().list_banned(params),
            "clearbanned" => self.network.read().clear_banned(params),
            "disconnectnode" => self.network.read().disconnect_node(params),
            "getpeerscores" => self.network.read().get_peer_scores(params),

            // Wallet methods
            "getnewaddress" => self.wallet.get_new_address(params),
            "getrawchangeaddress" => self.wallet.get_raw_change_address(params),
            "validateaddress" => self.wallet.validate_address(params),
            "getaddressinfo" => self.wallet.get_address_info(params),
            "getbalance" => self.wallet.get_balance(params),
            "getunconfirmedbalance" => self.wallet.get_unconfirmed_balance(params),
            "getimmaturebalance" => self.wallet.get_immature_balance(params),
            "getwalletinfo" => self.wallet.get_wallet_info(params),
            "listunspent" => self.wallet.list_unspent(params),
            "gettransaction" => self.wallet.get_transaction(params),
            "listtransactions" => self.wallet.list_transactions(params),
            "listsinceblock" => self.wallet.list_since_block(params),
            "walletpassphrase" => self.wallet.wallet_passphrase(params),
            "walletlock" => self.wallet.wallet_lock(params),
            "dumpprivkey" => self.wallet.dump_privkey(params),
            "dumphdinfo" => self.wallet.dump_hd_info(params),
            "importprivkey" => self.wallet.import_privkey(params),
            "rescanblockchain" => self.wallet.rescan_blockchain(params),
            "sendtoaddress" => self.wallet.send_to_address(params),
            "getaddressesbylabel" => self.wallet.get_addresses_by_label(params),
            "listreceivedbyaddress" => self.wallet.list_received_by_address(params),
            "backupwallet" => self.wallet.backup_wallet(params),
            "signmessage" => self.wallet.sign_message(params),
            "verifymessage" => self.wallet.verify_message(params),
            "createmultisig" => self.wallet.create_multisig(params),
            "getaccount" => self.wallet.get_account(params),
            "setaccount" => self.wallet.set_account(params),
            "getaccountaddress" => self.wallet.get_account_address(params),
            "getaddressesbyaccount" => self.wallet.get_addresses_by_account(params),
            "listaccounts" => self.wallet.list_accounts(params),
            "getreceivedbyaccount" => self.wallet.get_received_by_account(params),
            "listreceivedbyaccount" => self.wallet.list_received_by_account(params),
            "sendmany" => self.wallet.send_many_with(params, amounts),
            "sendfrom" => self.wallet.send_from(params),
            "walletpassphrasechange" => self.wallet.wallet_passphrase_change(params),
            "encryptwallet" => self.wallet.encrypt_wallet(params),
            "getreceivedbyaddress" => self.wallet.get_received_by_address(params),
            "importaddress" => self.wallet.import_address(params),
            "addmultisigaddress" => self.wallet.add_multisig_address(params),
            "keypoolrefill" => self.wallet.keypool_refill(params),
            "getkeypoolsize" => self.wallet.get_keypool_size(params),
            "bip38encrypt" => self.wallet.bip38_encrypt(params),
            "bip38decrypt" => self.wallet.bip38_decrypt(params),
            "bip38paperwallet" => self.wallet.bip38_paper_wallet(params),
            "loadwallet" => self.wallet.load_wallet(params),
            "getlotteryblockwinners" => self.blockchain.get_lottery_block_winners(params),
            "allocatefunds" => self.wallet.allocate_funds(params),
            "getpqposture" => self.wallet.get_pq_posture(params),
            "planpqsweep" => self.wallet.plan_pq_sweep(params),

            // Raw transaction methods
            "createrawtransaction" => self.wallet.create_raw_transaction(params),
            "signrawtransaction" => self.wallet.sign_raw_transaction(params),
            "signrawtransactionwithwallet" => self.wallet.sign_raw_transaction(params),
            "signtransactionwithaddresskey" => {
                self.wallet.sign_transaction_with_address_key(params)
            }
            "sendrawtransaction" => self.wallet.send_raw_transaction(params),
            "getrawtransaction" => self.wallet.get_raw_transaction(params),
            "decoderawtransaction" => self.wallet.decode_raw_transaction(params),
            "listlockunspent" => self.wallet.list_lock_unspent(params),
            "lockunspent" => self.wallet.lock_unspent(params),

            // Staking methods
            "getstakingstatus" => self.staking.get_staking_status(params),
            "getmintinginfo" => self.staking.get_minting_info(params),
            "setstaking" => self.staking.set_staking(params),
            "getstakesplitthreshold" => self.staking.get_stake_split_threshold(params),
            "setstakesplitthreshold" => self.staking.set_stake_split_threshold(params),

            // Lite wallet methods (external address queries)
            "getaddresshistory" => self.lite_wallet.read().get_address_history(params),
            "gettxindex" => self.lite_wallet.read().get_tx_index(params),
            "estimatefee" => self.lite_wallet.read().estimate_fee(params),
            "estimatesmartfee" => self.lite_wallet.read().estimate_smart_fee(params),
            "estimatepriority" => self.lite_wallet.read().estimate_priority(params),
            "getmempoolinfo" => self.lite_wallet.read().get_mempool_info(params),
            "validateaddresses" => self.lite_wallet.read().validate_addresses(params),
            "getlitewalletinfo" => self.lite_wallet.read().get_lite_wallet_info(params),

            // Masternode methods
            "getmasternodecount" => self
                .masternode
                .get_masternode_count(params, self.blockchain.chain()),
            "getmasternodestatus" => self.masternode.get_masternode_status(params),
            "getmasternodewinners" => self
                .masternode
                .get_masternode_winners(params, self.blockchain.chain()),
            "listmasternodes" => self
                .masternode
                .list_masternodes(params, self.blockchain.chain()),
            "setupmasternode"
            | "startmasternode"
            | "broadcaststartmasternode"
            | "signmnbroadcast" => {
                use crate::mn_broadcast::MnContext;
                use divi_storage::chain::NetworkType;
                let chain = self.blockchain.chain();
                // setupmasternode's masternode key is the address of the
                // account "reserved-><alias>" (rpcmasternode.cpp:207)
                let account_address = |account: &str| match self.wallet.wallet_db() {
                    Some(wallet) => self.wallet.account_address(&wallet, account, false),
                    None => Err(RpcError::new(codes::WALLET_ERROR, "Wallet disabled!").into()),
                };
                let ctx = MnContext {
                    chain,
                    wallet: self.wallet.wallet_db(),
                    mempool: self.blockchain.mempool(),
                    account_address: Some(&account_address),
                };
                match method {
                    "setupmasternode" => {
                        let port = match chain.network_type() {
                            NetworkType::Mainnet => 51472,
                            NetworkType::Testnet => 51474,
                            _ => 51476,
                        };
                        self.masternode.setup_masternode(params, &ctx, port)
                    }
                    "startmasternode" => self.masternode.start_masternode(params, &ctx),
                    "broadcaststartmasternode" => {
                        self.masternode.broadcast_start_masternode(params, &ctx)
                    }
                    _ => self.masternode.sign_mn_broadcast(params, &ctx),
                }
            }
            "importmnbroadcast" => self.masternode.import_mn_broadcast(params),
            "listmnbroadcasts" => self.masternode.list_mn_broadcasts(params),
            "verifymasternodesetup" => {
                use divi_storage::chain::NetworkType;
                let port = match self.blockchain.chain().network_type() {
                    NetworkType::Mainnet => 51472,
                    NetworkType::Testnet => 51474,
                    _ => 51476,
                };
                self.masternode.verify_masternode_setup(params, port)
            }
            "mnsync" => self.masternode.mnsync(params, self.blockchain.chain()),

            // Spork methods
            "spork" => self.spork.spork(params),

            // Vault methods
            "addvault" => self.wallet.add_vault(params),
            "removevault" => self.wallet.remove_vault(params),
            "getcoinavailability" => self.wallet.get_coin_availability(params),
            "fundvault" => self.wallet.fund_vault_with(params, amounts),
            "debitvaultbyname" => self.wallet.debit_vault_by_name(params),
            "reclaimvaultfunds" => self.wallet.reclaim_vault_funds(params),

            // Logging methods
            "getdiaginfo" => self.get_diag_info(params, caller),
            "getlogconfig" => self.get_log_config(params),
            "setlogconfig" => self.set_log_config_rpc(params),

            // Utility methods
            "help" => self.help(params),
            "stop" => self.stop(params),

            // Unknown method
            _ => Err(RpcError::method_not_found(method).into()),
        }
    }

    /// Help method - list available methods
    fn help(&self, params: &Params) -> Result<serde_json::Value, Error> {
        // Divi Core's help: more than one argument answers its own help text,
        // and the command must be a string (rpcserver.cpp:291-304)
        crate::core_help::check_arguments("help", params, (0, 1), 1)?;
        // An empty command lists them all, as no command does
        let method = params.get_str(0).filter(|m| !m.is_empty());

        if let Some(method) = method {
            // A Divi Core call: its text in this wallet state, or Core's "unknown
            // command" where divid gives none (rpcserver.cpp:256-258, :283-285)
            if crate::core_help::is_core_call(method) {
                let encrypted = self.wallet.wallet_db().map(|w| w.is_encrypted());
                let text = crate::core_help::text_for(method, encrypted)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("help: unknown command: {method}"));
                return Ok(serde_json::Value::String(text));
            }
            // Return help for specific method
            let help = match method {
                // Blockchain
                "getblockcount" => "getblockcount\n\nReturns the number of blocks in the longest blockchain.",
                "getbestblockhash" => "getbestblockhash\n\nReturns the hash of the best (tip) block in the longest blockchain.",
                "getblockhash" => "getblockhash height\n\nReturns hash of block in best-block-chain at height provided.",
                "getblock" => "getblock \"blockhash\" ( verbosity )\n\nIf verbosity is 0 or false, returns hex-encoded data.\nIf verbosity is 1 or true (default), returns a JSON object with the transaction ids.\nIf verbosity is 2, returns a JSON object whose \"tx\" holds each transaction decoded as getrawtransaction <txid> 1 shows it.",
                "getblockheader" => "getblockheader \"blockhash\" ( verbose )\n\nIf verbose is false, returns hex-encoded data.\nIf verbose is true (default), returns a JSON object.",
                "getblockchaininfo" => "getblockchaininfo\n\nReturns an object containing various state info regarding blockchain processing.",
                "getchaintips" => "getchaintips\n\nReturn information about all known tips in the block tree.",
                "getdifficulty" => "getdifficulty\n\nReturns the proof-of-work difficulty as a multiple of the minimum difficulty.",
                "gettxoutsetinfo" => "gettxoutsetinfo\n\nReturns statistics about the unspent transaction output set.",
                "getrawmempool" => "getrawmempool ( verbose )\n\nReturns all transaction ids in memory pool.\n\nArguments:\n1. verbose  (boolean, optional, default=false) true for a json object, false for array of transaction ids",
                "prioritisetransaction" => "prioritisetransaction <txid> <priority delta> <fee delta>\n\nAccepts the transaction into mined blocks at a higher (or lower) priority.",
                "gettxout" => "gettxout \"txid\" n ( include_mempool )\n\nReturns details about an unspent transaction output.",
                "generateblock" => "generateblock ( options )\n\nTry to generate a single block with some extra options (-regtest only).\n\nArguments:\n1. options          (object, optional) extra options for generating the block\n    {\n      \"extratx\" : [\"hex\", ...],   (array of strings, optional) transactions to include as hex\n      \"coinstake\" : \"hex\",        (string, optional) coinstake transaction to use as hex\n      \"ignoreMempool\" : true,       (bool, optional) if set, do not include mempool transactions\n      \"blockBitsShift\" : unsigned (integer, optional) if set, use custom block bits\n    }\n\nResult\nblockhash     (string) hash of the generated block",
                "setgenerate" => "setgenerate numberofblocks\n\nMine blocks to this wallet immediately (-regtest only): proof-of-work up to block 100, proof-of-stake after it.\n\nArguments:\n1. numberofblocks  (numeric, required) How many blocks to mine; below 1 mines none\n\nResult:\n[ \"blockhash\", ... ]  (array) Hashes of the mined blocks",
                "getinfo" => "getinfo\n\nReturns an object containing various state info (version, blocks, connections, difficulty, balance, staking status).",
                "getinvalid" => "getinvalid ( \"all\" )\n\nGet a summary of invalidated outpoints.\n\nArguments:\n1. all   (string, optional) return a full list of outpoints even if they are spent",
                "invalidateblock" => "invalidateblock \"hash\"\n\nPermanently marks a block as invalid, as if it violated a consensus rule.\n\nArguments:\n1. hash   (string, required) the hash of the block to mark as invalid",
                "reconsiderblock" => "reconsiderblock \"hash\"\n\nRemoves invalidity status of a block and its descendants, reconsider them for activation.\nThis can be used to undo the effects of invalidateblock.\n\nArguments:\n1. hash   (string, required) the hash of the block to reconsider",
                "reverseblocktransactions" => "reverseblocktransactions \"hash\"\n\nRolls the block's transactions back out of the coin database and connects them again.\n\nArguments:\n1. hash   (string, required) the hash of the block",
                // Network
                "getnetworkinfo" => "getnetworkinfo\n\nReturns an object containing various state info regarding P2P networking.",
                "getpeerinfo" => "getpeerinfo\n\nReturns data about each connected network node as a json array of objects.",
                "getconnectioncount" => "getconnectioncount\n\nReturns the number of connections to other nodes.",
                "ping" => "ping\n\nRequests that a ping be sent to all other nodes.",
                "getnettotals" => "getnettotals\n\nReturns information about network traffic, including bytes in, bytes out, and current time.",
                "addnode" => "addnode \"node\" \"command\"\n\nAttempts to add or remove a node from the addnode list.",
                "getaddednodeinfo" => "getaddednodeinfo ( \"node\" )\n\nReturns information about the given added node.",
                "setban" => "setban \"ip\" \"add|remove\" ( bantime ) ( absolute )\n\nAttempts add or remove an IP from the banned list.\n\nArguments:\n1. \"ip\"       (string, required) The IP (see getpeerinfo for nodes ip)\n2. \"command\"  (string, required) 'add' to add, 'remove' to remove\n3. bantime    (numeric, optional) Time in seconds (default: 86400)\n4. absolute   (boolean, optional) If set, bantime is absolute timestamp",
                "listbanned" => "listbanned\n\nList all banned IPs/subnets.",
                "clearbanned" => "clearbanned\n\nClear all banned IPs.",
                "disconnectnode" => "disconnectnode \"address\"\n\nDisconnects a peer by address.\n\nArguments:\n1. \"address\"  (string, required) The IP address:port of the node",
                "ban" => "ban [outdated|<ip_address>]\n\nBans the connected peers older than Divi Core 3.0.0.0 ('outdated') or the connected peer with this IP address.\n\nArguments:\n1. \"outdated\" or \"ip_address\"  (string, required) The IP address of a connected peer",
                "setmocktime" => "setmocktime timestamp\n\nSet the local time to given timestamp (-regtest only).\n\nArguments:\n1. timestamp  (integer, required) Unix seconds-since-epoch timestamp",
                "getpeerscores" => "getpeerscores\n\nReturns peer scoring and reliability information for debugging.",
                // Wallet
                "getnewaddress" => "getnewaddress ( \"label\" )\n\nReturns a new Divi address for receiving payments.",
                "getrawchangeaddress" => "getrawchangeaddress\n\nReturns a new Divi address for receiving change.",
                "validateaddress" => "validateaddress \"address\"\n\nReturn information about the given divi address.",
                "getaddressinfo" => "getaddressinfo \"address\"\n\nReturn information about the given divi address.",
                "getbalance" => "getbalance ( minconf )\n\nReturns the total available balance.",
                "getunconfirmedbalance" => "getunconfirmedbalance\n\nReturns the server's total unconfirmed balance.",
                "getimmaturebalance" => "getimmaturebalance\n\nReturns the server's total immature balance.",
                "getwalletinfo" => "getwalletinfo\n\nReturns an object containing various wallet state info.",
                "listunspent" => "listunspent ( minconf maxconf )\n\nReturns array of unspent transaction outputs.",
                "gettransaction" => "gettransaction \"txid\"\n\nGet detailed information about an in-wallet transaction.",
                "listtransactions" => "listtransactions ( count skip )\n\nReturns up to 'count' most recent transactions.",
                "listsinceblock" => "listsinceblock ( \"blockhash\" target_confirmations )\n\nGet all transactions in blocks since block [blockhash], or all transactions if omitted.",
                "walletpassphrase" => "walletpassphrase \"passphrase\" timeout ( stakingOnly )\n\nUnlocks the wallet for 'timeout' seconds (0: until walletlock).\nWith stakingOnly true the keys are only used for staking: sends, signing and key exports are refused.",
                "encryptwallet" => "encryptwallet \"passphrase\"\n\nEncrypts the wallet with 'passphrase'. This is for first time encryption; after that, use walletpassphrasechange. The wallet is left locked, and a private-key or seed operation then needs walletpassphrase first.\n\nArguments:\n1. \"passphrase\"  (string, required) The passphrase to encrypt the wallet with.",
                "walletlock" => "walletlock\n\nLocks the wallet.",
                "dumpprivkey" => "dumpprivkey \"address\"\n\nReveals the private key corresponding to 'address'.",
                "dumphdinfo" => "dumphdinfo\n\nReturns an object containing sensitive private info about this HD wallet.",
                "importprivkey" => "importprivkey \"privkey\" ( \"label\" rescan )\n\nAdds a private key to your wallet.",
                "rescanblockchain" => "rescanblockchain ( start_height stop_height )\n\nRescan the local blockchain for wallet related transactions.\n\nArguments:\n1. start_height  (numeric, optional, default=0) block height where the rescan should start\n2. stop_height   (numeric, optional, default=tip) the last block height that should be scanned",
                "backupwallet" => "backupwallet \"destination\"\n\nSafely copies the wallet to destination, which can be a directory or a path with filename.\n\nArguments:\n1. \"destination\"   (string) The destination directory or file",
                "signmessage" => "signmessage \"diviaddress\" \"message\" ( \"input_format\" \"output_format\" )\n\nSign a message with the private key of an address.\nRequires the wallet to be unlocked if it is encrypted.\n\nArguments:\n1. \"diviaddress\"  (string, required) The divi address to use for the private key.\n2. \"message\"      (string, required) The message to create a signature of.\n3. \"input_format\" (string, optional) ['hex'|'b64'] Message encoding format. Default plaintext\n4. \"output_format\" (string, optional) ['hex'] Signature encoding format. Default base64\n\nResult:\n\"signature\"        (string) The signature of the message encoded in base 64",
                "verifymessage" => "verifymessage \"diviaddress\" \"signature\" \"message\"\n\nVerify a signed message.\n\nArguments:\n1. \"diviaddress\"  (string, required) The divi address to use for the signature.\n2. \"signature\"    (string, required) The signature provided by the signer in base 64 encoding (see signmessage).\n3. \"message\"      (string, required) The message that was signed.\n\nResult:\ntrue|false   (boolean) If the signature is verified or not.",
                "sendtoaddress" => "sendtoaddress \"address\" amount\n\nSend an amount to a given address.",
                "getaddressesbylabel" => "getaddressesbylabel \"label\"\n\nReturns the list of addresses assigned the specified label.",
                "listreceivedbyaddress" => "listreceivedbyaddress ( minconf include_empty )\n\nList balances by receiving address.",
                "createmultisig" => "createmultisig nrequired [\"key\",...]\n\nCreates a multi-signature address with n signature of m keys required.\nReturns a json object with the address and redeemScript.",
                "getaccount" => "getaccount \"address\"\n\nReturns the account associated with the given address.",
                "setaccount" => "setaccount \"address\" \"account\"\n\nSets the account associated with the given address.",
                "getaccountaddress" => "getaccountaddress \"account\"\n\nReturns the current DIVI address for receiving payments to this account.",
                "getaddressesbyaccount" => "getaddressesbyaccount \"account\"\n\nReturns the list of addresses for the given account.",
                "listaccounts" => "listaccounts ( minconf includeWatchonly )\n\nReturns Object that has account names as keys, account balances as values.",
                "getreceivedbyaccount" => "getreceivedbyaccount \"account\" ( minconf )\n\nReturns the total amount received by addresses with <account> in transactions with at least [minconf] confirmations.",
                "listreceivedbyaccount" => "listreceivedbyaccount ( minconf includeempty includeWatchonly )\n\nList balances by account.",
                "sendmany" => "sendmany \"fromaccount\" {\"address\":amount,...} ( minconf \"comment\" [\"address\",...] )\n\nSend multiple times. Amounts are double-precision floating point numbers.\n\nArguments:\n1. \"fromaccount\"  (string, required) The account to send from, can be \"\" for the default\n2. \"amounts\"      (object, required) A json object with addresses and amounts\n    {\n      \"address\":amount (numeric) The address is the key, the amount in DIVI is the value\n      ,...\n    }\n3. minconf         (numeric, optional, default=1) Only use funds with at least this many confirmations\n4. \"comment\"      (string, optional) A comment\n5. subtractfeefrom (array, optional) Addresses to subtract fee from\n\nResult:\n\"transactionid\"   (string) The transaction id for the send. Only 1 transaction is created.",
                "sendfrom" => "sendfrom \"fromaccount\" \"toaddress\" amount ( minconf \"comment\" \"comment-to\" )\n\nSent an amount from an account to a divi address.\n\nArguments:\n1. \"fromaccount\"  (string, required) The name of the account to send funds from\n2. \"toaddress\"    (string, required) The divi address to send funds to\n3. amount          (numeric, required) The amount in DIVI (transaction fee added on top)\n4. \"comment\"      (string, optional) A comment for the transaction\n5. \"comment-to\"   (string, optional) A comment for who you're sending to\n\nResult:\n\"transactionid\"   (string) The transaction id.",
                "walletpassphrasechange" => "walletpassphrasechange \"oldpassphrase\" \"newpassphrase\"\n\nChanges the wallet passphrase from 'oldpassphrase' to 'newpassphrase'.\n\nArguments:\n1. \"oldpassphrase\"  (string) The current passphrase\n2. \"newpassphrase\"  (string) The new passphrase",
                "getreceivedbyaddress" => "getreceivedbyaddress \"address\" ( minconf )\n\nReturns the total amount received by the given address in transactions with at least minconf confirmations.\n\nArguments:\n1. \"address\"  (string, required) The divi address for transactions\n2. minconf     (numeric, optional, default=1) Only include transactions confirmed at least this many times\n\nResult:\namount         (numeric) The total amount in DIVI received at this address.",
                "importaddress" => "importaddress \"address\" ( \"label\" rescan p2sh )\n\nAdds an address or script (in hex) that can be watched as if it were in your wallet but cannot be used to spend.\n\nArguments:\n1. \"address\"  (string, required) The address\n2. \"label\"    (string, optional, default=\"\") An optional label\n3. rescan      (boolean, optional, default=true) Rescan the wallet for transactions\n4. p2sh        (boolean, optional, default=false) Add as P2SH address\n\nNote: This call can take minutes to complete if rescan is true.",
                "addmultisigaddress" => "addmultisigaddress nrequired [\"key\",...] ( \"account\" )\n\nAdd a nrequired-to-sign multisignature address to the wallet.\nEach key is a DIVI address or hex-encoded public key.\nIf 'account' is specified, assign address to that account.\n\nArguments:\n1. nrequired      (numeric, required) The number of required signatures out of the n keys\n2. \"keys\"        (array, required) A json array of divi addresses or hex-encoded public keys\n     [\n       \"address\"  (string) divi address or hex-encoded public key\n       ...,\n     ]\n3. \"account\"     (string, optional) An account to assign the addresses to\n\nResult:\n\"diviaddress\"  (string) A divi address associated with the keys.",
                "keypoolrefill" => "keypoolrefill ( newsize )\n\nFills the keypool.\n\nArguments:\n1. newsize  (numeric, optional, default=100) The new keypool size",
                "getkeypoolsize" => "getkeypoolsize\n\nReturns the number of keys in the keypool.\n\nResult:\n  n    (numeric) The number of pre-generated but unused keys in the keypool",
                "getpqposture" => "getpqposture\n\nReturns a deterministic post-quantum key-exposure report over the active wallet's unspent outputs.",
                "planpqsweep" => "planpqsweep \"destination\" ( fee_per_kb_sat include_unexposed_p2pkh )\n\nPlan a deterministic, voluntary post-quantum or vault sweep over the active wallet's UTXOs without broadcasting or mutating wallet state.\n\nBefore DIP-PQ-3 activation, P2PQPKH and PQ_STAKING_VAULT outputs are not enforced by consensus: any plan that would create or spend them is returned as a read-only estimate (\"signable\": false) with no txid, raw_tx_hex or output scripts. Classical STAKING_VAULT plans stay signable.\n\nArguments:\n1. \"destination\"             (string or object, required) Bech32m P2PQPKH/PQ_STAKING_VAULT address, owner:vault pair, or destination spec object\n2. fee_per_kb_sat            (numeric, optional, default=10000) Fee rate in satoshis per 1,000 virtual bytes\n3. include_unexposed_p2pkh   (boolean, optional, default=true) Whether to include unexposed classical P2PKH outputs",
                "decodescript" => "decodescript \"hexstring\"\n\nDecode a hex-encoded script.\n\nArguments:\n1. \"hexstring\"  (string) the hex encoded script\n\nResult:\n{\n  \"asm\":\"asm\",      (string) Script public key\n  \"hex\":\"hex\",      (string) hex encoded public key\n  \"type\":\"type\",    (string) The output type\n  \"reqSigs\": n,      (numeric) The required signatures\n  \"addresses\": [     (json array of string)\n     \"address\"       (string) divi address\n     ,...\n  ],\n  \"p2sh\":\"address\"   (string) address of P2SH script wrapping this redeem script\n}",
                // Address index
                "getaddressdeltas" => "getaddressdeltas <address>|<addresses> (only_vaults)\n\nReturns all changes for an address (requires addressindex to be enabled).\n\nArguments:\naddress: (string) The base58check encoded address\n\"addresses\": (optional JSON object) An object with fields:\n               (1) '\"addresses\"' (required) array of base58check encoded addresses\n               (2) '\"start\"' (optional field) integer block height to start at\n               (3) '\"end\"' (optional field) integer block height to stop at\n               (4) '\"chainInfo\"' (optional field) bool flag to include chain info\n\"only_vaults\" (boolean, optional) Only return utxos spendable by the specified addresses\n\nResult:\n[\n  {\n    \"satoshis\"  (number) The difference of satoshis\n    \"txid\"  (string) The related txid\n    \"index\"  (number) The related input or output index\n    \"height\"  (number) The block height\n    \"address\"  (string) The base58check encoded address\n  }\n]\n\nExamples:\n> divi-cli getaddressdeltas '{\"addresses\": [\"12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX\"]}'\n> curl --user myusername --data-binary '{\"jsonrpc\": \"1.0\", \"id\":\"curltest\", \"method\": \"getaddressdeltas\", \"params\": [{\"addresses\": [\"12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX\"]}] }' -H 'content-type: text/plain;' http://127.0.0.1:51473/",
                "getaddresstxids" => "getaddresstxids <address>|<addresses> (only_vaults)\n\nReturns the txids for an address(es) (requires addressindex to be enabled).\n\nArguments:\naddress: (string) The base58check encoded address\n\"addresses\": (optional JSON object) An object with fields:\n               (1) '\"addresses\"' (required) array of base58check encoded addresses\n               (2) '\"start\"' (optional field) integer block height to start at\n               (3) '\"end\"' (optional field) integer block height to stop at\n\"only_vaults\" (boolean, optional) Only return utxos spendable by the specified addresses\n\nResult:\n[\n  \"transactionid\"  (string) The transaction id\n  ,...\n]\n\nExamples:\n> divi-cli getaddresstxids '{\"addresses\": [\"12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX\"]}'\n> curl --user myusername --data-binary '{\"jsonrpc\": \"1.0\", \"id\":\"curltest\", \"method\": \"getaddresstxids\", \"params\": [{\"addresses\": [\"12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX\"]}] }' -H 'content-type: text/plain;' http://127.0.0.1:51473/",
                "getspentinfo" => "getspentinfo {txid:,index:}\n\nReturns the txid and index where an output is spent.\n\nArguments:\n{\n  \"txid\" (string) The hex string of the txid\n  \"index\" (number) The start block height\n}\n\nResult:\n{\n  \"txid\"  (string) The transaction id\n  \"index\"  (number) The spending input index\n  ,...\n}\n\nExamples:\n> divi-cli getspentinfo '{\"txid\": \"0437cd7f8525ceed2324359c2d0ba26006d92d856a9c20fa0241106ee5a597c9\", \"index\": 0}'\n> curl --user myusername --data-binary '{\"jsonrpc\": \"1.0\", \"id\":\"curltest\", \"method\": \"getspentinfo\", \"params\": [{\"txid\": \"0437cd7f8525ceed2324359c2d0ba26006d92d856a9c20fa0241106ee5a597c9\", \"index\": 0}] }' -H 'content-type: text/plain;' http://127.0.0.1:51473/",
                // Raw transactions
                "createrawtransaction" => "createrawtransaction [{\"txid\":\"...\",\"vout\":n},...] {\"address\":amount,...}\n\nCreate an unsigned raw transaction.",
                "signrawtransaction" => "signrawtransaction \"hexstring\" ( [{\"txid\":\"id\",\"vout\":n,\"scriptPubKey\":\"hex\",\"redeemScript\":\"hex\"},...] [\"privatekey\",...] sighashtype )\n\nSign the inputs of a raw transaction with wallet keys and merge with the signatures already in it.\nA P2SH input needs its redeemScript, given here or stored in the wallet (addmultisigaddress).\nIf private keys (WIF) are given, only those keys sign, the wallet is not used and need not be unlocked.\n\n4. \"sighashtype\"  (string, optional, default=ALL) The signature hash type. Must be one of\n       \"ALL\"\n       \"NONE\"\n       \"SINGLE\"\n       \"ALL|ANYONECANPAY\"\n       \"NONE|ANYONECANPAY\"\n       \"SINGLE|ANYONECANPAY\"\n\nResult:\n{\n  \"hex\": \"value\",   (string) The raw transaction with signature(s)\n  \"complete\": true|false   (boolean) If the transaction has a complete set of signatures\n}",
                "signrawtransactionwithwallet" => "signrawtransactionwithwallet \"hexstring\" ( [{\"txid\":\"id\",\"vout\":n,\"scriptPubKey\":\"hex\",\"redeemScript\":\"hex\"},...] [\"privatekey\",...] sighashtype )\n\nSign the inputs of a raw transaction with wallet keys and merge with the signatures already in it.\nA P2SH input needs its redeemScript, given here or stored in the wallet (addmultisigaddress).\nIf private keys (WIF) are given, only those keys sign, the wallet is not used and need not be unlocked.\n\n4. \"sighashtype\"  (string, optional, default=ALL) The signature hash type. Must be one of\n       \"ALL\"\n       \"NONE\"\n       \"SINGLE\"\n       \"ALL|ANYONECANPAY\"\n       \"NONE|ANYONECANPAY\"\n       \"SINGLE|ANYONECANPAY\"\n\nResult:\n{\n  \"hex\": \"value\",   (string) The raw transaction with signature(s)\n  \"complete\": true|false   (boolean) If the transaction has a complete set of signatures\n}",
                "signtransactionwithaddresskey" => "signtransactionwithaddresskey \"hexstring\" \"address\" inputindex\n\nSigns one input with the wallet key of an address (SIGHASH_SINGLE) and returns the signature script as asm.\n\nArguments:\n1. \"hexstring\"  (string, required) The transaction hex string\n2. \"address\"    (string, required) The wallet address whose key signs\n3. inputindex    (numeric, required) The input to sign",
                "sendrawtransaction" => "sendrawtransaction \"hexstring\"\n\nSubmit a raw transaction to the network.",
                "getrawtransaction" => "getrawtransaction \"txid\" ( verbose )\n\nReturn the raw transaction data.",
                "decoderawtransaction" => "decoderawtransaction \"hexstring\"\n\nReturn a JSON object representing the serialized transaction.",
                "listlockunspent" => "listlockunspent\n\nReturns list of temporarily unspendable outputs.",
                "lockunspent" => "lockunspent unlock [{\"txid\":\"txid\",\"vout\":n},...]\n\nUpdates list of temporarily unspendable outputs.",
                // Staking
                "getstakingstatus" => "getstakingstatus\n\nReturns an object containing staking information.",
                "getmintinginfo" => "getmintinginfo\n\nReturns detailed staking/minting information.",
                "setstaking" => "setstaking true|false\n\nEnable or disable staking.",
                "getstakesplitthreshold" => "getstakesplitthreshold\n\nReturns the stake split threshold in DIVI (startup value: -stakesplitthreshold, default 20000).",
                "setstakesplitthreshold" => "setstakesplitthreshold value\n\nSet the stake split threshold in whole DIVI for this run: a stake whose value plus reward exceeds it is paid back as two outputs; smaller coins of the same address are combined up to half of it.",
                // Lite wallet (external address queries)
                "getaddressbalance" => "getaddressbalance \"address\" ( minconf )\n\nReturns the balance for an external address.\nDoes not require a local wallet.",
                "getaddressutxos" => "getaddressutxos \"address\"|{\"addresses\":[\"address\",...],\"skip\":n,\"limit\":n} ( only_vaults )\n\nReturns the unspent outputs of addresses from the address index, oldest first: at most limit (default and most 1000) after skipping skip of them.",
                "getaddresshistory" => "getaddresshistory \"address\" ( skip limit )\n\nReturns transaction history for an external address.\nDoes not require a local wallet.",
                "gettxindex" => "gettxindex \"txid\"\n\nReturns block location info for a transaction.",
                "estimatefee" => "estimatefee ( nblocks )\n\nEstimates the fee per kilobyte needed for confirmation in nblocks.",
                "estimatepriority" => "estimatepriority nblocks\n\nDeprecated. Always returns -1.",
                "estimatesmartfee" => "estimatesmartfee ( nblocks )\n\nEstimates the smart fee per kilobyte needed for confirmation.",
                "getmempoolinfo" => "getmempoolinfo\n\nReturns details on the active state of the mempool.",
                "validateaddresses" => "validateaddresses [\"address\",...]\n\nValidates up to 1000 addresses at once.",
                "getlitewalletinfo" => "getlitewalletinfo\n\nReturns info about lite wallet service availability.",
                // Masternode
                "getmasternodecount" => "getmasternodecount\n\nGet masternode count values\n\nResult:\n{\n  \"total\": n,        (numeric) Total masternodes\n  \"stable\": n,       (numeric) Stable count\n  \"obfcompat\": n,    (numeric) Obfuscation Compatible\n  \"enabled\": n,      (numeric) Enabled masternodes\n  \"inqueue\": n       (numeric) Masternodes in queue\n}\n\nExamples:\n> divi-cli getmasternodecount \n> curl --user myusername --data-binary '{\"jsonrpc\": \"1.0\", \"id\":\"curltest\", \"method\": \"getmasternodecount\", \"params\": [] }' -H 'content-type: text/plain;' http://127.0.0.1:51473/",
                "getmasternodestatus" => "getmasternodestatus\n\nPrint masternode status\n\nResult:\n{\n  \"txhash\": \"xxxx\",      (string) Collateral transaction hash\n  \"outputidx\": n,        (numeric) Collateral transaction output index number\n  \"netaddr\": \"xxxx\",     (string) Masternode network address\n  \"addr\": \"xxxx\",        (string) DIVI address for masternode payments\n  \"status\": \"xxxx\",      (string) Masternode status\n  \"message\": \"xxxx\"      (string) Masternode status message\n}\n\nExamples:\n> divi-cli getmasternodestatus \n> curl --user myusername --data-binary '{\"jsonrpc\": \"1.0\", \"id\":\"curltest\", \"method\": \"getmasternodestatus\", \"params\": [] }' -H 'content-type: text/plain;' http://127.0.0.1:51473/",
                "getmasternodewinners" => "getmasternodewinners ( blocks \"filter\" )\n\nPrint the masternode winners for the last n blocks\n\nArguments:\n1. blocks      (numeric, optional) Number of previous blocks to show (default: 10)\n2. filter      (string, optional) Search filter matching MN address\n\nResult (single winner):\n[\n  {\n    \"nHeight\": n,           (numeric) block height\n    \"winner\": {\n      \"address\": \"xxxx\",    (string) DIVI MN Address\n      \"nVotes\": n,          (numeric) Number of votes for winner\n    }\n  }\n  ,...\n]\n\nResult (multiple winners):\n[\n  {\n    \"nHeight\": n,           (numeric) block height\n    \"winner\": [\n      {\n        \"address\": \"xxxx\",  (string) DIVI MN Address\n        \"nVotes\": n,        (numeric) Number of votes for winner\n      }\n      ,...\n    ]\n  }\n  ,...\n]\n\nExamples:\n> divi-cli getmasternodewinners \n> curl --user myusername --data-binary '{\"jsonrpc\": \"1.0\", \"id\":\"curltest\", \"method\": \"getmasternodewinners\", \"params\": [] }' -H 'content-type: text/plain;' http://127.0.0.1:51473/",
                "listmasternodes" => "listmasternodes ( \"filter\" )\n\nGet a ranked list of masternodes\n\nArguments:\n1. \"filter\"    (string, optional) Filter search text. Partial match by txhash, status, or addr.\n\nResult:\n[\n  {\n    \"rank\": n,           (numeric) Masternode Rank (or 0 if not enabled)\n    \"txhash\": \"hash\",    (string) Collateral transaction hash\n    \"outidx\": n,         (numeric) Collateral transaction output index\n    \"status\": s,         (string) Status (ENABLED/EXPIRED/REMOVE/etc)\n    \"addr\": \"addr\",      (string) Masternode DIVI address\n    \"version\": v,        (numeric) Masternode protocol version\n    \"lastseen\": ttt,     (numeric) The time in seconds since epoch (Jan 1 1970 GMT) of the last seen\n    \"activetime\": ttt,   (numeric) The time in seconds since epoch (Jan 1 1970 GMT) masternode has been active\n    \"lastpaid\": ttt,     (numeric) The time in seconds since epoch (Jan 1 1970 GMT) masternode was last paid\n  }\n  ,...\n]\n\nExamples:\n> divi-cli masternodelist \n> curl --user myusername --data-binary '{\"jsonrpc\": \"1.0\", \"id\":\"curltest\", \"method\": \"masternodelist\", \"params\": [] }' -H 'content-type: text/plain;' http://127.0.0.1:51473/",
                "setupmasternode" => "setupmasternode alias txhash outputIndex collateralPubKey ip_address\n\nStarts escrows funds for some purpose.\n\nArguments:\n1. alias\t\t\t    (string, required) Helpful identifier to recognize this masternode later. \n2. txHash              (string, required) Funding transaction hash or bare txid. \n3. outputIndex         (string, required) Output index transaction. \n4. collateralPubkey    (string, required) collateral pubkey. \n5. ip_address          (string, required) Local ip address of this node\n\nResult:\n\"protocol_version\"\t\t\t(string) Protocol version used for serialization.\n\"message_to_sign\"\t\t\t(string) Hex-encoded msg requiring collateral signature.\n\"config_line\"\t\t\t    (string) Configuration data needed in the.\n\"broadcast_data\"\t\t\t    (string) funding transaction id necessary for next step.",
                "startmasternode" => "startmasternode alias\n\nVerifies the escrowed funds for the masternode and returns the necessary info for your and its configuration files.\n\nArguments:\n1. alias\t\t\t(string, required) helpful identifier to recognize this allocation later.\n2. deferRelay  (bool, optional) returns broadcast data to delegate signaling masternode start.\n\nResult:\n\"status\"\t(string) status of masternode",
                "broadcaststartmasternode" => "broadcaststartmasternode hex sig\n\nVerifies the escrowed funds for the masternode and returns the necessary info for your and its configuration files.\n\nArguments:\n1. broadcast_hex\t\t\t (hex, required) hex representation of broadcast data.\n2. appendBroadcastSignature (hex, optional) hex representation of collateral signature.\n\nResult:\n\"status\"\t(string) status of broadcast",
                "signmnbroadcast" => "signmnbroadcast mnhex\n\nStarts escrows funds for some purpose.\n\nArguments:\n1. mnhex\t\t\t    (string, required) Serialized masternode broadcast to be signed. \n\nResult:\n\"broadcast_data\"\t\t\t    (string) Signed broadcast data in serialized format.",
                "importmnbroadcast" => "importmnbroadcast \"broadcast_hex\"\n\nImport a pre-signed masternode broadcast into the wallet.\n\nArguments:\n1. broadcast_hex    (hex, required) hex representation of broadcast data\n\nResult:\ntrue|false          (boolean) true on success",
                "listmnbroadcasts" => "listmnbroadcasts\n\nLists pre-signed masternode broadcasts stored in the wallet\n\nResult:\n[\n  {\n    \"txhash\": \"hash\",    (string) Collateral transaction hash\n    \"outidx\": n,         (numeric) Collateral transaction output index\n    \"broadcast\": \"hex\"   (string) Stored broadcast data as hex string\n  }, ...\n]",
                "verifymasternodesetup" => "verifymasternodesetup ip_address sigtime collateralPubKey masternodePubKey\n\nStarts escrows funds for some purpose.\n\nArguments:\n1. ip_address\t\t\t (string, required) Local ip address of this node. \n2. sigtime              (string, required) Timestamp for signature \n3. collateralPubKey     (string, required) Collateral pubkey \n4. masternodePubKey     (string, required) Masternode pubkey. \n\nResult:\n\"expected_message\"\t\t\t    (bool) Expected masternode-broadcast message",
                "mnsync" => "mnsync \"status|reset\"\n\nReturns the sync status or resets sync.\n\nArguments:\n1. \"mode\"    (string, required) either 'status' or 'reset'\n\nResult ('status' mode):\n{\n  \"IsBlockchainSynced\": true|false,\n  \"timestampOfLastMasternodeListUpdate\": xxxx,\n  \"timestampOfLastMasternodeWinnerUpdate\": xxxx,\n  \"currentMasternodeSyncStatus\": n\n}",
                // Spork
                "spork" => "spork <name> [<value>]\n\nShow or update network sporks.\n\n<name> is the spork name, or 'show' to show all current spork settings, 'active' to show which sporks are active\n<value> is a epoch datetime to enable or disable spork",
                // Utility
                "verifychain" => "verifychain ( numblocks )\n\nVerifies blockchain database.\n\nArguments:\n1. numblocks    (numeric, optional, default=288, 0=all) The number of blocks to check.\n\nResult:\ntrue|false       (boolean) Verified or not",
                "getmininginfo" => "getmininginfo\n\nReturns a json object containing mining-related information.\n\nResult:\n{\n  \"blocks\": nnn,             (numeric) The current block\n  \"currentblocksize\": nnn,   (numeric) The last block size\n  \"difficulty\": xxx.xxxxx    (numeric) The current difficulty\n  \"errors\": \"...\"          (string) Current errors\n  \"pooledtx\": n              (numeric) The size of the mem pool\n  \"chain\": \"xxxx\"         (string) current network name\n}",
                "bip38encrypt" => "bip38encrypt \"diviaddress\" \"passphrase\"\n\nEncrypts a private key with a passphrase using BIP38.\n\nArguments:\n1. \"diviaddress\"   (string, required) The divi address\n2. \"passphrase\"    (string, required) The passphrase\n\nResult:\n\"key\"                (string) The encrypted private key",
                "bip38paperwallet" => "bip38paperwallet \"passphrase\"\n\nCreates a new key that is not stored in the wallet and returns its address and the key encrypted with BIP38.\nRequires the wallet to be unlocked if it is encrypted.\n\nArguments:\n1. \"passphrase\"    (string, required) The passphrase that encrypts the key\n\nResult:\n{\n  \"Address\": \"address\",        (string) The divi address of the new key\n  \"Encrypted Key\": \"key\"       (string) The BIP38 encrypted private key\n}",
                "bip38decrypt" => "bip38decrypt \"bip38key\" \"passphrase\"\n\nDecrypts a BIP38 encrypted private key.\n\nArguments:\n1. \"bip38key\"      (string, required) The encrypted private key\n2. \"passphrase\"    (string, required) The passphrase\n\nResult:\n\"key\"                (string) The decrypted private key in WIF format",
                "loadwallet" => "loadwallet \"filename\"\n\nNot supported by IronDivi: irondivid opens one wallet when it starts and keeps it until it stops. To use another wallet, stop irondivid and start it with --wallet=<wallet directory>. Always returns an error.\n\nArguments:\n1. \"filename\"       (string, required) The wallet that would be loaded.",
                "getlotteryblockwinners" => "getlotteryblockwinners [block_height]\n\nReturns the lottery candidates recorded at a block.\n\nArguments:\n1. block_height    (numeric, optional) The block height (default and maximum: the tip)",
                "allocatefunds" => "allocatefunds purpose alias tier ( \"pay wallet\" ( \"voting wallet\" ) )\n\nAllocates treasury funds for governance purposes.\n\nArguments:\n1. purpose    (string, required) The purpose of allocation\n2. alias      (string, required) Identifier for this allocation",
                // Vault
                "addvault" => "addvault \"<owner_address>:<manager_address>\" funding_txhash\n\nAllows vault manager to accept to stake the indicated vault script.\n\nArguments:\n1. \"<owner_address>:<manager_address>\"  (string, required) Vault representation as a pair of addresses.\n2. \"tx_hash\"  (string, required) The transaction hash to search for the initial funding.",
                "removevault" => "removevault \"<owner_address>:<manager_address>\" ( tx_hash )\n\nAllows vault manager to reject staking the indicated vault script.\n\nArguments:\n1. \"<owner_address>:<manager_address>\"  (string, required) Vault representation as a pair of addresses.\n2. \"tx_hash\"  (string, optional) Ignored; accepted for older IronDivi callers.",
                "getcoinavailability" => "getcoinavailability\n\nReturns available vault funds breakdown by vault type.\n\nResult:\n{\n  \"vaults\": [\n    {\n      \"owner\": \"address\",      (string) Owner address\n      \"manager\": \"address\",    (string) Manager address\n      \"balance\": x.xxx,         (numeric) Balance in DIVI\n      \"balance_sat\": n          (numeric) Balance in satoshis\n    }\n  ],\n  \"total_vaults\": n            (numeric) Total number of vaults\n}",
                "fundvault" => "fundvault \"[owner_address:]manager_address\" amount\n\nSend an amount to a given vault manager address. The amount is a real and is rounded to the nearest 0.00000001\n\nRequires wallet passphrase to be set with walletpassphrase call.\nArguments:\n1. \"[owner_address:]manager_address\" (string, required)\n   \"owner_address\" -> The address of the key owning the vault funds. Needs ':' separator if used.\n   \"manager_address\" -> The divi address owned by the vault manager.\n2. \"amount\"      (numeric, required) The amount in DIVI to send. eg 0.1",
                "debitvaultbyname" => "debitvaultbyname vault-encoding destination amount (feeMode)\n\nWithdraw an amount from a specific vaults to a destination address. The amount is a real and is rounded to the nearest 0.00000001\n\nRequires wallet passphrase to be set with walletpassphrase call.\nArguments:\n1. \"vault-encoding\"  (string, required) The vault encoding to withdraw from.\n2. \"diviaddress\"  (string, required) The divi address of your choosing to send to.\n3. \"amount\"      (numeric, required) The amount in DIVI to move. eg 0.1\n4. \"fee mode\"      (string, optional) The fee + change output calculation mode\n\nResult:\n\"transactionid\"  (string) The transaction id.",
                "reclaimvaultfunds" => "reclaimvaultfunds destination amount (feeMode|metadata) ( \"comment\" \"comment-to\" )\n\nWithdraw an amount from your vaults into a separate address. The amount is a real and is rounded to the nearest 0.00000001\n\nRequires wallet passphrase to be set with walletpassphrase call.\nArguments:\n1. \"diviaddress\"  (string, required) The divi address of your choosing to send to.\n2. \"amount\"      (numeric, required) The amount in DIVI to move. eg 0.1\n\nResult:\n\"transactionid\"  (string) The transaction id.",
                // Logging
                "getdiaginfo" => "getdiaginfo ( options )\n\nReturns redacted node health, in-flight RPCs, lock-wait counters, recent masked RPC errors,\nthread state samples, and a safe wallet summary (counts and magnitude buckets only).\n\nArguments:\n1. options   (object, optional)\n    {\n      \"diag_key\": \"<64-hex>\",   (string, optional) Per-call 32-byte key in hex; returns pseudonym_map HMACs and Zeroizes the key after the call\n      \"known_values\": page       (numeric, optional) 0-based page (1000 entries/page) of wallet and environment values for local diag redaction\n    }\n\nSecurity note:\n`known_values` is served only on the JSON-RPC transport when the peer address is loopback and\nno `Forwarded`, `X-Forwarded-For` or `X-Real-IP` header is present. Note that a reverse proxy\non the same host forwarding remote callers to loopback while stripping those headers appears\nas a local caller (just as it already exposes full RPC).",
                "getlogconfig" => "getlogconfig\n\nReturns the current logging configuration.\n\nResult:\n{\n  \"max_file_size\": n,      (numeric) Maximum log file size in bytes\n  \"max_file_size_mb\": n,   (numeric) Maximum log file size in MB\n  \"max_files\": n,          (numeric) Number of log files to keep\n  \"debug\": true|false,     (boolean) Whether any category writes debug lines\n  \"levels\": \"...\",       (string) The log levels, as a loglevel value\n  \"level\": \"...\",        (string, optional) Overall base log level\n  \"categories\": [...],     (array, optional) Active debug categories\n  \"env_override\": true|false, (boolean, optional) Whether RUST_LOG overrides live changes\n  \"print_to_console\": true|false  (boolean) Whether logging to console\n}",
                "setlogconfig" => "setlogconfig levels | setlogconfig \"level\" ( [\"category\",...] )\n\nChanges the log levels of the running node until it stops (the config file's\nloglevel= and debug= apply again at the next start). File size and count\nneed a restart.\n\nArguments:\n1. levels   (string or boolean, required) A loglevel value: a level for all of\n            IronDivi (off, error, warn, info, debug, trace) and/or\n            category:level pairs, separated by commas; \"default\" for the\n            start-up default. true is every category at debug, false the default.\n            Categories: net, sync, peers, node, mempool, staking, chain, wallet,\n            masternode, spork, rpc, electrum, webui, swap, zmq, daemon\n            Alternatively, pass \"level\" as argument 1 and an array or\n            comma-separated string of debug categories as argument 2.\n\nResult:\n{\n  \"success\": true,\n  \"message\": \"...\",\n  \"levels\": \"...\",   (string) The levels now in force\n  \"debug\": true|false\n}\n\nExamples:\n> irondivi-cli setlogconfig \"info,sync:debug\"\n> irondivi-cli setlogconfig default",
                // Control
                "help" => "help ( \"command\" )\n\nList all commands, or get help for a specified command.",
                "stop" => "stop\n\nStop Divi server.",
                // Divi Core answers an unknown command with text, not an error (rpcserver.cpp:283-285)
                _ => {
                    return Ok(serde_json::Value::String(format!(
                        "help: unknown command: {method}"
                    )))
                }
            };
            Ok(serde_json::Value::String(help.to_string()))
        } else {
            // Return list of all methods
            let methods = vec![
                "== Blockchain ==",
                "getbestblockhash",
                "getblock",
                "getblockchaininfo",
                "getblockcount",
                "getblockhash",
                "getblockheader",
                "getchaintips",
                "invalidateblock",
                "reconsiderblock",
                "reverseblocktransactions",
                "getdifficulty",
                "getinfo",
                "getinvalid",
                "getmininginfo",
                "getrawmempool",
                "gettxout",
                "gettxoutsetinfo",
                "prioritisetransaction",
                "verifychain",
                "",
                "== Address Index ==",
                "getaddressdeltas",
                "getaddresstxids",
                "getspentinfo",
                "",
                "== Generating ==",
                "generateblock",
                "setgenerate",
                "",
                "== Network ==",
                "addnode",
                "clearbanned",
                "disconnectnode",
                "getaddednodeinfo",
                "getconnectioncount",
                "getnetworkinfo",
                "getnettotals",
                "getpeerinfo",
                "getpeerscores",
                "listbanned",
                "ping",
                "setban",
                "ban",
                "",
                "== Wallet ==",
                "addmultisigaddress",
                "allocatefunds",
                "backupwallet",
                "bip38decrypt",
                "bip38encrypt",
                "bip38paperwallet",
                "dumphdinfo",
                "dumpprivkey",
                "getaccount",
                "getaccountaddress",
                "getaddressinfo",
                "getaddressesbylabel",
                "getaddressesbyaccount",
                "getbalance",
                "getimmaturebalance",
                "getlotteryblockwinners",
                "getnewaddress",
                "getpqposture",
                "getrawchangeaddress",
                "getreceivedbyaccount",
                "getreceivedbyaddress",
                "gettransaction",
                "getunconfirmedbalance",
                "getwalletinfo",
                "importaddress",
                "importprivkey",
                "keypoolrefill",
                "getkeypoolsize",
                "listaccounts",
                "listreceivedbyaccount",
                "listreceivedbyaddress",
                "listsinceblock",
                "listtransactions",
                "listunspent",
                "loadwallet",
                "planpqsweep",
                "rescanblockchain",
                "sendfrom",
                "sendmany",
                "sendtoaddress",
                "setaccount",
                "signmessage",
                "validateaddress",
                "encryptwallet",
                "walletlock",
                "walletpassphrase",
                "walletpassphrasechange",
                "",
                "== Util ==",
                "createmultisig",
                "setmocktime",
                "verifymessage",
                "",
                "== Rawtransactions ==",
                "createrawtransaction",
                "decoderawtransaction",
                "decodescript",
                "getrawtransaction",
                "listlockunspent",
                "lockunspent",
                "sendrawtransaction",
                "signrawtransaction",
                "signrawtransactionwithwallet",
                "signtransactionwithaddresskey",
                "",
                "== Staking ==",
                "getmintinginfo",
                "getstakingstatus",
                "getstakesplitthreshold",
                "setstakesplitthreshold",
                "setstaking",
                "",
                "== Lite Wallet ==",
                "estimatefee",
                "estimatepriority",
                "estimatesmartfee",
                "getaddressbalance",
                "getaddresshistory",
                "getaddressutxos",
                "getlitewalletinfo",
                "getmempoolinfo",
                "gettxindex",
                "validateaddresses",
                "",
                "== Masternode ==",
                "broadcaststartmasternode",
                "getmasternodecount",
                "getmasternodestatus",
                "getmasternodewinners",
                "importmnbroadcast",
                "listmasternodes",
                "listmnbroadcasts",
                "mnsync",
                "setupmasternode",
                "signmnbroadcast",
                "startmasternode",
                "verifymasternodesetup",
                "",
                "== Spork ==",
                "spork",
                "",
                "== Vault ==",
                "addvault",
                "debitvaultbyname",
                "fundvault",
                "getcoinavailability",
                "reclaimvaultfunds",
                "removevault",
                "",
                "== Logging ==",
                "getdiaginfo",
                "getlogconfig",
                "setlogconfig",
                "",
                "== Control ==",
                "help",
                "stop",
            ];
            // (category, name) of each call above
            let mut category = "";
            let mut calls = Vec::new();
            for line in methods {
                if let Some(title) = line.strip_prefix("== ").and_then(|l| l.strip_suffix(" ==")) {
                    category = title;
                } else if !line.is_empty() {
                    calls.push((category, line));
                }
            }
            let encrypted = self.wallet.wallet_db().map(|w| w.is_encrypted());
            Ok(serde_json::Value::String(crate::core_help::list(
                &calls, encrypted,
            )))
        }
    }

    /// Stop server: hand off to the node's shutdown path, then answer as Divi Core does
    fn stop(&self, _params: &Params) -> Result<serde_json::Value, Error> {
        let shutdown = self.shutdown.read().clone();
        let Some(shutdown) = shutdown else {
            return Err(
                RpcError::new(codes::MISC_ERROR, "stop is not available on this server").into(),
            );
        };
        info!("RPC stop received, shutting down");
        shutdown();
        // No call is served once the stop has begun, as Divi Core's
        // connections end at ShutdownRequested (rpcserver.cpp:1003)
        self.stopping.send_replace(true);
        // rpcserver.cpp:317
        Ok(serde_json::Value::String(
            "DIVI server stopping".to_string(),
        ))
    }
}

/// Every JSON-RPC method handled by [`RpcServer::dispatch`].
pub const REGISTERED_METHODS: &[&str] = &[
    "addmultisigaddress",
    "addnode",
    "addvault",
    "allocatefunds",
    "backupwallet",
    "ban",
    "bip38decrypt",
    "bip38encrypt",
    "bip38paperwallet",
    "broadcaststartmasternode",
    "clearbanned",
    "createmultisig",
    "createrawtransaction",
    "debitvaultbyname",
    "decoderawtransaction",
    "decodescript",
    "disconnectnode",
    "dumphdinfo",
    "dumpprivkey",
    "encryptwallet",
    "estimatefee",
    "estimatepriority",
    "estimatesmartfee",
    "fundvault",
    "generateblock",
    "getaccount",
    "getaccountaddress",
    "getaddednodeinfo",
    "getaddressbalance",
    "getaddressdeltas",
    "getaddressesbyaccount",
    "getaddressesbylabel",
    "getaddresshistory",
    "getaddressinfo",
    "getaddresstxids",
    "getaddressutxos",
    "getbalance",
    "getbestblockhash",
    "getblock",
    "getblockchaininfo",
    "getblockcount",
    "getblockhash",
    "getblockheader",
    "getchaintips",
    "getcoinavailability",
    "getconnectioncount",
    "getdiaginfo",
    "getdifficulty",
    "getimmaturebalance",
    "getinfo",
    "getinvalid",
    "getkeypoolsize",
    "getlitewalletinfo",
    "getlogconfig",
    "getlotteryblockwinners",
    "getmasternodecount",
    "getmasternodestatus",
    "getmasternodewinners",
    "getmempoolinfo",
    "getmininginfo",
    "getmintinginfo",
    "getnettotals",
    "getnetworkinfo",
    "getnewaddress",
    "getpeerinfo",
    "getpeerscores",
    "getpqposture",
    "getrawchangeaddress",
    "getrawmempool",
    "getrawtransaction",
    "getreceivedbyaccount",
    "getreceivedbyaddress",
    "getspentinfo",
    "getstakesplitthreshold",
    "getstakingstatus",
    "gettransaction",
    "gettxindex",
    "gettxout",
    "gettxoutsetinfo",
    "getunconfirmedbalance",
    "getwalletinfo",
    "help",
    "importaddress",
    "importmnbroadcast",
    "importprivkey",
    "invalidateblock",
    "keypoolrefill",
    "listaccounts",
    "listbanned",
    "listlockunspent",
    "listmasternodes",
    "listmnbroadcasts",
    "listreceivedbyaccount",
    "listreceivedbyaddress",
    "listsinceblock",
    "listtransactions",
    "listunspent",
    "loadwallet",
    "lockunspent",
    "mnsync",
    "ping",
    "planpqsweep",
    "prioritisetransaction",
    "reclaimvaultfunds",
    "reconsiderblock",
    "removevault",
    "rescanblockchain",
    "reverseblocktransactions",
    "sendfrom",
    "sendmany",
    "sendrawtransaction",
    "sendtoaddress",
    "setaccount",
    "setban",
    "setgenerate",
    "setlogconfig",
    "setmocktime",
    "setstakesplitthreshold",
    "setstaking",
    "setupmasternode",
    "signmessage",
    "signmnbroadcast",
    "signrawtransaction",
    "signrawtransactionwithwallet",
    "signtransactionwithaddresskey",
    "spork",
    "startmasternode",
    "stop",
    "validateaddress",
    "validateaddresses",
    "verifychain",
    "verifymasternodesetup",
    "verifymessage",
    "walletlock",
    "walletpassphrase",
    "walletpassphrasechange",
];

/// The calls Divi Core's table does not mark okSafeMode: refused while a
/// warning puts the server in safe mode (rpcserver.cpp:329-465)
pub const SAFE_MODE_FORBIDDEN_METHODS: &[&str] = &[
    "getblockheader",
    "sendrawtransaction",
    "signtransactionwithaddresskey",
    "signrawtransaction",
    "getbalance",
    "getreceivedbyaccount",
    "getreceivedbyaddress",
    "getstakingstatus",
    "gettransaction",
    "getunconfirmedbalance",
    "getwalletinfo",
    "listaccounts",
    "listlockunspent",
    "listreceivedbyaccount",
    "listreceivedbyaddress",
    "listsinceblock",
    "listtransactions",
    "listunspent",
    "sendfrom",
    "sendmany",
    "sendtoaddress",
    "fundvault",
    "reclaimvaultfunds",
    "debitvaultbyname",
    "removevault",
    "addvault",
    "getcoinavailability",
];

/// The calls Divi Core's table marks as needing a wallet (requiresWalletLock or
/// requiresWalletInstance, rpcserver.cpp:329-465); without one they answer
/// -32601 before they run (rpcserver.cpp:1043-1047)
pub const WALLET_METHODS: &[&str] = &[
    "addmultisigaddress",
    "addvault",
    "allocatefunds",
    "backupwallet",
    "bip38decrypt",
    "bip38paperwallet",
    "debitvaultbyname",
    "dumphdinfo",
    "dumpprivkey",
    "encryptwallet",
    "fundvault",
    "generateblock",
    "getaccount",
    "getaccountaddress",
    "getaddressesbyaccount",
    "getbalance",
    "getcoinavailability",
    "getnewaddress",
    "getpqposture",
    "getrawchangeaddress",
    "getreceivedbyaccount",
    "getreceivedbyaddress",
    "getstakingstatus",
    "gettransaction",
    "getunconfirmedbalance",
    "getwalletinfo",
    "importaddress",
    "importprivkey",
    "keypoolrefill",
    "listaccounts",
    "listlockunspent",
    "listreceivedbyaccount",
    "listreceivedbyaddress",
    "listsinceblock",
    "listtransactions",
    "listunspent",
    "loadwallet",
    "lockunspent",
    "planpqsweep",
    "reclaimvaultfunds",
    "removevault",
    "sendfrom",
    "sendmany",
    "sendtoaddress",
    "setaccount",
    "setgenerate",
    "setupmasternode",
    "signmessage",
    "signmnbroadcast",
    "signtransactionwithaddresskey",
    "startmasternode",
    "verifymasternodesetup",
    "walletlock",
    "walletpassphrase",
    "walletpassphrasechange",
];

/// The arguments Divi Core reads with json_spirit's get_str/get_int/get_bool/
/// get_array/get_obj, by position (an argument read as more than one type, or
/// whose type the call checks itself, is left out): a given argument of another JSON type makes the getter throw,
/// -1 "value is type X, expected Y" (json_spirit_value.h:339-349,
/// rpcserver.cpp:1107-1108)
fn core_argument_types(method: &str) -> &'static [(usize, &'static str)] {
    match method {
        // rpcwallet.cpp:1736
        "addmultisigaddress" => &[(2, "str")],
        // rpcnet.cpp:156
        "addnode" => &[(0, "str"), (1, "str")],
        // rpcwallet.cpp:1231
        "addvault" => &[(0, "str"), (1, "str")],
        // rpcmasternode.cpp:63
        "allocatefunds" => &[(0, "str"), (1, "str"), (2, "str")],
        // rpcwallet.cpp:2525
        "backupwallet" => &[(0, "str")],
        // rpcmisc.cpp:65
        "ban" => &[(0, "str")],
        // bip38decrypt, bip38paperwallet, dumpprivkey and importprivkey check
        // that the wallet is unlocked before they read an argument
        // (rpcdump.cpp:59, :184, :262, :309), so they check their own types
        // rpcmasternode.cpp:361
        "broadcaststartmasternode" => &[(0, "str"), (1, "str")],
        // rpcrawtransaction.cpp:361
        "createrawtransaction" => &[(0, "array")],
        // rpcwallet.cpp:1080
        "debitvaultbyname" => &[(0, "str"), (1, "str"), (3, "str")],
        // rpcrawtransaction.cpp:464
        "decoderawtransaction" => &[(0, "str")],
        // rpcrawtransaction.cpp:527
        "decodescript" => &[(0, "str")],
        // rpcwallet.cpp:2692
        "encryptwallet" => &[(0, "str")],
        // rpcmining.cpp:120
        "generateblock" => &[(0, "obj")],
        // rpcwallet.cpp:624
        "getaccount" => &[(0, "str")],
        // rpcwallet.cpp:538
        "getaccountaddress" => &[(0, "str")],
        // rpcnet.cpp:188
        "getaddednodeinfo" => &[(0, "bool"), (1, "str")],
        // rpcwallet.cpp:650
        "getaddressesbyaccount" => &[(0, "str")],
        // rpcwallet.cpp:1554
        // (for "*" it answers before it reads minconf: json_spirit_getter_check)
        "getbalance" => &[(0, "str"), (1, "int"), (2, "bool")],
        // rpcblockchain.cpp:176
        // verbose: IronDivi also takes 0, 1 and 2 (verbosity 2 decodes the
        // transactions), so a number is not refused here
        "getblock" => &[(0, "str")],
        // rpcblockchain.cpp:153
        "getblockhash" => &[(0, "int")],
        // rpcblockchain.cpp:240
        "getblockheader" => &[(0, "str"), (1, "bool")],
        // rpcwallet.cpp:818
        "getcoinavailability" => &[(0, "bool")],
        // rpcwallet.cpp:281
        "getnewaddress" => &[(0, "str")],
        // rpcblockchain.cpp:80
        "getrawmempool" => &[(0, "bool")],
        // rpcrawtransaction.cpp:139
        "getrawtransaction" => &[(1, "int")],
        // getreceivedbyaccount reads minconf before the account, and
        // getreceivedbyaddress minconf only for an address of the wallet: both
        // read their arguments themselves
        // rpcwallet.cpp:2452
        "gettransaction" => &[(0, "str"), (1, "bool")],
        // rpcblockchain.cpp:330
        "gettxout" => &[(0, "str"), (1, "int"), (2, "bool")],
        // rpcserver.cpp:289
        "help" => &[(0, "str")],
        // rpcdump.cpp:105
        "importaddress" => &[(0, "str"), (1, "str"), (2, "bool")],
        // rpcmasternode.cpp:595
        "importmnbroadcast" => &[(0, "str")],
        // rpcblockchain.cpp:612
        "invalidateblock" => &[(0, "str")],
        // rpcwallet.cpp:2544
        "keypoolrefill" => &[(0, "int")],
        // rpcwallet.cpp:2320
        "listaccounts" => &[(0, "int"), (1, "bool")],
        // rpcwallet.cpp:1798-1808
        "listreceivedbyaccount" | "listreceivedbyaddress" => {
            &[(0, "int"), (1, "bool"), (2, "bool")]
        }
        // rpcmasternode.cpp:263
        "listmasternodes" => &[(0, "str")],
        // rpcwallet.cpp:2364
        "listsinceblock" => &[(0, "str"), (1, "int"), (2, "bool")],
        // rpcwallet.cpp:2215
        "listtransactions" => &[(0, "str"), (1, "int"), (2, "int"), (3, "bool")],
        // rpcrawtransaction.cpp:251
        "listunspent" => &[(0, "int"), (1, "int"), (2, "array")],
        // rpcwallet.cpp:524
        "loadwallet" => &[(0, "str")],
        // rpcwallet.cpp:2742
        "lockunspent" => &[(0, "bool"), (1, "array")],
        // rpcmisc.cpp:160
        "mnsync" => &[(0, "str")],
        // rpcmining.cpp:251
        "prioritisetransaction" => &[(0, "str"), (2, "int")],
        // rpcwallet.cpp:1139
        "reclaimvaultfunds" => &[(0, "str"), (2, "str"), (3, "str"), (4, "str")],
        // rpcblockchain.cpp:649
        "reconsiderblock" => &[(0, "str")],
        // rpcwallet.cpp:1192
        "removevault" => &[(0, "str")],
        // rpcblockchain.cpp:577
        "reverseblocktransactions" => &[(0, "str")],
        // rpcwallet.cpp:1606
        "sendfrom" => &[(0, "str"), (1, "str"), (3, "str"), (4, "str")],
        // rpcwallet.cpp:1694
        "sendmany" => &[(0, "str"), (1, "obj"), (2, "str")],
        // rpcrawtransaction.cpp:828
        "sendrawtransaction" => &[(0, "str"), (1, "bool")],
        // rpcwallet.cpp:1306
        "sendtoaddress" => &[(0, "str"), (2, "str"), (3, "str"), (4, "str")],
        // rpcwallet.cpp:586
        "setaccount" => &[(0, "str"), (1, "str")],
        // rpcmining.cpp:52
        "setgenerate" => &[(0, "int")],
        // rpcmisc.cpp:526
        "setmocktime" => &[(0, "int")],
        // rpcmasternode.cpp:183
        "setupmasternode" => &[(0, "str"), (1, "str"), (2, "str"), (3, "str"), (4, "str")],
        // rpcwallet.cpp:1364
        "signmessage" => &[(0, "str"), (1, "str"), (2, "str"), (3, "str")],
        // rpcmasternode.cpp:161
        "signmnbroadcast" => &[(0, "str")],
        // rpcrawtransaction.cpp:602
        "signrawtransaction" => &[(1, "array"), (2, "array"), (3, "str")],
        // rpcrawtransaction.cpp:566
        // (the input index is read before the address, :572 then :586)
        "signtransactionwithaddresskey" => &[(2, "int"), (1, "str")],
        // rpcmisc.cpp:277
        "spork" => &[(0, "str"), (1, "str")],
        // rpcmasternode.cpp:393
        "startmasternode" => &[(0, "str"), (1, "bool")],
        // rpcmisc.cpp:318
        "validateaddress" => &[(0, "str")],
        // rpcblockchain.cpp:404
        "verifychain" => &[(1, "int")],
        // rpcmisc.cpp:485
        "verifymessage" => &[(0, "str"), (1, "str"), (2, "str")],
        // rpcwallet.cpp:2573
        // (the timeout is read after the unlock, by the call: rpcwallet.cpp:2622)
        "walletpassphrase" => &[(0, "str"), (2, "bool")],
        // rpcwallet.cpp:2628
        "walletpassphrasechange" => &[(0, "str"), (1, "str")],
        _ => &[],
    }
}

/// The arguments of `core_argument_types` Divi Core reads with no test for
/// null first, so a null makes the getter throw too: every one of the calls
/// listed first (rpcwallet.cpp:550, :1576-1584, :1752, :1798-1808,
/// :2272-2283, :2342-2348, :2410-2427, :2593-2600; rpcrawtransaction.cpp:206-207,
/// :571-572; rpcblockchain.cpp:418-420), and the account names, addresses,
/// messages and paths of the others, which take them with get_str or
/// AccountFromValue while their comments are read only when not null
/// (rpcwallet.cpp:299, :598-605, :637, :667, :1388-1391, :1422, :1631-1632,
/// :1718-1719, :2536; rpcmisc.cpp:504-506; rpcdump.cpp:132-140)
fn getter_reads_null(method: &str, index: usize) -> bool {
    matches!(
        method,
        "addmultisigaddress"
            | "getaccountaddress"
            | "getbalance"
            | "getrawtransaction"
            | "listaccounts"
            | "listreceivedbyaccount"
            | "listreceivedbyaddress"
            | "listsinceblock"
            | "listtransactions"
            | "signtransactionwithaddresskey"
            | "verifychain"
            | "walletpassphrase"
    ) || matches!(
        (method, index),
        ("getnewaddress", 0)
            | ("setaccount", 0 | 1)
            | ("getaccount", 0)
            | ("getaddressesbyaccount", 0)
            | ("sendfrom", 0 | 1)
            | ("sendmany", 0 | 1)
            | ("signmessage", 0..=3)
            | ("verifymessage", 0..=2)
            | ("backupwallet", 0)
            | ("importaddress", 0..=2)
            // get_bool whenever it is given (rpcwallet.cpp:828)
            | ("getcoinavailability", 0)
    )
}

/// The positional arguments Divi Core reads with json_spirit's get_int(), which
/// cuts an integer to a C++ int (json_spirit_value.h:385-390). Those read with
/// get_int64() (prioritisetransaction, setmocktime, walletpassphrase) are not cut.
fn core_int_arguments(method: &str) -> &'static [usize] {
    match method {
        // Chain calls (rpcblockchain.cpp:168, :369, :418-420; rpclottery.cpp:50;
        // rpcrawtransaction.cpp:207); verifychain's one argument too
        "getblockhash" | "getlotteryblockwinners" => &[0],
        "gettxout" | "getrawtransaction" => &[1],
        "verifychain" => &[0, 1],
        // Raw transaction calls (rpcrawtransaction.cpp:572; rpcmisc.cpp:390,
        // _createmultisig_redeemScript)
        "signtransactionwithaddresskey" => &[2],
        "createmultisig" | "addmultisigaddress" => &[0],
        // Wallet calls (rpcrawtransaction.cpp:290-294; rpcwallet.cpp:1461, :1520,
        // :1582, :1798, :2276-2279, :2343, :2420, :2559-2561)
        "listunspent" => &[0, 1],
        "getreceivedbyaddress" | "getreceivedbyaccount" | "getbalance" => &[1],
        "listreceivedbyaddress" | "listreceivedbyaccount" | "listaccounts" | "keypoolrefill" => {
            &[0]
        }
        "listtransactions" => &[1, 2],
        "listsinceblock" => &[1],
        // Mining (rpcmining.cpp:79)
        "setgenerate" => &[0],
        _ => &[],
    }
}

/// The arguments as Divi Core's handler reads them: each integer of
/// `core_int_arguments` cut to a C++ int. None when nothing changes.
fn cut_int_arguments(method: &str, params: &Params) -> Option<Params> {
    let Params::Array(values) = params else {
        return None;
    };
    let mut cut = values.clone();
    let mut changed = false;
    for &index in core_int_arguments(method) {
        if let Some(v) = cut.get_mut(index) {
            if let Some(n) = crate::protocol::json_spirit_int(v) {
                if v.as_i64() != Some(n) {
                    *v = serde_json::json!(n);
                    changed = true;
                }
            }
        }
    }
    changed.then_some(Params::Array(cut))
}

/// Refuse an argument of the wrong JSON type as json_spirit's getter does. A
/// null is left to the call, as Divi Core mostly reads optional arguments only
/// when they are not null, except for the calls of `getter_reads_null`.
fn json_spirit_getter_check(method: &str, params: &Params) -> Result<(), RpcError> {
    let Params::Array(values) = params else {
        return Ok(());
    };
    // getbalance "*" answers before it reads another argument (rpcwallet.cpp:1576-1577)
    let read = match (method, values.first()) {
        ("getbalance", Some(serde_json::Value::String(account))) if account == "*" => 1,
        _ => usize::MAX,
    };
    for (index, want) in core_argument_types(method) {
        if *index >= read {
            continue;
        }
        let Some(value) = values.get(*index) else {
            continue;
        };
        let got = crate::wallet::json_spirit_type(value);
        if (value.is_null() && !getter_reads_null(method, *index)) || got == *want {
            continue;
        }
        return Err(RpcError::new(
            codes::MISC_ERROR,
            format!("value is type {got}, expected {want}"),
        ));
    }
    Ok(())
}

/// Divi Core's RPCTypeCheck on positional arguments (rpcserver.cpp:195-212)
/// for the calls that run it: each given argument must have the listed type
/// (null too where Core allows it), else -3 "Expected type X, got Y"
fn rpc_type_check(method: &str, params: &Params) -> Result<(), RpcError> {
    let (expected, allow_null): (&[&str], bool) = match method {
        "setmocktime" => (&["int"], false),
        "listunspent" => (&["int", "int", "array"], false),
        "createrawtransaction" => (&["array"], false),
        "decoderawtransaction" | "decodescript" => (&["str"], false),
        "signrawtransaction" | "signrawtransactionwithwallet" => {
            (&["str", "array", "array", "str"], true)
        }
        "sendrawtransaction" => (&["str", "bool"], false),
        "lockunspent" => (&["bool", "array"], false),
        "generateblock" => (&["obj"], true),
        _ => return Ok(()),
    };
    let Params::Array(values) = params else {
        return Ok(());
    };
    for (value, want) in values.iter().zip(expected) {
        let got = crate::wallet::json_spirit_type(value);
        if got != *want && !(allow_null && value.is_null()) {
            return Err(RpcError::new(
                codes::TYPE_ERROR,
                format!("Expected type {want}, got {got}"),
            ));
        }
    }
    Ok(())
}

/// Divi Core's SanitizeString (utilstrencodings.cpp:24-37): only the
/// characters of simple messages, URLs and addresses are kept
fn sanitize_string(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphanumeric() || " .,;_-/:?@()".contains(*c))
        .collect()
}

/// HTTP handler for JSON-RPC requests. Neither the request nor the reply is
/// logged: either can carry a passphrase, private key or seed. Each call's
/// method is, as Divi Core logs it (rpcserver.cpp:893-894).
async fn handle_rpc(
    State(server): State<Arc<RpcServer>>,
    Extension(slots): Extension<Arc<Semaphore>>,
    Extension(grant): Extension<MethodGrant>,
    caller: Option<Extension<Caller>>,
    version: Version,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    let caller = caller.map(|Extension(c)| c).unwrap_or_else(Caller::unknown);
    rpc_reply(server, slots, grant, caller, body, &version, &headers).await
}

/// Run a request and write its reply. Never logs a body or a result: they
/// carry passphrases, private keys and seeds (walletpassphrase, dumpprivkey,
/// dumphdinfo, importprivkey...); the sizes are enough to follow the traffic.
async fn rpc_reply(
    server: Arc<RpcServer>,
    slots: Arc<Semaphore>,
    grant: MethodGrant,
    caller: Caller,
    body: String,
    version: &Version,
    headers: &HeaderMap,
) -> axum::response::Response {
    let Ok(_slot) = slots.acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let (status, reply) = handle_body(server, grant, caller, body).await;
    // No byte counts: a sendrawtransaction request is about twice the raw
    // tx's size, which with the time names the user's tx on chain.
    debug!("RPC request: status {status}");
    if status == StatusCode::FORBIDDEN {
        return crate::http::error_page(StatusCode::FORBIDDEN);
    }
    json_reply(status, reply, version, headers)
}

/// Run a request's calls on the runtime's blocking threads. The calls are
/// synchronous; on a worker thread a long one (keypoolrefill, verifychain)
/// would keep that worker from serving other connections until it ends.
/// Divi Core serves other connections from its other RPC threads meanwhile
/// (rpcserver.cpp:755-757). At most [`MAX_CONCURRENT_REQUESTS`] run at once.
async fn handle_body(
    server: Arc<RpcServer>,
    grant: MethodGrant,
    caller: Caller,
    body: String,
) -> (StatusCode, String) {
    match tokio::task::spawn_blocking(move || {
        server.handle_http_body_with_caller(&grant, caller, &body)
    })
    .await
    {
        Ok(reply) => reply,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        // Cancelled: the runtime is shutting down
        Err(_) => error_reply(
            RpcError::internal_error("RPC server stopping"),
            serde_json::Value::Null,
        ),
    }
}

/// A JSON-RPC reply with Divi Core's headers: application/json, and the
/// connection kept only after a 200 to a request that keeps it
fn json_reply(
    status: StatusCode,
    reply: String,
    version: &Version,
    headers: &HeaderMap,
) -> axum::response::Response {
    let keep = crate::http::keep_alive(*version, headers);
    (
        status,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::CONNECTION,
                crate::http::connection_header(status, keep),
            ),
        ],
        reply,
    )
        .into_response()
}

/// HTTP handler for wallet-specific JSON-RPC requests. The wallet name is not
/// used for routing yet: the server has one wallet, and this path lets
/// multi-wallet clients talk to it.
#[allow(clippy::too_many_arguments)]
async fn handle_wallet_rpc(
    State(server): State<Arc<RpcServer>>,
    Path(wallet_name): Path<String>,
    Extension(slots): Extension<Arc<Semaphore>>,
    Extension(grant): Extension<MethodGrant>,
    caller: Option<Extension<Caller>>,
    version: Version,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    debug!("RPC request for wallet '{}'", sanitize_string(&wallet_name));
    let caller = caller.map(|Extension(c)| c).unwrap_or_else(Caller::unknown);
    // The wallet name is not used for routing yet: the server has one wallet.
    // As handle_rpc, neither the request nor the reply is logged
    rpc_reply(server, slots, grant, caller, body, &version, &headers).await
}

/// Router mounting `/wallet/:wallet_name` without the peer/access middleware,
/// used by integration tests to verify W5 (`Caller::unknown()` refuses `known_values`).
pub fn test_bare_wallet_router(server: Arc<RpcServer>) -> Router {
    Router::new()
        .route(
            "/wallet/:wallet_name",
            post(handle_wallet_rpc).get(handle_wallet_rpc),
        )
        .with_state(server)
        .layer(Extension(Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS))))
        .layer(Extension(MethodGrant::All))
}

/// A reply object as Divi Core writes it (rpcprotocol.cpp JSONRPCReplyObj):
/// "result" (null on error), "error" (null on success), "id", in that order
fn reply_text(outcome: Result<serde_json::Value, RpcError>, id: &serde_json::Value) -> String {
    use crate::protocol::write_core_json;
    let (result, error) = match outcome {
        Ok(result) => (write_core_json(&result), "null".to_string()),
        Err(e) => (
            "null".to_string(),
            write_core_json(&serde_json::json!({"code": e.code, "message": e.message})),
        ),
    };
    format!(
        "{{\"result\":{result},\"error\":{error},\"id\":{}}}",
        write_core_json(id)
    )
}

/// An error reply with Divi Core's HTTP status (rpcserver.cpp ErrorReply):
/// 400 for an invalid request, 404 for an unknown method, else 500
fn error_reply(error: RpcError, id: serde_json::Value) -> (StatusCode, String) {
    let status = match error.code {
        codes::INVALID_REQUEST => StatusCode::BAD_REQUEST,
        codes::METHOD_NOT_FOUND => StatusCode::NOT_FOUND,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, reply_text(Err(error), &id) + "\n")
}

impl RpcServer {
    /// Serve one HTTP JSON-RPC body as Divi Core does (rpcserver.cpp
    /// HTTPReq_JSONRPC): a request object or a batch array; returns the HTTP
    /// status and the reply text.
    pub fn handle_http_body(&self, body_text: &str) -> (StatusCode, String) {
        self.handle_http_body_for(&MethodGrant::All, body_text)
    }

    /// [`Self::handle_http_body`] for a caller limited to `grant`
    /// (-rpcwhitelist): a request or a batch naming a method outside it gets
    /// HTTP 403 with no reply text, and nothing of it runs. A batch over
    /// [`MAX_BATCH_CALLS`] is refused whole as an invalid request.
    pub fn handle_http_body_for(
        &self,
        grant: &MethodGrant,
        body_text: &str,
    ) -> (StatusCode, String) {
        self.handle_http_body_with_caller(grant, Caller::internal(), body_text)
    }

    /// [`Self::handle_http_body_for`] with explicit [`Caller`] tracking for
    /// A10 locality gating and A15 `diag_rpc` recording.
    pub fn handle_http_body_with_caller(
        &self,
        grant: &MethodGrant,
        caller: Caller,
        body_text: &str,
    ) -> (StatusCode, String) {
        use divi_primitives::diag_rpc::{self, Transport};
        use serde_json::Value;
        let record_err = |method: &str, code: i64, msg: &str| {
            if caller.transport == CallerTransport::JsonRpc {
                let w = diag_rpc::begin(method, Transport::JsonRpc);
                w.finish(
                    method,
                    Transport::JsonRpc,
                    caller.peer,
                    caller.authenticated,
                    Some((code, msg)),
                );
            }
        };
        let denied = |r: &Value| match r.get("method") {
            Some(Value::String(m)) if !grant.allows(m) => Some(m.clone()),
            _ => None,
        };
        let forbidden = |method: String| {
            record_err(&method, codes::INVALID_REQUEST as i64, "rpcwhitelist");
            warn!("RPC method {method:?} refused by rpcwhitelist");
            (StatusCode::FORBIDDEN, String::new())
        };
        // divi-cli's byte escapes of non-ASCII text, read as divid reads them
        let body = crate::json_spirit_text::byte_escapes_as_divid(body_text);
        let body = body.as_deref().unwrap_or(body_text);
        // json_spirit's reading: of two equal keys the first counts, but an
        // object keeps both (for sendmany's amounts)
        let tree = match crate::http::parse_json_members(body) {
            Ok(v) => v,
            Err(_) => {
                // The body is not logged: it can carry a passphrase
                debug!("RPC request that is not JSON, {} bytes", body.len());
                let err = RpcError::parse_error();
                record_err("unknown", err.code as i64, &err.message);
                return error_reply(err, Value::Null);
            }
        };
        let request = tree.first_wins();
        match &request {
            Value::Object(_) => {
                if let Some(method) = denied(&request) {
                    return forbidden(method);
                }
                let id = request.get("id").cloned().unwrap_or(Value::Null);
                // Never log a body or a result: they carry passphrases, private
                // keys and seeds. The method name is logged as Divi Core logs it
                // (ThreadRPCServer method=, in execute_json_request).
                match self.execute_json_request(&request, &tree, caller) {
                    Ok(result) => (StatusCode::OK, reply_text(Ok(result), &id) + "\n"),
                    Err(e) => error_reply(e, id),
                }
            }
            Value::Array(requests) => {
                if requests.len() > MAX_BATCH_CALLS {
                    warn!(
                        "RPC batch of {} calls refused (limit {MAX_BATCH_CALLS})",
                        requests.len()
                    );
                    let err = RpcError::invalid_request(format!(
                        "Batch of {} calls is over the limit of {MAX_BATCH_CALLS}",
                        requests.len()
                    ));
                    record_err("unknown", err.code as i64, &err.message);
                    return error_reply(err, Value::Null);
                }
                if let Some(method) = requests.iter().find_map(denied) {
                    return forbidden(method);
                }
                debug!(
                    "RPC batch of {} calls, {} bytes",
                    requests.len(),
                    body.len()
                );
                // JSONRPCExecBatch: every entry answered, the batch itself is 200
                let replies: Vec<String> = requests
                    .iter()
                    .enumerate()
                    .map(|(i, r)| {
                        let id = r.get("id").cloned().unwrap_or(Value::Null);
                        let tree = tree.element(i).expect("the batch's own entry");
                        reply_text(self.execute_json_request(r, tree, caller), &id)
                    })
                    .collect();
                (StatusCode::OK, format!("[{}]\n", replies.join(",")))
            }
            _ => {
                let err = RpcError::new(codes::PARSE_ERROR, "Top-level object parse error");
                record_err("unknown", err.code as i64, &err.message);
                error_reply(err, Value::Null)
            }
        }
    }

    /// Check and run one request object (rpcserver.cpp JSONRequest::parse):
    /// "method" must be a string, "params" an array or absent/null. `tree` is
    /// the same request with every member of its objects.
    fn execute_json_request(
        &self,
        request: &serde_json::Value,
        tree: &crate::http::Json,
        caller: Caller,
    ) -> Result<serde_json::Value, RpcError> {
        use divi_primitives::diag_rpc::{self, Transport};
        use serde_json::Value;

        let raw_method = request
            .as_object()
            .and_then(|o| o.get("method"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");

        // A15: record JSON-RPC calls here so in-flight slots are visible to panic hooks
        // before unwinding and cleared by `Drop for Call` on unwind. Web UI and Electrum
        // record at their own transport boundaries and do not have `CallerTransport::JsonRpc`.
        let watch = (caller.transport == CallerTransport::JsonRpc)
            .then(|| diag_rpc::begin(raw_method, Transport::JsonRpc));

        let outcome: Result<serde_json::Value, RpcError> = (|| {
            let Value::Object(obj) = request else {
                return Err(RpcError::invalid_request("Invalid Request object"));
            };
            let method = match obj.get("method") {
                None | Some(Value::Null) => {
                    return Err(RpcError::invalid_request("Missing method"))
                }
                Some(Value::String(m)) => m,
                Some(_) => return Err(RpcError::invalid_request("Method must be a string")),
            };
            // The method's name only, never its params (rpcserver.cpp:893-894)
            if method != "getblocktemplate" {
                debug!("ThreadRPCServer method={}", sanitize_string(method));
            }
            let params = match obj.get("params") {
                None | Some(Value::Null) => Params::Array(Vec::new()),
                Some(Value::Array(a)) => Params::Array(a.clone()),
                Some(_) => return Err(RpcError::invalid_request("Params must be an array")),
            };
            // sendmany and fundvault read each pair of their amounts object, equal
            // keys included (rpcwallet.cpp parseMultiSendJson, parseFundVaultRPCParameters)
            let amounts = match method.as_str() {
                "sendmany" => tree
                    .member("params")
                    .and_then(|p| p.element(1))
                    .and_then(|a| a.members()),
                "fundvault" => tree
                    .member("params")
                    .and_then(|p| p.element(0))
                    .and_then(|a| a.members()),
                _ => None,
            };
            let dispatched = if caller.transport == CallerTransport::JsonRpc
                && !caller.is_loopback_peer()
            {
                diag_rpc::as_remote(|| self.dispatch(method, &params, amounts.as_deref(), caller))
            } else {
                self.dispatch(method, &params, amounts.as_deref(), caller)
            };
            match dispatched {
                Ok(result) => Ok(result),
                Err(Error::Rpc(e)) => Err(e),
                Err(e) => Err(RpcError::internal_error(e.to_string())),
            }
        })();

        if let Some(w) = watch {
            w.finish(
                raw_method,
                Transport::JsonRpc,
                caller.peer,
                caller.authenticated,
                outcome
                    .as_ref()
                    .err()
                    .map(|e| (e.code as i64, e.message.as_str())),
            );
        }
        outcome
    }
}

/// Build the access-control state for `config`. A malformed `rpcauth`,
/// `rpcwhitelist` or `rpcallowip` entry is an error. A password with no or an
/// empty rpcuser logs in as the user "" (Divi Core's "-rpcuser" + ":" +
/// "-rpcpassword", rpcserver.cpp:655); -rpcallowip subnets parsed as Divi
/// Core's CSubNet (`allowed`) admit their peers as the `access` ones do.
pub fn rpc_access(config: &RpcConfig) -> Result<RpcAccess, Error> {
    RpcAccess::new(
        config.username.as_deref(),
        config.password.as_deref(),
        &config.access,
    )
    .map(|a| a.with_subnets(config.allowed.clone()))
    .map_err(|e| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, e)))
}

/// Create the axum router for RPC, enforcing the checks of [`crate::access`]:
/// peer address (-rpcallowip), `Host` header, `Origin`, then HTTP Basic
/// authentication (rpcuser/rpcpassword or rpcauth) and the caller's method
/// whitelist. Without a password (or rpcauth) every request is refused: the
/// RPC is never served open (irondivid fills in cookie credentials when none
/// are configured, see [`crate::auth_cookie`]). The router must be served with
/// [`ConnectInfo`] (see [`serve`]); without the peer address every request is
/// refused.
pub fn create_router_with_auth(server: Arc<RpcServer>, config: &RpcConfig) -> Router {
    let access = match rpc_access(config) {
        Ok(access) => access,
        Err(e) => {
            error!("Invalid RPC access configuration ({e}): every request will be refused");
            RpcAccess::new(None, None, &AccessConfig::default()).expect("empty config is valid")
        }
    };
    if access.has_credentials() {
        info!("RPC authentication enabled");
    } else {
        error!("RPC has no credentials: every request will be refused");
    }
    let router = build_router(
        server,
        Arc::new(access),
        config.rest,
        config.max_request_size,
    );
    if config.keep_alive {
        return router;
    }
    // -rpckeepalive=0: every reply closes its connection, as Divi Core ends
    // the connection's loop after it (rpcserver.cpp:1014-1017)
    router.layer(middleware::map_response(
        |mut res: axum::response::Response| async move {
            res.headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
            res
        },
    ))
}

fn build_router(
    server: Arc<RpcServer>,
    access: Arc<RpcAccess>,
    rest: bool,
    max_request_size: usize,
) -> Router {
    // At most MAX_CONCURRENT_REQUESTS requests run at once, JSON-RPC and REST
    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
    // /rest/ paths: REST when on, without credentials, as divid
    let rest_paths = crate::rest::router(server.clone(), rest).layer(Extension(slots.clone()));
    let origins: Vec<HeaderValue> = access
        .allowed_origins()
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    // GET is served as POST, as Divi Core reads either (rpcprotocol.cpp:150-152);
    // bodies up to -rpcmaxrequestsize (HTTP 413 above it), never above
    // Divi Core's MAX_SIZE
    let router = Router::new()
        .route("/", post(handle_rpc).get(handle_rpc))
        .route(
            "/wallet/:wallet_name",
            post(handle_wallet_rpc).get(handle_wallet_rpc),
        )
        .with_state(server)
        .layer(Extension(slots))
        .layer(DefaultBodyLimit::max(
            max_request_size.min(crate::http::MAX_BODY),
        ));

    // A declared body above MAX_SIZE is not read: Divi Core parses an empty
    // request, a parse error (rpcprotocol.cpp:218-220, rpcserver.cpp:960-961)
    let router = router.layer(middleware::from_fn(
        |req: HttpRequest, next: Next| async move {
            if crate::http::body_too_large(req.headers()) {
                let err = RpcError::parse_error();
                if let Some(c) = req.extensions().get::<Caller>().copied() {
                    if c.transport == CallerTransport::JsonRpc {
                        divi_primitives::diag_rpc::begin(
                            "?",
                            divi_primitives::diag_rpc::Transport::JsonRpc,
                        )
                        .finish(
                            "?",
                            divi_primitives::diag_rpc::Transport::JsonRpc,
                            c.peer,
                            c.authenticated,
                            Some((err.code as i64, err.message.as_str())),
                        );
                    }
                }
                let (status, reply) = error_reply(err, serde_json::Value::Null);
                return json_reply(status, reply, &req.version(), req.headers());
            }
            next.run(req).await
        },
    ));

    // No credentials means no request can authenticate, never an open server.
    // Wrong credentials are refused after Divi Core's delay (rpcserver.cpp:940-956).
    // The authenticated user's -rpcwhitelist grant goes to the handler.
    let auth = access.clone();
    let router = router.layer(middleware::from_fn(
        move |mut req: HttpRequest, next: Next| {
            let access = auth.clone();
            async move {
                // The header borrows end here: the body is not Sync, so a
                // borrow of the request held across an await is not Send.
                let (user, presented) = {
                    let authorization = req
                        .headers()
                        .get(header::AUTHORIZATION)
                        .map(|v| v.to_str().unwrap_or(""));
                    (access.authenticate(authorization), authorization.is_some())
                };
                match user {
                    Some(user) => {
                        if let Some(c) = req.extensions_mut().get_mut::<Caller>() {
                            c.authenticated = true;
                        }
                        req.extensions_mut().insert(access.grant_for(&user));
                        next.run(req).await
                    }
                    None => {
                        if presented {
                            tokio::time::sleep(crate::http::WRONG_CREDENTIALS_DELAY).await;
                        }
                        crate::http::unauthorized()
                    }
                }
            }
        },
    ));

    // REST outside the credentials
    let router = router.merge(rest_paths);

    // Before the credentials, as Divi Core: GET and POST only, and the JSON-RPC
    // paths only, the query included, or /rest/ when REST is on
    // (rpcserver.cpp:1019-1031)
    let router = router.layer(middleware::from_fn(
        move |req: HttpRequest, next: Next| async move {
            if !crate::http::method_served(req.method()) {
                return crate::http::no_reply();
            }
            let uri = req.uri();
            // The target must be a path: an absolute URI, an authority or
            // "*" closes the connection unanswered too (rpcprotocol.cpp:155-157)
            if uri.scheme().is_some() || uri.authority().is_some() || !uri.path().starts_with('/') {
                return crate::http::no_reply();
            }
            let path = uri.path();
            let rpc_path = path == "/"
                || path
                    .strip_prefix("/wallet/")
                    .is_some_and(|w| !w.is_empty() && !w.contains('/'));
            if rest && path.starts_with("/rest/") {
                return next.run(req).await;
            }
            if uri.query().is_some() || !rpc_path {
                return crate::http::error_page(StatusCode::NOT_FOUND);
            }
            next.run(req).await
        },
    ));

    // First of all, REST included: the peer must be the local host or in
    // -rpcallowip (Divi Core's ClientAllowed, rpcserver.cpp:906-912), and the
    // Host and Origin headers must name allowed ones (DNS rebinding and
    // cross-site requests from a browser). Without the peer address
    // (no ConnectInfo) every request is refused.
    let router = router.layer(middleware::from_fn(
        move |connect: Option<ConnectInfo<SocketAddr>>, mut req: HttpRequest, next: Next| {
            let access = access.clone();
            async move {
                let checked = {
                    let headers = req.headers();
                    let hdr = |name| headers.get(name).and_then(|v| v.to_str().ok());
                    match connect {
                        Some(ConnectInfo(addr)) if access.peer_allowed(addr.ip()) => {
                            if !access.host_allowed(hdr(header::HOST)) {
                                Err(Denial::Host)
                            } else if !access.origin_allowed(hdr(header::ORIGIN)) {
                                Err(Denial::Origin)
                            } else {
                                Ok(Caller::json_rpc(
                                    addr.ip(),
                                    has_proxy_header(headers),
                                    false,
                                ))
                            }
                        }
                        _ => Err(Denial::Peer),
                    }
                };
                match checked {
                    Ok(caller) => {
                        req.extensions_mut().insert(caller);
                        next.run(req).await
                    }
                    Err(denial) => {
                        warn!("RPC request refused: {denial:?}");
                        crate::http::error_page(StatusCode::FORBIDDEN)
                    }
                }
            }
        },
    ));

    // Browsers get CORS headers only for the origins configured with
    // -rpcalloworigin; with none there is no CORS layer, and RPC replies carry
    // no cross-origin headers, as Divi Core sends none
    if origins.is_empty() {
        router
    } else {
        router.layer(
            CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins))
                .allow_methods([Method::POST])
                .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION]),
        )
    }
}

/// Start the RPC server
pub async fn start_server(config: RpcConfig, chain: Arc<Chain>) -> Result<(), Error> {
    let server = Arc::new(RpcServer::new(chain));
    let stopped = server.stopped();
    let app = create_router_with_auth(server, &config);
    serve(&config, app, stopped).await
}

/// Start the RPC server with peer manager
pub async fn start_server_with_peer_manager(
    config: RpcConfig,
    chain: Arc<Chain>,
    peer_manager: Arc<PeerManager>,
) -> Result<(), Error> {
    start_server_with_peer_manager_and_setup(config, chain, peer_manager, |_| {}).await
}

pub async fn start_server_with_peer_manager_and_setup<F>(
    config: RpcConfig,
    chain: Arc<Chain>,
    peer_manager: Arc<PeerManager>,
    setup_callbacks: F,
) -> Result<(), Error>
where
    F: FnOnce(&Arc<RpcServer>),
{
    let server = Arc::new(RpcServer::with_peer_manager(chain, peer_manager));

    setup_callbacks(&server);

    let stopped = server.stopped();
    let app = create_router_with_auth(server, &config);
    serve(&config, app, stopped).await
}

/// Start the RPC server with wallet, peer manager, and optional staker
pub async fn start_server_with_wallet_peer_and_staker<F>(
    config: RpcConfig,
    chain: Arc<Chain>,
    wallet: Arc<WalletDb>,
    peer_manager: Arc<PeerManager>,
    setup_callbacks: F,
) -> Result<(), Error>
where
    F: FnOnce(&Arc<RpcServer>),
{
    let server = Arc::new(RpcServer::with_wallet_and_peer_manager(
        chain,
        wallet,
        peer_manager,
    ));

    // Allow caller to set up callbacks
    setup_callbacks(&server);

    let stopped = server.stopped();
    let app = create_router_with_auth(server, &config);
    serve(&config, app, stopped).await
}

/// Start the RPC server with wallet and peer manager
pub async fn start_server_with_wallet_and_peer_manager(
    config: RpcConfig,
    chain: Arc<Chain>,
    wallet: Arc<WalletDb>,
    peer_manager: Arc<PeerManager>,
) -> Result<(), Error> {
    start_server_with_wallet_peer_and_staker(config, chain, wallet, peer_manager, |_| {}).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::RequestId;
    use divi_storage::{ChainDatabase, ChainParams};
    use std::collections::HashSet;
    use tempfile::tempdir;

    #[test]
    fn registered_methods_matches_dispatch_and_policy_tables() {
        let src = include_str!("server.rs");
        let dispatch_body = src
            .split("\n        match method {")
            .nth(1)
            .and_then(|s| s.split("// Unknown method").next())
            .expect("dispatch match block present");
        let mut dispatched = HashSet::new();
        for line in dispatch_body.lines() {
            if line.starts_with("            \"") || line.starts_with("            | \"") {
                let lhs = line.split("=>").next().unwrap_or("");
                let mut rest = lhs;
                while let Some(start) = rest.find('"') {
                    let after = &rest[start + 1..];
                    let end = after.find('"').expect("closing quote");
                    dispatched.insert(&after[..end]);
                    rest = &after[end + 1..];
                }
            }
        }
        let registered: HashSet<&str> = REGISTERED_METHODS.iter().copied().collect();
        assert_eq!(
            registered.len(),
            REGISTERED_METHODS.len(),
            "duplicate method in REGISTERED_METHODS"
        );
        assert_eq!(
            registered, dispatched,
            "REGISTERED_METHODS drifted from dispatch()"
        );

        for (label, table) in [
            ("WALLET_METHODS", WALLET_METHODS),
            ("SAFE_MODE_FORBIDDEN_METHODS", SAFE_MODE_FORBIDDEN_METHODS),
        ] {
            let mut seen = HashSet::new();
            for &m in table {
                assert!(seen.insert(m), "duplicate {m} in {label}");
                assert!(registered.contains(m), "{m} in {label} is not registered");
            }
        }
    }

    /// Once stop has begun no connection is taken, the call under way is
    /// answered, and the server returns when its connection has closed
    #[tokio::test]
    async fn after_stop_no_connection_is_taken_and_the_call_under_way_is_answered() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let app = Router::new().route(
            "/",
            post(|| async {
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                "done"
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let served = tokio::spawn(serve_listener(vec![listener], app, 4, async move {
            let _ = stopped.await;
        }));
        let request = format!("POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\n\r\n");

        let mut under_way = tokio::net::TcpStream::connect(addr).await.unwrap();
        under_way.write_all(request.as_bytes()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        stop.send(()).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // a new connection is refused, or closed with no reply
        if let Ok(mut late) = tokio::net::TcpStream::connect(addr).await {
            let _ = late.write_all(request.as_bytes()).await;
            let mut buf = Vec::new();
            let _ = late.read_to_end(&mut buf).await;
            assert!(buf.is_empty(), "{}", String::from_utf8_lossy(&buf));
        }

        // the call under way is answered, and its connection then closed
        let mut reply = Vec::new();
        under_way.read_to_end(&mut reply).await.unwrap();
        let reply = String::from_utf8_lossy(&reply);
        assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
        assert!(reply.ends_with("done"), "{reply}");
        tokio::time::timeout(std::time::Duration::from_secs(5), served)
            .await
            .expect("the server returns once its connections have closed")
            .unwrap();
    }

    /// A connection that sends nothing gives its slot back when the header
    /// wait ends, and the connection queued behind it is served
    #[tokio::test]
    async fn a_silent_connection_gives_its_slot_to_the_next_one() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let app = Router::new().route("/", post(|| async { "done" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let policy = ConnectionPolicy {
            header_timeout: std::time::Duration::from_millis(300),
            ..ConnectionPolicy::default()
        };
        tokio::spawn(serve_listener_with(
            vec![listener],
            app,
            1,
            policy,
            std::future::pending(),
        ));
        let silent = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let mut next = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        next.write_all(request.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            next.read_to_end(&mut reply),
        )
        .await
        .expect("served once the silent connection timed out")
        .unwrap();
        let reply = String::from_utf8_lossy(&reply);
        assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
        drop(silent);
    }

    /// A request body that stops coming ends its request instead of holding
    /// the slot
    #[tokio::test]
    async fn a_stalled_request_body_ends_the_request() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let app = Router::new().route(
            "/",
            post(|body: String| async move { body.len().to_string() }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let policy = ConnectionPolicy {
            stall_timeout: std::time::Duration::from_millis(300),
            ..ConnectionPolicy::default()
        };
        tokio::spawn(serve_listener_with(
            vec![listener],
            app,
            1,
            policy,
            std::future::pending(),
        ));
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!("POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 100\r\n\r\nabc");
        client.write_all(head.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.read_to_end(&mut reply),
        )
        .await
        .expect("the connection ends once the body stalls")
        .unwrap();
        let reply = String::from_utf8_lossy(&reply);
        assert!(!reply.contains("200 OK"), "{reply}");
    }

    /// A JSON null where Divi Core reads an account name, an address or a
    /// message with get_str is refused as its getter refuses it; a null
    /// comment, read only when not null, is not
    #[test]
    fn null_text_is_refused_where_divid_reads_it() {
        let p = |v: serde_json::Value| Params::Array(v.as_array().unwrap().clone());
        let addr = "yCCufdT3MD8pu8RZopRAxerr65YRHiUbH2";
        let refused = |method: &str, params: serde_json::Value, want: &str| {
            let err = json_spirit_getter_check(method, &p(params.clone()))
                .expect_err(&format!("{method} {params}"));
            assert_eq!(err.code, codes::MISC_ERROR, "{method} {params}");
            assert_eq!(err.message, format!("value is type null, expected {want}"));
        };
        refused("getnewaddress", serde_json::json!([null]), "str");
        refused("setaccount", serde_json::json!([addr, null]), "str");
        refused("getaccount", serde_json::json!([null]), "str");
        refused("getaddressesbyaccount", serde_json::json!([null]), "str");
        refused("sendfrom", serde_json::json!([null, addr, 1]), "str");
        refused("sendmany", serde_json::json!([null, {addr: 1}]), "str");
        refused("sendmany", serde_json::json!(["", null]), "obj");
        refused("signmessage", serde_json::json!([addr, null]), "str");
        refused(
            "verifymessage",
            serde_json::json!([addr, "sig", null]),
            "str",
        );
        refused("backupwallet", serde_json::json!([null]), "str");
        // Comments are read only when they are not null (rpcwallet.cpp:1336,
        // :1639-1642, :1722)
        for (method, params) in [
            (
                "sendtoaddress",
                serde_json::json!([addr, 1, null, null, null]),
            ),
            ("sendfrom", serde_json::json!(["", addr, 1, null, null])),
            ("sendmany", serde_json::json!(["", {addr: 1}, null])),
        ] {
            assert!(
                json_spirit_getter_check(method, &p(params.clone())).is_ok(),
                "{method} {params}"
            );
        }
    }

    /// -rpcallowip values as Divi Core's CSubNet reads them
    #[test]
    fn rpcallowip_subnets_are_divi_core_s() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let one = Subnet::parse("1.2.3.4").unwrap();
        assert!(one.contains(ip("1.2.3.4")) && !one.contains(ip("1.2.3.5")));
        let cidr = Subnet::parse("10.0.0.0/8").unwrap();
        assert!(cidr.contains(ip("10.9.8.7")) && !cidr.contains(ip("11.0.0.1")));
        let mask = Subnet::parse("192.168.1.0/255.255.255.0").unwrap();
        assert!(mask.contains(ip("192.168.1.200")) && !mask.contains(ip("192.168.2.1")));
        // An IPv4 client reaching a dual-stack socket comes as ::ffff:a.b.c.d
        assert!(cidr.contains(ip("::ffff:10.1.1.1")));
        let v6 = Subnet::parse("fe80::/10").unwrap();
        assert!(v6.contains(ip("fe80::1")) && !v6.contains(ip("10.0.0.1")));
        for bad in ["", "1.2.3", "1.2.3.4/33", "1.2.3.4/x", "host.example"] {
            assert!(Subnet::parse(bad).is_none(), "{bad}");
        }
        let [lo4, lo6] = Subnet::loopback();
        assert!(lo4.contains(ip("127.0.0.53")) && lo6.contains(ip("::1")));
    }

    fn create_test_server() -> (Arc<RpcServer>, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let chain = Arc::new(Chain::new(db, ChainParams::default()).unwrap());
        let server = Arc::new(RpcServer::new(chain));
        (server, dir)
    }

    /// Run `f` with every log event, at any level, written to the returned buffer.
    fn capture_logs(f: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Buf(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let bytes = buf.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn node04_rpc_bodies_and_results_are_never_logged() {
        let (server, _dir) = create_test_server();
        let secret = "correct-horse-battery-staple-4f2a";
        let logs = capture_logs(|| {
            // A call, a batch, and bodies that fail to parse, all carrying the secret
            for body in [
                format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"walletpassphrase","params":["{secret}",60]}}"#
                ),
                format!(
                    r#"[{{"jsonrpc":"2.0","id":1,"method":"encryptwallet","params":["{secret}"]}}]"#
                ),
                format!(r#"{{"jsonrpc":"2.0","id":1,"method":["{secret}"]}}"#),
                format!(r#"{{"method":"walletpassphrase","params":["{secret}"#),
            ] {
                let _ = server.handle_http_body_for(&MethodGrant::All, &body);
            }
        });
        assert!(logs.contains("RPC"), "the calls are still logged: {logs}");
        assert!(!logs.contains(secret), "a secret reached the log: {logs}");
    }

    #[test]
    fn test_getblockcount_empty_chain() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "getblockcount".to_string(),
            params: Params::None,
        };

        let response = server.handle_request(request);
        assert!(response.result.is_some());
        assert_eq!(response.result.unwrap(), serde_json::json!(0));
    }

    #[test]
    fn test_method_not_found() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "nonexistent".to_string(),
            params: Params::None,
        };

        let response = server.handle_request(request);
        assert!(response.error.is_some());
        assert_eq!(
            response.error.unwrap().code,
            crate::error::codes::METHOD_NOT_FOUND
        );
    }

    #[test]
    fn test_help() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "help".to_string(),
            params: Params::None,
        };

        let response = server.handle_request(request);
        assert!(response.result.is_some());
        let help = response.result.unwrap();
        assert!(help.as_str().unwrap().contains("getblockcount"));
    }

    #[test]
    fn test_help_specific_method() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "help".to_string(),
            params: Params::Array(vec![serde_json::json!("getblockcount")]),
        };

        let response = server.handle_request(request);
        assert!(response.result.is_some());
        let help = response.result.unwrap();
        assert_eq!(help.as_str(), crate::core_help::text("getblockcount"));
    }

    #[test]
    fn test_getblockchaininfo() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "getblockchaininfo".to_string(),
            params: Params::None,
        };

        let response = server.handle_request(request);
        assert!(response.result.is_some());
        let info = response.result.unwrap();
        assert_eq!(info["chain"], "main");
        assert_eq!(info["blocks"], 0);
    }

    // ============================================================
    // MISSING TESTS: error codes, request parsing, method dispatch
    // ============================================================

    #[test]
    fn test_error_code_method_not_found_is_minus_32601() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "thisMethodDoesNotExist".to_string(),
            params: Params::None,
        };

        let response = server.handle_request(request);
        assert!(response.error.is_some());
        assert_eq!(response.error.unwrap().code, -32601);
    }

    #[test]
    fn test_error_code_invalid_params_value() {
        use crate::error::codes;
        assert_eq!(codes::INVALID_REQUEST, -32600);
        assert_eq!(codes::METHOD_NOT_FOUND, -32601);
        assert_eq!(codes::INVALID_PARAMS, -32602);
        assert_eq!(codes::INTERNAL_ERROR, -32603);
    }

    #[test]
    fn test_request_parsing_null_id() {
        let json = r#"{"jsonrpc":"2.0","id":null,"method":"getblockcount","params":[]}"#;
        let req: Request = serde_json::from_str(json).unwrap();
        assert_eq!(req.id, RequestId::Null);
        assert_eq!(req.method, "getblockcount");
    }

    #[test]
    fn test_request_parsing_string_id() {
        let json = r#"{"jsonrpc":"2.0","id":"myreq","method":"getblockcount","params":[]}"#;
        let req: Request = serde_json::from_str(json).unwrap();
        assert_eq!(req.id, RequestId::String("myreq".to_string()));
    }

    #[test]
    fn test_request_parsing_no_params_field() {
        // params field is optional in JSON-RPC 2.0
        let json = r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount"}"#;
        let req: Request = serde_json::from_str(json).unwrap();
        assert_eq!(req.method, "getblockcount");
        assert!(req.params.is_empty());
    }

    #[test]
    fn test_method_dispatch_getblockcount() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "getblockcount".to_string(),
            params: Params::None,
        };

        let response = server.handle_request(request);
        assert!(response.error.is_none());
        assert!(response.result.is_some());
    }

    fn call(server: &RpcServer, method: &str, params: Params) -> Response {
        server.handle_request(Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: method.to_string(),
            params,
        })
    }

    #[test]
    fn stop_calls_the_shutdown_hook() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (server, _dir) = create_test_server();
        // No hook: refuse instead of claiming to stop
        assert!(call(&server, "stop", Params::None).error.is_some());

        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        server.set_shutdown_callback(Arc::new(move || {
            seen.fetch_add(1, Ordering::SeqCst);
        }));
        let r = call(&server, "stop", Params::None);
        assert_eq!(r.result, Some(serde_json::json!("DIVI server stopping")));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_getinfo_parity_fields() {
        let (server, _dir) = create_test_server();
        let r = call(&server, "getinfo", Params::None).result.unwrap();
        assert!(r["version"].is_string());
        assert!(r["moneysupply"].is_number());
        // No wallet on this server: no wallet members (rpcmisc.cpp:139-144)
        assert!(r.get("walletversion").is_none());
    }

    #[test]
    fn test_getinvalid_constant() {
        let (server, _dir) = create_test_server();
        let r = call(&server, "getinvalid", Params::None).result.unwrap();
        assert_eq!(r[0]["total_unspent"], serde_json::json!("0.00"));
    }

    #[test]
    fn test_setmocktime_is_regtest_only() {
        let (server, _dir) = create_test_server();
        let resp = call(
            &server,
            "setmocktime",
            Params::Array(vec![serde_json::json!(1)]),
        );
        assert_eq!(
            resp.error.unwrap().message,
            "setmocktime for regression testing (-regtest mode) only"
        );
        assert_eq!(divi_primitives::clock::mock_time(), 0);
    }

    #[test]
    fn test_setgenerate_is_regtest_only() {
        let (server, _dir) = create_test_server();
        let resp = call(
            &server,
            "setgenerate",
            Params::Array(vec![serde_json::json!(1)]),
        );
        assert_eq!(resp.error.unwrap().code, -32601);
    }

    #[test]
    fn test_ban_without_matching_peer_is_not_fatal() {
        let (server, _dir) = create_test_server();
        let resp = call(
            &server,
            "ban",
            Params::Array(vec![serde_json::json!("1.2.3.4")]),
        );
        // dispatched (not -32601 method-not-found), whatever the network state
        assert!(resp.error.is_none_or(|e| e.code != -32601));
    }

    #[test]
    fn test_method_dispatch_getnetworkinfo() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "getnetworkinfo".to_string(),
            params: Params::None,
        };

        let response = server.handle_request(request);
        assert!(response.error.is_none());
        assert!(response.result.is_some());
    }

    #[test]
    fn test_method_dispatch_getmempoolinfo() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "getmempoolinfo".to_string(),
            params: Params::None,
        };

        let response = server.handle_request(request);
        assert!(response.error.is_none());
        assert!(response.result.is_some());
    }

    #[test]
    fn test_method_dispatch_getstakingstatus() {
        // getstakingstatus requires a staking callback to be set; without one it returns an error
        // (that is the correct behavior — not a method-not-found error)
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "getstakingstatus".to_string(),
            params: Params::None,
        };

        let response = server.handle_request(request);
        // Without a staking callback registered, the method returns an error
        // but it IS a registered method (not -32601 method-not-found)
        if let Some(err) = response.error {
            // Without a wallet Divi Core answers -32601 "Method unavailable
            // due to manually disabled wallet", not "Method not found"
            assert_ne!(
                err.message, "Method not found",
                "Should not be method-not-found"
            );
        }
        // It either succeeded (if a default is available) or errored with a non-method-not-found code
    }

    #[test]
    fn test_help_lists_all_methods() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "help".to_string(),
            params: Params::None,
        };

        let response = server.handle_request(request);
        assert!(response.result.is_some());
        let help_text = response.result.unwrap();
        let help_str = help_text.as_str().unwrap();

        // All major methods should be listed
        assert!(help_str.contains("getblockcount"));
        assert!(help_str.contains("getblockchaininfo"));
        assert!(help_str.contains("getnetworkinfo"));
        assert!(help_str.contains("help"));
    }

    #[test]
    fn test_help_unknown_method_answers_like_core() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "help".to_string(),
            params: Params::Array(vec![serde_json::json!("nonexistentmethod")]),
        };

        let response = server.handle_request(request);
        // Divi Core answers with text, not an error
        assert!(response.error.is_none());
        assert_eq!(
            response.result,
            Some(serde_json::json!(
                "help: unknown command: nonexistentmethod"
            ))
        );
    }

    #[test]
    fn test_response_id_is_preserved() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(42),
            method: "getblockcount".to_string(),
            params: Params::None,
        };

        let response = server.handle_request(request);
        assert_eq!(response.id, RequestId::Number(42));
    }

    #[test]
    fn test_response_jsonrpc_version_is_2_0() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "getblockcount".to_string(),
            params: Params::None,
        };

        let response = server.handle_request(request);
        assert_eq!(response.jsonrpc, "2.0");
    }

    #[test]
    fn test_error_response_has_no_result() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "unknownmethod".to_string(),
            params: Params::None,
        };

        let response = server.handle_request(request);
        assert!(response.error.is_some());
        assert!(response.result.is_none());
    }

    /// The logged method name keeps only SanitizeString's characters
    #[test]
    fn test_sanitize_string_as_divid() {
        assert_eq!(sanitize_string("walletpassphrase"), "walletpassphrase");
        assert_eq!(sanitize_string("a\nb<c>&d\"e'"), "abcde");
        assert_eq!(sanitize_string("x .,;_-/:?@()9"), "x .,;_-/:?@()9");
        assert_eq!(sanitize_string("é\u{0}"), "");
    }

    #[test]
    fn test_success_response_has_no_error() {
        let (server, _dir) = create_test_server();
        let request = Request {
            jsonrpc: "2.0".to_string(),
            id: RequestId::Number(1),
            method: "getblockcount".to_string(),
            params: Params::None,
        };

        let response = server.handle_request(request);
        assert!(response.result.is_some());
        assert!(response.error.is_none());
    }

    #[test]
    fn test_rpc_error_construction() {
        use crate::error::{codes, RpcError};

        let err = RpcError::method_not_found("testmethod");
        assert_eq!(err.code, codes::METHOD_NOT_FOUND);
        // worded as Divi Core: the method name is not repeated
        assert_eq!(err.message, "Method not found");

        let err = RpcError::invalid_params("bad param");
        assert_eq!(err.code, codes::MISC_ERROR);

        let err = RpcError::invalid_request("bad request");
        assert_eq!(err.code, codes::INVALID_REQUEST);

        let err = RpcError::internal_error("oops");
        assert_eq!(err.code, codes::MISC_ERROR);

        let err = RpcError::parse_error();
        assert_eq!(err.code, codes::PARSE_ERROR);
        assert_eq!(err.code, -32700);
    }

    /// Whether `authorization` logs in with the credentials `user`:`password`
    fn basic_auth_matches(authorization: Option<&str>, user: &str, password: &str) -> bool {
        RpcAccess::new(Some(user), Some(password), &AccessConfig::default())
            .unwrap()
            .authenticate(authorization)
            .is_some()
    }

    #[test]
    fn basic_auth_accepts_only_the_configured_credentials() {
        use base64::Engine;
        let enc = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let basic = |s: &str| format!("Basic {}", enc(s));
        assert!(basic_auth_matches(
            Some(&basic("alice:s3cret")),
            "alice",
            "s3cret"
        ));
        assert!(!basic_auth_matches(None, "alice", "s3cret"));
        assert!(!basic_auth_matches(
            Some(&basic("alice:wrong")),
            "alice",
            "s3cret"
        ));
        assert!(!basic_auth_matches(
            Some(&basic("bob:s3cret")),
            "alice",
            "s3cret"
        ));
        assert!(!basic_auth_matches(
            Some(&basic("alice:s3cretX")),
            "alice",
            "s3cret"
        ));
        let bearer = format!("Bearer {}", enc("alice:s3cret"));
        assert!(!basic_auth_matches(Some(&bearer), "alice", "s3cret"));
        assert!(!basic_auth_matches(
            Some("Basic !!notbase64"),
            "alice",
            "s3cret"
        ));
    }

    #[test]
    fn credentials_need_a_password() {
        let mut config = RpcConfig::default();
        assert!(!rpc_access(&config).unwrap().has_credentials());
        config.username = Some("alice".into());
        assert!(!rpc_access(&config).unwrap().has_credentials());
        config.password = Some("".into());
        assert!(!rpc_access(&config).unwrap().has_credentials());
        config.password = Some("s3cret".into());
        assert!(rpc_access(&config).unwrap().has_credentials());
    }

    /// divid with rpcpassword and no rpcuser takes the login ":<password>"
    /// (rpcserver.cpp:655), which divi-cli sends with only a password set
    #[tokio::test]
    async fn password_without_user_logs_in_with_an_empty_user() {
        for user in [None, Some("")] {
            let (server, _dir) = create_test_server();
            let config = RpcConfig {
                username: user.map(String::from),
                password: Some("s3cret".into()),
                ..RpcConfig::default()
            };
            let router = create_router_with_auth(server, &config);
            assert_eq!(
                status_of(router.clone(), Some(basic("", "s3cret"))).await,
                StatusCode::OK
            );
            assert_eq!(
                status_of(router.clone(), Some(basic("alice", "s3cret"))).await,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                status_of(router, Some(basic("", ""))).await,
                StatusCode::UNAUTHORIZED
            );
        }
    }

    /// Serve `router` on a loopback port and POST one getblockcount to it.
    async fn status_of(router: Router, authorization: Option<String>) -> StatusCode {
        let body = r#"{"jsonrpc":"1.0","id":1,"method":"getblockcount","params":[]}"#;
        let auth = authorization
            .map(|a| format!("Authorization: {a}\r\n"))
            .unwrap_or_default();
        exchange(router, "POST", None, &auth, body).await.0
    }

    /// Serve `router` with connect info on a loopback port and send one
    /// request. `host` replaces the real `Host` header; `extra` holds further
    /// header lines, each ending in CRLF. Returns the status and raw response.
    async fn exchange(
        router: Router,
        method: &str,
        host: Option<&str>,
        extra: &str,
        body: &str,
    ) -> (StatusCode, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
        });
        let host = host.map(String::from).unwrap_or_else(|| addr.to_string());
        let request = format!(
            "{method} / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        let code: u16 = response
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or_else(|| panic!("bad HTTP response: {response:?}"));
        (StatusCode::from_u16(code).unwrap(), response)
    }

    fn basic(user: &str, password: &str) -> String {
        use base64::Engine;
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
        )
    }

    #[tokio::test]
    async fn rpc_without_credentials_is_never_open() {
        // no rpcuser/rpcpassword must not mean an unauthenticated RPC
        for (user, pass) in [(None, None), (Some("alice"), None), (Some(""), Some(""))] {
            let (server, _dir) = create_test_server();
            let config = RpcConfig {
                username: user.map(String::from),
                password: pass.map(String::from),
                ..RpcConfig::default()
            };
            let router = create_router_with_auth(server, &config);
            assert_eq!(
                status_of(router.clone(), None).await,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                status_of(router, Some(basic("", ""))).await,
                StatusCode::UNAUTHORIZED
            );
        }
    }

    /// The status line irondivid's server gives a request without credentials
    /// at `addr`, waiting for it to listen
    async fn status_line_at(addr: SocketAddr) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut stream = loop {
            match tokio::net::TcpStream::connect(addr).await {
                Ok(s) => break s,
                Err(e) if std::time::Instant::now() > deadline => panic!("{addr}: {e}"),
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            }
        };
        let body = r#"{"method":"getblockcount","params":[],"id":1}"#;
        let request = format!(
            "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response.lines().next().unwrap_or_default().to_string()
    }

    /// Divi Core listens on every -rpcbind (and on ::1 and 127.0.0.1), goes
    /// on without an address it cannot bind and fails only with none
    /// (rpcserver.cpp:683-753); irondivid listened on one address
    #[tokio::test]
    async fn every_bind_address_is_served_and_one_taken_is_skipped() {
        let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let free = || {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
        };
        let (a, b) = (free(), free());
        let (server, _dir) = create_test_server();
        let config = RpcConfig {
            bind_address: taken.local_addr().unwrap(),
            also_bind: vec![a, b],
            username: Some("alice".into()),
            password: Some("s3cret".into()),
            ..RpcConfig::default()
        };
        let app = create_router_with_auth(server.clone(), &config);
        tokio::spawn(async move { serve(&config, app, std::future::pending()).await });
        for addr in [a, b] {
            assert_eq!(
                status_line_at(addr).await,
                "HTTP/1.0 401 Authorization Required",
                "{addr}"
            );
        }

        let config = RpcConfig {
            bind_address: taken.local_addr().unwrap(),
            ..RpcConfig::default()
        };
        let app = create_router_with_auth(server, &config);
        assert!(serve(&config, app, std::future::pending()).await.is_err());
    }

    /// Serve `router` on a loopback port, send `request` as is and return the
    /// whole HTTP response.
    async fn raw_response(router: Router, request: String) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
        });
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(request.replace("{addr}", &addr.to_string()).as_bytes())
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }

    /// Without -rpcalloworigin a cross-origin request is refused (403) and
    /// no reply carries a cross-origin header
    #[tokio::test]
    async fn rpc_replies_carry_no_cross_origin_headers() {
        let (server, _dir) = create_test_server();
        let config = RpcConfig {
            username: Some("alice".into()),
            password: Some("s3cret".into()),
            ..RpcConfig::default()
        };
        let router = create_router_with_auth(server, &config);
        let body = r#"{"jsonrpc":"1.0","id":1,"method":"getblockcount","params":[]}"#;
        let preflight = "OPTIONS / HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://example.com\r\n\
             Access-Control-Request-Method: POST\r\n\
             Access-Control-Request-Headers: authorization,content-type\r\n\
             Connection: close\r\n\r\n"
            .to_string();
        let post = format!(
            "POST / HTTP/1.1\r\nHost: {{addr}}\r\nOrigin: https://example.com\r\n\
             Content-Type: application/json\r\nAuthorization: {}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            basic("alice", "s3cret"),
            body.len()
        );
        for request in [preflight, post] {
            let response = raw_response(router.clone(), request).await;
            assert!(
                !response.to_ascii_lowercase().contains("access-control-"),
                "unexpected cross-origin header in {response:?}"
            );
        }
        // The authorized POST itself still works
        assert_eq!(
            status_of(router, Some(basic("alice", "s3cret"))).await,
            StatusCode::OK
        );
    }

    /// The request exactly as Divi Core 3.0.0's divi-cli sends it: JSON-RPC
    /// 1.0 with no "jsonrpc" member, which divid accepts
    #[tokio::test]
    async fn requests_from_divi_cli_are_answered() {
        let (server, _dir) = create_test_server();
        let config = RpcConfig {
            username: Some("alice".into()),
            password: Some("s3cret".into()),
            ..RpcConfig::default()
        };
        let router = create_router_with_auth(server, &config);
        for (path, body) in [
            (
                "/",
                "{\"method\":\"getblockcount\",\"params\":[],\"id\":1}\n",
            ),
            (
                "/wallet/w",
                "{\"method\":\"getblockcount\",\"params\":[],\"id\":1}\n",
            ),
            (
                "/",
                "[{\"method\":\"getblockcount\",\"params\":[],\"id\":1}]",
            ),
        ] {
            let post = format!(
                "POST {path} HTTP/1.1\r\nUser-Agent: divi-json-rpc/v3.0.0\r\nHost: {{addr}}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\
                 Accept: application/json\r\nAuthorization: {}\r\n\r\n{body}",
                body.len(),
                basic("alice", "s3cret"),
            );
            let response = raw_response(router.clone(), post).await;
            let reply = &response[response.find("\r\n\r\n").unwrap() + 4..];
            let reply: serde_json::Value = serde_json::from_str(reply).unwrap();
            let reply = if reply.is_array() {
                reply[0].clone()
            } else {
                reply
            };
            assert!(reply["error"].is_null(), "{path} {body}: {reply}");
            assert_eq!(
                reply["result"],
                serde_json::json!(0),
                "{path} {body}: {reply}"
            );
            assert_eq!(reply["id"], serde_json::json!(1), "{path} {body}: {reply}");
        }
    }

    #[tokio::test]
    async fn cookie_credentials_authenticate() {
        let (server, dir) = create_test_server();
        let (user, password, cookie) =
            crate::auth_cookie::resolve_rpc_auth(None, None, dir.path()).unwrap();
        assert!(cookie.is_some());
        let config = RpcConfig {
            username: Some(user.clone()),
            password: Some(password.clone()),
            ..RpcConfig::default()
        };
        let router = create_router_with_auth(server, &config);
        assert_eq!(
            status_of(router.clone(), None).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status_of(router.clone(), Some(basic(&user, "wrong"))).await,
            StatusCode::UNAUTHORIZED
        );
        // What a client reads from the cookie file works
        let contents = std::fs::read_to_string(cookie.as_ref().unwrap().path()).unwrap();
        let (u, p) = contents.split_once(':').unwrap();
        assert_eq!(status_of(router, Some(basic(u, p))).await, StatusCode::OK);
    }

    fn alice_config(access: AccessConfig) -> RpcConfig {
        RpcConfig {
            username: Some("alice".into()),
            password: Some("s3cret".into()),
            access,
            ..RpcConfig::default()
        }
    }

    const GETBLOCKCOUNT: &str = r#"{"jsonrpc":"1.0","id":1,"method":"getblockcount","params":[]}"#;

    #[tokio::test]
    async fn node01_cors_preflight_has_no_wildcard() {
        let preflight = "Origin: http://evil.example\r\nAccess-Control-Request-Method: POST\r\n";
        let (server, _dir) = create_test_server();
        let router = create_router_with_auth(server, &alice_config(AccessConfig::default()));
        let (_, response) = exchange(router, "OPTIONS", None, preflight, "").await;
        assert!(
            !response
                .to_ascii_lowercase()
                .contains("access-control-allow-origin"),
            "{response}"
        );

        // A configured origin is echoed exactly; any other gets nothing
        let access = AccessConfig {
            allow_origins: vec!["http://wallet.example".into()],
            ..AccessConfig::default()
        };
        let (server, _dir) = create_test_server();
        let router = create_router_with_auth(server, &alice_config(access));
        let (_, response) = exchange(router.clone(), "OPTIONS", None, preflight, "").await;
        assert!(!response.contains("*"), "{response}");
        assert!(!response.contains("evil.example"), "{response}");
        let good = "Origin: http://wallet.example\r\nAccess-Control-Request-Method: POST\r\n";
        let (_, response) = exchange(router, "OPTIONS", None, good, "").await;
        assert!(
            response
                .to_ascii_lowercase()
                .contains("access-control-allow-origin: http://wallet.example"),
            "{response}"
        );
    }

    #[tokio::test]
    async fn node01_foreign_host_and_origin_are_forbidden() {
        let (server, _dir) = create_test_server();
        let router = create_router_with_auth(server, &alice_config(AccessConfig::default()));
        let auth = format!("Authorization: {}\r\n", basic("alice", "s3cret"));
        // DNS rebinding: the browser sends the attacker's hostname
        let (status, _) = exchange(
            router.clone(),
            "POST",
            Some("evil.example:9998"),
            &auth,
            GETBLOCKCOUNT,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // A page on another site posting with the user's credentials
        let with_origin = format!("{auth}Origin: http://evil.example\r\n");
        let (status, _) = exchange(router.clone(), "POST", None, &with_origin, GETBLOCKCOUNT).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = exchange(router, "POST", None, &auth, GETBLOCKCOUNT).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn node01_router_without_connect_info_refuses() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (server, _dir) = create_test_server();
        let router = create_router_with_auth(server, &alice_config(AccessConfig::default()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        let request = format!(
            "POST / HTTP/1.1\r\nHost: {addr}\r\nAuthorization: {}\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{GETBLOCKCOUNT}",
            basic("alice", "s3cret"),
            GETBLOCKCOUNT.len()
        );
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    }

    #[tokio::test]
    async fn node12_rpcauth_authenticates_end_to_end() {
        use hmac::{Hmac, Mac};
        let salt = "00112233445566778899aabbccddeeff";
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(salt.as_bytes()).unwrap();
        mac.update(b"b0b-pass");
        let line = format!("bob:{salt}${}", hex::encode(mac.finalize().into_bytes()));
        let access = AccessConfig {
            rpcauth: vec![line],
            ..AccessConfig::default()
        };
        let (server, _dir) = create_test_server();
        let router = create_router_with_auth(server, &alice_config(access));
        assert_eq!(
            status_of(router.clone(), Some(basic("bob", "b0b-pass"))).await,
            StatusCode::OK
        );
        assert_eq!(
            status_of(router.clone(), Some(basic("bob", "wrong"))).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status_of(router, Some(basic("alice", "s3cret"))).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn node12_whitelist_denies_method_and_batch() {
        let access = AccessConfig {
            whitelist: vec!["alice:getblockcount,getbestblockhash".into()],
            ..AccessConfig::default()
        };
        let (server, _dir) = create_test_server();
        let router = create_router_with_auth(server, &alice_config(access));
        let auth = format!("Authorization: {}\r\n", basic("alice", "s3cret"));
        let (status, _) = exchange(router.clone(), "POST", None, &auth, GETBLOCKCOUNT).await;
        assert_eq!(status, StatusCode::OK);
        let stop = r#"{"jsonrpc":"1.0","id":1,"method":"stop","params":[]}"#;
        let (status, _) = exchange(router.clone(), "POST", None, &auth, stop).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let batch = format!("[{GETBLOCKCOUNT},{stop}]");
        let (status, _) = exchange(router.clone(), "POST", None, &auth, &batch).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let batch = format!("[{GETBLOCKCOUNT},{GETBLOCKCOUNT}]");
        let (status, _) = exchange(router, "POST", None, &auth, &batch).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn node12_serve_refuses_unsafe_bind() {
        let (server, _dir) = create_test_server();
        let mut config = alice_config(AccessConfig::default());
        config.bind_address = "0.0.0.0:0".parse().unwrap();
        let err = serve(
            &config,
            create_router_with_auth(server, &config),
            std::future::pending(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("rpcallowip"), "{err}");
    }

    /// The JSON body of a raw HTTP response
    fn body_json(response: &str) -> serde_json::Value {
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body:?}"))
    }

    #[tokio::test]
    async fn node13_batch_over_the_limit_is_refused() {
        let (server, _dir) = create_test_server();
        let router = create_router_with_auth(server, &alice_config(AccessConfig::default()));
        let auth = format!("Authorization: {}\r\n", basic("alice", "s3cret"));

        let batch = format!("[{}]", vec![GETBLOCKCOUNT; MAX_BATCH_CALLS].join(","));
        let (status, response) = exchange(router.clone(), "POST", None, &auth, &batch).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body_json(&response).as_array().unwrap().len(),
            MAX_BATCH_CALLS
        );

        let batch = format!("[{}]", vec![GETBLOCKCOUNT; MAX_BATCH_CALLS + 1].join(","));
        let (status, response) = exchange(router, "POST", None, &auth, &batch).await;
        // An invalid request, with Divi Core's HTTP status for one
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let reply = body_json(&response);
        assert!(
            reply.is_object(),
            "one error, not a batch of results: {reply}"
        );
        assert_eq!(reply["error"]["code"], -32600, "{reply}");
    }

    #[tokio::test]
    async fn node13_body_over_max_request_size_gets_413() {
        let (server, _dir) = create_test_server();
        let mut config = alice_config(AccessConfig::default());
        config.max_request_size = 1024;
        let router = create_router_with_auth(server, &config);
        let auth = format!("Authorization: {}\r\n", basic("alice", "s3cret"));

        let (status, _) = exchange(router.clone(), "POST", None, &auth, GETBLOCKCOUNT).await;
        assert_eq!(status, StatusCode::OK);
        let padding = " ".repeat(2000);
        let big = format!("{GETBLOCKCOUNT}{padding}");
        let (status, _) = exchange(router, "POST", None, &auth, &big).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn node13_default_body_limit_holds_a_full_block() {
        // submitblock sends a 2 MB block as 4 MB of hex
        assert!(RpcConfig::default().max_request_size >= 4 * 1024 * 1024 + 1024);
    }

    /// getinfo's wallet members are getwalletinfo's, and getdiaginfo's wallet
    /// counts those of the full lists, from the single-pass figures; members
    /// in Divi Core's order, the wallet's only with a wallet
    #[test]
    fn getinfo_and_getdiaginfo_wallet_members_match_the_full_calls() {
        use divi_primitives::amount::Amount;
        use divi_primitives::hash::Hash256;
        use divi_primitives::script::Script;
        use divi_primitives::transaction::{OutPoint, Transaction, TxIn, TxOut};
        use divi_wallet::WalletUtxo;
        use serde_json::json;

        let dir = tempdir().unwrap();
        let db = Arc::new(ChainDatabase::open(dir.path()).unwrap());
        let params = ChainParams::for_network(
            divi_storage::chain::NetworkType::Regtest,
            divi_primitives::ChainMode::Divi,
        );
        let chain = Arc::new(Chain::new(db, params).unwrap());
        let wallet = Arc::new(WalletDb::with_hd_wallet(
            divi_wallet::Network::Regtest,
            divi_wallet::HdWallet::new(divi_primitives::ChainMode::Divi).unwrap(),
        ));
        let mine = Script::new_p2pkh(wallet.new_receiving_address().unwrap().hash.as_bytes());
        for (tag, sat, height, coinbase) in [
            (1u8, 123_456_789i64, Some(3u32), false),
            (2, 125_000_000_000, Some(5), true),
            (3, 7_00000000, None, false),
        ] {
            wallet.add_utxo(WalletUtxo {
                height,
                is_coinbase: coinbase,
                ..WalletUtxo::new(
                    Hash256::from_bytes([tag; 32]),
                    0,
                    Amount::from_sat(sat),
                    mine.clone(),
                    String::new(),
                )
            });
        }
        let send = Transaction {
            version: 1,
            vin: vec![TxIn::new(
                OutPoint::new(Hash256::from_bytes([1; 32]), 0),
                Script::new(),
                0xffff_ffff,
            )],
            vout: vec![TxOut::new(Amount::from_sat(100_000_000), mine.clone())],
            lock_time: 0,
        };
        assert!(wallet.add_mempool_tx(&send));
        wallet.set_last_scan_height(30);
        let server = RpcServer::with_wallet(chain, wallet.clone());

        let info = call(&server, "getinfo", Params::None).result.unwrap();
        let full = server.wallet.get_wallet_info(&Params::None).unwrap();
        let keys: Vec<&str> = info
            .as_object()
            .unwrap()
            .keys()
            .map(|k| k.as_str())
            .collect();
        assert_eq!(
            keys,
            [
                "version",
                "protocolversion",
                "walletversion",
                "balance",
                "blocks",
                "timeoffset",
                "connections",
                "proxy",
                "difficulty",
                "testnet",
                "moneysupply",
                "relayfee",
                "staking status",
                "errors",
                "keypoololdest",
                "keypoolsize",
                "paytxfee",
            ]
        );
        assert_eq!(
            info["balance"],
            json!(full["balance"].as_f64().unwrap_or(0.0))
        );
        assert_eq!(
            info["keypoololdest"],
            json!(full["keypoololdest"].as_u64().unwrap_or(0))
        );
        assert_eq!(
            info["keypoolsize"],
            json!(full["keypoolsize"].as_u64().unwrap_or(0))
        );
        assert_eq!(info["paytxfee"], json!(0.0));
        assert_eq!(full["paytxfee"], json!(0.0001));
        // the chain is at genesis, the wallet scanned to 30 (the first coin
        // spent in the mempool, the coinbase mature): getbalance's
        // figure, matured at the scan height
        assert_eq!(info["balance"], json!(1250.0));
        assert_eq!(info["balance"].to_string(), full["balance"].to_string());

        let diag = server
            .get_diag_info(&Params::None, Caller::unknown())
            .unwrap();
        let tx_count = wallet.history_records().len() as u64;
        let expected = json!({
            "loaded": true,
            "encrypted": wallet.is_encrypted(),
            "encryption_status": wallet.encryption_status(),
            "address_count": wallet.get_addresses().len(),
            "utxo_count": wallet.get_utxos().len(),
            "tx_count_bucket": format!("count-1e{}", tx_count.ilog10()),
            "mempool_tx_count": wallet.mempool_tx_count(),
            "keypool_size": wallet.keypool_size(),
        });
        assert_eq!(diag["wallet"].to_string(), expected.to_string());
        assert_eq!(diag["wallet"]["utxo_count"], json!(3));

        // Without a wallet: none of the wallet's members
        let (bare, _bare_dir) = create_test_server();
        let info = call(&bare, "getinfo", Params::None).result.unwrap();
        let keys: Vec<&str> = info
            .as_object()
            .unwrap()
            .keys()
            .map(|k| k.as_str())
            .collect();
        assert_eq!(
            keys,
            [
                "version",
                "protocolversion",
                "blocks",
                "timeoffset",
                "connections",
                "proxy",
                "difficulty",
                "testnet",
                "moneysupply",
                "relayfee",
                "staking status",
                "errors",
            ]
        );
        let diag = bare
            .get_diag_info(&Params::None, Caller::unknown())
            .unwrap();
        assert_eq!(diag["wallet"], json!({ "loaded": false }));
    }
}
