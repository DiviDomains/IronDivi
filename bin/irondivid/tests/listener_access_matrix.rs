// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 human
// IronDivi - https://github.com/DiviDomains/IronDivi

//! Enumerated listener access matrix and live enforcement checks across all
//! four daemon surfaces: JSON-RPC, REST, WebUI, and Electrum (`O4` / `G1`).

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use divi_electrum::{ElectrumConfig, ELECTRUM_INTERNAL_RPCS, ELECTRUM_METHODS};
use divi_primitives::hash::Hash256;
use divi_primitives::ChainMode;
use divi_rpc::blockchain::MempoolProvider;
use divi_rpc::{
    start_server, warnings, AccessConfig, RpcConfig, RpcServer, REGISTERED_METHODS, REST_ENDPOINTS,
    REST_INTERNAL_RPCS, SAFE_MODE_FORBIDDEN_METHODS, WALLET_METHODS,
};
use divi_storage::chain::NetworkType;
use divi_storage::{Chain, ChainDatabase, ChainParams};
use divi_test_support::free_port;
use divi_webui::gate::{
    self, DIRECT_WEBUI_BRIDGE_RPCS, KEY_EXPORTS, MAX_FULL_UNLOCK_SECS, NON_DISPATCHED_KEY_EXPORTS,
    NON_DISPATCHED_WEBUI_READS, OPERATOR_ONLY, READS, WALLET_ACTIONS,
};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

struct DummyMempool;

impl MempoolProvider for DummyMempool {
    fn get_txids(&self) -> Vec<Hash256> {
        Vec::new()
    }

    fn prioritise_transaction(
        &self,
        _txid: &Hash256,
        _priority_delta: f64,
        _fee_delta: i64,
    ) -> bool {
        false
    }
}

fn as_unique_set<'a>(name: &str, items: &[&'a str]) -> BTreeSet<&'a str> {
    let mut set = BTreeSet::new();
    for &item in items {
        assert!(set.insert(item), "duplicate {item:?} in {name}");
    }
    set
}

#[test]
fn all_136_rpc_methods_partition_cleanly_across_listeners() {
    let registered = as_unique_set("REGISTERED_METHODS", REGISTERED_METHODS);
    assert_eq!(registered.len(), 136);

    let key_exports = as_unique_set("KEY_EXPORTS", KEY_EXPORTS);
    let reads = as_unique_set("READS", READS);
    let wallet_actions = as_unique_set("WALLET_ACTIONS", WALLET_ACTIONS);
    let operator_only = as_unique_set("OPERATOR_ONLY", OPERATOR_ONLY);
    let non_disp_reads = as_unique_set("NON_DISPATCHED_WEBUI_READS", NON_DISPATCHED_WEBUI_READS);
    let non_disp_exports = as_unique_set("NON_DISPATCHED_KEY_EXPORTS", NON_DISPATCHED_KEY_EXPORTS);

    assert!(non_disp_reads.is_subset(&reads));
    assert!(non_disp_exports.is_subset(&key_exports));
    assert!(non_disp_reads.is_disjoint(&registered));
    assert!(non_disp_exports.is_disjoint(&registered));

    let dispatched_reads: BTreeSet<&str> = reads.difference(&non_disp_reads).copied().collect();
    let dispatched_exports: BTreeSet<&str> =
        key_exports.difference(&non_disp_exports).copied().collect();

    assert_eq!(dispatched_reads.len(), 79);
    assert_eq!(wallet_actions.len(), 35);
    assert_eq!(dispatched_exports.len(), 5);
    assert_eq!(operator_only.len(), 17);

    let buckets = [
        ("dispatched READS", &dispatched_reads),
        ("WALLET_ACTIONS", &wallet_actions),
        ("dispatched KEY_EXPORTS", &dispatched_exports),
        ("OPERATOR_ONLY", &operator_only),
    ];
    let mut union = BTreeSet::new();
    for (i, (na, sa)) in buckets.iter().enumerate() {
        for (nb, sb) in buckets.iter().skip(i + 1) {
            assert!(
                sa.is_disjoint(sb),
                "{na} and {nb} overlap on {:?}",
                sa.intersection(sb).collect::<Vec<_>>()
            );
        }
        union.extend(sa.iter().copied());
    }
    assert_eq!(
        union, registered,
        "WebUI partition must exactly cover REGISTERED_METHODS"
    );

    let wallet_methods = as_unique_set("WALLET_METHODS", WALLET_METHODS);
    let safe_forbidden = as_unique_set("SAFE_MODE_FORBIDDEN_METHODS", SAFE_MODE_FORBIDDEN_METHODS);
    let electrum_internal = as_unique_set("ELECTRUM_INTERNAL_RPCS", ELECTRUM_INTERNAL_RPCS);
    let rest_internal = as_unique_set("REST_INTERNAL_RPCS", REST_INTERNAL_RPCS);
    assert_eq!(rest_internal.len(), 3);
    let webui_bridge = as_unique_set("DIRECT_WEBUI_BRIDGE_RPCS", DIRECT_WEBUI_BRIDGE_RPCS);

    assert!(wallet_methods.is_subset(&registered));
    assert!(safe_forbidden.is_subset(&registered));
    assert!(electrum_internal.is_subset(&registered));
    assert!(rest_internal.is_subset(&dispatched_reads));
    assert!(rest_internal.is_disjoint(&wallet_methods));
    assert!(webui_bridge.is_subset(&registered));

    let electrum_methods = as_unique_set("ELECTRUM_METHODS", ELECTRUM_METHODS);
    assert_eq!(electrum_methods.len(), 21);
    let rest_endpoints = as_unique_set("REST_ENDPOINTS", REST_ENDPOINTS);
    assert_eq!(rest_endpoints.len(), 3);
}

#[test]
fn webui_gate_enforces_complete_method_and_state_matrix() {
    let states = [
        None,
        Some("unencrypted"),
        Some("locked"),
        Some("unlocked"),
        Some("unlocked_for_staking"),
        Some("unlocked-for-staking"),
    ];

    for &method in KEY_EXPORTS {
        for state in states {
            let err = gate::check(method, &[], state).unwrap_err();
            assert!(
                err.contains("keys never leave"),
                "{method} @ {state:?}: {err}"
            );
        }
    }

    for &method in OPERATOR_ONLY {
        for state in states {
            let err = gate::check(method, &[], state).unwrap_err();
            assert!(err.contains("node operator"), "{method} @ {state:?}: {err}");
        }
    }

    for &method in READS {
        for state in states {
            gate::check(method, &[], state)
                .unwrap_or_else(|e| panic!("READ {method} denied @ {state:?}: {e}"));
        }
    }

    for &method in WALLET_ACTIONS {
        let params: &[Value] = if method == "walletpassphrase" {
            &[json!("pw"), json!(60), json!(false)]
        } else {
            &[]
        };
        let expect_unencrypted_ok = matches!(method, "encryptwallet" | "planpqsweep");
        assert_eq!(
            gate::check(method, params, Some("unencrypted")).is_ok(),
            expect_unencrypted_ok,
            "{method} unencrypted gate mismatch"
        );
        for state in [
            None,
            Some("locked"),
            Some("unlocked"),
            Some("unlocked_for_staking"),
            Some("unlocked-for-staking"),
        ] {
            gate::check(method, params, state)
                .unwrap_or_else(|e| panic!("WALLET_ACTION {method} failed @ {state:?}: {e}"));
        }
    }

    // Non-staking full unlock is bounded at MAX_FULL_UNLOCK_SECS across states.
    for state in [Some("locked"), Some("unlocked-for-staking")] {
        assert!(gate::check(
            "walletpassphrase",
            &[json!("pw"), json!(MAX_FULL_UNLOCK_SECS), json!(false)],
            state,
        )
        .is_ok());
        assert!(gate::check(
            "walletpassphrase",
            &[json!("pw"), json!(MAX_FULL_UNLOCK_SECS + 1), json!(false)],
            state,
        )
        .is_err());
        assert!(gate::check(
            "walletpassphrase",
            &[json!("pw"), json!(0), json!(true)],
            state,
        )
        .is_ok());
    }
}

async fn http_exchange(
    addr: SocketAddr,
    method: &str,
    path: &str,
    auth: Option<(&str, &str)>,
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let auth_hdr = match auth {
        Some((u, p)) => format!(
            "Authorization: Basic {}\r\n",
            B64.encode(format!("{u}:{p}"))
        ),
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    let Some((head, resp_body)) = text.split_once("\r\n\r\n") else {
        return (0, String::new());
    };
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, resp_body.to_string())
}

async fn wait_listen(addr: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(addr).await.is_err() {
        assert!(Instant::now() < deadline, "listener on {addr} never bound");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn live_listeners_enforce_auth_whitelist_safemode_rest_and_electrum_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(ChainDatabase::open(dir.path().join("chain")).unwrap());
    let chain = Arc::new(
        Chain::new(
            db,
            ChainParams::for_network(NetworkType::Regtest, ChainMode::Divi),
        )
        .unwrap(),
    );
    let genesis = chain.tip().unwrap().hash.to_hex();

    // 1. JSON-RPC + REST live listener (`rest: true`, HTTP Basic auth).
    let rpc_addr: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let rpc_cfg = RpcConfig {
        bind_address: rpc_addr,
        username: Some("admin".into()),
        password: Some("s3cret".into()),
        rest: true,
        keep_alive: false,
        ..RpcConfig::default()
    };
    let rpc_handle = tokio::spawn(start_server(rpc_cfg, chain.clone()));
    wait_listen(rpc_addr).await;

    let getblockcount = r#"{"jsonrpc":"1.0","id":1,"method":"getblockcount","params":[]}"#;
    let getblockhdr =
        format!(r#"{{"jsonrpc":"1.0","id":2,"method":"getblockheader","params":["{genesis}"]}}"#);

    // Unauthenticated JSON-RPC is refused (401).
    let (st, _) = http_exchange(rpc_addr, "POST", "/", None, getblockcount).await;
    assert_eq!(st, 401);

    // Authenticated JSON-RPC works.
    let (st, body) = http_exchange(
        rpc_addr,
        "POST",
        "/",
        Some(("admin", "s3cret")),
        getblockcount,
    )
    .await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["result"], 0);

    // Safe mode blocks SAFE_MODE_FORBIDDEN_METHODS while keeping safe reads open.
    warnings::set_safe_mode(true, false);
    let (st, body) = http_exchange(
        rpc_addr,
        "POST",
        "/",
        Some(("admin", "s3cret")),
        &getblockhdr,
    )
    .await;
    assert_eq!(st, 500);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v["error"]["code"], -2,
        "expected FORBIDDEN_BY_SAFE_MODE: {v}"
    );
    let (st, body) = http_exchange(
        rpc_addr,
        "POST",
        "/",
        Some(("admin", "s3cret")),
        getblockcount,
    )
    .await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["result"], 0);
    warnings::set_safe_mode(false, false);

    // REST serves GET /rest/block/<hash>.json without auth, rejects unknown paths & POSTs.
    let (st, body) = http_exchange(
        rpc_addr,
        "GET",
        &format!("/rest/block/{genesis}.json"),
        None,
        "",
    )
    .await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["hash"], genesis);

    let (st, _) = http_exchange(rpc_addr, "GET", "/rest/getinfo.json", None, "").await;
    assert_eq!(st, 404);
    // Per Divi Core parity (rpcserver.cpp:1019-1031), POST on `/rest/` stays inside
    // the unauthenticated read-only REST router, ignoring any JSON-RPC body.
    let (st, body) = http_exchange(
        rpc_addr,
        "POST",
        &format!("/rest/block/{genesis}.json"),
        None,
        r#"{"jsonrpc":"1.0","id":99,"method":"stop","params":[]}"#,
    )
    .await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["hash"], genesis);
    // Server must still be alive after that POST (it did NOT dispatch `stop`).
    let (st, body) = http_exchange(
        rpc_addr,
        "POST",
        "/",
        Some(("admin", "s3cret")),
        getblockcount,
    )
    .await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["result"], 0);

    let (st, _) = http_exchange(rpc_addr, "GET", "/foo", None, "").await;
    assert_eq!(st, 404);
    let (st, _) = http_exchange(
        rpc_addr,
        "PUT",
        &format!("/rest/block/{genesis}.json"),
        None,
        "",
    )
    .await;
    assert!(
        st == 0 || st == 405,
        "unexpected PUT status on REST listener: {st}"
    );

    let _ = http_exchange(
        rpc_addr,
        "POST",
        "/",
        Some(("admin", "s3cret")),
        r#"{"jsonrpc":"1.0","id":9,"method":"stop","params":[]}"#,
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(5), rpc_handle).await;

    // 2. JSON-RPC `-rpcwhitelist` listener (`rest: false`).
    let wl_addr: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let wl_cfg = RpcConfig {
        bind_address: wl_addr,
        username: Some("reader".into()),
        password: Some("pw".into()),
        rest: false,
        keep_alive: false,
        access: AccessConfig {
            whitelist: vec!["reader:getblockcount".into()],
            ..AccessConfig::default()
        },
        ..RpcConfig::default()
    };
    let wl_handle = tokio::spawn(start_server(wl_cfg, chain.clone()));
    wait_listen(wl_addr).await;

    let (st, _) = http_exchange(wl_addr, "POST", "/", Some(("reader", "pw")), getblockcount).await;
    assert_eq!(st, 200);
    let (st, _) = http_exchange(
        wl_addr,
        "POST",
        "/",
        Some(("reader", "pw")),
        r#"{"jsonrpc":"1.0","id":2,"method":"getbestblockhash","params":[]}"#,
    )
    .await;
    assert_eq!(st, 403);
    // Disabled -rest=0 returns 404 even on valid REST URLs.
    let (st, _) = http_exchange(
        wl_addr,
        "GET",
        &format!("/rest/block/{genesis}.json"),
        None,
        "",
    )
    .await;
    assert_eq!(st, 404);
    wl_handle.abort();

    // 3. Live Electrum listener: accepts Electrum protocol calls, rejects core RPCs with -32601.
    let elec_addr: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let prepared = divi_electrum::prepare(ElectrumConfig {
        tcp: Some(elec_addr),
        tls: None,
        ws: None,
        wss: None,
        banner: "IronDivi matrix check".into(),
    })
    .unwrap();
    let bound_elec = prepared.tcp_addr().unwrap();
    let (tx_stop, rx_stop) = tokio::sync::broadcast::channel(1);
    let rpc_srv = Arc::new(RpcServer::new(chain.clone()));
    let elec_handle = prepared.spawn(chain, Arc::new(DummyMempool), rpc_srv, rx_stop);

    let stream = TcpStream::connect(bound_elec).await.unwrap();
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    writer
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server.ping\",\"params\":[]}\n")
        .await
        .unwrap();
    let ping_reply: Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert!(
        ping_reply["error"].is_null(),
        "server.ping failed: {ping_reply}"
    );

    for (id, forbidden) in [
        (2, "dumpprivkey"),
        (3, "stop"),
        (4, "sendtoaddress"),
        (5, "getwalletinfo"),
        (6, "generateblock"),
    ] {
        let req = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"{forbidden}\",\"params\":[]}}\n"
        );
        writer.write_all(req.as_bytes()).await.unwrap();
        let reply: Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(
            reply["error"]["code"], -32601,
            "Electrum failed to reject core RPC {forbidden}: {reply}"
        );
    }

    let _ = tx_stop.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), elec_handle).await;
}
