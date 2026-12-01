// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 human
// IronDivi - https://github.com/DiviDomains/IronDivi

//! Cross-adapter read policy, operator-independence, advisory-hold (`J2`),
//! and EVM `Erc20Htlc` runtime bytecode verification matrix across all 6
//! swap chains (`O5b`, `N-X4`, `N-X6`).

use divi_swap::config::{check_advisory_hold, check_profile_networks};
use divi_swap::operator::{check_second_operator, has_second_operator, needs_second_operator};
use divi_swap::{Chain, Profile};

#[test]
fn mainnet_second_operator_matrix_across_divi_btc_ltc_zec() {
    // DIVI: default mainnet proxy is a single operator unless paired with a second node.
    let divi_primaries = vec![swap_chain_divi::MAINNET_RPC.to_string()];
    assert!(needs_second_operator(&divi_primaries, None));
    assert!(check_second_operator(
        "DIVI proxy",
        &divi_primaries,
        "https://other.services.divi.domains/rpc/"
    )
    .is_err());
    assert!(check_second_operator("DIVI proxy", &divi_primaries, "http://127.0.0.1:51473").is_ok());

    // BTC: default mainnet endpoints span two independent operators (mempool.space & blockstream.info).
    let btc_mainnet = swap_chain_btc::esplora_endpoints("mainnet").unwrap();
    assert_eq!(btc_mainnet.len(), 2);
    assert!(has_second_operator(&btc_mainnet));
    let same_btc_operator = vec![
        "https://mempool.space/api".to_string(),
        "https://eu.mempool.space/api".to_string(),
    ];
    assert!(!has_second_operator(&same_btc_operator));

    // LTC: default mainnet endpoint is single-operator (litecoinspace.org), requiring external crosscheck.
    let ltc_mainnet = swap_chain_ltc::esplora_endpoints("mainnet").unwrap();
    assert_eq!(ltc_mainnet.len(), 1);
    assert!(!has_second_operator(&ltc_mainnet));

    // ZEC: all three default mainnet lightwalletd endpoints share one operator (zec.rocks).
    let zec_mainnet: Vec<String> = swap_chain_zec::MAINNET_LIGHTWALLETD
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert!(!has_second_operator(&zec_mainnet));
    assert!(needs_second_operator(&zec_mainnet, None));
    assert!(check_second_operator(
        "lightwalletd endpoint",
        &zec_mainnet,
        "https://lwd.zec.rocks:9067"
    )
    .is_err());
    assert!(check_second_operator(
        "lightwalletd endpoint",
        &zec_mainnet,
        "https://lwd.other-operator.net:9067"
    )
    .is_ok());
}

#[test]
fn profile_network_matrix_forbids_cross_wiring_across_all_6_chains() {
    // Testnet profile accepts every test network together.
    check_profile_networks(
        Profile::Testnet,
        &[
            (Chain::Divi, "testnet", Some(false)),
            (Chain::Btc, "signet", Some(false)),
            (Chain::Ltc, "testnet", Some(false)),
            (Chain::Zec, "testnet", Some(false)),
            (Chain::Usdc, "sepolia", None),
            (Chain::Xmr, "stagenet", Some(false)),
        ],
    )
    .unwrap();

    // Mainnet profile accepts mainnet networks (subject to separate J2 hold).
    check_profile_networks(
        Profile::Mainnet,
        &[
            (Chain::Divi, "mainnet", Some(true)),
            (Chain::Btc, "mainnet", Some(true)),
            (Chain::Ltc, "mainnet", Some(true)),
            (Chain::Zec, "mainnet", Some(true)),
            (Chain::Usdc, "ethereum", None),
            (Chain::Xmr, "mainnet", Some(true)),
        ],
    )
    .unwrap();

    // Cross-wiring any mainnet coin onto Testnet or testnet coin onto Mainnet is rejected.
    for &(chain, mainnet_label, testnet_label) in &[
        (Chain::Divi, "mainnet", "testnet"),
        (Chain::Btc, "mainnet", "signet"),
        (Chain::Ltc, "mainnet", "testnet"),
        (Chain::Zec, "mainnet", "testnet"),
        (Chain::Usdc, "ethereum", "sepolia"),
        (Chain::Xmr, "mainnet", "stagenet"),
    ] {
        assert!(
            check_profile_networks(Profile::Testnet, &[(chain, mainnet_label, Some(true))])
                .is_err(),
            "{chain} {mainnet_label} unexpectedly allowed under Testnet profile"
        );
        assert!(
            check_profile_networks(Profile::Mainnet, &[(chain, testnet_label, Some(false))])
                .is_err(),
            "{chain} {testnet_label} unexpectedly allowed under Mainnet profile"
        );
    }
}

#[test]
fn advisory_hold_j2_blocks_new_mainnet_xmr_and_usdc_only() {
    for (chain, net) in [
        (Chain::Xmr, "mainnet"),
        (Chain::Usdc, "ethereum"),
        (Chain::Usdc, "base"),
    ] {
        let err = check_advisory_hold(&[(chain, net, None)]).unwrap_err();
        assert!(err.contains("RUSTSEC-2026-0387"), "{chain} {net}: {err}");
    }

    for (chain, net) in [
        (Chain::Divi, "mainnet"),
        (Chain::Btc, "mainnet"),
        (Chain::Ltc, "mainnet"),
        (Chain::Zec, "mainnet"),
        (Chain::Xmr, "stagenet"),
        (Chain::Usdc, "sepolia"),
        (Chain::Usdc, "base-sepolia"),
    ] {
        check_advisory_hold(&[(chain, net, None)])
            .unwrap_or_else(|e| panic!("{chain} {net} unexpectedly held: {e}"));
    }
}

#[test]
fn evm_runtime_bytecode_gate_matches_canonical_and_metadata_variants_only() {
    let canonical = swap_chain_evm::erc20_htlc_runtime_bytecode();
    assert_eq!(canonical.len(), 3472);
    assert!(swap_chain_evm::matches_erc20_htlc_runtime(&canonical));

    // Only the 32-byte Swarm/IPFS digest [3429..3461] may differ.
    let mut alt_ipfs = canonical.clone();
    alt_ipfs[3429] ^= 0xff;
    alt_ipfs[3460] ^= 0x01;
    assert!(swap_chain_evm::matches_erc20_htlc_runtime(&alt_ipfs));

    assert!(!swap_chain_evm::matches_erc20_htlc_runtime(&[]));

    let mut wrong_code = canonical.clone();
    wrong_code[42] ^= 0x01;
    assert!(!swap_chain_evm::matches_erc20_htlc_runtime(&wrong_code));

    let mut wrong_cbor_prefix = canonical.clone();
    wrong_cbor_prefix[3420] ^= 0x01;
    assert!(!swap_chain_evm::matches_erc20_htlc_runtime(
        &wrong_cbor_prefix
    ));

    let mut wrong_trailer = canonical;
    *wrong_trailer.last_mut().unwrap() ^= 0x01;
    assert!(!swap_chain_evm::matches_erc20_htlc_runtime(&wrong_trailer));
}
