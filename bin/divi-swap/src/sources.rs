// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 human
// IronDivi - https://github.com/DiviDomains/IronDivi
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

//! Who runs the taker's read sources: the start-time operator checks of the taker CLI, on
//! the helper the daemon uses ([`divi_swap::operator`]). On mainnet, every DIVI source on
//! one operator is refused unless `--allow-single-source` (then warned at every start, as
//! the daemon's `allow_single_source`); one ZEC operator is warned.

use divi_swap::operator;

/// The taker's ZEC sources: `Err` refuses a `crosscheck` URL under a primary's operator (as
/// the daemon does); `Ok(Some(warning))` on mainnet when the daemon's second-operator rule
/// would refuse (no `crosscheck` and every primary one operator's), naming the endpoints.
pub fn check_zec(
    mainnet: bool,
    primaries: &[String],
    crosscheck: Option<&str>,
) -> Result<Option<String>, String> {
    if let Some(url) = crosscheck {
        operator::check_second_operator("lightwalletd endpoint", primaries, url)?;
    }
    if !mainnet || !operator::needs_second_operator(primaries, crosscheck) {
        return Ok(None);
    }
    Ok(Some(format!(
        "ZEC: every lightwalletd endpoint ({}) is one operator's and --zec-crosscheck-url is \
         unset: that operator alone can show this taker a ZEC lock that does not exist, or \
         hide or swallow a spend, and the taker acts on it (colluding-operators.md L2, L4). \
         Set --zec-crosscheck-url to a lightwalletd run by a second operator.",
        primaries.join(", ")
    )))
}

/// The taker's DIVI sources: a warning on mainnet when every one of `sources` is the
/// `default` proxy or under its operator, naming the endpoint and the risk.
pub fn divi_warning(mainnet: bool, default: &str, sources: &[String]) -> Option<String> {
    if !mainnet || !sources.iter().all(|s| operator::same_operator(s, default)) {
        return None;
    }
    Some(format!(
        "DIVI: every DIVI source of this taker ({}) is the default proxy {default} or under its \
         operator, which by its hostname is the project that runs the reference maker: one \
         operator can then show this taker a maker lock that does not exist and take the \
         taker's leg once it claims, or report a false median time (colluding-operators.md \
         L2, L4). Set --divi-rpc-url to an own DIVI node, or --divi-fallback-rpc-url to \
         another operator's.",
        sources.join(", ")
    ))
}

/// The taker's DIVI start rule, the daemon's `require_second_source` for the taker: where
/// [`divi_warning`] fires, `Err` refuses the start unless `allow_single_source`, and with it
/// `Ok(Some(warning))`, to be printed at every start; `Ok(None)` otherwise.
pub fn check_divi(
    mainnet: bool,
    allow_single_source: bool,
    default: &str,
    sources: &[String],
) -> Result<Option<String>, String> {
    let Some(w) = divi_warning(mainnet, default, sources) else {
        return Ok(None);
    };
    if !allow_single_source {
        return Err(format!(
            "{w} A mainnet taker needs a second, independent DIVI source; set one, or pass \
             --allow-single-source to run on one source deliberately"
        ));
    }
    Ok(Some(format!(
        "{w} This mainnet taker runs on a single DIVI operator (--allow-single-source): one \
         lying or broken endpoint is trusted for HTLC, confirmation and spend reads"
    )))
}

/// The XMR taker's DIVI source (`--xmr-divi-rpc-url`): a warning on mainnet when `rpc_url` is
/// the `default` proxy or under its operator, naming `--xmr-divi-rpc-url` and the risk.
pub fn xmr_divi_warning(mainnet: bool, default: &str, rpc_url: &str) -> Option<String> {
    if !mainnet || !operator::same_operator(rpc_url, default) {
        return None;
    }
    Some(format!(
        "DIVI: the DIVI source of this XMR taker ({rpc_url}) is the default proxy {default} or \
         under its operator, which by its hostname is the project that runs the reference maker: \
         one operator can then show this taker a maker DIVI lock that does not exist before the \
         taker locks XMR, or report a false median time (colluding-operators.md L2, L4). Set \
         --xmr-divi-rpc-url to an own DIVI node or an independent operator's."
    ))
}

/// The XMR taker's DIVI start rule on mainnet: where [`xmr_divi_warning`] fires, `Err` refuses
/// the start unless `allow_single_source`, and with it `Ok(Some(warning))`, to be printed at
/// every start; `Ok(None)` otherwise.
pub fn check_xmr_divi(
    mainnet: bool,
    allow_single_source: bool,
    default: &str,
    rpc_url: &str,
) -> Result<Option<String>, String> {
    let Some(w) = xmr_divi_warning(mainnet, default, rpc_url) else {
        return Ok(None);
    };
    if !allow_single_source {
        return Err(format!(
            "{w} A mainnet XMR taker needs an independent DIVI source; set --xmr-divi-rpc-url \
             to an own DIVI node, or pass --allow-single-source to run on one source deliberately"
        ));
    }
    Ok(Some(format!(
        "{w} This mainnet XMR taker runs on a single DIVI operator (--allow-single-source): one \
         lying or broken endpoint is trusted for DIVI lock, confirmation and spend reads"
    )))
}

/// BTC mainnet read-policy check (`N-X4`): on `profile = "mainnet"`, require
/// `--btc-quorum-reads` across at least two independent Esplora operators
/// unless `--allow-single-source` explicitly waives it (emitting a startup warning).
pub fn check_btc(
    mainnet: bool,
    allow_single_source: bool,
    quorum_reads: bool,
    endpoints: &[String],
) -> Result<Option<String>, String> {
    if !mainnet {
        return Ok(None);
    }
    if quorum_reads && divi_swap::operator::has_second_operator(endpoints) {
        return Ok(None);
    }
    if !allow_single_source {
        if !quorum_reads {
            return Err(
                "BTC mainnet swaps require --btc-quorum-reads across two independent Esplora \
                 operators (pass --allow-single-source to run on one source deliberately)"
                    .into(),
            );
        }
        return Err(
            "BTC mainnet Esplora endpoints share one operator: --btc-quorum-reads requires two \
             independent operators (pass --allow-single-source to trust one operator deliberately)"
                .into(),
        );
    }
    Ok(Some(format!(
        "BTC: mainnet taker runs without an independent Esplora quorum (--allow-single-source, \
         quorum_reads={quorum_reads}); one Esplora source is trusted for spend and confirmation reads"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_btc_enforces_mainnet_quorum_reads_and_independent_operators() {
        let two_ops = vec![
            "https://mempool.space/api".into(),
            "https://blockstream.info/api".into(),
        ];
        let one_op = vec![
            "https://a.mempool.space/api".into(),
            "https://b.mempool.space/api".into(),
        ];
        assert!(check_btc(false, false, false, &two_ops).unwrap().is_none());
        assert!(check_btc(true, false, true, &two_ops).unwrap().is_none());
        let err = check_btc(true, false, false, &two_ops).unwrap_err();
        assert!(err.contains("--btc-quorum-reads"), "{err}");
        let err = check_btc(true, false, true, &one_op).unwrap_err();
        assert!(err.contains("share one operator"), "{err}");
        let warn = check_btc(true, true, false, &two_ops).unwrap().unwrap();
        assert!(
            warn.starts_with("BTC:") && warn.contains("--allow-single-source"),
            "{warn}"
        );
    }
}
