// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 human
// IronDivi - https://github.com/DiviDomains/IronDivi
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.

//! `Erc20Htlc`'s compiled deployment bytecode, checked in so deploying it needs nothing
//! beyond this crate — no `forge`, no network fetch. Everywhere else in this crate
//! (`artifact::bytecode`) builds fresh via `forge build`, because hp2 has `forge` and a
//! fresh build is the stronger guarantee; this file exists specifically for machines that
//! don't (the orchestrator's Mac, running `examples/sepolia_ops.rs`).
//!
//! Regenerate after any change to `contracts/htlc/src/Erc20Htlc.sol`:
//! ```sh
//! cd contracts/htlc && forge build --force
//! python3 -c "import json; print(json.load(open('out/Erc20Htlc.sol/Erc20Htlc.json'))['bytecode']['object'])" \
//!   > ../../crates/swap-chain-evm/src/erc20_htlc_bytecode.hex
//! ```
//! `tests::embedded_bytecode_matches_a_fresh_forge_build` (hp2 only, skipped without
//! `forge`) catches drift between the two.

/// `0x`-prefixed deployment bytecode of `Erc20Htlc`, exactly as `forge build` emits it.
pub const ERC20_HTLC_BYTECODE_HEX: &str = include_str!("erc20_htlc_bytecode.hex");

/// Constructor header byte offset where `Erc20Htlc` runtime code begins inside creation bytecode.
pub const ERC20_HTLC_RUNTIME_OFFSET: usize = 28;
/// Byte offset within runtime code where the 32-byte Swarm/IPFS CBOR metadata digest starts.
const RUNTIME_IPFS_DIGEST_START: usize = 3429;
/// Byte offset right after the 32-byte Swarm/IPFS digest where the fixed solc version trailer starts.
const RUNTIME_IPFS_DIGEST_END: usize = 3461;

/// Decoded deployment bytecode, ready for [`crate::deploy_contract`].
pub fn erc20_htlc_bytecode() -> Vec<u8> {
    hex::decode(ERC20_HTLC_BYTECODE_HEX.trim().trim_start_matches("0x"))
        .expect("erc20_htlc_bytecode.hex is valid hex (checked in, not user input)")
}

/// Embedded `Erc20Htlc` deployed runtime bytecode (`erc20_htlc_bytecode()[28..]`, 3,472 bytes).
pub fn erc20_htlc_runtime_bytecode() -> Vec<u8> {
    erc20_htlc_bytecode()[ERC20_HTLC_RUNTIME_OFFSET..].to_vec()
}

/// Return `true` when on-chain `eth_getCode` bytes match `Erc20Htlc`'s runtime code,
/// ignoring only the 32-byte Swarm/IPFS metadata digest at `[3429..3461]` while checking
/// exact length, executable instructions, CBOR prefix (`a2646970667358221220`), and solc trailer.
pub fn matches_erc20_htlc_runtime(code: &[u8]) -> bool {
    let expected = erc20_htlc_runtime_bytecode();
    code.len() == expected.len()
        && code[..RUNTIME_IPFS_DIGEST_START] == expected[..RUNTIME_IPFS_DIGEST_START]
        && code[RUNTIME_IPFS_DIGEST_END..] == expected[RUNTIME_IPFS_DIGEST_END..]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact::{bytecode, deployed_bytecode, foundry_available};

    #[test]
    fn embedded_bytecode_matches_a_fresh_forge_build() {
        if !foundry_available() {
            eprintln!("skipping: forge not found on PATH");
            return;
        }
        let fresh = bytecode("Erc20Htlc").expect("forge build Erc20Htlc");
        assert_eq!(
            erc20_htlc_bytecode(),
            fresh,
            "crates/swap-chain-evm/src/erc20_htlc_bytecode.hex is stale — regenerate it \
             (see this module's doc comment) after the Erc20Htlc.sol change that caused this"
        );
        let fresh_deployed = deployed_bytecode("Erc20Htlc").expect("forge deployedBytecode");
        assert_eq!(erc20_htlc_runtime_bytecode(), fresh_deployed);
        assert!(matches_erc20_htlc_runtime(&fresh_deployed));
    }
}
