// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 human
// IronDivi - https://github.com/DiviDomains/IronDivi
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.

//! irondivid's exit codes (diag.md R3): every exit goes through `die`, which
//! writes the reason, flushes the log and ends with the code of its class.

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn run(args: &[String]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_irondivid"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn irondivid");
    let deadline = Instant::now() + Duration::from_secs(60);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("irondivid {args:?} did not exit within 60 s");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait_with_output().unwrap()
}

fn datadir(dir: &Path) -> String {
    format!("-datadir={}", dir.display())
}

#[test]
fn help_and_version_exit_1() {
    for flag in ["-help", "-version"] {
        let out = run(&[flag.into()]);
        assert_eq!(out.status.code(), Some(1), "{flag}");
    }
}

#[test]
fn an_option_s_value_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    // An irondivid option whose value the parser refuses (divid itself
    // ignores unknown options and reads a bad number as 0)
    let out = run(&[datadir(dir.path()), "-export-start=x".into()]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&[datadir(dir.path()), "-testnet".into(), "-regtest".into()]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Every `.log` file under `dir`, as one text
fn logs_under(dir: &Path) -> String {
    let mut text = String::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "log") {
                text.push_str(&std::fs::read_to_string(&path).unwrap_or_default());
            }
        }
    }
    text
}

/// R3 code 2: the reason names the option and why, never the value given,
/// on stderr or in any log (a value can be a password, an address or a
/// network the owner keeps to themselves)
#[test]
fn a_refused_value_exits_2_naming_the_option_not_the_value() {
    // Each value holds the sentinel; the option's name is what must show
    let cases: &[(&str, &[&str])] = &[
        ("-onlynet", &["-onlynet=zq7xsentinel"]),
        ("-whitelist", &["-whitelist=zq7xsentinel"]),
        ("-whitebind", &["-whitebind=zq7xsentinel"]),
        // Numeric, so no name lookup: a documentation address, not valid
        ("-externalip", &["-externalip=[2001:db8::7a7a]"]),
        ("-minrelaytxfee", &["-minrelaytxfee=zq7xsentinel"]),
        ("-maxtxfee", &["-maxtxfee=zq7xsentinel"]),
        // -rpcbind is read only with -rpcallowip (rpcserver.cpp:685-703)
        (
            "-rpcbind",
            &["-rpcallowip=127.0.0.1", "-rpcbind=zq7xsentinel"],
        ),
        ("-rpcallowip", &["-rpcallowip=zq7xsentinel"]),
        ("--export-start", &["-export-start=zq7xsentinel"]),
        ("--mode", &["-mode=zq7xsentinel"]),
        ("-loglevel", &["-loglevel=zq7xsentinel"]),
        ("-expire", &["-expire=zq7xsentinel"]),
        ("-masternode", &["-masternode=zq7xsentinel"]),
        ("rpcwhitelist", &["-rpcwhitelist=:zq7xsentinel"]),
    ];
    for (option, extra) in cases {
        let dir = tempfile::tempdir().unwrap();
        let mut args = vec![
            datadir(dir.path()),
            "-regtest".to_string(),
            "-rpcuser=test".into(),
            "-rpcpassword=test".into(),
            format!("-rpcport={}", divi_test_support::free_port()),
            format!("-port={}", divi_test_support::free_port()),
            "-listen=0".into(),
        ];
        args.extend(extra.iter().map(|s| s.to_string()));
        let out = run(&args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let logs = logs_under(dir.path());
        assert_eq!(out.status.code(), Some(2), "{option}: {stderr}");
        // -masternode=<alias> is checked as divid checks it, once the wallet
        // is loaded, and refused in divid's words
        let named = match *option {
            "-masternode" => "masternode=<alias>",
            _ => *option,
        };
        assert!(stderr.contains(named), "{option} is named: {stderr}");
        for (what, text) in [("stderr", stderr.as_ref()), ("a log", logs.as_str())] {
            assert!(
                !text.contains("zq7xsentinel") && !text.contains("2001:db8::7a7a"),
                "{option}: the value is in {what}:\n{text}"
            );
        }
    }
}

#[test]
fn an_invalid_config_line_exits_3_without_its_text() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("divi.conf"),
        "regtest=1\nrpcpassword hunter2\n",
    )
    .unwrap();
    let out = run(&[datadir(dir.path())]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    assert!(stderr.contains("(line 2)"), "{stderr}");
    assert!(!stderr.contains("hunter2"), "{stderr}");
}

#[test]
fn a_missing_data_directory_exits_4() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(&[datadir(&dir.path().join("absent"))]);
    assert_eq!(
        out.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_locked_data_directory_exits_4() {
    let dir = tempfile::tempdir().unwrap();
    let lock = std::fs::File::create(dir.path().join(".lock")).unwrap();
    lock.try_lock().expect("take the data directory's lock");
    let out = run(&[
        datadir(dir.path()),
        "-regtest".into(),
        "-rpcuser=test".into(),
        "-rpcpassword=test".into(),
        format!("-rpcport={}", divi_test_support::free_port()),
        format!("-port={}", divi_test_support::free_port()),
        "-listen=0".into(),
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(4), "{stderr}");
    assert!(
        stderr.contains("Cannot obtain a lock on data directory"),
        "{stderr}"
    );
    drop(lock);
}

#[test]
fn a_p2p_port_in_use_exits_7() {
    let dir = tempfile::tempdir().unwrap();
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let out = run(&[
        datadir(dir.path()),
        "-regtest".into(),
        "-rpcuser=test".into(),
        "-rpcpassword=test".into(),
        format!("-rpcport={}", divi_test_support::free_port()),
        "-bind=127.0.0.1".into(),
        format!("-port={port}"),
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(7), "{stderr}");
    assert!(stderr.contains("Failed to listen on any port"), "{stderr}");
    drop(held);
}

/// Only `os_exit` (reached through `die`, `main`'s panic-101 guard, and
/// `exit_after_stop`'s clean-0 path) calls `std::process::exit`. `libc::_exit`
/// is allowed only at the canonical `os_exit` / `fork()` / async-signal-safe /
/// startup-deadline watchdog sites so no unexpected path bypasses log flushing.
#[test]
fn no_other_exit_path_in_the_crate() {
    use std::collections::BTreeMap;

    // Split, so this file does not match itself if it is ever moved into src
    let process_exit = concat!("process", "::exit");
    let libc_exit = concat!("libc::", "_exit");
    let os_exit_call = concat!("os_", "exit(");
    let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src_root.clone()];
    let mut process_exit_sites = Vec::new();
    let mut libc_exit_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut libc_exit_sites = Vec::new();
    let mut os_exit_sites = Vec::new();
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let rel = path
                    .strip_prefix(&src_root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let is_main = rel == "main.rs";
                let text = std::fs::read_to_string(&path).unwrap();
                for (n, line) in text.lines().enumerate() {
                    let loc = format!("{}:{}: {}", path.display(), n + 1, line.trim());
                    if line.contains(process_exit) {
                        process_exit_sites.push((is_main, loc.clone()));
                    }
                    if line.contains(libc_exit) {
                        *libc_exit_counts.entry(rel.clone()).or_insert(0) += 1;
                        libc_exit_sites.push((rel.clone(), loc.clone()));
                    }
                    if line.contains(os_exit_call) {
                        os_exit_sites.push((is_main, loc));
                    }
                }
            }
        }
    }
    assert_eq!(
        process_exit_sites.len(),
        1,
        "process::exit must exist only inside os_exit in src/main.rs: {process_exit_sites:?}"
    );
    assert!(
        process_exit_sites[0].0,
        "process::exit outside src/main.rs: {:?}",
        process_exit_sites[0].1
    );
    let expected_libc_exit: BTreeMap<String, usize> = [
        ("crash.rs", 1usize),
        ("main.rs", 2),
        ("signals.rs", 3),
        ("startup_bound.rs", 1),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    assert_eq!(
        libc_exit_counts, expected_libc_exit,
        "unexpected libc::_exit sites (must stay confined to os_exit, daemon fork parent, signal handlers, and startup watchdog): {libc_exit_sites:?}"
    );
    assert!(
        os_exit_sites.iter().all(|(is_main, _)| *is_main),
        "os_exit outside src/main.rs: {os_exit_sites:?}"
    );
    // 1 `fn os_exit(` definition + 3 canonical exit paths (`die`, panic 101, clean 0)
    assert_eq!(
        os_exit_sites.len(),
        4,
        "unexpected os_exit site count in src/main.rs: {os_exit_sites:?}"
    );
}
