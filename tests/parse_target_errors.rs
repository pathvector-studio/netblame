//! ターゲット文字列のパスエラー（EmptyHost・UnclosedIpv6・InvalidPort）を固定する統合テスト。
//!
//! parse_target はネットワークアクセスの前に失敗するため、いずれも
//! 終了コード 2・stdout は空・stderr は `error: <メッセージ>` + 改行
//! （`--lang ja` では `エラー: <メッセージ>`）で終わる。
//! 期待メッセージは src/i18n.rs の `parse_error` から写している。

use std::process::{Command, Output};

fn run(lang: &str, target: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_netblame"))
        .args(["--lang", lang, target])
        .output()
        .expect("failed to run netblame")
}

fn assert_parse_error(lang: &str, target: &str, expected_stderr: &str) {
    let out = run(lang, target);
    assert_eq!(out.status.code(), Some(2), "exit code for {target:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "",
        "stdout is empty for {target:?}"
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        expected_stderr,
        "stderr for {target:?}"
    );
}

#[test]
fn empty_host_en() {
    assert_parse_error("en", "https://", "error: empty host name\n");
    assert_parse_error("en", "/path", "error: empty host name\n");
}

#[test]
fn empty_host_ja() {
    assert_parse_error("ja", "https://", "エラー: ホスト名が空です\n");
    assert_parse_error("ja", "/path", "エラー: ホスト名が空です\n");
}

#[test]
fn unclosed_ipv6_en() {
    assert_parse_error("en", "[::1", "error: missing ']' in IPv6 literal\n");
}

#[test]
fn unclosed_ipv6_ja() {
    assert_parse_error("ja", "[::1", "エラー: IPv6 リテラルの ']' がありません\n");
}

#[test]
fn invalid_port_in_ipv6_literal_en() {
    assert_parse_error("en", "[::1]:abc", "error: invalid port number: abc\n");
}

#[test]
fn invalid_port_in_ipv6_literal_ja() {
    assert_parse_error("ja", "[::1]:abc", "エラー: ポート番号が不正です: abc\n");
}

#[test]
fn invalid_port_in_host_port_en() {
    assert_parse_error(
        "en",
        "example.com:99999",
        "error: invalid port number: 99999\n",
    );
}

#[test]
fn invalid_port_in_host_port_ja() {
    assert_parse_error(
        "ja",
        "example.com:99999",
        "エラー: ポート番号が不正です: 99999\n",
    );
}
