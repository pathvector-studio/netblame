//! `--watch` と `--json` / `--share` の併用不可を固定する統合テスト。
//!
//! 衝突チェックは parse_target の直後（ネットワークアクセスの前）で行われ、
//! 終了コード 2・stderr に `error: <メッセージ>`・stdout は空で終わる。
//! メッセージは `--lang en` と `--lang ja` の両方を確認する。
//! ターゲットは接続先が存在しない `127.0.0.1:1` を使い、万一チェックが
//! 効かなくても外部へは出ないようにしている。

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_netblame"))
        .args(args)
        .output()
        .expect("failed to run netblame")
}

fn assert_conflict(out: &Output, expected_stderr: &str) {
    assert_eq!(out.status.code(), Some(2), "exit code");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "", "stdout is empty");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(expected_stderr),
        "stderr should contain {expected_stderr:?}, got {stderr:?}"
    );
}

#[test]
fn json_with_watch_is_rejected() {
    // --watch の直後にターゲットを置くと秒数として解釈されるため、秒数を明示する
    let out = run(&["--lang", "en", "--json", "--watch", "5", "127.0.0.1:1"]);
    assert_conflict(&out, "error: --json cannot be combined with --watch");
}

#[test]
fn share_with_watch_is_rejected() {
    let out = run(&["--lang", "en", "--share", "--watch", "5", "127.0.0.1:1"]);
    assert_conflict(&out, "error: --share cannot be combined with --watch");
}

#[test]
fn json_with_watch_default_interval_is_rejected() {
    // 秒数を省略（ターゲットの後ろに --watch を置き、既定の 30 秒）しても同じ
    let out = run(&["--lang", "en", "--json", "127.0.0.1:1", "--watch"]);
    assert_conflict(&out, "error: --json cannot be combined with --watch");
}

#[test]
fn json_takes_precedence_when_both_json_and_share_with_watch() {
    let out = run(&[
        "--lang",
        "en",
        "--json",
        "--share",
        "--watch",
        "5",
        "127.0.0.1:1",
    ]);
    assert_conflict(&out, "error: --json cannot be combined with --watch");
}

#[test]
fn json_with_watch_is_rejected_ja() {
    let out = run(&["--lang", "ja", "--json", "--watch", "5", "127.0.0.1:1"]);
    assert_conflict(&out, "エラー: --json と --watch は同時に指定できません");
}

#[test]
fn share_with_watch_is_rejected_ja() {
    let out = run(&["--lang", "ja", "--share", "--watch", "5", "127.0.0.1:1"]);
    assert_conflict(&out, "エラー: --share と --watch は同時に指定できません");
}

#[test]
fn json_takes_precedence_when_both_json_and_share_with_watch_ja() {
    let out = run(&[
        "--lang",
        "ja",
        "--json",
        "--share",
        "--watch",
        "5",
        "127.0.0.1:1",
    ]);
    assert_conflict(&out, "エラー: --json と --watch は同時に指定できません");
}
