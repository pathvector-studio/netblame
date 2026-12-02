# netblame

[English](README.md) | 日本語

**それ、本当にネットワークのせい?**

> ⚠️ **プロトタイプ段階です。** 判定エンジンの閾値はヒューリスティックで、珍しいネットワーク環境では誤判定があり得ます。フィードバック歓迎。現在 Linux で動作確認済み(macOS はベストエフォート、Windows は未対応)。出力は日本語/英語対応(`--lang`、ロケール自動判定)。

「ネットが遅い」「サイトに繋がらない」— そのとき本当に悪いのは、ルータなのか、DNS なのか、途中の経路なのか、それともサーバなのか。`netblame` は URL / ホストを 1 つ渡すだけで段階診断を行い、**最も可能性の高い犯人を平易な日本語で名指し**するシングルバイナリの CLI です。

## 30秒でわかる netblame

1 コマンドで DNS・TCP・TLS・HTTP・QUIC・経路を順に調べ、**犯人を 1 つ名指しして、根拠と次の一手まで示します**。典型的な判定はこんな感じです。

以下は各シナリオで netblame が表示する判定ブロックです(ステージごとの出力は省略)。ホスト名・アドレス・数値は説明用の例です。

**単にサーバが遅い** — 経路は健全で、遅いのはサーバ側:

```
$ netblame https://example.com
...
【判定】 サーバ側の応答が遅いです。ネットワークは正常です
【根拠】
  ・TCP 接続は 12ms と高速 = 経路は健全
  ・しかし最初の応答 (TTFB) まで 4200ms かかっている
  ・遅いのはサーバの処理 (アプリ/DB) 側
【次の一手】 回線やルータをいじっても改善しません。サーバ管理者への連絡か、時間を置いての再試行を
```

**ルータの DNS が死んでいる** — パブリック DNS なら名前解決できる:

```
$ netblame https://example.com
...
【判定】 ローカル DNS リゾルバが機能していません
【根拠】
  ・パブリック DNS (1.1.1.1 / 8.8.8.8) では名前解決に成功
  ・システムリゾルバ (タイムアウト) は失敗
  ・ローカル 192.168.1.1 (タイムアウト) は失敗
【次の一手】 ルータの再起動、または DNS サーバを 1.1.1.1 / 8.8.8.8 に変更して回避できます
```

**社内プロキシが TLS を書き換えている** — 証明書の発行者で判明:

```
$ netblame https://example.com
...
【判定】 TLS 通信が途中で傍受されている可能性が高いです
【根拠】
  ・提示された証明書の発行者: CN=Zscaler Intermediate Root CA
  ・本来の認証局ではなく、ミドルボックス (FW/プロキシ製品) 由来と思われる発行者
【次の一手】 社内ネットワークなら SSL インスペクションが有効です。管理者に確認するか、社の CA 証明書を導入してください
```

**VPN/トンネルで大きいパケットだけ消える** — 経路 MTU のブラックホール(`--trace` が必要。経路トレースを使うため Linux のみ):

```
$ netblame --trace https://example.com
...
【判定】 経路 MTU が制限されているのに PMTUD が機能していません — 大きいパケットが黙って消えます (ブラックホール)
【根拠】
  ・経路 MTU が 1280 バイトだが、超過パケットへの ICMP 通知が返ってこない (PMTUD ブラックホール)
  ・TCP 接続までは正常 = 経路は問題なし
【次の一手】 VPN/トンネルの MTU 設定を確認し、ルータで MSS clamp (TCP MSS 調整) を有効化してください。インタフェースの MTU を検出値まで下げるのが応急処置になります
```

## インストール

### ビルド済みバイナリ (推奨)

ビルド済みバイナリは各 [Release](https://github.com/pathvector-studio/netblame/releases) に添付されています。アセット名にバージョンが含まれるため、`VERSION` に使いたいリリースを設定し、お使いのプラットフォームのコマンドを実行してください (最新: v0.6.0)。

```bash
VERSION=v0.6.0

# Linux x86_64
curl -L https://github.com/pathvector-studio/netblame/releases/download/$VERSION/netblame-$VERSION-x86_64-unknown-linux-musl.tar.gz | tar xz

# Linux aarch64
curl -L https://github.com/pathvector-studio/netblame/releases/download/$VERSION/netblame-$VERSION-aarch64-unknown-linux-musl.tar.gz | tar xz

# macOS Apple Silicon
curl -L https://github.com/pathvector-studio/netblame/releases/download/$VERSION/netblame-$VERSION-aarch64-apple-darwin.tar.gz | tar xz

# macOS Intel
curl -L https://github.com/pathvector-studio/netblame/releases/download/$VERSION/netblame-$VERSION-x86_64-apple-darwin.tar.gz | tar xz

# PATH の通った場所に置く
sudo mv netblame /usr/local/bin/
```

### Cargo で

Rust 1.85+ が必要です。

```bash
cargo install --git https://github.com/pathvector-studio/netblame --locked
```

### ソースから

Rust ツールチェーン (1.85+) があればビルドできます。

```bash
git clone https://github.com/pathvector-studio/netblame.git
cd netblame
cargo build --release
# バイナリは target/release/netblame
```

インストールの確認:

```bash
netblame --version
```

## 使い方

```bash
netblame <target> [flags]
```

- `<target>`: URL (`https://example.com/path`, `http://host:8080`) または `host[:port]`
  - `https` スキームまたは素のホスト → TLS あり (ポート省略時は 443。`https://host:8443` のように指定も可)
  - `http` スキーム → TLS なし (ポート省略時は 80。`http://host:8080` のように指定も可)
  - `host:port` (443/80 以外) → 素の TCP 診断 (TLS/HTTP はスキップ)

| フラグ | 意味 | 既定値 |
|---|---|---|
| `--json` | 機械可読なフルレポート (report + verdict) を JSON 出力 | - |
| `--timeout <secs>` | 各プローブのタイムアウト秒数 | 5 |
| `--max-time <secs>` | 診断全体のウォールクロック上限秒数 (curl 流)。`--timeout` はプローブ単位のため、全ステージ合計はその数倍かかりえます — `--max-time` は総時間を打ち切ります。期限を過ぎると残りステージをスキップし、**そこまでの部分レポートを必ず出力**します (テキストは `[TRUNCATED]` バナー、JSON は `report.completeness` に `complete` / `truncated_reason` / `ran_stages` / `skipped_stages`) | 未設定 (無制限) |
| `--samples <n>` | レイテンシ計測のサンプル数 | 5 |
| `--no-color` | 色つき出力を無効化 | - |
| `--lang <en\|ja>` | 出力言語 | ロケールから自動判定 |
| `--watch [<秒>]` | 診断を繰り返しタイムライン表示。Ctrl-C でサマリー。秒数を省略するときはターゲットを `--watch` の前に置きます (または `--watch=30` と書きます)。`netblame --watch example.com` のように直後に置くと秒数として解釈されエラーになります (終了コード `2`)。`--json`・`--share` とは同時指定できません (終了コード `2`) | 30 |
| `--trace` | ホップ単位の経路トレースを常に実行 (下記参照) | 自動 |
| `--share` | 診断後にレポートをアップロードし、共有 URL を表示 (下記参照) | - |
| `--share-url <base>` | アップロード先の共有サーバ base URL | 環境変数 `NETBLAME_SHARE_URL`、なければ `https://share.pathvector.dev` |

**経路トレースの自動起動**: `--trace` を付けなくても、前段のステージで経路系の問題 (TCP タイムアウト / パケットロス > 0% / ジッタ大) が見つかったときだけ自動で実行されます。各ホップ 2 プローブ × タイムアウト 1 秒 (TTL 1〜30) で、連続 8 ホップ無応答で打ち切るため、ICMP を完全にフィルタする経路ではホップ探索に約 16 秒、MTU プローブ (5 サイズ × 最大 0.7 秒) を含めて約 20 秒かかります。理論上の最悪ケースは約 64 秒 (30 ホップ × 2 プローブ × 1 秒 + 5 × 0.7 秒) で、ステージ全体は 75 秒で必ず打ち切られます。健全時はスキップされます。トレースは tracepath 方式 (UDP + `IP_RECVERR`) で **root 権限不要**、ただし **Linux のみ対応**です (他 OS ではその旨を表示してスキップ)。

**QUIC/HTTP3 プローブ**: フラグ不要で、https ターゲットに対してのみ HTTP ステージの直後に自動実行されます。Linux / macOS 両対応です。

**終了コード**: `0` = 問題なし / `1` = 問題を検出 / `2` = 使い方・内部エラー / `3` = 判定に至る前に `--max-time` の期限切れまたは Ctrl-C (SIGINT) で打ち切り。`--max-time` の期限時点で犯人が特定済みなら通常の終了コードを維持します。Ctrl-C は途中結果を捨てて `3` です。

通常モードの Ctrl-C が `3` になるのは診断の実行中だけです (例外は「その他の終了のしかた」を参照)。また `--json` 指定時に JSON 化に失敗した場合は `2` で終了します。

`--watch` モードは Ctrl-C でのみ終了し、期間中に問題を検出した回が 1 度でもあれば `1`、なければ `0` です (`3` にはなりません)。

**その他の終了のしかた**:

- Ctrl-C (SIGINT) 以外のシグナル (SIGTERM など) を受けると、プロセスはそのシグナルで終了し、その終了ステータスは上記のどの終了コードでもありません (シェルでは 143 など)。
- 診断の開始前に届いた Ctrl-C (SIGINT) は、netblame がまだ処理していないため、そのシグナルでプロセスが終了し (シェルでは `130`)、終了コード `3` にはなりません (`--watch` では `0` や `1` にもなりません)。この区間はプロセス起動 (引数の解析中) から診断が始まるまで続き、`diagnosing ...` 行 (`--watch` では `watching every ...` 行) を出力した直後も含みます (`--json` では `diagnosing ...` 行は出ませんが、区間は同じです)。
- 診断が終わった後に届いた Ctrl-C (SIGINT) は無視されます。netblame が一度 Ctrl-C の待ち受けを始めると OS 既定の動作 (終了) は元に戻らず、待ち受ける側ももういないためです。プロセスは止まらず、結果の出力後 (`--share` ではアップロードの終了後。アップロードは Ctrl-C で中断できません) に、診断結果で既に決まっている終了コード (`0`/`1`/`2`。`--max-time` の期限切れで犯人が未特定なら `3`) で終了します。この Ctrl-C によって `3` になることはありません。1 回目の Ctrl-C による打ち切りレポートの作成・出力中に届いた 2 回目の Ctrl-C も同様に無視され、終了コードは `3` のままです。`--watch` でも、各回の結果の出力中 (出力を終えて次の待機に入るまで) や最後のサマリの出力中に届いた Ctrl-C は同様に無視されます。回と回の待機中の Ctrl-C は通常どおり有効で、ループを止めます。
- main タスク (`main` を実行しているタスク) 上のパニックでは、プロセスは `101` で終了し、これは上記のどの終了コードでもありません。netblame 自身の DNS・経路追跡プローブが使うブロッキングタスク内のパニックは JoinError として捕捉され、診断は続行されます。依存ライブラリ (hickory-resolver・reqwest・quinn など) が内部で起動するタスクで起きたパニックの扱いはライブラリの実装しだいで、握りつぶされて続行することも、呼び出し側に伝わって異常終了 (`101`) することもあります。いずれの場合も、Rust 既定のパニックフックによりパニックメッセージは stderr に出力されます。

**CI での利用**: 終了コードの扱い、`--json` + `jq` の例、GitHub Actions の例は [docs/ci.ja.md](docs/ci.ja.md) を参照。

**ステージ別所要時間**: JSON レポートには常に `report.stage_durations` (ステージ別ミリ秒) が含まれ、遅い診断がどこで時間を使ったか特定できます — 例: HTTP/3 非対応ホストで QUIC プローブがタイムアウトを丸ごと待つケース。

## 実行例 (実出力)

### 正常なサイト

```
$ netblame https://example.com
netblame: example.com (port 443) を診断します…

── 環境
  ✓ ネームサーバ: 127.0.0.53
  ✓ /etc/hosts: 上書きなし
  ✓ プロキシ環境変数: なし

── DNS
  ✓ システムリゾルバ: 4 件の回答 (374ms) [104.20.23.154, 172.66.147.243, 2606:4700:10::6814:179a, 2606:4700:10::ac42:93f3]
  ✓ ローカル 127.0.0.53: 4 件の回答 (0ms) [104.20.23.154, 172.66.147.243, 2606:4700:10::6814:179a, 2606:4700:10::ac42:93f3]
  ✓ 1.1.1.1 (Cloudflare): 4 件の回答 (27ms) [104.20.23.154, 172.66.147.243, 2606:4700:10::6814:179a, 2606:4700:10::ac42:93f3]
  ✓ 8.8.8.8 (Google): 4 件の回答 (97ms) [104.20.23.154, 172.66.147.243, 2606:4700:10::6814:179a, 2606:4700:10::ac42:93f3]

── TCP
  ✓ IPv4 104.20.23.154:443 接続成功 5/5 (min/avg/max 14ms/19ms/23ms)
  ✓ IPv6 2606:4700:10::6814:179a:443 接続成功 5/5 (min/avg/max 15ms/20ms/24ms)
  ✓ IPv4 172.66.147.243:443 接続成功 5/5 (min/avg/max 12ms/17ms/21ms)

── TLS
  ✓ ハンドシェイク成功: TLS 1.3 (30ms)
  ✓ 証明書の残り有効期間: 55 日
  ✓ 証明書チェーン検証: OK / ホスト名一致

── HTTP
  ✓ GET https://example.com/ → 200 (DNS 374ms / 接続 19ms / TLS 30ms / TTFB 95ms / 合計 95ms)

── 経路品質
  ✓ 5 回プローブ: ロス 0% / RTT min/avg/max 15ms/23ms/33ms / ジッタ 7ms

【判定】 問題は見つかりませんでした。少なくとも今、この宛先への経路は健全です
【根拠】
  ・名前解決: 正常
  ・TCP 接続: 正常 (17ms)
  ・TLS: 正常 (TLS 1.3, 証明書残り 55 日)
  ・HTTP: 200 (TTFB 95ms)
  ・経路品質: ロス 0% / ジッタ 7ms
【次の一手】 問題が断続的なら、症状が出ている最中にもう一度実行してください
```

### 存在しないドメイン → 「ネットワークのせいではない」

```
$ netblame https://definitely-not-a-real-domain-xyz123.com

── DNS
  ✗ システムリゾルバ: NXDOMAIN (名前が存在しない)
  ✗ ローカル 127.0.0.53: NXDOMAIN (名前が存在しない)
  ✗ 1.1.1.1 (Cloudflare): NXDOMAIN (名前が存在しない)
  ✗ 8.8.8.8 (Google): NXDOMAIN (名前が存在しない)

── TCP
  ✗ 接続先 IP がありません (名前解決に失敗)

【判定】 ドメイン「definitely-not-a-real-domain-xyz123.com」は存在しません。ネットワークのせいではありません
【根拠】
  ・問い合わせた全ての DNS サーバが NXDOMAIN (そんな名前は無い) と回答
  ・パブリック DNS (1.1.1.1 / 8.8.8.8) でも同じ回答
【次の一手】 ホスト名のタイプミスを確認してください。正しいはずなら、ドメインの有効期限切れの可能性があります
```

### 閉じたポート (フィルタ)

```
$ netblame example.com:81 --timeout 2

── TCP
  ✗ IPv4 104.20.23.154:81 タイムアウト (フィルタ/到達不能)
  ✗ IPv6 2606:4700:10::6814:179a:81 タイムアウト (フィルタ/到達不能)
  ✗ IPv4 172.66.147.243:81 タイムアウト (フィルタ/到達不能)

── 経路トレース
   1  192.168.40.1  2ms
   2  *  (応答なし)
   3  10.202.122.116  22ms
   4  10.84.8.19  14ms
   ...
  10  103.22.201.21  28ms
  11  104.20.23.154  14ms
  ✓ 宛先に到達 (11 ホップ)
  ✓ 経路 MTU: 1500

【判定】 ポート 81 への TCP 接続がタイムアウトします (フィルタ/到達不能)
【根拠】
  ・名前解決は成功しているが、TCP 接続が全ての IP でタイムアウト
  ・途中のファイアウォールで落とされているか、経路が死んでいる
  ・最後に応答したホップ: 104.20.23.154 (ホップ 11 / 推定経路長 ~11)
【次の一手】 別ネットワーク (スマホのテザリング等) から試して切り分けてください。そちらで繋がるなら今のネットワークのフィルタが原因です
```

TCP タイムアウト検出により経路トレースが自動起動しています。トレースが途中のホップで止まる場合は、止まった位置に応じて「宅内 (ホップ 1-2) / ISP 網内 (序盤) / 対岸 (奥)」の切り分けガイダンスが【次の一手】に追記されます。

### QUIC/HTTP3 (v0.4)

```
$ netblame https://cloudflare.com

── HTTP
  ✓ リダイレクト: 301 -> https://www.cloudflare.com/
  ✓ GET https://cloudflare.com/ → 200 (DNS 0ms / 接続 21ms / TLS 32ms / TTFB 293ms / 合計 482ms)

── QUIC/HTTP3
  ✓ QUIC ハンドシェイク成功: 22ms (h3)
  ✓ alt-svc で HTTP/3 が広告されています: h3=":443"; ma=86400
```

UDP 443 がファイアウォールで落とされている環境では、TCP/TLS/HTTP は正常なまま QUIC だけがタイムアウトし、以下のように判定されます:

```
── QUIC/HTTP3
  ✗ UDP 443 応答なし (タイムアウト)

【判定】 TCP は正常ですが、UDP 443 (QUIC/HTTP3) には全く到達できません
【根拠】
  ・TCP 443 は正常 (TLS ハンドシェイク・HTTP リクエストともに成功) — 問題は UDP 443 に限定されている
  ・QUIC ハンドシェイクの試行が全て無応答
  ・TCP 443 は正常だが UDP 443 の QUIC が全て無応答 — ファイアウォールが UDP 443 を落としている可能性が高い
【次の一手】 ブラウザは HTTP/2 にフォールバックするため気づきにくいが、初回接続の遅延や HTTP/3 前提のサービスで問題になります。FW ルールで UDP 443 を確認してください
```

この判定は意図的に最低優先度です。他に大きな問題があるときは QUIC の不調は【所見】に格下げされ、HTTP/3 が広告されていないサーバでの QUIC タイムアウトは想定内として主犯にはなりません。

### 期限切れ証明書

```
$ netblame https://expired.badssl.com --samples 2

── TLS
  ✗ 証明書検証失敗: invalid peer certificate: certificate expired: ...
  ⚠ 提示された発行者: C=GB, ST=Greater Manchester, L=Salford, O=COMODO CA Limited, CN=COMODO RSA Domain Validation Secure Server CA

【判定】 サーバの TLS 証明書が期限切れです。ネットワークのせいではありません
【根拠】
  ・証明書は 4101 日前に失効
  ・TCP 接続までは正常 = 経路は問題なし
【次の一手】 サーバ管理者に証明書の更新を依頼してください。自分のサイトなら証明書を更新してください
```

## アーキテクチャ

### 診断ステージ (src/probe/)

情報収集と判定を完全に分離しています。各ステージは `Report` (src/report.rs) に計測結果を積むだけで、「何が悪いか」は一切判断しません。

1. **環境** (`env.rs`) — `/etc/resolv.conf` (ネームサーバ・search ドメイン)、`/etc/hosts` の上書きエントリ、プロキシ環境変数 (`http_proxy` / `https_proxy` / `NO_PROXY` 等) を検出
2. **DNS** (`dns.rs`) — 4 系統で名前解決して比較: (a) システムリゾルバ (getaddrinfo)、(b) resolv.conf の各ネームサーバへの直接クエリ (hickory-resolver)、(c) 1.1.1.1、(d) 8.8.8.8。系統ごとに回答 IP・結果コード (OK/NXDOMAIN/SERVFAIL/タイムアウト)・レイテンシを記録
3. **TCP** (`tcp.rs`) — 解決済み IP 最大 3 つ (IPv4/IPv6 両方を含むよう選択) に N 回接続し、成功率と min/avg/max を計測。refused (ポート閉) / timeout (フィルタ) を区別
4. **TLS** (`tls.rs`) — rustls + webpki-roots で検証つきハンドシェイク。TLS バージョン・証明書の残り有効日数・ホスト名一致を記録。検証失敗時は**無検証 (読み取り専用・診断目的のみ)** で再接続して提示された証明書の発行者を取得し、Zscaler / FortiGate 等のミドルボックス痕跡があれば TLS 傍受の疑いを立てる
5. **HTTP** (`http.rs`) — reqwest (rustls バックエンド) で GET。ステータス・リダイレクトチェーン (最大 5)・TTFB・合計時間を計測し、DNS/接続/TLS の内訳は各ステージの実測値を転記。あわせて alt-svc 応答ヘッダを取得し、HTTP/3 (`h3`) が広告されているかを記録
6. **QUIC/HTTP3** (`quic.rs`) — HTTP ステージの後、**https ターゲットのみ**で実行。解決済み IP に対して ALPN `h3` で実際に QUIC ハンドシェイクを試行 (TLS ステージと同じ検証方針の rustls + webpki-roots) し、ハンドシェイク時間を計測。成功、タイムアウト (何も返ってこない = UDP 443 ブロックの兆候)、ハンドシェイクエラー (サーバは応答したがネゴシエーション失敗 = ネットワークの問題ではない)、ローカルエラーを区別
7. **経路品質** (`path.rs`) — 主要 IP へ TCP connect ping を N 回打ち、ロス率・平均 RTT・ジッタ (標準偏差) を算出
8. **経路トレース** (`trace.rs`, Linux のみ・root 不要) — tracepath 方式の traceroute。非特権 UDP ソケットに `IP_RECVERR` を設定し、`MSG_ERRQUEUE` 経由で ICMP time-exceeded / port-unreachable を受信してホップごとのルータアドレスと RTT を記録 (TTL 1〜30、各 2 プローブ・1 秒タイムアウト)。さらに `IP_PMTUDISC_PROBE` で DF ビット付きデータグラム (1500→1024 バイト) を送り、経路 MTU と「超過パケットが ICMP 通知なしで消えるか」(PMTUD ブラックホールの兆候) を観測

### 判定エンジン (src/verdict.rs)

`fn judge(report: &Report) -> Verdict` は **I/O を持たない純粋関数**で、証拠から犯人カテゴリを 1 つ選びます (ユニットテストで検証)。

犯人カテゴリ: `LocalDnsBroken` / `LocalDnsSlow` / `DnsAnswerMismatch` / `NameDoesNotExist` / `TcpBlocked` / `Ipv6Broken` / `TlsCertExpired` / `TlsCertInvalid` / `TlsIntercepted` / `ProxyInterference` / `UnstablePath` / `PmtuBlackhole` / `Udp443Blocked` / `ServerSlow` / `ServerDown` / `NoProblem`

判定の考え方 (抜粋・優先度順):

- 全系統 NXDOMAIN → 名前が存在しない (ネットワークは無罪)
- パブリック DNS は引けるのにローカルが引けない → ローカル DNS 死亡
- ローカルとパブリックの回答が非交差 + 接続失敗 → 「ローカル DNS とパブリック DNS で回答が異なる」と中立に報告 (スプリットホライズン/フィルタ/書き換えの可能性)
- TCP 全滅: 全て refused → サーバ側のポート閉 / 全て timeout → フィルタ・到達不能
- IPv6 だけ全滅で IPv4 は正常 → IPv6 経路の故障 (実環境で頻出)
- 証明書期限切れ / ミドルボックス発行者 / チェーン不正 → TLS 系の犯人
- TCP は通るのに、経路 MTU が 1500 未満 **かつ** 超過 DF プローブが ICMP 通知なしで消える → **`PmtuBlackhole`** — 小さい通信は通るのに大きい転送だけ止まる VPN/トンネルの典型事故。次の一手は トンネル MTU の確認 / MSS clamp
- プロキシ設定あり + TCP 直結は成功なのに HTTP 失敗 → プロキシ干渉
- 接続は速い (<100ms) のに TTFB が遅い (>1000ms) → **サーバが遅い。ネットワークは正常**
- ロス ≥10% またはジッタ >50ms → 経路不安定
- ローカル DNS >200ms でパブリック <100ms → ローカル DNS が遅い
- TCP・TLS・HTTP が全て健全、alt-svc で HTTP/3 が広告されている **かつ** QUIC ハンドシェイクが全て無応答 → **`Udp443Blocked`** — ファイアウォールが UDP 443 を落としている可能性が高い。意図的に**最低優先度**の判定であり、他により大きな問題があればそちらが主犯になり QUIC の所見は【所見】に格下げされる。そもそも HTTP/3 が広告されていない場合の QUIC タイムアウトは想定内であり、主犯にはならず【所見】止まり
- 経路系の判定 (`TcpBlocked` / `ServerDown` / `UnstablePath`) でホップ情報がある場合、根拠に「最後に応答したホップ: <ip> (ホップ N / 推定経路長 ~M)」を追加し、止まった位置に応じて宅内 (ホップ 1-2) / ISP 網内 (序盤) / 対岸 (奥) の切り分けガイダンスを【次の一手】に追記

主犯にならなかった所見 (hosts 上書き、プロキシ検出、CDN による回答差、証明書の残日数僅少、非致命的な QUIC/HTTP3 異常) は【所見】として併記します。

## 開発

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test           # ユニットテスト
cargo build --release

# share-server feature（CI では Linux のみで実行）
cargo clippy --all-targets --features share-server -- -D warnings
cargo test --features share-server
```

## watch モード

断続的な問題こそ切り分けが難しい。`--watch` は診断を繰り返し、壊れた瞬間を記録します。

```
$ netblame --watch 30 https://example.com
watching every 30s — press Ctrl-C to stop and show a summary
10:12:42 ✓ OK (dns 1ms / tcp 16ms / ttfb 83ms / loss 0%)
...
── Watch summary
runs: 42 / ok: 40 (95%)
```

## レポート共有 (`--share`)

ターミナルの出力をそのまま貼るより、リンク 1 つで共有できた方が早いこともあります。

```
$ netblame --share https://example.com
...
レポートを共有しました: https://share.pathvector.dev/r/ab12cd34ef
```

`--share` はまず通常の診断を実行し (ターミナルへの出力はそのまま表示されます)、その後 `--json` と同じ JSON ペイロードに `netblame_version` と `created_lang` (サーバがレンダリングに使う言語) を加えて `{base}/api/reports` にアップロードします。アップロード先の base URL は優先順に `--share-url <url>` → 環境変数 `NETBLAME_SHARE_URL` → `https://share.pathvector.dev` (ホステッド版は構想段階でまだ稼働していません。それまでは既定 URL へのアップロードは失敗します)。

アップロードに失敗した場合はローカライズされた警告を表示しますが、プロセスの終了コードは変わりません — 終了コードは常に診断結果を反映し、アップロードの成否とは無関係です。`--share` は `--watch` と同時指定できません (終了コード `2`)。`--json` も同様です。

### 共有サーバの自己ホスティング

サーバは同じ crate から feature flag でビルドされる第 2 のバイナリ (`netblame-share`) です。既定の `netblame` バイナリやリリース成果物には一切影響しません。

```bash
cargo build --release --features share-server
# バイナリは target/release/netblame-share
```

```
netblame-share [flags]

--port <port>              待受ポート (既定 8788)
--data-dir <dir>           レポート JSON の保存先 (既定 ./share-data)
--max-body-kb <kb>         アップロード上限サイズ (既定 256)
--retention-days <days>    この日数を超えた保存レポートを削除 (既定 30、アップロード毎にプルーニング)
--rate-limit <n>           IP ごとの 1 分あたり最大アップロード数 (既定 20)
--public-url <url>         共有リンク生成に使う公開 base URL (既定: リクエストの Host ヘッダから導出)
```

実際のアップロード上限は `--max-body-kb` と 2 MiB (2,097,152 バイト) の小さいほうです。`src/bin/netblame_share.rs` の `create_report` は本文を `axum::body::Bytes` で受け取り、`DefaultBodyLimit` を設定していないため、`--max-body-kb` の判定より先に axum の既定の本文サイズ上限 (2 MiB) が効きます。本文が `--max-body-kb` を超える (かつ 2 MiB 以下) 場合は `413 Payload Too Large` (`report body too large`) で拒否されます。この `413` はレート制限の判定を通った場合にだけ返ります (本文が 2 MiB 以下で `--rate-limit` を超えたアップロードは、`--max-body-kb` との大小にかかわらず先に `429` になります)。また、この `413` で拒否されたアップロードも、その IP のレート制限の枠を 1 回分消費します。本文が 2 MiB を超える場合は、`--max-body-kb` を 2048 より大きくしていても `413` (`Failed to buffer the request body: length limit exceeded`) で拒否されます。`--max-body-kb` を 2048 より大きくしても効果はありません。

エンドポイント: `POST /api/reports` (アップロード、`{"id", "url"}` を返す)、`GET /r/{id}` (サーバサイドレンダリングされた HTML レポートページ、JS 不使用)、`GET /api/reports/{id}` (生 JSON)。

自分の `netblame` 実行をこのサーバに向けるには `--share-url http://your-host:8788` または `export NETBLAME_SHARE_URL=http://your-host:8788` を使ってください。

最小構成の systemd unit:

```ini
[Unit]
Description=netblame-share
After=network.target

[Service]
ExecStart=/usr/local/bin/netblame-share --port 8788 --data-dir /var/lib/netblame-share --public-url https://share.example.com
Restart=on-failure
DynamicUser=yes
StateDirectory=netblame-share

[Install]
WantedBy=multi-user.target
```

リバースプロキシ配下での運用:

- `--rate-limit 0` は無制限ではありません。何もアップロードできません。本文が 2 MiB 以下のアップロード (`POST /api/reports`) はすべて `429 Too Many Requests` (`rate limit exceeded`) で拒否されます。直近 1 分間にその IP で許可されたアップロード数が上限未満のときだけ許可する実装のためです (`src/share/server/ratelimit.rs` の `check`、`src/bin/netblame_share.rs` の `create_report`)。それを超える本文は、`DefaultBodyLimit` を設定していないため axum の既定の本文サイズ上限 (2 MiB) により、レート制限の判定より前に `413` になります。起動時に値が弾かれることはありません。レート制限の対象はアップロードだけで、`GET /api/reports/{id}` と `GET /r/{id}` には影響しません。制限を無効にする手段は無いので、代わりに大きな値を指定してください。
- `--rate-limit` に使うクライアント IP は、`X-Forwarded-For` ヘッダーの先頭の値 (カンマ区切りの最初の値、前後の空白は除去) が IP アドレスとして解釈できればそれを使います。このヘッダーは無条件に信頼されます。ヘッダーが無い、または先頭の値が IP として解釈できないときは TCP の接続元アドレスを使います (`src/bin/netblame_share.rs` の `client_ip`)。
- そのため、クライアントが送ってきた `X-Forwarded-For` を捨てて上書きするリバースプロキシの配下で動かしてください。直接インターネットに公開すると、クライアントが `X-Forwarded-For` を偽装して `--rate-limit` を回避したり、先頭の値に他人の IP を入れてその IP の枠を食い潰したりできます。
- プロキシが `X-Forwarded-For` を付けない場合は、クライアントが送ってきたヘッダーを取り除くかどうかで挙動が変わります。
  - クライアントの `X-Forwarded-For` を取り除く場合: すべてのリクエストの接続元がプロキシ自身のアドレスになるため、全クライアントが 1 つの `--rate-limit` の枠 (プロキシの IP 1 つ分) を共有します。
  - クライアントの `X-Forwarded-For` をそのまま素通しする場合: クライアントが送った先頭の値がそのまま信頼されるため、上で述べた直接公開と同じ偽装の問題に戻ります。
- 共有リンクの base URL は、`--public-url` があればそれ (末尾の `/` は除去)、無ければ `http://{Host ヘッダー}` (使える Host ヘッダーが無ければ `http://localhost`。非 ASCII などで文字列として読めない Host ヘッダーも含む) になります。TLS をリバースプロキシで終端する場合は `--public-url https://...` を指定してください。指定しないとリンクが `http://` になります。
- `X-Forwarded-Host` / `X-Forwarded-Proto` は参照しません (`src/bin/netblame_share.rs` の `public_base_url`)。プロキシが `Host` ヘッダーを書き換える (バックエンドに内部ホスト名を渡す) 場合も `--public-url` を指定してください。指定しないとリンクに内部ホスト名が入ります。

## 今後の拡張

[ROADMAP.md](ROADMAP.md) を参照。

## ライセンス

MIT
