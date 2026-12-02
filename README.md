# netblame

English | [日本語](README.ja.md)

**Is it *really* the network's fault?**

"The internet is slow", "the site won't load" — but is the culprit your router, DNS, the path in between, or the server itself? `netblame` is a single-binary CLI: give it one URL or host, it runs a staged diagnosis and **names the most likely culprit in plain language, with evidence**.

Output is available in English and Japanese (`--lang en|ja`, auto-detected from your locale).

> ⚠️ **Prototype.** Verdict thresholds are heuristics and may misjudge unusual network setups — feedback welcome. Verified on Linux (macOS best-effort, Windows not yet supported).

## What you get

One command checks DNS, TCP, TLS, HTTP, QUIC and the network path in order, then **names a single culprit — with evidence and a next step**. Typical verdicts:

These are the verdict blocks netblame prints for each scenario (stage-by-stage output omitted). The hostnames, addresses and timings in the examples are illustrative.

**The page is just slow** — the path is fine, the server is not:

```
$ netblame https://example.com
...
[VERDICT] The server is slow to respond. The network is fine
[EVIDENCE]
  • TCP connects in 12ms — the path is healthy
  • yet the first byte of the response (TTFB) takes 4200ms
  • The slow part is server-side processing (application/database)
[NEXT STEP] Tweaking your line or router will not help. Contact the server administrator, or retry later
```

**Your router's DNS is down** — public DNS still resolves the name:

```
$ netblame https://example.com
...
[VERDICT] Your local DNS resolver is not working
[EVIDENCE]
  • Public DNS (1.1.1.1 / 8.8.8.8) resolves the name fine
  • system resolver failed (timeout)
  • local 192.168.1.1 failed (timeout)
[NEXT STEP] Restart your router, or switch your DNS servers to 1.1.1.1 / 8.8.8.8 as a workaround
```

**A corporate proxy rewrites your TLS** — the certificate issuer gives it away:

```
$ netblame https://example.com
...
[VERDICT] Your TLS traffic is most likely being intercepted in transit
[EVIDENCE]
  • presented certificate issuer: CN=Zscaler Intermediate Root CA
  • The issuer looks like a middlebox (firewall/proxy product), not a real certificate authority
[NEXT STEP] On a corporate network this means SSL inspection is on. Ask your administrator, or install the corporate CA certificate
```

**Big packets vanish on a VPN/tunnel** — a path MTU black hole (needs `--trace`; Linux only, since it uses the path trace):

```
$ netblame --trace https://example.com
...
[VERDICT] Path MTU is restricted and PMTUD is broken — large packets vanish silently (black hole)
[EVIDENCE]
  • path MTU is 1280 bytes, yet oversized DF packets trigger no ICMP notification (PMTUD black hole)
  • TCP connects fine — the path itself is healthy
[NEXT STEP] Check the MTU setting on your VPN/tunnel, and enable MSS clamping on the router. Lowering the interface MTU to the detected path MTU is a quick workaround
```

## Install

### Prebuilt binary (recommended)

Prebuilt binaries are attached to each [release](https://github.com/pathvector-studio/netblame/releases). The asset names embed the version, so set `VERSION` to the release you want (latest: v0.6.0) and pick your platform:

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

# then put it on your PATH
sudo mv netblame /usr/local/bin/
```

### With Cargo

Requires Rust 1.85+.

```bash
cargo install --git https://github.com/pathvector-studio/netblame --locked
```

### From source

Requires Rust 1.85+.

```bash
git clone https://github.com/pathvector-studio/netblame.git
cd netblame
cargo build --release
# binary at target/release/netblame
```

Verify the install:

```bash
netblame --version
```

## Usage

```bash
netblame <target> [flags]
```

- `<target>`: a URL (`https://example.com/path`, `http://host:8080`) or `host[:port]`
  - `https` scheme or bare host → TLS (port 443 unless a port is given, e.g. `https://host:8443`)
  - `http` scheme → no TLS (port 80 unless a port is given, e.g. `http://host:8080`)
  - `host:port` (other than 443/80) → plain TCP diagnosis (TLS/HTTP skipped)

| Flag | Meaning | Default |
|---|---|---|
| `--json` | Emit the full machine-readable report (report + verdict) as JSON | - |
| `--timeout <secs>` | Per-probe timeout | 5 |
| `--max-time <secs>` | Overall wall-clock deadline for the whole diagnosis (curl-style). `--timeout` bounds each probe, so a full staged run can take several multiples of it; `--max-time` caps the total. When it expires, remaining stages are skipped and a **partial report is still printed** — text gets a `[TRUNCATED]` banner, JSON gets `report.completeness` (`complete` / `truncated_reason` / `ran_stages` / `skipped_stages`) | unset (unbounded) |
| `--samples <n>` | Number of latency samples | 5 |
| `--no-color` | Disable colored output | - |
| `--lang <en\|ja>` | Output language | auto-detect from locale |
| `--watch [<secs>]` | Repeat the diagnosis on an interval, print a timestamped timeline; Ctrl-C shows a summary. To omit the seconds, put the target before `--watch` (or write `--watch=30`); a target right after `--watch` (e.g. `netblame --watch example.com`) is parsed as the seconds and fails (exit code `2`). Cannot be combined with `--json` or `--share` (exit code `2`) | 30 |
| `--trace` | Always run the hop-level path trace (see below) | auto |
| `--share` | After the diagnosis, upload the full report and print a shareable URL (see below) | - |
| `--share-url <base>` | Share server base URL to upload to | env `NETBLAME_SHARE_URL`, else `https://share.pathvector.dev` |

**Path trace auto-trigger**: without `--trace`, the hop-level trace stage runs automatically only when an earlier stage found a path problem (a TCP target timed out, packet loss > 0%, or high jitter). Each hop gets 2 probes with a 1 s timeout each (TTL 1-30), and the trace stops after 8 consecutive silent hops, so a path that filters ICMP entirely waits about 16 s for hops plus up to ~3.5 s for the 5 MTU probes (700 ms each), roughly 20 s. The theoretical worst case is about 64 s (30 hops × 2 probes × 1 s + 5 × 0.7 s), and the stage is hard-capped at 75 s. It is skipped when everything is healthy. The trace uses tracepath-style probing (UDP + `IP_RECVERR`, **no root required**) and is **Linux-only** — on other platforms a note is printed and the stage is skipped.

**QUIC/HTTP3 probe**: the QUIC probe stage runs automatically (no flag needed) for `https` targets only, right after the HTTP stage. It is cross-platform (Linux and macOS).

**Exit codes**: `0` = no problem / `1` = problem detected / `2` = usage or internal error / `3` = truncated by `--max-time` or Ctrl-C (SIGINT) before any verdict was reached. If a culprit was already identified when `--max-time` expired, the normal culprit exit code is kept; Ctrl-C discards partial results and gives `3`.

Ctrl-C gives `3` in normal mode only while the diagnosis is running (see "Other ways the process can exit" for the exceptions), and with `--json` a JSON serialization failure exits `2`.

In `--watch` mode the only way to stop is Ctrl-C, and the exit code is `1` if any run during the session found a problem, otherwise `0` (never `3`).

**Other ways the process can exit**:

- A signal other than Ctrl-C (SIGINT), such as SIGTERM, ends the process by that signal, and its exit status is not one of the codes above (e.g. 143 in a shell).
- Ctrl-C (SIGINT) that arrives before the diagnosis starts is not handled by netblame yet: the process ends by that signal (`130` in a shell) instead of exiting `3` (in `--watch`, instead of `0` or `1`). This window lasts from process start (argument parsing) until the diagnosis begins, i.e. it still includes the moment right after the `diagnosing ...` line (with `--watch`, the `watching every ...` line) is printed (with `--json` no `diagnosing ...` line is printed, but the window is the same).
- Ctrl-C (SIGINT) that arrives after the diagnosis has finished is ignored: once netblame has started listening for Ctrl-C the OS default action (terminate) is not restored, and nothing is listening any more. The process does not stop: it exits with the code the result already determined (`0`/`1`/`2`, or `3` if `--max-time` expired before a culprit was found; the Ctrl-C itself never produces `3` there), after the result is printed and, with `--share`, after the upload ends (the upload cannot be interrupted with Ctrl-C). The same goes for a second Ctrl-C while the report cut short by the first Ctrl-C is being built and printed (the exit code stays `3`). In `--watch`, a Ctrl-C that arrives while a run's result is being printed (until the next wait between runs begins) is ignored the same way, as is one during the final summary; a Ctrl-C during the wait between runs works normally and stops the loop.
- A panic on the main task (the task running `main`) ends the process with `101`, which is not one of the codes above. A panic inside the blocking tasks used by netblame's own DNS and trace probes is caught as a join error and the diagnosis continues. How a panic inside a task that a dependency library (hickory-resolver, reqwest, quinn, etc.) starts internally is handled depends on that library: it may be swallowed and the run continues, or it may be propagated to the caller and end in `101`. In every case Rust's default panic hook still prints the panic message to stderr.

**Using netblame in CI**: see [docs/ci.md](docs/ci.md) for exit-code handling, `--json` + `jq` examples and a GitHub Actions snippet.

**Per-stage timings**: the JSON report always includes `report.stage_durations` (milliseconds per stage), so you can see exactly where a slow diagnosis spent its time — e.g. the QUIC probe waiting out its full timeout against a host with no HTTP/3.

## How it works

### Diagnosis stages (`src/probe/`)

Measurement and judgment are strictly separated: each stage only appends facts to a `Report` and never decides what is wrong.

1. **Environment** (`env.rs`) — parses `/etc/resolv.conf` (nameservers, search domains), checks `/etc/hosts` for overriding entries, detects proxy env vars (`http_proxy` / `https_proxy` / `NO_PROXY`, …)
2. **DNS** (`dns.rs`) — resolves the name 4 ways and compares: (a) system resolver (getaddrinfo), (b) direct queries to each resolv.conf nameserver (hickory-resolver), (c) 1.1.1.1, (d) 8.8.8.8. Records answers, outcome (OK/NXDOMAIN/SERVFAIL/timeout) and latency per source
3. **TCP** (`tcp.rs`) — connects N times to up to 3 resolved IPs (including both IPv4/IPv6 when present), measuring success rate and min/avg/max; distinguishes refused (port closed) from timeout (filtered)
4. **TLS** (`tls.rs`) — verified handshake via rustls + webpki-roots; records TLS version, days until certificate expiry, hostname match. On verification failure it reconnects **without verification (read-only, diagnostic only)** to extract the presented issuer, and flags middlebox fingerprints (Zscaler, FortiGate, …) as probable TLS interception
5. **HTTP** (`http.rs`) — GET via reqwest (rustls backend); status, redirect chain (max 5), TTFB and total time; also captures the `alt-svc` response header and records whether HTTP/3 (`h3`) is advertised
6. **QUIC/HTTP3** (`quic.rs`) — runs after the HTTP stage, **only for `https` targets**: attempts a real QUIC handshake (ALPN `h3`, rustls + webpki-roots, same verification policy as the TLS stage) to the resolved IP and measures handshake time, distinguishing a clean success from a timeout (nothing comes back — the UDP-443-blocked signature), a handshake error (the server responded but negotiation failed — not a network problem), or a local error
7. **Path quality** (`path.rs`) — N TCP connect-pings to the primary IP; computes loss %, average RTT and jitter (stddev)
8. **Path trace** (`trace.rs`, Linux only, no root) — tracepath-style traceroute: an unprivileged UDP socket with `IP_RECVERR` receives ICMP time-exceeded / port-unreachable errors via `MSG_ERRQUEUE`, mapping each hop's router address and RTT (TTL 1-30, 2 probes/hop, 1 s timeout). Then DF-flagged datagrams of decreasing size (1500 → 1024) are sent with `IP_PMTUDISC_PROBE` to measure the path MTU and — crucially — whether oversized packets produce ICMP frag-needed replies or silently vanish (the PMTUD black hole signature)

### Verdict engine (`src/verdict.rs`)

`fn judge(report: &Report) -> Verdict` is a **pure function with no I/O** (covered by unit tests) that picks exactly one culprit category from the evidence:

`LocalDnsBroken` / `LocalDnsSlow` / `DnsAnswerMismatch` / `NameDoesNotExist` / `TcpBlocked` / `Ipv6Broken` / `TlsCertExpired` / `TlsCertInvalid` / `TlsIntercepted` / `ProxyInterference` / `UnstablePath` / `PmtuBlackhole` / `Udp443Blocked` / `ServerSlow` / `ServerDown` / `NoProblem`

Selected reasoning rules (a subset, in priority order):

- NXDOMAIN from every source → the name doesn't exist (the network is innocent)
- Public DNS resolves but local doesn't → local DNS is down
- Local and public answers disjoint + connection fails → reported neutrally as a local/public answer mismatch (split-horizon / filtering / rewriting)
- All TCP refused → server-side port closed; all timeout → filtered or unreachable
- IPv6 dead while IPv4 fine → broken IPv6 path (common in the wild)
- TCP connects fine, but path MTU < 1500 **and** oversized DF probes vanish without any ICMP frag-needed reply → **`PmtuBlackhole`** — small packets pass while large transfers stall, the classic VPN/tunnel failure. Next step: check the tunnel MTU / enable MSS clamping
- Fast connect (<100ms) but slow TTFB (>1000ms) → **the server is slow, the network is fine**
- Loss ≥10% or jitter >50ms → unstable path
- TCP + TLS + HTTP all healthy, HTTP/3 was advertised via `alt-svc`, **and** every QUIC handshake attempt times out (no response at all) → **`Udp443Blocked`** — a firewall is most likely dropping UDP 443. This is intentionally the **lowest-priority** verdict: if anything bigger is wrong, that culprit wins and the QUIC finding is attached as a secondary note instead; if HTTP/3 isn't advertised in the first place, a QUIC timeout is expected and stays a secondary note, never a verdict
- When the culprit is path-related (`TcpBlocked` / `ServerDown` / `UnstablePath`) and hop data exists, the evidence gains "last responding hop: <ip> (hop N of ~M)" and the next step gains a localization hint: dies at hop 1-2 → your home network (router/gateway); early hops → ISP; deep in the path → the far side

Non-primary findings (hosts overrides, proxy presence, CDN answer differences, soon-to-expire certificates, non-blocking QUIC/HTTP3 anomalies) are attached as secondary notes.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test           # unit tests
cargo build --release

# share-server feature (run in CI on Linux only)
cargo clippy --all-targets --features share-server -- -D warnings
cargo test --features share-server
```

## Watch mode

Intermittent problems are the worst to diagnose — `--watch` keeps re-running the diagnosis and shows when things break:

```
$ netblame --watch 30 https://example.com
watching every 30s — press Ctrl-C to stop and show a summary
10:12:42 ✓ OK (dns 1ms / tcp 16ms / ttfb 83ms / loss 0%)
10:13:12 ✗ [VERDICT] Local DNS is not responding while public DNS works
...
── Watch summary
runs: 42 / ok: 40 (95%)
```

## Report sharing (`--share`)

Sometimes the fastest way to get help is to hand someone a link instead of a wall of terminal output:

```
$ netblame --share https://example.com
...
Report shared: https://share.pathvector.dev/r/ab12cd34ef
```

`--share` runs the normal diagnosis first (full output still prints to your terminal), then uploads the same JSON payload as `--json` — plus `netblame_version` and `created_lang` so the server can render it — to `{base}/api/reports`. The base URL is, in priority order: `--share-url <url>`, the `NETBLAME_SHARE_URL` environment variable, then `https://share.pathvector.dev` (a hosted instance is planned but not live yet — until then, uploads to the default URL will simply fail).

Upload failures print a localized warning and never change the process exit code — that code always reflects the diagnosis result, not whether the upload succeeded. `--share` cannot be combined with `--watch` (exit code `2`); neither can `--json`.

### Self-hosting the share server

The server is a second, optional binary (`netblame-share`) built from the same crate behind a feature flag, so the default `netblame` binary and release artifacts are completely unaffected by it:

```bash
cargo build --release --features share-server
# binary at target/release/netblame-share
```

```
netblame-share [flags]

--port <port>              Port to listen on (default 8788)
--data-dir <dir>           Where to store report JSON files (default ./share-data)
--max-body-kb <kb>         Max accepted upload size (default 256)
--retention-days <days>    Delete stored reports older than this (default 30, pruned on every upload)
--rate-limit <n>           Max uploads per IP per rolling minute (default 20)
--public-url <url>         Public base URL used to build share links (default: derived from the request's Host header)
```

The effective upload size limit is the smaller of `--max-body-kb` and 2 MiB (2,097,152 bytes). `create_report` in `src/bin/netblame_share.rs` takes the body as `axum::body::Bytes` and no `DefaultBodyLimit` is set, so axum's default body limit of 2 MiB applies before `--max-body-kb` is checked. A body larger than `--max-body-kb` (and 2 MiB or less) is rejected with `413 Payload Too Large` (`report body too large`). This `413` is returned only after the rate limit check passes (an upload over `--rate-limit` with a body of 2 MiB or less gets `429` first, whatever its size relative to `--max-body-kb`), and the rejected upload still uses up one slot of the rate limit for that IP. A body larger than 2 MiB is rejected with `413` (`Failed to buffer the request body: length limit exceeded`) even if `--max-body-kb` is set above 2048; raising `--max-body-kb` beyond 2048 has no effect.

Endpoints: `POST /api/reports` (upload, returns `{"id", "url"}`), `GET /r/{id}` (server-rendered HTML report page, no JS), `GET /api/reports/{id}` (raw JSON).

Point your own `netblame` runs at it with `--share-url http://your-host:8788` or `export NETBLAME_SHARE_URL=http://your-host:8788`.

Minimal systemd unit:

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

Running behind a reverse proxy:

- `--rate-limit 0` does not mean unlimited; nothing can be uploaded. Every upload (`POST /api/reports`) with a body of 2 MiB or less is rejected with `429 Too Many Requests` (`rate limit exceeded`), because an upload is allowed only while the number of uploads allowed for that IP in the last minute is below the limit (`check` in `src/share/server/ratelimit.rs`, `create_report` in `src/bin/netblame_share.rs`). A larger body gets `413` before the rate limit is evaluated, from axum's default body size limit (2 MiB, since no `DefaultBodyLimit` is set). The value is not rejected at startup. Only uploads are rate limited; `GET /api/reports/{id}` and `GET /r/{id}` are not affected. There is no way to disable the limit; use a large value instead.
- The client IP used for `--rate-limit` is the first value of the `X-Forwarded-For` header (comma-separated, surrounding whitespace trimmed) if it parses as an IP address; that header is trusted unconditionally. If the header is missing or its first value is not a valid IP, the TCP peer address is used instead (`client_ip` in `src/bin/netblame_share.rs`).
- So run the server behind a reverse proxy that overwrites `X-Forwarded-For` (discarding whatever the client sent). If it is exposed directly to the internet, a client can forge `X-Forwarded-For` to dodge `--rate-limit`, or to use up the quota of someone else's IP by sending that IP as the first value.
- If the proxy does not set `X-Forwarded-For`, what happens depends on whether it strips the header the client sent:
  - It strips the client's `X-Forwarded-For`: every request comes from the proxy's own address, so all clients share a single `--rate-limit` quota (one bucket for the proxy's IP).
  - It passes the client's `X-Forwarded-For` through unchanged: the client-supplied first value is trusted as is, so you are back to the forgery problem of direct exposure above.
- Share links are built from `--public-url` if set (trailing `/` stripped), otherwise from `http://{Host header}` (`http://localhost` if there is no usable Host header, including one that cannot be read as text, e.g. because it contains non-ASCII bytes). If TLS is terminated at the reverse proxy, pass `--public-url https://...`, or the links will come out as `http://`.
- `X-Forwarded-Host` and `X-Forwarded-Proto` are not consulted (`public_base_url` in `src/bin/netblame_share.rs`). If the proxy rewrites the `Host` header (passing an internal hostname to the backend), pass `--public-url` too, or the links will contain that internal host.

## Roadmap

See [ROADMAP.md](ROADMAP.md).

## License

MIT
