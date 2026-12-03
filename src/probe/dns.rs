//! ステージ2: DNS 診断
//! ホスト名を4系統 (システム / resolv.conf の各ネームサーバ / 1.1.1.1 / 8.8.8.8)
//! で解決し、回答・結果コード・レイテンシを比較する。

use crate::i18n::{self, Lang};
use crate::report::{DnsOutcome, DnsReport, DnsSource, DnsSourceResult};
use hickory_resolver::config::{LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::Resolver;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

const CLOUDFLARE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
const GOOGLE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));

/// システムリゾルバ (getaddrinfo 相当) での解決
async fn query_system(host: &str, timeout: Duration, lang: Lang) -> DnsSourceResult {
    let host_owned = host.to_string();
    let start = Instant::now();
    let joined = tokio::time::timeout(
        timeout,
        tokio::task::spawn_blocking(move || {
            (host_owned.as_str(), 0u16)
                .to_socket_addrs()
                .map(|it| it.map(|sa| sa.ip()).collect::<Vec<_>>())
        }),
    )
    .await;
    let latency = start.elapsed().as_secs_f64() * 1000.0;

    let (outcome, ips, latency_ms) = match joined {
        Err(_) => (DnsOutcome::Timeout, Vec::new(), None),
        Ok(Err(e)) => (
            DnsOutcome::Error(format!("join error: {e}")),
            Vec::new(),
            None,
        ),
        Ok(Ok(Err(e))) => (
            system_error_outcome(e.to_string()),
            Vec::new(),
            Some(latency),
        ),
        Ok(Ok(Ok(mut ips))) => {
            ips.sort();
            ips.dedup();
            (DnsOutcome::Ok, ips, Some(latency))
        }
    };

    DnsSourceResult {
        source: DnsSource::System,
        label: i18n::label_system_resolver(lang),
        outcome,
        ips,
        latency_ms,
    }
}

/// 特定のネームサーバへ直接問い合わせる
async fn query_direct(
    host: &str,
    ns: IpAddr,
    source: DnsSource,
    label: String,
    timeout: Duration,
    lang: Lang,
) -> DnsSourceResult {
    let mut config =
        ResolverConfig::from_parts(None, Vec::new(), vec![NameServerConfig::udp_and_tcp(ns)]);
    // from_parts で足りるが、明示のためこのまま
    let _ = &mut config;

    let mut builder = Resolver::builder_with_config(config, TokioRuntimeProvider::default());
    {
        let opts = builder.options_mut();
        opts.timeout = timeout;
        opts.attempts = 1;
        opts.use_hosts_file = ResolveHosts::Never;
        opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        opts.cache_size = 0;
    }

    let resolver = match builder.build() {
        Ok(r) => r,
        Err(e) => {
            return DnsSourceResult {
                source,
                label,
                outcome: DnsOutcome::Error(i18n::probe_resolver_init_failed(lang, &e.to_string())),
                ips: Vec::new(),
                latency_ms: None,
            }
        }
    };

    // search ドメインが付かないよう FQDN (末尾ドット) で問い合わせる
    let fqdn = if host.ends_with('.') {
        host.to_string()
    } else {
        format!("{host}.")
    };

    let start = Instant::now();
    // hickory 自体のタイムアウトに加えて全体の保険をかける
    let result = tokio::time::timeout(
        timeout + Duration::from_millis(500),
        resolver.lookup_ip(fqdn.as_str()),
    )
    .await;
    let latency = start.elapsed().as_secs_f64() * 1000.0;

    let (outcome, ips, latency_ms) = match result {
        Err(_) => (DnsOutcome::Timeout, Vec::new(), None),
        Ok(Ok(lookup)) => {
            let mut ips: Vec<IpAddr> = lookup.iter().collect();
            ips.sort();
            ips.dedup();
            (DnsOutcome::Ok, ips, Some(latency))
        }
        Ok(Err(e)) => (classify_error(&e, lang), Vec::new(), Some(latency)),
    };

    DnsSourceResult {
        source,
        label,
        outcome,
        ips,
        latency_ms,
    }
}

fn classify_error(e: &NetError, lang: Lang) -> DnsOutcome {
    match e {
        NetError::Timeout => DnsOutcome::Timeout,
        NetError::Dns(DnsError::NoRecordsFound(no_records)) => {
            if no_records.response_code == ResponseCode::NXDomain {
                DnsOutcome::NxDomain
            } else {
                DnsOutcome::Error(i18n::probe_no_records(
                    lang,
                    &no_records.response_code.to_string(),
                ))
            }
        }
        NetError::Dns(DnsError::ResponseCode(code)) => {
            if *code == ResponseCode::ServFail {
                DnsOutcome::ServFail
            } else {
                DnsOutcome::Error(i18n::probe_response_code(lang, &code.to_string()))
            }
        }
        other => DnsOutcome::Error(other.to_string()),
    }
}

/// DNS ステージを実行する
pub async fn run(
    host: &str,
    local_nameservers: &[IpAddr],
    timeout: Duration,
    lang: Lang,
) -> DnsReport {
    // IP リテラルなら DNS は不要
    if host.parse::<IpAddr>().is_ok() {
        return DnsReport {
            sources: Vec::new(),
            skipped: true,
        };
    }

    let mut sources = Vec::new();

    // (a) システムリゾルバ
    sources.push(query_system(host, timeout, lang).await);

    // (b) resolv.conf の各ネームサーバ (パブリック DNS と重複していても実測する)
    for &ns in local_nameservers.iter().take(3) {
        sources.push(
            query_direct(
                host,
                ns,
                DnsSource::Local(ns),
                i18n::label_local_ns(lang, &ns),
                timeout,
                lang,
            )
            .await,
        );
    }

    // (c) 1.1.1.1, (d) 8.8.8.8
    for (ns, name) in [
        (CLOUDFLARE, "1.1.1.1 (Cloudflare)"),
        (GOOGLE, "8.8.8.8 (Google)"),
    ] {
        sources.push(
            query_direct(
                host,
                ns,
                DnsSource::Public(ns),
                name.to_string(),
                timeout,
                lang,
            )
            .await,
        );
    }

    DnsReport {
        sources,
        skipped: false,
    }
}

/// getaddrinfo のエラーメッセージを `DnsOutcome` に分類する。
/// getaddrinfo は NXDOMAIN と SERVFAIL を区別しにくいが、メッセージから推測する。
fn system_error_outcome(msg: String) -> DnsOutcome {
    if msg.contains("Name or service not known")
        || msg.contains("failed to lookup address")
        || msg.contains("nodename nor servname")
    {
        DnsOutcome::NxDomain
    } else {
        DnsOutcome::Error(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::net::NoRecords;
    use hickory_resolver::proto::op::Query;

    fn no_records(code: ResponseCode) -> NetError {
        NetError::Dns(DnsError::NoRecordsFound(NoRecords::new(Query::new(), code)))
    }

    #[test]
    fn classify_error_timeout() {
        assert_eq!(
            classify_error(&NetError::Timeout, Lang::En),
            DnsOutcome::Timeout
        );
    }

    #[test]
    fn classify_error_no_records_nxdomain() {
        // NoRecordsFound でも rcode が NXDOMAIN のときだけ NxDomain になる
        assert_eq!(
            classify_error(&no_records(ResponseCode::NXDomain), Lang::En),
            DnsOutcome::NxDomain
        );
    }

    #[test]
    fn classify_error_no_records_other_rcode_is_error() {
        // NoError (名前はあるが該当型のレコードなし) は NXDOMAIN ではなく Error。
        // メッセージは i18n で変わりうるので、変種と rcode 文字列の有無だけ確認する
        for lang in [Lang::En, Lang::Ja] {
            match classify_error(&no_records(ResponseCode::NoError), lang) {
                DnsOutcome::Error(msg) => assert!(
                    msg.contains(&ResponseCode::NoError.to_string()),
                    "rcode が含まれていない: {msg}"
                ),
                other => panic!("Error になるはず: {other:?}"),
            }
        }
    }

    #[test]
    fn classify_error_response_code_servfail() {
        assert_eq!(
            classify_error(
                &NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)),
                Lang::En
            ),
            DnsOutcome::ServFail
        );
    }

    #[test]
    fn classify_error_response_code_other_is_error() {
        // ServFail 以外 (例: Refused) は ServFail に畳まず Error にする
        for lang in [Lang::En, Lang::Ja] {
            match classify_error(
                &NetError::Dns(DnsError::ResponseCode(ResponseCode::Refused)),
                lang,
            ) {
                DnsOutcome::Error(msg) => assert!(
                    msg.contains(&ResponseCode::Refused.to_string()),
                    "rcode が含まれていない: {msg}"
                ),
                other => panic!("Error になるはず: {other:?}"),
            }
        }
    }

    #[test]
    fn classify_error_other_kinds_use_display_message() {
        // 上記以外の種別は Display 文字列がそのまま Error に入る
        // (文言そのものは hickory 側の都合で変わりうるので to_string() と突き合わせる)
        assert_eq!(
            classify_error(&NetError::NoConnections, Lang::En),
            DnsOutcome::Error(NetError::NoConnections.to_string())
        );
        assert_eq!(
            classify_error(&NetError::Msg("boom".to_string()), Lang::Ja),
            DnsOutcome::Error("boom".to_string())
        );
    }

    #[test]
    fn system_error_outcome_nxdomain_messages() {
        // 3つの文言それぞれを単独で含むケースは NxDomain になる
        for msg in [
            "Name or service not known",
            "failed to lookup address",
            "nodename nor servname",
            "failed to lookup address information: Name or service not known",
            "failed to lookup address information: nodename nor servname provided, or not known",
        ] {
            assert_eq!(
                system_error_outcome(msg.to_string()),
                DnsOutcome::NxDomain,
                "{msg}"
            );
        }
    }

    #[test]
    fn system_error_outcome_other_is_error_with_same_message() {
        // 3文言のどれも含まない文字列は Error にそのまま入る
        for msg in [
            "Temporary failure in name resolution",
            "connection refused",
            "",
        ] {
            assert_eq!(
                system_error_outcome(msg.to_string()),
                DnsOutcome::Error(msg.to_string())
            );
        }
    }

    #[test]
    fn system_error_outcome_temporary_failure_with_lookup_prefix_is_nxdomain() {
        // 現状の挙動の固定: "failed to lookup address" を含むため、一時的な失敗でも
        // NxDomain に分類されてしまう (修正ではなく既存挙動の記録)
        assert_eq!(
            system_error_outcome(
                "failed to lookup address information: Temporary failure in name resolution"
                    .to_string()
            ),
            DnsOutcome::NxDomain
        );
    }
}
