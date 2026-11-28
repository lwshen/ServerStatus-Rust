use std::str::FromStr;
use std::time::Duration;

use tokio::time::{self, MissedTickBehavior};
use tonic::{metadata::MetadataValue, Request};
use url::Url;

use stat_common::server_status::server_status_client::ServerStatusClient;
use stat_common::server_status::StatRequest;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use crate::sample_all;
use crate::Args;

const GRPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const GRPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const GRPC_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const GRPC_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(5);
const GRPC_TCP_KEEPALIVE: Duration = Duration::from_secs(15);
const MAX_CONSECUTIVE_FAILURES: u32 = 3;

fn build_endpoint(args: &Args) -> anyhow::Result<Endpoint> {
    let addr = args.addr.replace("grpcs://", "https://");
    let endpoint = Channel::from_shared(addr.clone())?
        .connect_timeout(GRPC_CONNECT_TIMEOUT)
        .timeout(GRPC_REQUEST_TIMEOUT)
        .tcp_keepalive(Some(GRPC_TCP_KEEPALIVE))
        .http2_keep_alive_interval(GRPC_KEEPALIVE_INTERVAL)
        .keep_alive_timeout(GRPC_KEEPALIVE_TIMEOUT)
        .keep_alive_while_idle(true);

    if args.mtls {
        // === mTLS 模式 ===
        let u = Url::parse(&addr)?;
        let domain_name = u.host_str().ok_or_else(|| anyhow::anyhow!("invalid URL: missing host"))?;

        let tls_dir = std::path::PathBuf::from_str(&args.tls_dir)?;
        let ca_pem = std::fs::read(tls_dir.join("ca.pem"))?;
        let client_cert_pem = std::fs::read(tls_dir.join("client.pem"))?;
        let client_key_pem = std::fs::read(tls_dir.join("client.key"))?;
        let client_identity = Identity::from_pem(client_cert_pem, client_key_pem);
        let ca = Certificate::from_pem(ca_pem);

        let tls_config = ClientTlsConfig::new()
            .domain_name(domain_name)
            .ca_certificate(ca)
            .identity(client_identity);

        Ok(endpoint.tls_config(tls_config)?)
    } else if addr.starts_with("https://") {
        // TLS
        let tls_config = ClientTlsConfig::new();
        Ok(endpoint.tls_config(tls_config)?)
    } else {
        Ok(endpoint)
    }
}

pub async fn report(args: &Args, stat_base: &mut StatRequest) -> anyhow::Result<()> {
    let (auth_user, ssr_auth): (String, MetadataValue<_>) = if args.gid.is_empty() {
        (args.user.clone(), MetadataValue::from_static("single"))
    } else {
        (args.gid.clone(), MetadataValue::from_static("group"))
    };
    let token = MetadataValue::try_from(format!("{auth_user}@_@{}", args.pass))?;
    let endpoint = build_endpoint(args)?;

    let make_client = || {
        let channel = endpoint.connect_lazy();
        let token = token.clone();
        let ssr_auth = ssr_auth.clone();
        ServerStatusClient::with_interceptor(channel, move |mut req: Request<()>| {
            req.metadata_mut().insert("authorization", token.clone());
            req.metadata_mut().insert("ssr-auth", ssr_auth.clone());
            Ok(req)
        })
    };

    let mut grpc_client = make_client();
    let mut consecutive_failures: u32 = 0;
    let mut interval = time::interval(Duration::from_secs(args.report_interval.max(1)));
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        interval.tick().await;

        let stat_rt = sample_all(args, stat_base);
        let request = tonic::Request::new(stat_rt);

        let report_ok = match time::timeout(GRPC_REQUEST_TIMEOUT, grpc_client.report(request)).await {
            Ok(Ok(resp)) => {
                info!("grpc report resp => {resp:?}");
                true
            }
            Ok(Err(status)) => {
                error!("grpc report status => {status:?}");
                false
            }
            Err(_) => {
                error!("grpc report timed out after {GRPC_REQUEST_TIMEOUT:?}");
                false
            }
        };

        if report_ok {
            consecutive_failures = 0;
        } else {
            consecutive_failures = consecutive_failures.saturating_add(1);
            if consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
                warn!(
                    "rebuilding grpc channel after {consecutive_failures} consecutive report failures"
                );
                grpc_client = make_client();
                consecutive_failures = 0;
            }
        }
    }
}