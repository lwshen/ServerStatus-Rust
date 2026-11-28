#![deny(warnings)]
#[macro_use]
extern crate log;
extern crate pretty_env_logger;
use clap::Parser;
use hyper::header;
use once_cell::sync::Lazy;
use prost::Message;
use std::net::ToSocketAddrs;
use std::process;
use std::sync::Mutex;
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::time::{self, MissedTickBehavior};

use stat_common::server_status::{IpInfo, StatRequest, SysInfo};
type GenericError = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, GenericError>;
mod geoip;
mod grpc;
mod status;
mod sys_info;
mod vnstat;

static CU: &str = "cu.tz.cloudcpp.com:80";
static CT: &str = "ct.tz.cloudcpp.com:80";
static CM: &str = "cm.tz.cloudcpp.com:80";

#[derive(Default)]
pub struct ClientConfig {
    ip_info: Option<IpInfo>,
    sys_info: Option<SysInfo>,
}

pub static G_CONFIG: Lazy<Mutex<ClientConfig>> = Lazy::new(|| Mutex::new(ClientConfig::default()));

// https://docs.rs/clap/latest/clap/_derive/index.html#command-attributes
#[derive(Parser, Debug, Clone)]
#[command(author, version = env!("APP_VERSION"), about, long_about = None)]
#[allow(clippy::struct_excessive_bools)]
pub struct Args {
    #[arg(short, long, env = "SSR_ADDR", default_value = "http://127.0.0.1:8080/report")]
    addr: String,
    #[arg(short, long, env = "SSR_USER", default_value = "h1", help = "username")]
    user: String,
    #[arg(short, long, env = "SSR_PASS", default_value = "p1", help = "password")]
    pass: String,
    #[arg(short = 'n', long, env = "SSR_VNSTAT", help = "enable vnstat, default:false")]
    vnstat: bool,
    #[arg(
        long = "vnstat-mr",
        env = "SSR_VNSTAT_MR",
        default_value_t = 1,
        help = "vnstat month rotate 1-28"
    )]
    vnstat_mr: u32,
    #[arg(
        long = "interval",
        env = "SSR_INTERVAL",
        default_value_t = 1,
        help = "data report interval (s)"
    )]
    report_interval: u64,
    #[arg(
        long = "disable-tupd",
        env = "SSR_DISABLE_TUPD",
        help = "disable t/u/p/d, default:false"
    )]
    disable_tupd: bool,
    #[arg(
        long = "disable-ping",
        env = "SSR_DISABLE_PING",
        help = "disable ping, default:false"
    )]
    disable_ping: bool,
    #[arg(
        long = "disable-extra",
        env = "SSR_DISABLE_EXTRA",
        help = "disable extra info report, default:false"
    )]
    disable_extra: bool,
    #[arg(long = "ct",  env = "SSR_CT_ADDR", default_value = CT, help = "China Telecom probe addr")]
    ct_addr: String,
    #[arg(long = "cm",  env = "SSR_CM_ADDR", default_value = CM, help = "China Mobile probe addr")]
    cm_addr: String,
    #[arg(long = "cu",  env = "SSR_CU_ADDR", default_value = CU, help = "China Unicom probe addr")]
    cu_addr: String,
    #[arg(long = "sys-info", help = "show sys info, default:false")]
    sys_info: bool,
    #[arg(long = "ip-info", help = "show ip info, default:false")]
    ip_info: bool,
    #[arg(
        long = "ip-source",
        env = "SSR_IP_SOURCE",
        default_value = "ip-api.com",
        help = "ip info source"
    )]
    ip_source: String,
    #[arg(
        long = "ipv4-addr",
        env = "SSR_IPV4_ADDR",
        default_value = "ipv4.google.com:80",
        help = "ipv4 check address"
    )]
    ipv4_address: String,
    #[arg(
        long = "ipv6-addr",
        env = "SSR_IPV6_ADDR",
        default_value = "ipv6.google.com:80",
        help = "ipv6 check address"
    )]
    ipv6_address: String,
    #[arg(
        short = 'o',
        long,
        env = "SSR_ONLINE",
        default_value = "0",
        help = "online 1:ipv4, 2:ipv6, 3:both"
    )]
    online: u8,
    #[arg(long = "json", help = "use json protocol, default:false")]
    json: bool,
    #[arg(short = '6', long = "ipv6", help = "ipv6 only, default:false")]
    ipv6: bool,
    // for group
    #[arg(short, long, env = "SSR_GID", default_value = "", help = "group id")]
    gid: String,
    #[arg(
        long = "alias",
        env = "SSR_ALIAS",
        default_value = "unknown",
        help = "alias for host"
    )]
    alias: String,
    #[arg(short, long, env = "SSR_WEIGHT", default_value = "0", help = "weight for rank")]
    weight: u64,
    #[arg(
        long = "disable-notify",
        env = "SSR_DISABLE_NOTIFY",
        help = "disable notify, default:false"
    )]
    disable_notify: bool,
    #[arg(short = 't', long = "type", env = "SSR_TYPE", default_value = "", help = "host type")]
    host_type: String,
    #[arg(long = "mtls", env = "SSR_MTLS", help = "enable mTLS, default:false")]
    mtls: bool,
    #[arg(long, env = "SSR_TLS_DIR", default_value = "tls", help = "tls certs dir")]
    tls_dir: String,
    #[arg(long, env = "SSR_LOC", default_value = "", help = "location")]
    location: String,
    #[arg(short = 'd', long = "debug", env = "SSR_DEBUG", help = "debug mode, default:false")]
    debug: bool,
    #[arg(
        short = 'i',
        long = "iface",
        env = "SSR_IFACE",
        default_values_t = Vec::<String>::new(),
        value_delimiter = ',',
        help = "iface list, eg: eth0,eth1"
    )]
    iface: Vec<String>,
    #[arg(
        short = 'e',
        long = "exclude-iface",
        env = "SSR_EXCLUDE_IFACE",
        default_value = "lo,docker,vnet,veth,vmbr,kube,br-",
        value_delimiter = ',',
        help = "exclude iface"
    )]
    exclude_iface: Vec<String>,
    #[arg(long, env = "SSR_PROXY", default_value = "", help = "proxy")]
    proxy: String,
    #[arg(long, env = "SSR_NO_PROXY", default_value = "", help = "no proxy, eg: ip-api.com")]
    no_proxy: String,
}

impl Args {
    #[must_use] 
    pub fn skip_iface(&self, name: &str) -> bool {
        if !self.iface.is_empty() {
            if self.iface.iter().any(|fa| name.eq(fa)) {
                return false;
            }
            return true;
        }
        if self.exclude_iface.iter().any(|sk| name.contains(sk)) {
            return true;
        }
        false
    }
}

fn sample_all(args: &Args, stat_base: &StatRequest) -> StatRequest {
    // dbg!(&stat_base);
    let mut stat_rt = stat_base.clone();

    #[cfg(all(feature = "native", not(feature = "sysinfo"), target_os = "linux"))]
    status::sample(args, &mut stat_rt);
    #[cfg(all(feature = "sysinfo", not(feature = "native")))]
    sys_info::sample(args, &mut stat_rt);

    stat_rt.latest_ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

    if !args.disable_extra {
        if let Ok(o) = G_CONFIG.lock() {
            if let Some(ip_info) = o.ip_info.as_ref() {
                stat_rt.ip_info = Some(ip_info.clone());
            }
            if let Some(sys_info) = o.sys_info.as_ref() {
                stat_rt.sys_info = Some(sys_info.clone());
            }
        }
    }

    stat_rt
}

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_TCP_KEEPALIVE: Duration = Duration::from_secs(15);
const HTTP_TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
const HTTP_TCP_KEEPALIVE_RETRIES: u32 = 3;
const MAX_CONSECUTIVE_FAILURES: u32 = 3;

fn extract_socket_addr_str(addr: &str) -> Result<String> {
    let parsed = url::Url::parse(addr)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("invalid URL: missing host"))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow::anyhow!("invalid URL: missing port"))?;
    Ok(format!("{host}:{port}"))
}

fn build_http_client(args: &Args) -> Result<reqwest::Client> {
    let mut http_client_builder = reqwest::Client::builder()
        .pool_max_idle_per_host(1)
        .pool_idle_timeout(HTTP_POOL_IDLE_TIMEOUT)
        .tcp_keepalive(HTTP_TCP_KEEPALIVE)
        .tcp_keepalive_interval(HTTP_TCP_KEEPALIVE_INTERVAL)
        .tcp_keepalive_retries(HTTP_TCP_KEEPALIVE_RETRIES)
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(HTTP_REQUEST_TIMEOUT)
        .user_agent(format!("{}/{}", env!("CARGO_BIN_NAME"), env!("CARGO_PKG_VERSION")));

    if !args.proxy.is_empty() {
        let mut proxy = reqwest::Proxy::all(&args.proxy)?;
        if !args.no_proxy.is_empty() {
            proxy = proxy.no_proxy(reqwest::NoProxy::from_string(&args.no_proxy));
        }

        http_client_builder = http_client_builder.proxy(proxy);
    }

    Ok(http_client_builder.build()?)
}

async fn http_report(args: &Args, stat_base: &mut StatRequest) -> Result<()> {
    let domain = extract_socket_addr_str(&args.addr)?;
    let mut retries = 0;
    let max_retries = 10; // Indicates a maximum of 1024s delay = 17 minutes
    let tcp_addr = loop {
        match domain.to_socket_addrs() {
            Ok(mut addrs) => {
                if let Some(addr) = addrs.next() {
                    break addr;
                }
                if retries >= max_retries {
                    return Err(anyhow::anyhow!("no socket addresses resolved for {domain}").into());
                }
                retries += 1;
                let delay = Duration::from_secs(2u64.pow(retries).min(60));
                eprintln!("Name resolution returned empty, retrying in {delay:?}...");
                time::sleep(delay).await;
            }
            Err(e) => {
                if retries >= max_retries {
                    return Err(Box::new(e)); // Return the error if retries are exhausted
                }
                retries += 1;
                let delay = Duration::from_secs(2u64.pow(retries).min(60)); // Capped exponential backoff
                eprintln!("Name resolution failed, retrying in {delay:?}...");
                time::sleep(delay).await;
            }
        }
    };
    let (ipv4, ipv6) = (tcp_addr.is_ipv4(), tcp_addr.is_ipv6());
    if ipv4 {
        stat_base.online4 = ipv4;
    }
    if ipv6 {
        stat_base.online6 = ipv6;
    }

    let mut http_client = build_http_client(args)?;
    let mut consecutive_failures: u32 = 0;
    let mut interval = time::interval(Duration::from_secs(args.report_interval.max(1)));
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let (auth_user, ssr_auth) = if args.gid.is_empty() {
        (args.user.as_str(), "single")
    } else {
        (args.gid.as_str(), "group")
    };

    loop {
        interval.tick().await;

        let stat_rt = sample_all(args, stat_base);

        let (body_data, content_type) = if args.json {
            let data = serde_json::to_string(&stat_rt)?;
            trace!("json_str => {:?}", serde_json::to_string(&data)?);
            (data.into_bytes(), "application/json")
        } else {
            (stat_rt.encode_to_vec(), "application/octet-stream")
        };

        let mut report_ok = false;
        match http_client
            .post(&args.addr)
            .basic_auth(auth_user, Some(&args.pass))
            .timeout(HTTP_REQUEST_TIMEOUT)
            .header(header::CONTENT_TYPE.as_str(), content_type)
            .header("ssr-auth", ssr_auth)
            .body(body_data)
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                // Drain response body so hyper can cleanly reuse or close the connection.
                let _ = resp.bytes().await;
                if status.is_success() {
                    info!("report resp => {status}");
                    report_ok = true;
                } else {
                    error!("report http status => {status}");
                }
            }
            Err(err) => {
                error!("report error => {err:?}");
            }
        }

        if report_ok {
            consecutive_failures = 0;
        } else {
            consecutive_failures = consecutive_failures.saturating_add(1);
            if consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
                warn!(
                    "rebuilding http client after {consecutive_failures} consecutive report failures"
                );
                match build_http_client(args) {
                    Ok(new_client) => {
                        http_client = new_client;
                        consecutive_failures = 0;
                    }
                    Err(err) => {
                        error!("failed to rebuild http client => {err:?}");
                    }
                }
            }
        }
    }
}

async fn refresh_ip_info(args: &Args) {
    // refresh/1 hour
    let mut interval = time::interval(time::Duration::from_secs(3600));
    loop {
        info!("get ip info from ip-api.com");
        match geoip::get_ip_info(args).await {
            Ok(ip_info) => {
                info!("refresh_ip_info succ => {ip_info:?}");
                if let Ok(mut o) = G_CONFIG.lock() {
                    o.ip_info = Some(ip_info);
                }
            }
            Err(err) => {
                error!("refresh_ip_info error => {err:?}");
            }
        }

        interval.tick().await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    pretty_env_logger::init();
    let mut args = Args::parse();
    args.iface.retain(|e| !e.trim().is_empty());
    args.exclude_iface.retain(|e| !e.trim().is_empty());
    if args.debug {
        dbg!(&args);
    }

    if args.ip_info {
        let info = geoip::get_ip_info(&args).await?;
        dbg!(info);
        process::exit(0);
    }

    // support check
    #[allow(clippy::assertions_on_constants)]
    {
        assert!(sysinfo::IS_SUPPORTED_SYSTEM, "当前系统不支持，请切换到Python跨平台版本!");
    }

    let sys_info = sys_info::collect_sys_info(&args);
    let sys_info_json = serde_json::to_string(&sys_info)?;
    let sys_id = sys_info::gen_sys_id(&sys_info);
    eprintln!("sys id: {sys_id}");
    eprintln!("sys info: {sys_info_json}");

    if args.sys_info {
        sys_info::print_sysinfo();
        process::exit(0);
    }

    if let Ok(mut o) = G_CONFIG.lock() {
        o.sys_info = Some(sys_info);
    }

    // use native
    #[cfg(all(feature = "native", not(feature = "sysinfo"), target_os = "linux"))]
    {
        eprintln!("feature native enabled");
        status::start_cpu_percent_collect_t();
        status::start_net_speed_collect_t(&args);
    }

    // use sysinfo
    #[cfg(all(feature = "sysinfo", not(feature = "native")))]
    {
        eprintln!("feature sysinfo enabled");
        sys_info::start_cpu_percent_collect_t();
        sys_info::start_net_speed_collect_t(&args);
    }

    status::start_all_ping_collect_t(&args);
    let (ipv4, ipv6) = status::get_network(&args);
    eprintln!("get_network (ipv4, ipv6) => ({ipv4}, {ipv6})");

    if !args.disable_extra {
        // refresh ip info
        let args_1 = args.clone();
        tokio::spawn(async move { refresh_ip_info(&args_1).await });
    }

    let mut stat_base = StatRequest {
        name: args.user.clone(),
        frame: "data".to_string(),
        online4: ipv4,
        online6: ipv6,
        vnstat: args.vnstat,
        weight: args.weight,
        notify: true,
        version: env!("CARGO_PKG_VERSION").to_string(),
        ..Default::default()
    };
    if !args.gid.is_empty() {
        stat_base.gid = args.gid.clone();
        if stat_base.name.eq("h1") {
            stat_base.name = sys_id;
        }
        if args.alias.eq("unknown") {
            args.alias = stat_base.name.clone();
        } else {
            stat_base.alias = args.alias.clone();
        }
    }
    if args.disable_notify {
        stat_base.notify = false;
    }
    if !args.host_type.is_empty() {
        stat_base.r#type = args.host_type.clone();
    }
    if !args.location.is_empty() {
        stat_base.location = args.location.clone();
    }
    // dbg!(&stat_base);

    if args.addr.starts_with("http") {
        http_report(&args, &mut stat_base).await?;
    } else if args.addr.starts_with("grpc") {
        grpc::report(&args, &mut stat_base).await?;
    } else {
        eprintln!("invalid addr scheme!");
        process::exit(1);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::extract_socket_addr_str;

    #[test]
    fn test_extract_socket_addr_str() {
        assert_eq!(
            extract_socket_addr_str("http://127.0.0.1:8080/report").unwrap(),
            "127.0.0.1:8080"
        );
        assert_eq!(
            extract_socket_addr_str("https://status.example.com/report").unwrap(),
            "status.example.com:443"
        );
        assert_eq!(
            extract_socket_addr_str("http://status.example.com/report").unwrap(),
            "status.example.com:80"
        );
        assert_eq!(
            extract_socket_addr_str("https://[2001:db8::1]/report").unwrap(),
            "[2001:db8::1]:443"
        );
        assert_eq!(
            extract_socket_addr_str("http://[::1]:8080/report").unwrap(),
            "[::1]:8080"
        );
    }
}
