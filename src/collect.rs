//! Data collection: everything we can learn about the machine's network state
//! from /proc, /sys and the `ip` / `nft` / `iptables` / `ss` / `ufw` tools.

use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------- helpers

fn which(program: &str) -> bool {
    if Path::new(program).exists() {
        return true;
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            if Path::new(dir).join(program).exists() {
                return true;
            }
        }
    }
    false
}

/// Run a command, returning Ok(stdout) or Err(stderr).
fn run(program: &str, args: &[&str]) -> Result<String, String> {
    match Command::new(program).args(args).output() {
        Ok(out) if out.status.success() => Ok(String::from_utf8_lossy(&out.stdout).into_owned()),
        Ok(out) => Err(String::from_utf8_lossy(&out.stderr).trim().to_string()),
        Err(e) => Err(e.to_string()),
    }
}

fn run_opt(program: &str, args: &[&str]) -> Option<String> {
    if !which(program) {
        return None;
    }
    run(program, args).ok()
}

// ------------------------------------------------------------- interfaces

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfaceKind {
    Loopback,
    Physical,
    Bridge,
    Veth,
    Vlan,
    Dummy,
    Tunnel,
    Other,
}

impl IfaceKind {
    pub fn label(&self) -> &'static str {
        match self {
            IfaceKind::Loopback => "lo",
            IfaceKind::Physical => "nic",
            IfaceKind::Bridge => "bridge",
            IfaceKind::Veth => "veth",
            IfaceKind::Vlan => "vlan",
            IfaceKind::Dummy => "dummy",
            IfaceKind::Tunnel => "tunnel",
            IfaceKind::Other => "other",
        }
    }
    pub fn is_container_noise(&self) -> bool {
        matches!(self, IfaceKind::Veth)
    }
}

fn classify(link_type: &str, name: &str, has_peer_index: bool) -> IfaceKind {
    if link_type == "loopback" || name == "lo" {
        return IfaceKind::Loopback;
    }
    // iproute2 JSON omits linkinfo for many device types; name heuristics +
    // the veth peer index are more reliable than link_type (always "ether").
    if name.starts_with("veth") || has_peer_index {
        return IfaceKind::Veth;
    }
    if name.starts_with("br-") || name == "docker0" || link_type == "bridge" {
        return IfaceKind::Bridge;
    }
    if name.starts_with("wg") || link_type == "wireguard" {
        return IfaceKind::Tunnel;
    }
    match link_type {
        "dummy" => IfaceKind::Dummy,
        "ether" | "infiniband" => IfaceKind::Physical,
        "tun" | "tap" | "sit" | "ipip" | "gre" => IfaceKind::Tunnel,
        _ => IfaceKind::Other,
    }
}

#[derive(Debug, Clone)]
pub struct Addr {
    pub family: String, // "inet" | "inet6"
    pub addr: String,
    pub prefixlen: u8,
    pub scope: String,
}

#[derive(Debug, Clone)]
pub struct Iface {
    pub name: String,
    pub kind: IfaceKind,
    pub state: String, // operstate: up / down / dormant ...
    pub mac: String,
    pub mtu: u32,
    pub speed_mbps: Option<u64>,
    pub duplex: Option<String>,
    pub carrier: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub addrs: Vec<Addr>,
    pub master: Option<String>,
}

impl Iface {
    pub fn ipv4(&self) -> Option<&str> {
        self.addrs
            .iter()
            .find(|a| a.family == "inet" && a.scope != "host")
            .map(|a| a.addr.as_str())
    }
}

#[derive(Deserialize)]
struct JlAddrInfo {
    #[serde(default)]
    family: String,
    #[serde(default)]
    local: String,
    #[serde(default)]
    address: String,
    #[serde(default)]
    prefixlen: u8,
    #[serde(default)]
    scope: String,
}

#[derive(Deserialize, Default)]
struct JlStatsSide {
    #[serde(default)]
    bytes: u64,
    #[serde(default)]
    errors: u64,
}

#[derive(Deserialize, Default)]
struct JlStats {
    #[serde(default)]
    rx: JlStatsSide,
    #[serde(default)]
    tx: JlStatsSide,
}

#[derive(Deserialize)]
struct JlLink {
    #[serde(default)]
    ifname: String,
    #[serde(default)]
    link_type: String,
    #[serde(default)]
    operstate: String,
    #[serde(default)]
    address: String,
    #[serde(default)]
    mtu: u32,
    #[serde(default)]
    master: Option<String>,
    #[serde(default)]
    link_index: Option<u32>,
    #[serde(default)]
    stats64: Option<JlStats>,
}

#[derive(Deserialize)]
struct JlIfaceAddr {
    #[serde(default)]
    ifname: String,
    #[serde(default)]
    addr_info: Vec<JlAddrInfo>,
}

fn read_sysfs_net(name: &str, file: &str) -> Option<String> {
    fs::read_to_string(format!("/sys/class/net/{name}/{file}"))
        .ok()
        .map(|s| s.trim().to_string())
}

pub fn collect_interfaces() -> Vec<Iface> {
    // `ip -j -s link show` carries the stats64 counters; `ip -j addr show`
    // carries the addresses. Merge the two views by ifname.
    let links_json = match run_opt("ip", &["-j", "-s", "link", "show"]) {
        Some(j) => j,
        None => return Vec::new(),
    };
    let links: Vec<JlLink> = serde_json::from_str(&links_json).unwrap_or_default();

    let mut addrs_map: HashMap<String, Vec<Addr>> = HashMap::new();
    if let Some(j) = run_opt("ip", &["-j", "addr", "show"]) {
        let parsed: Vec<JlIfaceAddr> = serde_json::from_str(&j).unwrap_or_default();
        for i in parsed {
            addrs_map.insert(
                i.ifname,
                i.addr_info
                    .into_iter()
                    .map(|a| Addr {
                        family: a.family,
                        addr: if a.local.is_empty() { a.address } else { a.local },
                        prefixlen: a.prefixlen,
                        scope: a.scope,
                    })
                    .collect(),
            );
        }
    }

    let mut ifaces: Vec<Iface> = Vec::new();
    for l in links {
        let kind = classify(&l.link_type, &l.ifname, l.link_index.is_some());
        // sysfs gives us speed/duplex/carrier which `ip -j` does not.
        let speed_mbps = read_sysfs_net(&l.ifname, "speed")
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|s| *s > 0);
        let duplex = read_sysfs_net(&l.ifname, "duplex");
        let carrier = read_sysfs_net(&l.ifname, "carrier")
            .map(|s| s == "1")
            .unwrap_or(false);
        let (rx_bytes, tx_bytes, rx_errors, tx_errors) = match &l.stats64 {
            Some(s) => (s.rx.bytes, s.tx.bytes, s.rx.errors, s.tx.errors),
            None => (0, 0, 0, 0),
        };
        let state = if l.operstate.is_empty() {
            "unknown".into()
        } else {
            l.operstate.to_lowercase()
        };
        ifaces.push(Iface {
            name: l.ifname.clone(),
            kind,
            state,
            mac: l.address,
            mtu: l.mtu,
            speed_mbps,
            duplex,
            carrier,
            rx_bytes,
            tx_bytes,
            rx_errors,
            tx_errors,
            addrs: addrs_map.remove(&l.ifname).unwrap_or_default(),
            master: l.master,
        });
    }
    ifaces.sort_by_key(|f| (f.kind.label().to_string(), f.name.clone()));
    ifaces
}

// ----------------------------------------------------------------- routes

#[derive(Debug, Clone)]
pub struct Route {
    pub dst: String,
    pub gateway: Option<String>,
    pub dev: String,
    pub protocol: String,
    pub metric: Option<u32>,
    pub family: String,
}

#[derive(Deserialize)]
struct JlRoute {
    #[serde(default)]
    dst: Option<String>,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    dev: Option<String>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    metric: Option<u32>,
    #[serde(default)]
    family: Option<String>,
}

pub fn collect_routes(family: &[&str]) -> Vec<Route> {
    let mut out = Vec::new();
    for fam in family {
        let json = match run_opt("ip", &["-j", "-f", fam, "route", "show"]) {
            Some(j) => j,
            None => continue,
        };
        let parsed: Vec<JlRoute> = serde_json::from_str(&json).unwrap_or_default();
        for r in parsed {
            out.push(Route {
                dst: r.dst.unwrap_or_else(|| "-".into()),
                gateway: r.gateway.filter(|g| !g.is_empty()),
                dev: r.dev.unwrap_or_else(|| "-".into()),
                protocol: r.protocol.unwrap_or_else(|| "-".into()),
                metric: r.metric,
                family: r.family.unwrap_or_else(|| (*fam).to_string()),
            });
        }
    }
    out
}

// --------------------------------------------------------------- firewall

#[derive(Debug, Clone, Default)]
pub struct FirewallInfo {
    pub ufw_status: Option<String>, // "active" | "inactive" | error text
    pub nft_tables: Vec<String>,
    pub nft_rule_count: usize,
    pub iptables_policies: Vec<(String, String)>, // (chain, policy)
    pub iptables_rule_count: usize,
    pub iptables_sample: Vec<String>,
    pub ufw_allowed_tcp: Vec<u16>,
    pub needs_root: bool,
}

impl FirewallInfo {
    pub fn active(&self) -> bool {
        self.ufw_status.as_deref() == Some("active")
            || self.nft_rule_count > 0
            || self
                .iptables_policies
                .iter()
                .any(|(_, p)| p != "ACCEPT")
    }
}

fn parse_ufw(out: &str) -> (Option<String>, Vec<u16>) {
    let mut status = None;
    let mut ports = Vec::new();
    for line in out.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("Status:") {
            status = Some(rest.trim().to_lowercase());
        }
        // "22/tcp  ALLOW  ANY" / "5353  ALLOW  172.17.0.0/16"
        if l.contains("ALLOW") {
            let port_part = l.split_whitespace().next().unwrap_or("");
            let port_str = port_part.split('/').next().unwrap_or("");
            if let Ok(p) = port_str.parse::<u16>() {
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
        }
    }
    (status, ports)
}

pub fn collect_firewall() -> FirewallInfo {
    let mut f = FirewallInfo::default();

    if which("ufw") {
        match run("ufw", &["status"]) {
            Ok(out) => {
                let (status, ports) = parse_ufw(&out);
                f.ufw_status = status;
                f.ufw_allowed_tcp = ports;
            }
            Err(err) => {
                if err.to_lowercase().contains("root") || err.to_lowercase().contains("permission")
                {
                    f.needs_root = true;
                    f.ufw_status = Some("unknown (needs root)".into());
                } else {
                    f.ufw_status = Some(format!("error: {err}"));
                }
            }
        }
    }

    if which("nft") {
        match run("nft", &["-j", "list", "ruleset"]) {
            Ok(json) => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&json) {
                    if let Some(arr) = v.get("nftables").and_then(|x| x.as_array()) {
                        for entry in arr {
                            if let Some(t) = entry.get("table") {
                                let fam = t.get("family").and_then(|x| x.as_str()).unwrap_or("?");
                                let name = t.get("name").and_then(|x| x.as_str()).unwrap_or("?");
                                f.nft_tables.push(format!("{fam}:{name}"));
                            } else if entry.get("rule").is_some() {
                                f.nft_rule_count += 1;
                            }
                        }
                    }
                }
            }
            Err(err)
                if err.to_lowercase().contains("operation not permitted")
                    || err.to_lowercase().contains("permission") =>
            {
                f.needs_root = true;
            }
            Err(_) => {}
        }
    }

    if which("iptables") {
        match run("iptables", &["-S"]) {
            Ok(out) => {
                for line in out.lines() {
                    let l = line.trim();
                    if let Some(rest) = l.strip_prefix("-P ") {
                        let mut it = rest.split_whitespace();
                        let chain = it.next().unwrap_or("?").to_string();
                        let policy = it.next().unwrap_or("?").to_string();
                        f.iptables_policies.push((chain, policy));
                    } else if l.starts_with("-A ") {
                        f.iptables_rule_count += 1;
                    }
                }
                f.iptables_sample = out.lines().take(14).map(|l| l.to_string()).collect();
            }
            Err(err)
                if err.to_lowercase().contains("permission")
                    || err.to_lowercase().contains("operation not permitted") =>
            {
                f.needs_root = true;
            }
            Err(_) => {}
        }
    }

    f
}

// --------------------------------------------------------------- sockets

#[derive(Debug, Clone)]
pub struct Listener {
    pub proto: String, // "tcp" | "tcp6" | "udp" | "udp6"
    pub local: String, // "0.0.0.0:22"
    pub process: String,
}

fn parse_ss(out: &str, proto: &str) -> Vec<Listener> {
    let mut out_v = Vec::new();
    for line in out.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let local = cols[3].to_string();
        let mut process = String::from("-");
        if let Some(idx) = line.find("users:((\"") {
            let rest = &line[idx + 9..];
            if let Some(end) = rest.find('"') {
                process = rest[..end].to_string();
            }
        }
        out_v.push(Listener {
            proto: proto.to_string(),
            local,
            process,
        });
    }
    out_v
}

pub fn collect_listeners() -> Vec<Listener> {
    let mut out = Vec::new();
    if !which("ss") {
        return out;
    }
    if let Some(o) = run_opt("ss", &["-ltnp"]) {
        out.extend(parse_ss(&o, "tcp"));
    }
    if let Some(o) = run_opt("ss", &["-lunp"]) {
        out.extend(parse_ss(&o, "udp"));
    }
    out.sort_by(|a, b| a.proto.cmp(&b.proto).then_with(|| a.local.cmp(&b.local)));
    out
}

// -------------------------------------------------------------- dns / host

#[derive(Debug, Clone, Default)]
pub struct DnsInfo {
    pub nameservers: Vec<String>,
    pub options_line: Option<String>,
    pub nsswitch_hosts: Option<String>,
    pub systemd_resolved: bool,
}

pub fn collect_dns() -> DnsInfo {
    let mut d = DnsInfo::default();
    if let Ok(txt) = fs::read_to_string("/etc/resolv.conf") {
        for line in txt.lines() {
            let l = line.trim();
            if let Some(ns) = l.strip_prefix("nameserver ") {
                d.nameservers.push(ns.trim().to_string());
            } else if let Some(o) = l.strip_prefix("options ") {
                d.options_line = Some(o.trim().to_string());
            }
        }
    }
    if let Ok(txt) = fs::read_to_string("/etc/nsswitch.conf") {
        for line in txt.lines() {
            if line.starts_with("hosts:") {
                d.nsswitch_hosts = Some(line.trim().to_string());
            }
        }
    }
    d.systemd_resolved = Path::new("/run/systemd/resolve/stub-resolv.conf").exists()
        || Path::new("/etc/systemd/resolved.conf").exists();
    d
}

// -------------------------------------------------------------- NetInfo

#[derive(Debug, Clone)]
pub struct NetInfo {
    pub hostname: String,
    pub uptime_secs: u64,
    pub collected_at: u64,
    pub interfaces: Vec<Iface>,
    pub routes_v4: Vec<Route>,
    pub routes_v6: Vec<Route>,
    pub firewall: FirewallInfo,
    pub listeners: Vec<Listener>,
    pub dns: DnsInfo,
}

impl NetInfo {
    pub fn collect() -> NetInfo {
        let hostname = fs::read_to_string("/etc/hostname")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| {
                run_opt("hostname", &[]).unwrap_or_else(|| "unknown".to_string())
            });
        let uptime_secs = fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| {
                s.split_whitespace()
                    .next()?
                    .parse::<f64>()
                    .ok()
                    .map(|f| f as u64)
            })
            .unwrap_or(0u64);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        NetInfo {
            hostname,
            uptime_secs,
            collected_at: now,
            interfaces: collect_interfaces(),
            routes_v4: collect_routes(&["inet"]),
            routes_v6: collect_routes(&["inet6"]),
            firewall: collect_firewall(),
            listeners: collect_listeners(),
            dns: collect_dns(),
        }
    }

    pub fn default_route(&self) -> Option<&Route> {
        self.routes_v4.iter().find(|r| r.dst == "default")
    }
}

// ------------------------------------------------------------- formatting

pub fn fmt_bytes_per_sec(bps: f64) -> String {
    const UNITS: [&str; 5] = ["B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"];
    let mut v = bps;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{v:.0} {}", UNITS[u])
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

pub fn fmt_bytes_total(b: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{v:.0} {}", UNITS[u])
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

pub fn fmt_uptime(secs: u64) -> String {
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}
