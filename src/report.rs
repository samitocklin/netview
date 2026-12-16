//! Plain-text report (`netview --plain`) — same data, no TUI.

use crate::collect::{fmt_bytes_per_sec, fmt_bytes_total, fmt_uptime, NetInfo};
use crate::diag::{self, Severity};

pub fn render(info: &NetInfo) -> String {
    let mut s = String::new();

    s.push_str(&format!("netview — {}\n", info.hostname));
    s.push_str(&format!("uptime: {}\n", fmt_uptime(info.uptime_secs)));

    // ---- interfaces
    s.push_str("\n== INTERFACES " );
    s.push_str(&"=".repeat(60));
    s.push('\n');
    s.push_str(&format!(
        "{:<14} {:<7} {:<6} {:>5} {:>5} {:>5} {:>10} {:>10} {:>4}  {}\n",
        "IFACE", "TYPE", "STATE", "CAR", "MBPS", "MTU", "RX", "TX", "ERR", "ADDRESSES"
    ));
    for i in &info.interfaces {
        s.push_str(&format!(
            "{:<14} {:<7} {:<6} {:>5} {:>5} {:>5} {:>10} {:>10} {:>4}  {}\n",
            i.name,
            i.kind.label(),
            i.state,
            if i.carrier { "yes" } else { "no" },
            i.speed_mbps.map(|x| x.to_string()).unwrap_or_else(|| "-".into()),
            i.mtu,
            fmt_bytes_total(i.rx_bytes),
            fmt_bytes_total(i.tx_bytes),
            i.rx_errors,
            i.addrs
                .iter()
                .map(|a| format!("{}/{}", a.addr, a.prefixlen))
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }

    // ---- routes
    s.push_str("\n== ROUTES (IPv4) ");
    s.push_str(&"=".repeat(58));
    s.push('\n');
    for r in &info.routes_v4 {
        s.push_str(&format!(
            "{:<26} via {:<16} dev {:<12} proto {:<10} metric {}\n",
            r.dst,
            r.gateway.clone().unwrap_or_else(|| "-".into()),
            r.dev,
            r.protocol,
            r.metric.map(|m| m.to_string()).unwrap_or_else(|| "-".into()),
        ));
    }
    s.push_str("\n== ROUTES (IPv6) ");
    s.push_str(&"=".repeat(58));
    s.push('\n');
    for r in &info.routes_v6 {
        s.push_str(&format!(
            "{:<40} via {:<24} dev {}\n",
            r.dst,
            r.gateway.clone().unwrap_or_else(|| "-".into()),
            r.dev,
        ));
    }

    // ---- firewall
    s.push_str("\n== FIREWALL ");
    s.push_str(&"=".repeat(62));
    s.push('\n');
    let fw = &info.firewall;
    s.push_str(&format!(
        "active: {}   ufw: {}   nftables: {} tables / {} rules   iptables: {} rules\n",
        fw.active(),
        fw.ufw_status.as_deref().unwrap_or("not installed"),
        fw.nft_tables.len(),
        fw.nft_rule_count,
        fw.iptables_rule_count,
    ));
    for t in &fw.nft_tables {
        s.push_str(&format!("  nft table: {t}\n"));
    }
    for (c, p) in &fw.iptables_policies {
        s.push_str(&format!("  iptables policy: {c} {p}\n"));
    }
    if !fw.ufw_allowed_tcp.is_empty() {
        s.push_str(&format!(
            "  ufw allowed tcp ports: {}\n",
            fw.ufw_allowed_tcp
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    // ---- sockets
    s.push_str("\n== LISTENING SOCKETS ");
    s.push_str(&"=".repeat(55));
    s.push('\n');
    if info.listeners.is_empty() {
        s.push_str("  (none detected — run with sudo to see all processes)\n");
    }
    for l in &info.listeners {
        s.push_str(&format!("{:<6} {:<26} {}\n", l.proto, l.local, l.process));
    }

    // ---- dns
    s.push_str("\n== DNS ");
    s.push_str(&"=".repeat(65));
    s.push('\n');
    if info.dns.nameservers.is_empty() {
        s.push_str("  /etc/resolv.conf: NO NAMESERVERS\n");
    }
    for ns in &info.dns.nameservers {
        s.push_str(&format!("  nameserver {ns}\n"));
    }
    if let Some(o) = &info.dns.options_line {
        s.push_str(&format!("  options {o}\n"));
    }
    if let Some(n) = &info.dns.nsswitch_hosts {
        s.push_str(&format!("  {n}\n"));
    }
    s.push_str(&format!(
        "  systemd-resolved: {}\n",
        if info.dns.systemd_resolved { "present" } else { "not present" }
    ));

    // ---- diagnostics
    s.push_str("\n== DIAGNOSTICS ");
    s.push_str(&"=".repeat(58));
    s.push('\n');
    let findings = diag::diagnose(info);
    if findings.is_empty() {
        s.push_str("  Nothing to report.\n");
    }
    for x in findings {
        let marker = match x.severity {
            Severity::Ok => "[ OK ]",
            Severity::Info => "[INFO]",
            Severity::Warn => "[WARN]",
            Severity::Error => "[FAIL]",
        };
        s.push_str(&format!("  {marker} [{}] {}\n", x.source, x.message));
        if let Some(fix) = &x.fix {
            s.push_str(&format!("         fix: {fix}\n"));
        }
    }

    s
}

/// Used by the TUI header; kept here so both modes agree on formatting.
pub fn rate_line(rx: f64, tx: f64) -> String {
    format!("{} / {}", fmt_bytes_per_sec(rx), fmt_bytes_per_sec(tx))
}
