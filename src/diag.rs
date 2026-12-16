//! Diagnostics engine: rules that turn raw state into actionable findings.

use crate::collect::{FirewallInfo, Iface, IfaceKind, Listener, NetInfo};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Ok,
    Info,
    Warn,
    Error,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Ok => "OK",
            Severity::Info => "INFO",
            Severity::Warn => "WARN",
            Severity::Error => "FAIL",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub source: String,
    pub message: String,
    pub fix: Option<String>,
}

impl Finding {
    fn new(sev: Severity, source: &str, msg: impl Into<String>, fix: Option<String>) -> Finding {
        Finding {
            severity: sev,
            source: source.to_string(),
            message: msg.into(),
            fix,
        }
    }
}

/// Main entry: inspect a snapshot and produce findings, worst first.
pub fn diagnose(info: &NetInfo) -> Vec<Finding> {
    let mut f: Vec<Finding> = Vec::new();

    check_routes(info, &mut f);
    for iface in &info.interfaces {
        check_interface(info, iface, &mut f);
    }
    check_firewall(info, &mut f);
    check_dns(info, &mut f);

    if f.iter().all(|x| x.severity == Severity::Info || x.severity == Severity::Ok)
        && !f.iter().any(|x| x.severity == Severity::Info)
    {
        f.push(Finding::new(
            Severity::Ok,
            "system",
            "No issues detected.",
            None,
        ));
    }

    f.sort_by_key(|x| std::cmp::Reverse(x.severity));
    f
}

// ---------------------------------------------------------------- routes

fn check_routes(info: &NetInfo, f: &mut Vec<Finding>) {
    if info.default_route().is_none() {
        f.push(Finding::new(
            Severity::Error,
            "routing",
            "No IPv4 default route — the host cannot reach off-network addresses.",
            Some("ip route add default via <gateway-ip> dev <iface>  (or run a DHCP client)".into()),
        ));
    } else {
        let dr = info.default_route().unwrap();
        if let Some(gw) = &dr.gateway {
            // gateway must be on a subnet of some interface, else it's stale
            let reachable = info.interfaces.iter().any(|i| {
                i.ipv4().map(|a| same_subnet_prefix(a, gw)).unwrap_or(false)
            });
            if !reachable && dr.dev != "lo" {
                f.push(Finding::new(
                    Severity::Warn,
                    "routing",
                    format!(
                        "Default route via {gw} dev {} but no interface holds an address on that network (stale route?).",
                        dr.dev
                    ),
                    Some("ip route del default && ip route add default via <gw>".into()),
                ));
            }
        }
    }
    // duplicate default metrics (multipath surprise)
    let defaults: Vec<&crate::collect::Route> =
        info.routes_v4.iter().filter(|r| r.dst == "default").collect();
    if defaults.len() > 1 {
        f.push(Finding::new(
            Severity::Info,
            "routing",
            format!("{} default routes present (multipath or leftover routes).", defaults.len()),
            None,
        ));
    }
}

fn same_subnet_prefix(a: &str, b: &str) -> bool {
    // crude: same /24 assumption is wrong in general; compare octets by prefix length
    // we don't have the prefix here cheaply, so compare first two octets as heuristic.
    let a_o: Vec<&str> = a.split('.').collect();
    let b_o: Vec<&str> = b.split('.').collect();
    a_o.len() == 4 && b_o.len() == 4 && a_o[..3] == b_o[..3]
}

// ----------------------------------------------------------- interfaces

fn check_interface(info: &NetInfo, i: &Iface, f: &mut Vec<Finding>) {
    match i.kind {
        IfaceKind::Loopback => return,
        IfaceKind::Veth => return, // container plumbing, skip noise
        _ => {}
    }

    match i.kind {
        IfaceKind::Physical => {
            if i.state == "up" && i.speed_mbps == Some(10) {
                f.push(Finding::new(
                    Severity::Warn,
                    &i.name,
                    format!(
                        "Link is UP but negotiated at 10 Mbps{} — classic symptom of a damaged/old Ethernet cable or a cheap switch port.",
                        i.duplex.as_deref().map(|d| format!(" ({d})")).unwrap_or_default()
                    ),
                    Some("Reseat/replace the cable (Cat5e+), try another switch port; check ethtool -s for a forced 10Mb/s setting.".into()),
                ));
            }
            if i.state == "up" && !i.carrier {
                f.push(Finding::new(
                    Severity::Warn,
                    &i.name,
                    "Interface is administratively UP but has no carrier (cable unplugged / switch port down?).",
                    Some("Check physical link; ip link set <iface> down && up to renegotiate.".into()),
                ));
            }
            if i.state == "up" && i.ipv4().is_none() {
                f.push(Finding::new(
                    Severity::Warn,
                    &i.name,
                    "Interface is UP with no IPv4 address (DHCP lease missing?).",
                    Some("dhclient <iface>  /  nmcli device connect <iface>".into()),
                ));
            }
            if i.state == "down" {
                f.push(Finding::new(
                    Severity::Info,
                    &i.name,
                    "Interface is DOWN.",
                    Some("ip link set <iface> up".into()),
                ));
            }
            if i.mtu != 0 && i.mtu < 1500 {
                f.push(Finding::new(
                    Severity::Info,
                    &i.name,
                    format!("Unusual MTU {} (< 1500) — VPN/tunnel misconfig can cause blackholes.", i.mtu),
                    None,
                ));
            }
            if i.rx_errors > 0 {
                f.push(Finding::new(
                    Severity::Warn,
                    &i.name,
                    format!("RX error counter is {} — physical-layer problems (bad cable/PHY)?", i.rx_errors),
                    Some("Inspect cabling; ethtool -S <iface> for detailed error breakdown.".into()),
                ));
            }
        }
        IfaceKind::Bridge => {
            // docker0 down while containers' veths exist
            let has_veth_member = info
                .interfaces
                .iter()
                .any(|x| x.master.as_deref() == Some(i.name.as_str()));
            if i.state == "down" && has_veth_member {
                f.push(Finding::new(
                    Severity::Info,
                    &i.name,
                    "Bridge is DOWN but still has member ports attached.",
                    None,
                ));
            }
        }
        _ => {}
    }
}

// ------------------------------------------------------------- firewall

fn check_firewall(info: &NetInfo, f: &mut Vec<Finding>) {
    let fw: &FirewallInfo = &info.firewall;

    if !fw.active() {
        f.push(Finding::new(
            Severity::Warn,
            "firewall",
            "No active firewall: ufw inactive, no nftables rules, iptables policy ACCEPT-all.",
            Some("ufw enable && ufw allow 22/tcp  (or build an nftables ruleset)".into()),
        ));
    } else {
        f.push(Finding::new(
            Severity::Ok,
            "firewall",
            format!(
                "Firewall active (ufw: {}, nft rules: {}, iptables: {} rules).",
                fw.ufw_status.as_deref().unwrap_or("n/a"),
                fw.nft_rule_count,
                fw.iptables_rule_count
            ),
            None,
        ));
    }

    let ssh_listening = info
        .listeners
        .iter()
        .any(|l| l.proto.starts_with("tcp") && l.local.ends_with(":22"));
    if ssh_listening && fw.active() {
        let allowed = fw.ufw_allowed_tcp.contains(&22)
            || fw.iptables_sample.iter().any(|l| l.contains("dport 22") || l.contains("dport ssh"));
        if !allowed && fw.ufw_status.as_deref() == Some("active") {
            f.push(Finding::new(
                Severity::Info,
                "firewall",
                "sshd listens on :22 but ufw has no explicit ALLOW rule for it.",
                Some("ufw allow 22/tcp".into()),
            ));
        }
    }
    if ssh_listening && !fw.active() {
        f.push(Finding::new(
            Severity::Warn,
            "exposure",
            "sshd is listening on all interfaces with no firewall in front of it.",
            Some("Enable a firewall or bind sshd to LAN/VPN addresses only.".into()),
        ));
    }
    if fw.needs_root {
        f.push(Finding::new(
            Severity::Info,
            "firewall",
            "Some firewall data requires root (ufw status / nft / iptables). Run netview with sudo for the full picture.",
            None,
        ));
    }

    // world-exposed risky ports without firewall
    if !fw.active() {
        for l in &info.listeners {
            let risky = match l.proto.as_str() {
                "tcp" | "tcp6" => matches!(
                    l.local.rsplit(':').next().unwrap_or(""),
                    "111" | "139" | "445" | "631" | "2375" | "873"
                ),
                _ => false,
            };
            if risky && (l.local.starts_with("0.0.0.0") || l.local.starts_with("::")) {
                f.push(Finding::new(
                    Severity::Info,
                    "exposure",
                    format!("{} {} is bound to all interfaces without a firewall.", l.proto, l.local),
                    None,
                ));
            }
        }
    }
}

// ------------------------------------------------------------------ dns

fn check_dns(info: &NetInfo, f: &mut Vec<Finding>) {
    if info.dns.nameservers.is_empty() {
        f.push(Finding::new(
            Severity::Warn,
            "dns",
            "/etc/resolv.conf lists no nameservers — name resolution will fail.",
            Some("Configure systemd-resolved or add 'nameserver 1.1.1.1' to /etc/resolv.conf.".into()),
        ));
    }
}

// -------------------------------------------------- listener helpers (ui)

pub fn listener_label(l: &Listener) -> String {
    format!("{}/{}", l.proto, l.local)
}
