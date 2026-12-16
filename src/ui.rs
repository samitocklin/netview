//! ratatui rendering: header, tab bar, per-tab bodies, footer.

use crate::collect::{fmt_bytes_per_sec, fmt_bytes_total, fmt_uptime, Iface, IfaceKind, NetInfo};
use crate::diag::{Finding, Severity};
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Tabs, Widget};
use ratatui::Frame;
use std::collections::{HashMap, VecDeque};
use std::time::Instant;

pub const TABS: [&str; 7] = [
    " Overview ",
    " Interfaces ",
    " Routes ",
    " Firewall ",
    " Sockets ",
    " DNS ",
    " Diagnostics ",
];

pub struct App {
    pub tab: usize,
    pub info: NetInfo,
    pub findings: Vec<Finding>,
    /// last sampled counters per iface for rate computation
    pub prev: HashMap<String, (u64, u64, Instant)>,
    /// current rates per iface (rx B/s, tx B/s)
    pub rates: HashMap<String, (f64, f64)>,
    /// rx-rate history per iface for sparklines
    pub history: HashMap<String, VecDeque<u64>>,
    pub interval_secs: u64,
    pub next_tick: Instant,
}

impl App {
    pub fn new(interval_secs: u64) -> App {
        let mut app = App {
            tab: 0,
            info: NetInfo::collect(),
            findings: Vec::new(),
            prev: HashMap::new(),
            rates: HashMap::new(),
            history: HashMap::new(),
            interval_secs,
            next_tick: Instant::now(),
        };
        app.recompute();
        app
    }

    pub fn tick(&mut self) {
        self.info = NetInfo::collect();
        self.recompute();
        self.next_tick = Instant::now() + std::time::Duration::from_secs(self.interval_secs);
    }

    fn recompute(&mut self) {
        let now = Instant::now();
        self.findings = crate::diag::diagnose(&self.info);
        for i in &self.info.interfaces {
            if let Some((prx, ptx, ptime)) = self.prev.get(&i.name) {
                let dt = now.duration_since(*ptime).as_secs_f64().max(0.001);
                let rx = (i.rx_bytes.saturating_sub(*prx) as f64) / dt;
                let tx = (i.tx_bytes.saturating_sub(*ptx) as f64) / dt;
                self.rates.insert(i.name.clone(), (rx, tx));
                if i.kind != IfaceKind::Veth {
                    let h = self
                        .history
                        .entry(i.name.clone())
                        .or_insert_with(VecDeque::new);
                    h.push_back(rx as u64);
                    while h.len() > 60 {
                        h.pop_front();
                    }
                }
            }
            self.prev
                .insert(i.name.clone(), (i.rx_bytes, i.tx_bytes, now));
        }
    }

    pub fn rate(&self, name: &str) -> (f64, f64) {
        self.rates.get(name).copied().unwrap_or((0.0, 0.0))
    }
}

// ---------------------------------------------------------------- colors

fn sev_color(s: Severity) -> Color {
    match s {
        Severity::Ok => Color::Green,
        Severity::Info => Color::Cyan,
        Severity::Warn => Color::Yellow,
        Severity::Error => Color::Red,
    }
}

fn state_style(state: &str) -> Style {
    match state {
        "up" => Style::default().fg(Color::Green),
        "down" => Style::default().fg(Color::Red),
        _ => Style::default().fg(Color::Yellow),
    }
}

// ------------------------------------------------------------------ draw

pub fn draw(f: &mut Frame, app: &App) {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // header
            Constraint::Length(1), // tabs
            Constraint::Min(3),    // body
            Constraint::Length(1), // footer
        ])
        .split(area);

    draw_header(f, chunks[0], app);
    draw_tabs(f, chunks[1], app);
    draw_body(f, chunks[2], app);
    draw_footer(f, chunks[3]);
}

fn draw_header(f: &mut Frame, area: Rect, app: &App) {
    let (rx, tx) = app
        .info
        .interfaces
        .iter()
        .filter(|i| i.kind == IfaceKind::Physical)
        .fold((0.0f64, 0.0f64), |acc, i| {
            let (r, t) = app.rate(&i.name);
            (acc.0 + r, acc.1 + t)
        });

    let counts = count_severities(&app.findings);
    let line = Line::from(vec![
        Span::styled(
            format!(" {} ", app.info.hostname),
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  up {}   ",
            fmt_uptime(app.info.uptime_secs)
        )),
        Span::styled("↓ ", Style::default().fg(Color::Cyan)),
        Span::styled(
            fmt_bytes_per_sec(rx),
            Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
        ),
        Span::raw("   "),
        Span::styled("↑ ", Style::default().fg(Color::Magenta)),
        Span::styled(
            fmt_bytes_per_sec(tx),
            Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
        ),
        Span::raw("   "),
        spans_count("FAIL", counts.3, Color::Red),
        Span::raw(" "),
        spans_count("WARN", counts.2, Color::Yellow),
        Span::raw(" "),
        spans_count("INFO", counts.1, Color::Cyan),
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(" netview ");
    let inner = block.inner(area);
    Widget::render(block, area, f.buffer_mut());
    Paragraph::new(line).render(inner, f.buffer_mut());
}

fn spans_count(label: &str, n: usize, color: Color) -> Span<'static> {
    Span::styled(
        format!("{label}:{n}"),
        Style::default().fg(color),
    )
}

fn count_severities(findings: &[Finding]) -> (usize, usize, usize, usize) {
    let (mut ok, mut info, mut warn, mut err) = (0, 0, 0, 0);
    for x in findings {
        match x.severity {
            Severity::Ok => ok += 1,
            Severity::Info => info += 1,
            Severity::Warn => warn += 1,
            Severity::Error => err += 1,
        }
    }
    (ok, info, warn, err)
}

fn draw_tabs(f: &mut Frame, area: Rect, app: &App) {
    let titles: Vec<Line> = TABS
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let style = if i == app.tab {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            Line::from(Span::styled(t.to_string(), style))
        })
        .collect();
    let tabs = Tabs::new(titles)
        .select(app.tab)
        .divider(Span::styled("│", Style::default().fg(Color::DarkGray)));
    Widget::render(tabs, area, f.buffer_mut());
}

fn draw_body(f: &mut Frame, area: Rect, app: &App) {
    match app.tab {
        0 => tab_overview(f, area, app),
        1 => tab_interfaces(f, area, app),
        2 => tab_routes(f, area, app),
        3 => tab_firewall(f, area, app),
        4 => tab_sockets(f, area, app),
        5 => tab_dns(f, area, app),
        6 => tab_diagnostics(f, area, app),
        _ => {}
    }
}

fn bordered<'a>(title: &str) -> Block<'a> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(format!(" {title} "))
}

// --------------------------------------------------------------- overview

fn tab_overview(f: &mut Frame, area: Rect, app: &App) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);

    // left: interface summary + sparklines
    let left = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(3),
            Constraint::Length(6),
        ])
        .split(cols[0]);

    let rows: Vec<Row> = app
        .info
        .interfaces
        .iter()
        .filter(|i| i.kind != IfaceKind::Veth)
        .map(|i| {
            let (rx, tx) = app.rate(&i.name);
            let speed = match i.speed_mbps {
                Some(s) => format!("{s}M"),
                None => "-".into(),
            };
            Row::new(vec![
                Cell::from(i.name.clone()),
                Cell::from(i.kind.label()),
                Cell::from(Span::styled(i.state.clone(), state_style(&i.state))),
                Cell::from(speed),
                Cell::from(Span::styled(
                    fmt_bytes_per_sec(rx),
                    Style::default().fg(Color::Cyan),
                )),
                Cell::from(Span::styled(
                    fmt_bytes_per_sec(tx),
                    Style::default().fg(Color::Magenta),
                )),
                Cell::from(i.ipv4().unwrap_or("-").to_string()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Length(7),
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Min(12),
        ],
    )
    .header(
        Row::new(vec![
            "IFACE", "TYPE", "STATE", "SPEED", "RX", "TX", "IPv4",
        ])
        .style(Style::default().fg(Color::DarkGray)),
    );
    let ib = bordered("interfaces");
    let ib_inner = ib.inner(left[0]);
    Widget::render(ib, left[0], f.buffer_mut());
    Widget::render(table, ib_inner, f.buffer_mut());

    // sparkline of first physical iface
    let spark_block = bordered("rx history");
    let phys = app
        .info
        .interfaces
        .iter()
        .find(|i| i.kind == IfaceKind::Physical)
        .map(|i| i.name.clone());
    if let Some(name) = phys {
        let data: Vec<u64> = app
            .history
            .get(&name)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .collect();
        let max = data.iter().max().copied().unwrap_or(1).max(1);
        let sp = ratatui::widgets::Sparkline::default()
            .data(&data)
            .max(max)
            .style(Style::default().fg(Color::Cyan));
        let sb_inner = spark_block.inner(left[1]);
        Widget::render(spark_block, left[1], f.buffer_mut());
        Widget::render(sp, sb_inner, f.buffer_mut());
    }

    // right column: default route + firewall + top findings
    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(5),
            Constraint::Min(3),
        ])
        .split(cols[1]);

    let dr = match app.info.default_route() {
        Some(r) => format!(
            "default via {} dev {} (proto {}, metric {:?})",
            r.gateway.clone().unwrap_or("-".into()),
            r.dev,
            r.protocol,
            r.metric
        ),
        None => "NO DEFAULT ROUTE".into(),
    };
    let dr_block = bordered("default route");
    let dr_inner = dr_block.inner(right[0]);
    Widget::render(dr_block, right[0], f.buffer_mut());
    Widget::render(
        Paragraph::new(Line::from(Span::styled(
            dr,
            Style::default().fg(if app.info.default_route().is_some() {
                Color::Green
            } else {
                Color::Red
            }),
        ))),
        dr_inner,
        f.buffer_mut(),
    );

    let fw = &app.info.firewall;
    let fw_lines = vec![
        Line::from(Span::styled(
            format!(
                "firewall: {}",
                if fw.active() { "ACTIVE" } else { "INACTIVE" }
            ),
            Style::default()
                .fg(if fw.active() { Color::Green } else { Color::Red })
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            "ufw: {}   nft rules: {}   iptables rules: {}",
            fw.ufw_status.as_deref().unwrap_or("n/a"),
            fw.nft_rule_count,
            fw.iptables_rule_count
        )),
    ];
    let fw_block = bordered("firewall");
    let fw_inner = fw_block.inner(right[1]);
    Widget::render(fw_block, right[1], f.buffer_mut());
    Widget::render(Paragraph::new(fw_lines), fw_inner, f.buffer_mut());

    let top_block = bordered("top findings");
    let lines: Vec<Line> = app
        .findings
        .iter()
        .take(12)
        .map(|x| {
            Line::from(vec![
                Span::styled(
                    format!("{:>4} ", x.severity.label()),
                    Style::default().fg(sev_color(x.severity)),
                ),
                Span::styled(format!("{}: ", x.source), Style::default().fg(Color::White)),
                Span::styled(
                    x.message.clone(),
                    Style::default().fg(Color::DarkGray),
                ),
            ])
        })
        .collect();
    let top_inner = top_block.inner(right[2]);
    Widget::render(top_block, right[2], f.buffer_mut());
    Widget::render(Paragraph::new(lines), top_inner, f.buffer_mut());
}

// ------------------------------------------------------------- interfaces

fn tab_interfaces(f: &mut Frame, area: Rect, app: &App) {
    let rows: Vec<Row> = app
        .info
        .interfaces
        .iter()
        .map(|i: &Iface| {
            let (rx, tx) = app.rate(&i.name);
            let addrs: Vec<String> = i
                .addrs
                .iter()
                .map(|a| format!("{}/{}", a.addr, a.prefixlen))
                .collect();
            Row::new(vec![
                Cell::from(i.name.clone()),
                Cell::from(i.kind.label()),
                Cell::from(Span::styled(i.state.clone(), state_style(&i.state))),
                Cell::from(if i.carrier { "yes" } else { "no" }.to_string()),
                Cell::from(match i.speed_mbps {
                    Some(s) => format!("{s}"),
                    None => "-".into(),
                }),
                Cell::from(i.duplex.clone().unwrap_or_else(|| "-".into())),
                Cell::from(format!("{}", i.mtu)),
                Cell::from(i.mac.clone()),
                Cell::from(fmt_bytes_total(i.rx_bytes)),
                Cell::from(fmt_bytes_total(i.tx_bytes)),
                Cell::from(format!("{}", i.rx_errors)),
                Cell::from(Span::styled(
                    fmt_bytes_per_sec(rx),
                    Style::default().fg(Color::Cyan),
                )),
                Cell::from(Span::styled(
                    fmt_bytes_per_sec(tx),
                    Style::default().fg(Color::Magenta),
                )),
                Cell::from(addrs.join(" ")),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Length(7),
            Constraint::Length(6),
            Constraint::Length(7),
            Constraint::Length(5),
            Constraint::Length(6),
            Constraint::Length(4),
            Constraint::Length(17),
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(4),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(vec![
            "IFACE", "TYPE", "STATE", "CARRIER", "MBPS", "DUPLEX", "MTU", "MAC",
            "RX TOTAL", "TX TOTAL", "ERR", "RX/s", "TX/s", "ADDRESSES",
        ])
        .style(Style::default().fg(Color::DarkGray)),
    );
    let block = bordered("all interfaces");
    let inner = block.inner(area);
    Widget::render(block, area, f.buffer_mut());
    Widget::render(table, inner, f.buffer_mut());
}

// ---------------------------------------------------------------- routes

fn tab_routes(f: &mut Frame, area: Rect, app: &App) {
    let rows: Vec<Row> = app
        .info
        .routes_v4
        .iter()
        .map(|r| {
            let is_default = r.dst == "default";
            let dst_cell = Cell::from(r.dst.clone()).style(if is_default {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            });
            Row::new(vec![
                dst_cell,
                Cell::from(r.gateway.clone().unwrap_or_else(|| "-".into())),
                Cell::from(r.dev.clone()),
                Cell::from(r.protocol.clone()),
                Cell::from(match r.metric {
                    Some(m) => m.to_string(),
                    None => "-".into(),
                }),
            ])
        })
        .chain(app.info.routes_v6.iter().map(|r| {
            Row::new(vec![
                Cell::from(r.dst.clone()).style(Style::default().fg(Color::DarkGray)),
                Cell::from(r.gateway.clone().unwrap_or_else(|| "-".into()))
                    .style(Style::default().fg(Color::DarkGray)),
                Cell::from(r.dev.clone()).style(Style::default().fg(Color::DarkGray)),
                Cell::from(r.protocol.clone()).style(Style::default().fg(Color::DarkGray)),
                Cell::from(match r.metric {
                    Some(m) => m.to_string(),
                    None => "-".into(),
                })
                .style(Style::default().fg(Color::DarkGray)),
            ])
        }))
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(26),
            Constraint::Length(18),
            Constraint::Length(14),
            Constraint::Length(10),
            Constraint::Length(8),
        ],
    )
    .header(
        Row::new(vec!["DESTINATION", "GATEWAY", "DEVICE", "PROTO", "METRIC"])
            .style(Style::default().fg(Color::DarkGray)),
    );
    let block = bordered("routing table (IPv6 rows dimmed)");
    let inner = block.inner(area);
    Widget::render(block, area, f.buffer_mut());
    Widget::render(table, inner, f.buffer_mut());
}

// -------------------------------------------------------------- firewall

fn tab_firewall(f: &mut Frame, area: Rect, app: &App) {
    let fw = &app.info.firewall;
    let mut lines: Vec<Line> = Vec::new();

    lines.push(Line::from(vec![
        Span::styled("ufw: ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            fw.ufw_status.as_deref().unwrap_or("not installed"),
            Style::default()
                .fg(if fw.ufw_status.as_deref() == Some("active") {
                    Color::Green
                } else {
                    Color::Yellow
                })
                .add_modifier(Modifier::BOLD),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled("nftables: ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            format!(
                "{} tables, {} rules",
                fw.nft_tables.len(),
                fw.nft_rule_count
            ),
            Style::default().fg(Color::White),
        ),
    ]));
    for t in fw.nft_tables.iter().take(8) {
        lines.push(Line::from(Span::styled(
            format!("  table {t}"),
            Style::default().fg(Color::DarkGray),
        )));
    }
    if !fw.iptables_policies.is_empty() {
        let pol: Vec<String> = fw
            .iptables_policies
            .iter()
            .map(|(c, p)| format!("{c}:{p}"))
            .collect();
        lines.push(Line::from(vec![
            Span::styled("iptables policies: ", Style::default().fg(Color::DarkGray)),
            Span::styled(pol.join("  "), Style::default().fg(Color::White)),
        ]));
    }
    if !fw.ufw_allowed_tcp.is_empty() {
        lines.push(Line::from(vec![
            Span::styled("ufw allowed tcp: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                fw.ufw_allowed_tcp
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                Style::default().fg(Color::Green),
            ),
        ]));
    }
    if !fw.iptables_sample.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "iptables -S (first rules):",
            Style::default().fg(Color::DarkGray),
        )));
        for l in fw.iptables_sample.iter() {
            lines.push(Line::from(Span::styled(
                format!("  {l}"),
                Style::default().fg(Color::DarkGray),
            )));
        }
    }

    let block = bordered("firewall");
    let inner = block.inner(area);
    Widget::render(block, area, f.buffer_mut());
    Widget::render(Paragraph::new(lines), inner, f.buffer_mut());
}

// --------------------------------------------------------------- sockets

fn tab_sockets(f: &mut Frame, area: Rect, app: &App) {
    let rows: Vec<Row> = app
        .info
        .listeners
        .iter()
        .map(|l| {
            let public = l.local.starts_with("0.0.0.0") || l.local.starts_with("::");
            Row::new(vec![
                Cell::from(l.proto.clone()).style(Style::default().fg(Color::DarkGray)),
                Cell::from(l.local.clone()).style(Style::default().fg(if public {
                    Color::Yellow
                } else {
                    Color::Green
                })),
                Cell::from(l.process.clone()).style(Style::default().fg(Color::White)),
                Cell::from(if public { "all-ifaces" } else { "specific" }.to_string())
                    .style(Style::default().fg(Color::DarkGray)),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(6),
            Constraint::Length(24),
            Constraint::Length(24),
            Constraint::Length(12),
        ],
    )
    .header(
        Row::new(vec!["PROTO", "LOCAL ADDRESS", "PROCESS", "BIND"])
            .style(Style::default().fg(Color::DarkGray)),
    );
    let block = bordered("listening sockets (yellow = bound to all interfaces)");
    let inner = block.inner(area);
    Widget::render(block, area, f.buffer_mut());
    Widget::render(table, inner, f.buffer_mut());
}

// ------------------------------------------------------------------- dns

fn tab_dns(f: &mut Frame, area: Rect, app: &App) {
    let d = &app.info.dns;
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled(
        "/etc/resolv.conf",
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )));
    if d.nameservers.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no nameservers!)",
            Style::default().fg(Color::Red),
        )));
    }
    for ns in &d.nameservers {
        lines.push(Line::from(format!("  nameserver {ns}")));
    }
    if let Some(o) = &d.options_line {
        lines.push(Line::from(format!("  options {o}")));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "systemd-resolved: ",
        Style::default().fg(Color::DarkGray),
    )));
    lines.push(Line::from(format!(
        "  {}",
        if d.systemd_resolved { "present" } else { "not present" }
    )));
    if let Some(n) = &d.nsswitch_hosts {
        lines.push(Line::from(""));
        lines.push(Line::from(format!("  {n}")));
    }
    let block = bordered("name resolution");
    let inner = block.inner(area);
    Widget::render(block, area, f.buffer_mut());
    Widget::render(Paragraph::new(lines), inner, f.buffer_mut());
}

// ----------------------------------------------------------- diagnostics

fn tab_diagnostics(f: &mut Frame, area: Rect, app: &App) {
    let mut lines: Vec<Line> = Vec::new();
    if app.findings.is_empty() {
        lines.push(Line::from("Nothing to report."));
    }
    for x in &app.findings {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{:>4} ", x.severity.label()),
                Style::default()
                    .fg(sev_color(x.severity))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("[{}] ", x.source),
                Style::default().fg(Color::White),
            ),
            Span::styled(x.message.clone(), Style::default().fg(Color::Gray)),
        ]));
        if let Some(fix) = &x.fix {
            lines.push(Line::from(vec![
                Span::styled("       fix: ", Style::default().fg(Color::DarkGray)),
                Span::styled(fix.clone(), Style::default().fg(Color::Green)),
            ]));
        }
    }
    let block = bordered("diagnostics");
    let inner = block.inner(area);
    Widget::render(block, area, f.buffer_mut());
    Widget::render(Paragraph::new(lines), inner, f.buffer_mut());
}

fn draw_footer(f: &mut Frame, area: Rect) {
    let line = Line::from(vec![
        Span::styled(" q ", Style::default().fg(Color::Black).bg(Color::DarkGray)),
        Span::raw(" quit   "),
        Span::styled(" ←/→ / tab ", Style::default().fg(Color::Black).bg(Color::DarkGray)),
        Span::raw(" switch tab   "),
        Span::styled(" r ", Style::default().fg(Color::Black).bg(Color::DarkGray)),
        Span::raw(" refresh now "),
    ]);
    Widget::render(Paragraph::new(line.alignment(Alignment::Center)), area, f.buffer_mut());
}
