//! netview — btop-style network inspector & diagnostics for Linux.

use netview::collect;
use netview::report;
use netview::ui;

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use std::io;
use std::time::Instant;

const USAGE: &str = "\
netview — btop-style network inspector & diagnostics for Linux

USAGE:
    netview [OPTIONS]

OPTIONS:
    --plain            print a one-shot text report and exit (no TUI)
    -i, --interval N   refresh interval in seconds for the TUI (default 2)
    -h, --help         print this help

Run with sudo for full firewall/socket details (ufw status, nft, iptables -S,
process names for sockets owned by other users).
";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut interval: u64 = 2;
    let mut plain = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--plain" => plain = true,
            "-i" | "--interval" => {
                if let Some(v) = args.get(i + 1) {
                    interval = v.parse().unwrap_or(2).max(1);
                    i += 1;
                }
            }
            "-h" | "--help" => {
                print!("{USAGE}");
                return;
            }
            other => {
                eprintln!("netview: unknown argument '{other}'\n{USAGE}");
                return;
            }
        }
        i += 1;
    }

    if plain {
        let info = collect::NetInfo::collect();
        print!("{}", report::render(&info));
        return;
    }

    let mut terminal = ratatui::init();
    let result = run(&mut terminal, interval);
    ratatui::restore();
    if let Err(e) = result {
        eprintln!("netview: {e}");
        std::process::exit(1);
    }
}

fn run(terminal: &mut ratatui::DefaultTerminal, interval: u64) -> io::Result<()> {
    let mut app = ui::App::new(interval);
    loop {
        terminal.draw(|f| ui::draw(f, &app))?;
        let timeout = app.next_tick.saturating_duration_since(Instant::now());
        if event::poll(timeout)? {
            if let Event::Key(k) = event::read()? {
                if k.kind != KeyEventKind::Press {
                    continue;
                }
                match k.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                        app.tab = (app.tab + 1) % ui::TABS.len();
                    }
                    KeyCode::Left | KeyCode::Char('h') => {
                        app.tab = (app.tab + ui::TABS.len() - 1) % ui::TABS.len();
                    }
                    KeyCode::Char('r') => app.tick(),
                    KeyCode::Char(c)
                        if c.is_ascii_digit()
                            && c as usize - '0' as usize >= 1
                            && (c as usize - '0' as usize) <= ui::TABS.len() =>
                    {
                        app.tab = c as usize - '0' as usize - 1;
                    }
                    _ => {}
                }
            }
        }
        if Instant::now() >= app.next_tick {
            app.tick();
        }
    }
    Ok(())
}
