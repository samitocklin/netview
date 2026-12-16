use netview::ui::{draw, App};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

#[test]
fn renders_all_tabs() {
    let backend = TestBackend::new(120, 35);
    let mut terminal = Terminal::new(backend).unwrap();
    let mut app = App::new(2);
    for tab in 0..7 {
        app.tab = tab;
        terminal.draw(|f| draw(f, &app)).unwrap();
    }
    // snapshot the Overview tab for visual inspection
    app.tab = 0;
    terminal.draw(|f| draw(f, &app)).unwrap();
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buffer.area().height {
        let line: String = (0..buffer.area().width)
            .map(|x| buffer[(x, y)].symbol())
            .collect::<String>();
        out.push_str(line.trim_end());
        out.push('\n');
    }
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/snapshot.txt"), out).unwrap();
}
