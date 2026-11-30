//! An invalid environment override is reported once per value, not on every read.
//! Own test binary: it installs the process-wide logger.
mod common;

use common::TestFixture;
use std::sync::Mutex;

static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Capture;

impl log::Log for Capture {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &log::Record) {
        WARNINGS.lock().unwrap().push(record.args().to_string());
    }

    fn flush(&self) {}
}

fn invalid_override_warnings() -> usize {
    WARNINGS
        .lock()
        .unwrap()
        .iter()
        .filter(|message| message.contains("Ignoring invalid environment override"))
        .count()
}

#[test]
fn an_invalid_override_is_logged_once_per_value() {
    log::set_logger(&Capture).unwrap();
    log::set_max_level(log::LevelFilter::Warn);
    let fixture = TestFixture::with_env_prefix("RCMAN_TEST_LOG");
    fixture.env_source.set("RCMAN_TEST_LOG_UI_THEME", "neon");

    for _ in 0..5 {
        assert_eq!(fixture.manager.get_value("ui.theme").unwrap(), "dark");
        fixture.manager.get_all().unwrap();
    }
    assert_eq!(invalid_override_warnings(), 1);

    fixture.env_source.set("RCMAN_TEST_LOG_UI_THEME", "retro");
    for _ in 0..3 {
        fixture.manager.get_value("ui.theme").unwrap();
    }
    assert_eq!(invalid_override_warnings(), 2);

    fixture.env_source.set("RCMAN_TEST_LOG_UI_THEME", "light");
    assert_eq!(fixture.manager.get_value("ui.theme").unwrap(), "light");
    assert_eq!(invalid_override_warnings(), 2);
}
