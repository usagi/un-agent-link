//! Local interface only. Wire messages, error codes and reply preferences are independent.
use std::sync::{LazyLock, OnceLock};
use unuit_field::i18n::Catalog;

static CATALOG: LazyLock<Catalog<&'static str>> = LazyLock::new(|| {
    let rows = include_str!("messages.tsv").lines().map(|line| {
        let mut parts = line.split('\t');
        let entry = (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
        );
        assert!(parts.next().is_none());
        entry
    });
    let mut catalog = Catalog::new("en", rows.clone().map(|(key, en, _)| (key, key, en))).unwrap();
    catalog
        .merge("ja", rows.map(|(key, _, ja)| (key, ja)))
        .unwrap();
    catalog
});

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Lang {
    En,
    Ja,
}

fn system() -> String {
    #[cfg(windows)]
    {
        // SAFETY: the OS language query has no arguments or pointer preconditions.
        if unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() } & 0x3ff == 0x11
        {
            return "ja".into();
        }
        "en".into()
    }
    #[cfg(not(windows))]
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .find(|s| !s.is_empty())
        .unwrap_or_default()
}

static CLI: OnceLock<Lang> = OnceLock::new();

pub fn select(tag: &str) -> Result<(), String> {
    if !matches!(tag, "ja" | "en" | "system") {
        return Err("expected --lang system|en|ja".into());
    }
    let _ = CLI.set(Lang::resolve(tag, &system()));
    Ok(())
}

pub fn language() -> Lang {
    *CLI.get_or_init(|| Lang::resolve("system", &system()))
}

pub fn tr(key: &'static str) -> &'static str {
    language().text(key)
}

impl Lang {
    fn resolve(tag: &str, os: &str) -> Self {
        if CATALOG.resolve(tag, os, |_| true) == Some("ja") {
            Self::Ja
        } else {
            Self::En
        }
    }
    pub fn text(self, key: &'static str) -> &'static str {
        CATALOG
            .text(if self == Self::Ja { "ja" } else { "en" }, key)
            .expect("unknown UI message")
    }
}

#[test]
fn locales_fall_back_without_changing_reply_preferences() {
    assert_eq!(Lang::resolve("system", "ja_JP.UTF-8"), Lang::Ja);
    assert_eq!(Lang::resolve("en", "ja-JP"), Lang::En);
    assert_eq!(Lang::resolve("system", "fr-FR"), Lang::En);
    assert_eq!(CATALOG.missing_keys("ja").count(), 0);
    assert!(
        include_str!("messages.tsv")
            .lines()
            .all(|line| line.split('\t').all(|s| !s.trim().is_empty()))
    );
}

#[allow(dead_code)]
pub fn format(key: &'static str, args: &[(&str, &str)]) -> String {
    CATALOG
        .format(if language() == Lang::Ja { "ja" } else { "en" }, key, args)
        .expect("invalid UI placeholders")
}
