//! Whole-vault search for the dashboard.
//!
//! The dashboard is a launcher, so typing there searches every visible
//! category, not just Recent. Results keep the category that owns them so a
//! click or Enter can open the right screen.

use crate::tui::data::{Category, Row, VaultView};

/// One search result and the category it came from.
#[derive(Clone)]
pub struct Hit {
    pub row: Row,
    pub category: Category,
}

/// Categories the dashboard searches, in display order.
pub const SEARCHED: [Category; 5] = [
    Category::Logins,
    Category::Notes,
    Category::Wifi,
    Category::Passkeys,
    Category::Groups,
];

/// Matching rows across the searched categories. An empty query returns no
/// hits: the dashboard shows Recent instead.
///
/// A title that starts with the query outranks one that only contains it.
/// Ties go to the shorter title, then to the earlier category, then to the
/// title itself so the order is stable.
pub fn search(view: &VaultView, query: &str, limit: usize) -> Vec<Hit> {
    let query = query.trim();
    if query.is_empty() || limit == 0 {
        return Vec::new();
    }
    let needle = query.to_lowercase();
    let mut hits = Vec::new();
    for category in SEARCHED {
        for row in category.rows(view, query) {
            hits.push(Hit { row, category });
        }
    }
    hits.sort_by(|a, b| {
        let a_title = a.row.title.to_lowercase();
        let b_title = b.row.title.to_lowercase();
        let a_prefix = a_title.starts_with(&needle);
        let b_prefix = b_title.starts_with(&needle);
        b_prefix
            .cmp(&a_prefix)
            .then_with(|| a_title.chars().count().cmp(&b_title.chars().count()))
            .then_with(|| a.category.index().cmp(&b.category.index()))
            .then_with(|| a_title.cmp(&b_title))
    });
    hits.truncate(limit);
    hits
}

/// A one-line description of where a hit lives, for the result subtitle.
pub fn category_label(hit: &Hit) -> &'static str {
    hit.category.label()
}

/// The subtitle shown for a dashboard result: the category in lowercase before
/// the row's own subtitle, as in `note · Example`. Logins keep the plain
/// subtitle, because they are the common case.
pub fn subtitle(hit: &Hit) -> String {
    let tag = category_tag(hit.category);
    if tag.is_empty() {
        return hit.row.subtitle.clone();
    }
    let generic = match hit.category {
        Category::Wifi => "network",
        Category::Passkeys => "passkey",
        _ => "",
    };
    let restates_tag = hit.row.subtitle.eq_ignore_ascii_case(tag)
        || hit.row.subtitle.eq_ignore_ascii_case(generic);
    if hit.row.subtitle.is_empty() || restates_tag {
        tag.to_string()
    } else {
        format!("{tag} · {}", hit.row.subtitle)
    }
}

fn category_tag(category: Category) -> &'static str {
    match category {
        Category::Logins => "",
        Category::Notes => "note",
        Category::Wifi => "wifi",
        Category::Passkeys => "passkey",
        Category::Groups => "group",
        Category::Trash => "trash",
        Category::Pending => "pending",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Entry, EntryKind, Vault};

    fn view() -> VaultView {
        let entries = vec![
            Entry {
                id: "one".into(),
                kind: EntryKind::Login,
                title: Some("Example".into()),
                username: Some("alice".into()),
                ..Default::default()
            },
            Entry {
                id: "two".into(),
                kind: EntryKind::Note,
                title: Some("Example note".into()),
                username: Some("Example".into()),
                notes: Some("a secret".into()),
                ..Default::default()
            },
            Entry {
                id: "three".into(),
                kind: EntryKind::Login,
                title: Some("Other".into()),
                ..Default::default()
            },
            Entry {
                id: "four".into(),
                kind: EntryKind::Login,
                title: Some("An example site".into()),
                username: Some("bob".into()),
                ..Default::default()
            },
            Entry {
                id: "five".into(),
                kind: EntryKind::Wifi,
                title: Some("Home network".into()),
                ..Default::default()
            },
        ];
        VaultView {
            vault: Vault {
                entries,
                ..Default::default()
            },
            state: crate::config::State::default(),
            config: crate::config::Config::default(),
            paths: crate::config::Paths {
                config_dir: std::path::PathBuf::new(),
                config_file: std::path::PathBuf::new(),
                data_dir: std::path::PathBuf::new(),
                snapshot_file: std::path::PathBuf::new(),
                state_dir: std::path::PathBuf::new(),
                state_file: std::path::PathBuf::new(),
            },
            has_snapshot: true,
        }
    }

    #[test]
    fn finds_items_in_every_searched_category() {
        let hits = search(&view(), "Example", 10);
        assert_eq!(hits.len(), 3);
        assert!(hits.iter().any(|hit| hit.category == Category::Logins));
        assert!(hits.iter().any(|hit| hit.category == Category::Notes));
    }

    #[test]
    fn prefix_matches_outrank_substring_matches() {
        let hits = search(&view(), "example", 10);
        let titles: Vec<&str> = hits.iter().map(|hit| hit.row.title.as_str()).collect();
        assert_eq!(
            titles,
            vec!["Example", "Example note", "An example site"],
            "a title that starts with the query comes before one that only contains it"
        );
    }

    #[test]
    fn an_empty_query_returns_nothing() {
        assert!(search(&view(), "", 10).is_empty());
        assert!(search(&view(), "   ", 10).is_empty());
        assert!(search(&view(), "\t\n", 10).is_empty());
    }

    #[test]
    fn the_limit_is_respected() {
        assert_eq!(search(&view(), "e", 1).len(), 1);
        assert_eq!(search(&view(), "e", 0).len(), 0);
    }

    #[test]
    fn the_subtitle_states_the_category_for_non_login_hits() {
        let hits = search(&view(), "Example", 10);
        let note = hits
            .iter()
            .find(|hit| hit.category == Category::Notes)
            .expect("the note is in the results");
        assert_eq!(subtitle(note), "note · Example");

        let login = hits
            .iter()
            .find(|hit| hit.category == Category::Logins)
            .expect("a login is in the results");
        assert_eq!(subtitle(login), "alice");
    }

    #[test]
    fn a_subtitle_that_restates_the_tag_is_not_repeated() {
        let hits = search(&view(), "Home", 10);
        let wifi = hits
            .iter()
            .find(|hit| hit.category == Category::Wifi)
            .expect("the network is in the results");
        assert_eq!(subtitle(wifi), "wifi");
    }
}
