//! One key table for the footer and Help.
//!
//! Every advertised key is here once, with the surfaces that show it in the
//! footer, a short hint for that footer, and an imperative line for Help. Help
//! groups the same rows, so a key cannot be documented in one place and dead in
//! the other. [`fit_hints`] drops whole `key label` pairs, never a bare key.

/// The part of the interface that owns the footer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Footer {
    Composer,
    List,
    /// The Dashboard result and recents list, which has no password key.
    Results,
    Detail,
    Palette,
    Help,
    Form,
    Confirm,
}

struct Binding {
    /// Help group. Groups appear in the order of their first row.
    group: &'static str,
    keys: &'static str,
    /// Imperative line shown in Help.
    summary: &'static str,
    /// Short noun shown in the footer, where the width is scarce.
    hint: &'static str,
    /// Position inside a footer, lowest first. Only rows that share a footer
    /// need distinct values.
    order: u8,
    /// Footers that show this row. A key can work in a surface without being
    /// advertised there: the footer keeps four or fewer pairs.
    footer: &'static [Footer],
}

const BINDINGS: &[Binding] = &[
    // Keys.
    Binding {
        group: "Keys",
        keys: "esc",
        summary: "unwind one layer",
        hint: "back",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Keys",
        keys: "ctrl+c",
        summary: "close a dialog, then quit",
        hint: "close",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Keys",
        keys: "ctrl+z",
        summary: "suspend the app",
        hint: "suspend",
        order: 0,
        footer: &[],
    },
    // Search.
    Binding {
        group: "Search",
        keys: "/",
        summary: "focus the search composer",
        hint: "search",
        order: 120,
        footer: &[Footer::List, Footer::Results],
    },
    Binding {
        group: "Search",
        keys: "enter",
        summary: "open the selected result",
        hint: "open",
        order: 55,
        footer: &[Footer::Composer, Footer::List, Footer::Results],
    },
    Binding {
        group: "Search",
        keys: "esc",
        summary: "clear the query",
        hint: "clear",
        order: 160,
        footer: &[Footer::Composer],
    },
    // Vault.
    Binding {
        group: "Vault",
        keys: "y",
        summary: "copy the password",
        hint: "password",
        order: 130,
        footer: &[Footer::List, Footer::Detail],
    },
    Binding {
        group: "Vault",
        keys: "o",
        summary: "copy the one-time code",
        hint: "code",
        order: 140,
        footer: &[Footer::Detail],
    },
    Binding {
        group: "Vault",
        keys: "r",
        summary: "reveal the password for 20 seconds",
        hint: "reveal",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Vault",
        keys: "e",
        summary: "edit the item",
        hint: "edit",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Vault",
        keys: "a",
        summary: "add a login",
        hint: "add",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Vault",
        keys: "g",
        summary: "change the group",
        hint: "group",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Vault",
        keys: "t",
        summary: "move the item to Recently Deleted",
        hint: "trash",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Vault",
        keys: "s",
        summary: "restore a trashed item",
        hint: "restore",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Vault",
        keys: "u",
        summary: "undo the last delete",
        hint: "undo",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Vault",
        keys: "l / v",
        summary: "keep the local or the remote change",
        hint: "resolve",
        order: 0,
        footer: &[],
    },
    // Copy.
    Binding {
        group: "Copy",
        keys: "1-9",
        summary: "copy numbered field in list or detail",
        hint: "copy",
        order: 55,
        footer: &[Footer::List, Footer::Detail],
    },
    Binding {
        group: "Copy",
        keys: "click a number",
        summary: "copy that field with the mouse",
        hint: "copy",
        order: 0,
        footer: &[],
    },
    // Navigation.
    Binding {
        group: "Navigation",
        keys: "↑↓",
        summary: "move the cursor or scroll",
        hint: "move",
        order: 20,
        footer: &[Footer::List, Footer::Results, Footer::Palette],
    },
    Binding {
        group: "Navigation",
        keys: "↑↓",
        summary: "scroll the help",
        hint: "scroll",
        order: 40,
        footer: &[Footer::Help],
    },
    Binding {
        group: "Navigation",
        keys: "enter",
        summary: "close the help",
        hint: "close",
        order: 80,
        footer: &[Footer::Help],
    },
    Binding {
        group: "Navigation",
        keys: "esc",
        summary: "close the help",
        hint: "back",
        order: 85,
        footer: &[Footer::Help],
    },
    Binding {
        group: "Navigation",
        keys: "tab",
        summary: "switch focus, skipping a closed detail pane",
        hint: "focus",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Navigation",
        keys: "ctrl+tab",
        summary: "next category",
        hint: "next tab",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Navigation",
        keys: "shift+ctrl+tab",
        summary: "previous category",
        hint: "previous tab",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Navigation",
        keys: "pgup / pgdn",
        summary: "page the list, help, or palette",
        hint: "page",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Navigation",
        keys: "home / end",
        summary: "jump to the top or the bottom",
        hint: "first or last",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Navigation",
        keys: "esc",
        summary: "close the detail pane",
        hint: "list",
        order: 150,
        footer: &[Footer::Detail],
    },
    // Palette.
    Binding {
        group: "Palette",
        keys: "ctrl+p",
        summary: "open the command palette",
        hint: "commands",
        order: 50,
        footer: &[Footer::Composer],
    },
    Binding {
        group: "Palette",
        keys: "alt+↑↓",
        summary: "jump a group",
        hint: "jump",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Palette",
        keys: "enter",
        summary: "run the command",
        hint: "run",
        order: 60,
        footer: &[Footer::Palette],
    },
    Binding {
        group: "Palette",
        keys: "esc",
        summary: "close the palette",
        hint: "close",
        order: 170,
        footer: &[Footer::Palette],
    },
    // Forms.
    Binding {
        group: "Forms",
        keys: "tab",
        summary: "next field",
        hint: "next",
        order: 90,
        footer: &[Footer::Form],
    },
    Binding {
        group: "Forms",
        keys: "shift+tab",
        summary: "previous field",
        hint: "previous",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Forms",
        keys: "ctrl+s",
        summary: "review before saving",
        hint: "review",
        order: 95,
        footer: &[Footer::Form],
    },
    Binding {
        group: "Forms",
        keys: "ctrl+g",
        summary: "generate a password",
        hint: "generate a password",
        order: 100,
        footer: &[Footer::Form],
    },
    Binding {
        group: "Forms",
        keys: "enter",
        summary: "next field or review",
        hint: "next",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Forms",
        keys: "←→",
        summary: "pick an action",
        hint: "pick",
        order: 30,
        footer: &[Footer::Confirm],
    },
    Binding {
        group: "Forms",
        keys: "y / n",
        summary: "answer yes or no",
        hint: "yes or no",
        order: 80,
        footer: &[Footer::Confirm],
    },
    Binding {
        group: "Forms",
        keys: "enter",
        summary: "run the focused action in a confirm",
        hint: "go",
        order: 70,
        footer: &[Footer::Confirm],
    },
    Binding {
        group: "Forms",
        keys: "esc",
        summary: "cancel the dialog",
        hint: "cancel",
        order: 180,
        footer: &[Footer::Form, Footer::Confirm],
    },
    // Mouse.
    Binding {
        group: "Mouse",
        keys: "click",
        summary: "switch a tab, open a row, or focus a field",
        hint: "click",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Mouse",
        keys: "click a row",
        summary: "open it",
        hint: "open",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Mouse",
        keys: "click a command",
        summary: "run it",
        hint: "run",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Mouse",
        keys: "wheel",
        summary: "scroll the list or the dialog",
        hint: "wheel",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Mouse",
        keys: "click the scrim",
        summary: "dismiss the dialog",
        hint: "dismiss",
        order: 0,
        footer: &[],
    },
    Binding {
        group: "Mouse",
        keys: "click the toast",
        summary: "dismiss the notice",
        hint: "dismiss",
        order: 0,
        footer: &[],
    },
];

/// Help rows in group order, each row once.
pub fn help_groups() -> Vec<(&'static str, Vec<(&'static str, &'static str)>)> {
    let mut groups: Vec<(&'static str, Vec<(&'static str, &'static str)>)> = Vec::new();
    for binding in BINDINGS {
        match groups.iter_mut().find(|(group, _)| *group == binding.group) {
            Some((_, rows)) => rows.push((binding.keys, binding.summary)),
            None => groups.push((binding.group, vec![(binding.keys, binding.summary)])),
        }
    }
    groups
}

/// The footer hints for a scope, in reading order.
pub fn footer_pairs(footer: Footer) -> Vec<(&'static str, &'static str)> {
    let mut rows: Vec<&Binding> = BINDINGS
        .iter()
        .filter(|binding| binding.footer.contains(&footer))
        .collect();
    rows.sort_by_key(|binding| binding.order);
    rows.into_iter()
        .map(|binding| (binding.keys, binding.hint))
        .collect()
}

/// Join whole `key label` pairs until the width is full. A pair that does not
/// fit is dropped with its label; a key is never left behind on its own. Pairs
/// are separated by ` · `, one space each side.
pub fn fit_hints(pairs: &[(&str, &str)], width: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    for (key, label) in pairs {
        if key.is_empty() || label.is_empty() {
            continue;
        }
        let width_of = |text: &str| text.chars().count();
        let piece = format!("{key} {label}");
        let addition = if out.is_empty() {
            piece
        } else {
            format!(" · {piece}")
        };
        let needed = width_of(&addition);
        if used + needed > width {
            break;
        }
        out.push_str(&addition);
        used += needed;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[Footer] = &[
        Footer::Composer,
        Footer::List,
        Footer::Results,
        Footer::Detail,
        Footer::Palette,
        Footer::Help,
        Footer::Form,
        Footer::Confirm,
    ];

    fn help_rows() -> Vec<(&'static str, &'static str)> {
        help_groups()
            .into_iter()
            .flat_map(|(_, rows)| rows)
            .collect()
    }

    #[test]
    fn every_footer_scope_has_hints() {
        for footer in ALL {
            let pairs = footer_pairs(*footer);
            assert!(!pairs.is_empty(), "footer {footer:?} has no hint to show");
            for (key, label) in pairs {
                assert!(!key.is_empty(), "footer {footer:?} has a bare key");
                assert!(!label.is_empty(), "footer {footer:?} has a bare label");
            }
        }
    }

    #[test]
    fn footer_hints_match_the_target_model() {
        let show = |footer: Footer| fit_hints(&footer_pairs(footer), 80);
        assert_eq!(
            show(Footer::Composer),
            "ctrl+p commands · enter open · esc clear"
        );
        assert_eq!(
            show(Footer::List),
            "↑↓ move · enter open · 1-9 copy · / search · y password"
        );
        assert_eq!(show(Footer::Results), "↑↓ move · enter open · / search");
        assert_eq!(
            show(Footer::Detail),
            "1-9 copy · y password · o code · esc list"
        );
        assert_eq!(show(Footer::Palette), "↑↓ move · enter run · esc close");
        assert_eq!(show(Footer::Help), "↑↓ scroll · enter close · esc back");
        assert_eq!(
            show(Footer::Form),
            "tab next · ctrl+s review · ctrl+g generate a password · esc cancel"
        );
        assert_eq!(
            show(Footer::Confirm),
            "←→ pick · enter go · y / n yes or no · esc cancel"
        );
    }

    #[test]
    fn the_results_footer_drops_the_dead_password_key() {
        let pairs = footer_pairs(Footer::Results);
        assert!(
            pairs.iter().all(|(key, _)| *key != "y"),
            "the Dashboard result list has no password to copy"
        );
        assert!(
            pairs.iter().any(|(key, _)| *key == "enter"),
            "the Dashboard result list opens a row with enter"
        );
        assert_eq!(fit_hints(&pairs, 40), "↑↓ move · enter open · / search");
        // The Browser list keeps the password key.
        assert!(footer_pairs(Footer::List)
            .iter()
            .any(|(key, _)| *key == "y"));
    }

    #[test]
    fn form_and_confirm_pairs_fit_a_dialog() {
        let form = footer_pairs(Footer::Form);
        assert!(form.contains(&("ctrl+g", "generate a password")));
        assert_eq!(
            fit_hints(&form, 60),
            "tab next · ctrl+s review · ctrl+g generate a password"
        );
        assert_eq!(fit_hints(&form, 40), "tab next · ctrl+s review");
        let confirm = footer_pairs(Footer::Confirm);
        assert!(confirm.contains(&("y / n", "yes or no")));
        assert_eq!(
            fit_hints(&confirm, 60),
            "←→ pick · enter go · y / n yes or no · esc cancel"
        );
        assert_eq!(
            fit_hints(&confirm, 40),
            "←→ pick · enter go · y / n yes or no"
        );
    }

    #[test]
    fn help_documents_the_form_generate_and_the_confirm_answer() {
        let rows = help_rows();
        assert!(
            rows.contains(&("ctrl+g", "generate a password")),
            "Help is missing ctrl+g"
        );
        assert!(
            rows.contains(&("y / n", "answer yes or no")),
            "Help is missing the confirm answer"
        );
        assert!(
            rows.contains(&("enter", "next field or review")),
            "Help describes enter as a confirm action in the form group"
        );
        assert!(
            rows.contains(&("enter", "run the focused action in a confirm")),
            "Help is missing enter in a confirm"
        );
        assert!(
            rows.contains(&("esc", "close the help")),
            "Help is missing its own esc"
        );
        for row in [
            ("click the scrim", "dismiss the dialog"),
            ("click the toast", "dismiss the notice"),
        ] {
            assert!(rows.contains(&row), "Help is missing {row:?}");
        }
        let page = rows
            .iter()
            .find(|(keys, _)| *keys == "pgup / pgdn")
            .expect("a paging row");
        assert!(page.1.contains("palette"), "paging skips the palette");
    }

    #[test]
    fn help_groups_follow_the_documented_order() {
        let groups: Vec<_> = help_groups().into_iter().map(|(group, _)| group).collect();
        assert_eq!(
            groups,
            vec![
                "Keys",
                "Search",
                "Vault",
                "Copy",
                "Navigation",
                "Palette",
                "Forms",
                "Mouse",
            ]
        );
    }

    #[test]
    fn help_has_no_duplicate_rows() {
        use std::collections::HashSet;
        let rows = help_rows();
        let unique: HashSet<_> = rows.iter().copied().collect();
        assert_eq!(rows.len(), unique.len(), "Help repeats a row");
    }

    #[test]
    fn target_keys_are_documented_and_q_is_gone() {
        let rows = help_rows();
        for key in ["1-9", "ctrl+p", "ctrl+c", "esc", "enter", "/"] {
            assert!(
                rows.iter().any(|(keys, _)| *keys == key),
                "Help is missing {key}"
            );
        }
        for (keys, _) in rows {
            for token in keys.split(['/', ' ']).filter(|token| !token.is_empty()) {
                assert_ne!(token, "q", "Help still advertises q");
            }
        }
        assert!(footer_pairs(Footer::List)
            .iter()
            .all(|(key, _)| *key != "q"));
    }

    #[test]
    fn hints_never_leave_a_bare_key() {
        let pairs = footer_pairs(Footer::Detail);
        assert_eq!(
            fit_hints(&pairs, 80),
            "1-9 copy · y password · o code · esc list"
        );
        assert_eq!(fit_hints(&pairs, 40), "1-9 copy · y password · o code");
        assert_eq!(fit_hints(&pairs, 20), "1-9 copy");
        assert_eq!(fit_hints(&pairs, 5), "");
        assert_eq!(fit_hints(&[], 80), "");
    }

    #[test]
    fn hints_separate_pairs_with_a_single_spaced_dot() {
        let pairs = [("↑↓", "move"), ("enter", "open"), ("esc", "back")];
        assert_eq!(fit_hints(&pairs, 80), "↑↓ move · enter open · esc back");
        assert!(!fit_hints(&pairs, 80).contains("  ·"));
        assert!(!fit_hints(&pairs, 80).contains("·  "));
    }

    #[test]
    fn every_help_summary_is_imperative() {
        for (_, summary) in help_rows() {
            assert!(!summary.is_empty());
            let first = summary.split(' ').next().unwrap_or_default();
            for third_person in ["copies", "opens", "closes", "moves", "runs"] {
                assert_ne!(first, third_person, "{summary} is not imperative");
            }
        }
    }
}
