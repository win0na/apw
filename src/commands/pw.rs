use serde_json::json;

use crate::commands::login_result;
use crate::config::{Config, Paths};
use crate::error::{Error, Result};
use crate::model::{Entry, EntryKind};
use crate::output::{self, Style};
use crate::vault;

pub fn list(
    paths: &Paths,
    config: &mut Config,
    query: Option<&str>,
    personal: bool,
    group: Option<&str>,
    style: Style,
) -> Result<()> {
    let vault = vault::load(paths, config)?;
    let group = group.map(|query| resolve_group(&vault, query));
    let mut entries: Vec<_> = vault
        .entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::Login && !entry.is_placeholder())
        .filter(|entry| query.is_none_or(|value| entry.matches(value)))
        .filter(|entry| in_scope(entry, personal, group.as_deref()))
        .collect();
    entries.sort_by_key(|entry| entry.display_name().to_lowercase());

    if style.json {
        let data = entries
            .iter()
            .map(|entry| login_result(entry, false))
            .collect::<Vec<_>>();
        output::print_json(&output::success(data.into()));
        return Ok(());
    }

    let names: std::collections::HashMap<&str, &str> = vault
        .groups
        .iter()
        .map(|group| (group.id.as_str(), group.name.as_deref().unwrap_or("")))
        .collect();
    let rows = entries
        .iter()
        .map(|entry| {
            vec![
                entry.display_name(),
                entry.username.clone().unwrap_or_default(),
                entry.domain(),
                entry
                    .group
                    .as_deref()
                    .map(|id| names.get(id).copied().unwrap_or(id).to_string())
                    .unwrap_or_default(),
            ]
        })
        .collect::<Vec<_>>();
    output::print_table_opts(
        &["NAME", "USERNAME", "DOMAIN", "GROUP"],
        &rows,
        style.no_header,
        style.wide,
    );
    Ok(())
}

pub fn wifi(paths: &Paths, config: &mut Config, query: Option<&str>, style: Style) -> Result<()> {
    let vault = vault::load(paths, config)?;
    let mut entries: Vec<_> = vault
        .entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::Wifi && !entry.is_placeholder())
        .filter(|entry| query.is_none_or(|value| entry.matches(value)))
        .collect();
    entries.sort_by_key(|entry| entry.display_name().to_lowercase());

    if style.json {
        let data = entries
            .iter()
            .map(|entry| login_result(entry, false))
            .collect::<Vec<_>>();
        output::print_json(&output::success(data.into()));
        return Ok(());
    }

    let rows = entries
        .iter()
        .map(|entry| vec![entry.display_name()])
        .collect::<Vec<_>>();
    output::print_table_opts(&["NETWORK"], &rows, style.no_header, style.wide);
    Ok(())
}

/// List notes: a name and a one-line preview of the body.
pub fn notes(paths: &Paths, config: &mut Config, query: Option<&str>, style: Style) -> Result<()> {
    let vault = vault::load(paths, config)?;
    let mut entries: Vec<_> = vault
        .entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::Note)
        .filter(|entry| query.is_none_or(|value| entry.matches(value)))
        .collect();
    entries.sort_by_key(|entry| entry.display_name().to_lowercase());

    if style.json {
        let data = entries
            .iter()
            .map(|entry| {
                json!({
                    "id": entry.id,
                    "name": entry.display_name(),
                    "title": entry.title.clone().unwrap_or_default(),
                    "notes": entry.notes.clone().unwrap_or_default(),
                    "url": entry.url.clone().unwrap_or_default(),
                })
            })
            .collect::<Vec<_>>();
        output::print_json(&output::success(data.into()));
        return Ok(());
    }

    let rows = entries
        .iter()
        .map(|entry| vec![entry.display_name(), body_preview(entry.notes.as_deref())])
        .collect::<Vec<_>>();
    output::print_table_opts(&["NAME", "BODY"], &rows, style.no_header, style.wide);
    Ok(())
}

/// The first line of a note body, shortened to fit a table row.
fn body_preview(notes: Option<&str>) -> String {
    let text = notes.unwrap_or("");
    let line = text.lines().next().unwrap_or("").trim();
    if line.chars().count() > 60 {
        let mut preview: String = line.chars().take(57).collect();
        preview.push_str("...");
        preview
    } else {
        line.to_string()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn get(
    paths: &Paths,
    config: &mut Config,
    query: &str,
    username: Option<&str>,
    group: Option<&str>,
    personal: bool,
    password_only: bool,
    style: Style,
) -> Result<()> {
    let vault = vault::load(paths, config)?;
    let group = group.map(|query| resolve_group(&vault, query));
    let mut entries: Vec<_> = vault
        .entries
        .iter()
        .filter(|entry| matches!(entry.kind, EntryKind::Login | EntryKind::Wifi))
        .filter(|entry| entry.matches(query))
        .filter(|entry| in_scope(entry, personal, group.as_deref()))
        .filter(|entry| match username {
            Some(name) => entry
                .username
                .as_deref()
                .is_some_and(|value| value.eq_ignore_ascii_case(name)),
            None => true,
        })
        .collect();

    if entries.is_empty() {
        return Err(Error::NoResults(match username {
            Some(name) => format!("no entry for {query} with username {name}"),
            None => format!("no entry matches {query}"),
        }));
    }

    entries.sort_by(|left, right| {
        let left_exact = exact(left, query);
        let right_exact = exact(right, query);
        right_exact.cmp(&left_exact).then_with(|| {
            left.display_name()
                .to_lowercase()
                .cmp(&right.display_name().to_lowercase())
        })
    });

    if style.json {
        let data = entries
            .iter()
            .map(|entry| login_result(entry, true))
            .collect::<Vec<_>>();
        output::print_json(&output::success(data.into()));
        return Ok(());
    }

    if password_only {
        for entry in &entries {
            println!("{}", entry.password.clone().unwrap_or_default());
        }
        return Ok(());
    }

    for (index, entry) in entries.iter().enumerate() {
        if index > 0 {
            println!();
        }
        let mut rows = vec![("Name", entry.display_name())];
        if let Some(username) = entry.username.clone() {
            rows.push(("Username", username));
        }
        if entry.kind == EntryKind::Wifi {
            rows.push(("Network", entry.domain()));
        } else {
            rows.push(("Domain", entry.domain()));
        }
        rows.push((
            "Password",
            entry
                .password
                .clone()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "(none)".into()),
        ));
        output::print_block(&rows);
    }
    Ok(())
}

/// Write one login's password to stdout or a private file.
///
/// The query must match a name or username exactly, and the match must
/// resolve to exactly one entry: a script cannot receive two passwords.
/// Entries whose password is empty or not UTF-8 are ignored.
#[allow(clippy::too_many_arguments)]
pub fn export(
    paths: &Paths,
    config: &mut Config,
    query: &str,
    id: Option<&str>,
    username: Option<&str>,
    group: Option<&str>,
    personal: bool,
    out: Option<&std::path::Path>,
    force: bool,
) -> Result<()> {
    if query.trim().is_empty() {
        return Err(Error::Invalid("the query is empty".into()));
    }
    if personal && group.is_some() {
        return Err(Error::Invalid(
            "--personal and --group are mutually exclusive".into(),
        ));
    }
    let vault = vault::load(paths, config)?;
    let group = match group {
        Some(query) => {
            let resolved = resolve_group(&vault, query);
            if !vault.groups.iter().any(|group| group.id == resolved) {
                return Err(Error::Invalid(format!("no group matches {query}")));
            }
            Some(resolved)
        }
        None => None,
    };
    let entries: Vec<&Entry> = vault
        .entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::Login)
        .filter(|entry| in_scope(entry, personal, group.as_deref()))
        .filter(|entry| match username {
            Some(name) => entry
                .username
                .as_deref()
                .is_some_and(|value| value.eq_ignore_ascii_case(name)),
            None => true,
        })
        .filter(|entry| match id {
            Some(id) => entry.id.eq_ignore_ascii_case(id),
            None => true,
        })
        .filter(|entry| has_password(entry))
        .collect();

    let chosen = if id.is_some() && entries.len() == 1 {
        entries[0]
    } else {
        select_export(&entries, query)?
    };
    let Some(value) = chosen.password.as_deref() else {
        return Err(Error::NoResults(format!("no password for {query}")));
    };

    match out {
        Some(path) => {
            validate_export_path(path, force, paths)?;
            create_private_parent(path)?;
            crate::config::write_private(path, value.as_bytes())?;
            Ok(())
        }
        None => {
            use std::io::Write;
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(value.as_bytes())?;
            if !value.ends_with('\n') {
                stdout.write_all(b"\n")?;
            }
            stdout.flush()?;
            Ok(())
        }
    }
}

/// An exportable entry has a password that is present and not empty.
/// Non-UTF-8 bytes are already `None` after parsing, so this also drops them.
fn has_password(entry: &Entry) -> bool {
    entry
        .password
        .as_deref()
        .is_some_and(|value| !value.is_empty())
}

/// Pick the one entry an export may reveal. Only an exact name or username
/// counts; a partial match is not enough for a credential dump.
fn select_export<'a>(entries: &[&'a Entry], query: &str) -> Result<&'a Entry> {
    let exact: Vec<&&Entry> = entries
        .iter()
        .filter(|entry| {
            entry
                .title
                .as_deref()
                .is_some_and(|title| title.trim().eq_ignore_ascii_case(query))
                || entry
                    .username
                    .as_deref()
                    .is_some_and(|value| value.eq_ignore_ascii_case(query))
        })
        .collect();
    match exact.as_slice() {
        [entry] => Ok(*entry),
        [] => Err(Error::NoResults(format!(
            "no entry is named {query}; names and usernames must match exactly"
        ))),
        many => {
            let ids = many
                .iter()
                .map(|entry| entry.id.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            Err(Error::Invalid(format!(
                "export needs one match; {} entries are named {query}: {ids}; pass --id",
                many.len()
            )))
        }
    }
}

/// Refuse a destination that is not a new or replaceable regular file, and
/// never let the plaintext overwrite one of apw's own files or anything else
/// inside the config, data, or state directory.
fn validate_export_path(path: &std::path::Path, force: bool, paths: &Paths) -> Result<()> {
    use std::path::Component;

    if path.as_os_str().is_empty() {
        return Err(Error::Invalid("the output path is empty".into()));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(Error::Invalid("the output path must not contain ..".into()));
    }
    let Some(target) = resolved_path(path) else {
        return Err(Error::Invalid(format!(
            "cannot resolve the output path {}",
            path.display()
        )));
    };
    for dir in [&paths.config_dir, &paths.data_dir, &paths.state_dir] {
        let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if target.starts_with(&dir) {
            return Err(Error::Invalid(format!(
                "refusing to write inside {}",
                dir.display()
            )));
        }
    }
    for own in [&paths.config_file, &paths.snapshot_file, &paths.state_file] {
        if same_path(path, own) {
            return Err(Error::Invalid(format!(
                "refusing to overwrite {}",
                own.display()
            )));
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(Error::Invalid(format!(
                    "{} exists and is not a regular file",
                    path.display()
                )));
            }
            if !force {
                return Err(Error::Invalid(format!(
                    "{} exists; pass --force to replace it",
                    path.display()
                )));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// Resolve the deepest existing ancestor with the filesystem, then append the
/// missing components. This resolves a symlinked parent, which a lexical
/// normalization cannot see. The path must not contain `..`; the caller checks
/// that first.
fn resolved_path(path: &std::path::Path) -> Option<std::path::PathBuf> {
    let absolute = std::path::absolute(path).ok()?;
    let mut current = absolute.as_path();
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(mut resolved) = std::fs::canonicalize(current) {
            for part in missing.iter().rev() {
                resolved.push(part);
            }
            return Some(resolved);
        }
        let name = current.file_name()?.to_os_string();
        missing.push(name);
        current = current.parent()?;
    }
}

fn same_path(left: &std::path::Path, right: &std::path::Path) -> bool {
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => match (resolved_path(left), resolved_path(right)) {
            (Some(left), Some(right)) => left == right,
            _ => false,
        },
    }
}

/// Create the missing ancestors of `path` with mode 0700. Existing
/// directories keep their mode and are not touched.
fn create_private_parent(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) else {
        return Ok(());
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)?;
    Ok(())
}

fn exact(entry: &Entry, query: &str) -> bool {
    entry.name().eq_ignore_ascii_case(query)
        || entry.domain().eq_ignore_ascii_case(query)
        || entry
            .username
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case(query))
}

/// Accept a group id, a unique id prefix, or the display name.
fn resolve_group(vault: &crate::model::Vault, query: &str) -> String {
    vault
        .groups
        .iter()
        .find(|group| group.id == query)
        .or_else(|| {
            vault.groups.iter().find(|group| {
                group
                    .name
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(query))
            })
        })
        .or_else(|| {
            vault
                .groups
                .iter()
                .find(|group| group.id.starts_with(query))
        })
        .map(|group| group.id.clone())
        .unwrap_or_else(|| query.to_string())
}

fn in_scope(entry: &Entry, personal: bool, group: Option<&str>) -> bool {
    if personal && entry.group.is_some() {
        return false;
    }
    match group {
        Some(group) => entry
            .group
            .as_deref()
            .is_some_and(|value| value == group || value.starts_with(group)),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(title: &str, username: &str, password: Option<&str>) -> Entry {
        Entry {
            kind: EntryKind::Login,
            title: Some(title.into()),
            username: Some(username.into()),
            password: password.map(str::to_string),
            ..Entry::default()
        }
    }

    #[test]
    fn an_exportable_entry_has_a_nonempty_password() {
        assert!(has_password(&login("x", "y", Some("secret"))));
        assert!(!has_password(&login("x", "y", Some(""))));
        assert!(!has_password(&login("x", "y", None)));
    }

    #[test]
    fn an_exact_title_wins_over_a_partial_match() {
        let exact = login("anix-sops-bootstrap", "anix-sops-bootstrap", Some("a"));
        let partial = login("anix-sops-bootstrap-old", "anix", Some("b"));
        let entries = vec![&partial, &exact];
        assert_eq!(
            select_export(&entries, "anix-sops-bootstrap")
                .unwrap()
                .password
                .as_deref(),
            Some("a")
        );
    }

    #[test]
    fn a_partial_match_is_not_enough() {
        let only = login("anix-sops-bootstrap", "anix-sops-bootstrap", Some("a"));
        let entries = vec![&only];
        let error = select_export(&entries, "sops").unwrap_err();
        assert_eq!(error.status(), crate::model::Status::NoResults as i32);
    }

    #[test]
    fn the_old_label_is_matchable_by_its_raw_title() {
        // `name()` hides a title that equals `domain (user)`, so export must
        // compare the raw title for an item written before the account split.
        let old = login("anix.invalid (anix)", "anix", Some("a"));
        let entries = vec![&old];
        assert_eq!(
            select_export(&entries, "anix.invalid (anix)").unwrap().id,
            old.id
        );
        assert_eq!(select_export(&entries, "anix").unwrap().id, old.id);
    }

    #[test]
    fn two_entries_with_the_same_name_are_refused() {
        let one = login("anix-sops-bootstrap", "old", Some("a"));
        let two = login("anix-sops-bootstrap", "new", Some("b"));
        let entries = vec![&one, &two];
        let error = select_export(&entries, "anix-sops-bootstrap").unwrap_err();
        assert_eq!(error.status(), crate::model::Status::InvalidParam as i32);
        assert!(error.to_string().contains("are named"));
    }

    #[test]
    fn no_entry_is_a_not_found_error() {
        let entries: Vec<&Entry> = Vec::new();
        let error = select_export(&entries, "anix").unwrap_err();
        assert_eq!(error.status(), crate::model::Status::NoResults as i32);
    }
}
