//! The detail pane as copyable fields.
//!
//! The pane shows every value an item carries and gives each copyable value a
//! number, so one key or one click copies exactly that field. The page painter
//! renders these rows; the app resolves [`CopyKind`] against the item with
//! [`copy_value`], or against the row with [`row_value`] when the row is a group
//! or a pending change.

use chrono::{DateTime, Utc};

use crate::model::{Entry, EntryKind};
use crate::tui::data::{kind_label, mask, relative, Row, RowSource};

/// What a numbered detail row copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyKind {
    Name,
    Username,
    Password,
    Otp,
    Url,
    Group,
    Sites,
    Notes,
    Zone,
    Item,
    Id,
}

/// One label/value row in the detail pane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub label: String,
    pub value: String,
    pub copy: Option<CopyKind>,
    /// 1-based number shown beside the row; `None` when the row is not
    /// copyable or the item has no value for it.
    pub number: Option<u8>,
}

impl Field {
    fn plain(label: &str, value: String) -> Self {
        Self {
            label: label.into(),
            value,
            copy: None,
            number: None,
        }
    }

    fn copyable(label: &str, value: String, copy: CopyKind) -> Self {
        Self {
            label: label.into(),
            value,
            copy: Some(copy),
            number: None,
        }
    }
}

/// The rows for the selected item, in display order.
pub fn fields(row: &Row, now: DateTime<Utc>, reveal: bool) -> Vec<Field> {
    let mut fields = match &row.source {
        RowSource::Entry(entry) => entry_fields(entry, now, reveal),
        RowSource::Trash(trash) => {
            let deleted = trash
                .deleted_at
                .map(|at| at.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|| "unknown".into());
            let mut fields = vec![Field::plain("Deleted", deleted)];
            fields.extend(entry_fields(&trash.entry, now, reveal));
            fields
        }
        RowSource::Group(group) => {
            let mut fields = Vec::new();
            if let Some(name) = group.name.as_deref().filter(|name| !name.is_empty()) {
                fields.push(Field::copyable("Name", name.to_string(), CopyKind::Name));
            }
            fields.push(Field::copyable("Zone", group.id.clone(), CopyKind::Zone));
            fields.push(Field::plain(
                "Kind",
                if group.shared { "shared" } else { "owned" }.into(),
            ));
            fields.push(Field::plain("Items", row.trailing.clone()));
            fields
        }
        RowSource::Pending(op) => vec![
            Field::plain("Change", format!("{:?}", op.kind).to_lowercase()),
            Field::copyable("Item", op.item_name.clone(), CopyKind::Item),
            Field::copyable("Zone", op.zone.clone(), CopyKind::Zone),
            Field::plain("Attempts", op.attempts.to_string()),
            Field::plain(
                "Next try",
                op.next_attempt.clone().unwrap_or_else(|| "now".into()),
            ),
            Field::plain("Blocked", op.blocked.clone().unwrap_or_else(|| "no".into())),
            Field::copyable("ID", op.id.clone(), CopyKind::Id),
        ],
    };
    // A label with no value behind it is noise: a note carries no username or
    // password, so those rows do not appear at all. A row with a value is
    // always kept, and the numbers stay contiguous in display order.
    fields.retain(|field| !field.value.is_empty());
    number(&mut fields);
    fields
}

/// The value a field copies, resolved against the item itself. Masking in the
/// pane never affects this: copying always reads the stored value, and a
/// one-time code is generated fresh rather than taken from the row.
pub fn copy_value(kind: CopyKind, entry: Option<&Entry>) -> Option<String> {
    let entry = entry?;
    let value = match kind {
        CopyKind::Name => entry.display_name(),
        CopyKind::Username => entry.username.clone()?,
        CopyKind::Password => entry.password.clone()?,
        CopyKind::Otp => {
            let totp = entry.totp.as_ref()?;
            crate::totp::generate(totp, std::time::SystemTime::now()).ok()?
        }
        CopyKind::Url => entry.url.clone()?,
        CopyKind::Group => entry.group.clone()?,
        CopyKind::Sites => {
            if entry.sites.is_empty() {
                return None;
            }
            entry.sites.join(", ")
        }
        CopyKind::Notes => entry.notes.clone()?,
        CopyKind::Zone => entry.agrp.clone()?,
        CopyKind::Item => entry.display_name(),
        CopyKind::Id => entry.id.clone(),
    };
    (!value.is_empty()).then_some(value)
}

/// The value a row copies. Entries, trashed entries and group or pending rows
/// all resolve through one place, so a number in the pane always has a value
/// behind it.
pub fn row_value(kind: CopyKind, row: &Row) -> Option<String> {
    let value = match (&row.source, kind) {
        (RowSource::Entry(entry), _) => return copy_value(kind, Some(entry)),
        (RowSource::Trash(trash), _) => return copy_value(kind, Some(&trash.entry)),
        (RowSource::Group(group), CopyKind::Name) => group.name.clone()?,
        (RowSource::Group(group), CopyKind::Zone) => group.id.clone(),
        (RowSource::Pending(op), CopyKind::Item) => op.item_name.clone(),
        (RowSource::Pending(op), CopyKind::Zone) => op.zone.clone(),
        (RowSource::Pending(op), CopyKind::Id) => op.id.clone(),
        _ => return None,
    };
    (!value.is_empty()).then_some(value)
}

fn entry_fields(entry: &Entry, now: DateTime<Utc>, reveal: bool) -> Vec<Field> {
    let password = if reveal {
        entry.password.clone().unwrap_or_default()
    } else {
        mask(entry.password.as_deref())
    };
    // A Wi-Fi item stores the network name where a login keeps its username.
    let account = if entry.kind == EntryKind::Wifi {
        "Network"
    } else {
        "Username"
    };
    let mut fields = vec![
        Field::copyable("Name", entry.display_name(), CopyKind::Name),
        Field::plain("Kind", kind_label(entry.kind).into()),
        Field::copyable(
            account,
            entry.username.clone().unwrap_or_default(),
            CopyKind::Username,
        ),
        Field::copyable("Password", password, CopyKind::Password),
    ];
    if let Some(totp) = &entry.totp {
        let at = std::time::SystemTime::now();
        match crate::totp::generate(totp, at) {
            Ok(code) => {
                let left = crate::totp::seconds_remaining(totp, at);
                fields.push(Field::copyable(
                    "One-time code",
                    format!("{code}  {left}s"),
                    CopyKind::Otp,
                ));
            }
            Err(_) => fields.push(Field::plain("One-time code", "unavailable".into())),
        }
    }
    if let Some(url) = entry.url.as_deref().filter(|url| !url.is_empty()) {
        fields.push(Field::copyable("URL", url.to_string(), CopyKind::Url));
    }
    if let Some(group) = entry.group.as_deref().filter(|group| !group.is_empty()) {
        fields.push(Field::copyable("Group", group.to_string(), CopyKind::Group));
    }
    let sites = entry.sites.join(", ");
    // A Wi-Fi item's site is its network name, already shown as the account.
    let repeated = entry.sites.len() == 1 && entry.username.as_deref() == Some(sites.as_str());
    if !sites.is_empty() && !repeated {
        fields.push(Field::copyable("Sites", sites, CopyKind::Sites));
    }
    if let Some(notes) = entry.notes.as_deref().filter(|notes| !notes.is_empty()) {
        fields.push(Field::copyable("Notes", notes.to_string(), CopyKind::Notes));
    }
    if let Some(at) = entry
        .passkey
        .as_ref()
        .and_then(|passkey| passkey.created_at)
    {
        fields.push(Field::plain(
            "Created",
            format!("{} ({})", at.format("%Y-%m-%d %H:%M"), relative(at, now)),
        ));
    }
    if let Some(at) = entry.updated_at {
        fields.push(Field::plain(
            "Last modified",
            format!("{} ({})", at.format("%Y-%m-%d %H:%M"), relative(at, now)),
        ));
    }
    fields
}

/// Number the copyable rows that have a value, 1 through 9 in display order.
/// A row past the ninth number keeps its value and loses its key.
fn number(fields: &mut [Field]) {
    let mut next = 1u8;
    for field in fields {
        field.number = None;
        if field.copy.is_some() && !field.value.is_empty() && next <= 9 {
            field.number = Some(next);
            next += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Algorithm, Group, OpKind, Passkey, PendingOp, RecordMeta, Totp, TrashEntry, Vault,
    };
    use crate::tui::data::{Category, VaultView};

    fn entry_row(entry: Entry) -> Row {
        Row {
            title: entry.display_name(),
            subtitle: entry.username.clone().unwrap_or_default(),
            trailing: String::new(),
            source: RowSource::Entry(Box::new(entry)),
        }
    }

    fn group_row(group: Group) -> Row {
        Row {
            title: group.name.clone().unwrap_or_else(|| group.id.clone()),
            subtitle: "owned".into(),
            trailing: "2 items".into(),
            source: RowSource::Group(Box::new(group)),
        }
    }

    fn trash_row(entry: Entry) -> Row {
        Row {
            title: entry.display_name(),
            subtitle: String::new(),
            trailing: String::new(),
            source: RowSource::Trash(Box::new(TrashEntry {
                entry,
                record: RecordMeta::default(),
                deleted_at: Some(Utc::now()),
            })),
        }
    }

    fn pending_op() -> PendingOp {
        PendingOp {
            id: "9E107D9D-372B-4C81-8D21-A9C61E8F5D41".into(),
            kind: OpKind::Edit,
            entry_kind: EntryKind::Login,
            zone: "Passwords".into(),
            owner: None,
            item_name: "item-1".into(),
            item_type: "item".into(),
            item_base: None,
            item_new: None,
            item_etag: None,
            item_dirty: true,
            sidecar_name: None,
            sidecar_type: None,
            sidecar_base: None,
            sidecar_new: None,
            sidecar_write: None,
            sidecar_etag: None,
            sidecar_dirty: false,
            blocked: None,
            attempts: 2,
            next_attempt: None,
            force: false,
            restore: false,
            label: String::new(),
        }
    }

    fn pending_row() -> Row {
        Row {
            title: "item-1".into(),
            subtitle: "edit".into(),
            trailing: "2 tries".into(),
            source: RowSource::Pending(Box::new(pending_op())),
        }
    }

    fn login() -> Entry {
        Entry {
            id: "one".into(),
            kind: EntryKind::Login,
            agrp: Some("com.apple.password-manager".into()),
            title: Some("Example".into()),
            url: Some("https://example.com".into()),
            sites: vec!["example.com".into()],
            username: Some("alice".into()),
            password: Some("hunter2".into()),
            notes: Some("recovery words".into()),
            group: Some("group-1".into()),
            ..Default::default()
        }
    }

    fn totp() -> Totp {
        Totp {
            secret: "JBSWY3DPEHPK3PXP".into(),
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
            account_name: None,
            issuer: None,
        }
    }

    fn numbered(fields: &[Field]) -> Vec<(u8, &str, &str)> {
        fields
            .iter()
            .filter_map(|field| {
                field
                    .number
                    .map(|number| (number, field.label.as_str(), field.value.as_str()))
            })
            .collect()
    }

    fn label<'a>(fields: &'a [Field], name: &str) -> &'a Field {
        fields
            .iter()
            .find(|field| field.label == name)
            .unwrap_or_else(|| panic!("no {name} row"))
    }

    fn view(entry: Entry) -> VaultView {
        VaultView {
            vault: Vault {
                entries: vec![entry],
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
    fn entries_expose_their_own_fields() {
        let fields = super::fields(&entry_row(login()), Utc::now(), false);
        let labels = fields
            .iter()
            .map(|field| field.label.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            labels,
            vec!["Name", "Kind", "Username", "Password", "URL", "Group", "Sites", "Notes"]
        );
        assert_eq!(
            numbered(&fields),
            vec![
                (1, "Name", "Example"),
                (2, "Username", "alice"),
                (3, "Password", "••••••••"),
                (4, "URL", "https://example.com"),
                (5, "Group", "group-1"),
                (6, "Sites", "example.com"),
                (7, "Notes", "recovery words"),
            ]
        );
    }

    #[test]
    fn every_entry_kind_has_a_usable_pane() {
        let note = Entry {
            id: "note".into(),
            kind: EntryKind::Note,
            title: Some("Recovery".into()),
            notes: Some("words".into()),
            ..Default::default()
        };
        let fields = super::fields(&entry_row(note), Utc::now(), false);
        assert_eq!(label(&fields, "Kind").value, "note");
        assert_eq!(label(&fields, "Notes").value, "words");

        let wifi = Entry {
            id: "wifi".into(),
            kind: EntryKind::Wifi,
            title: Some("Home".into()),
            username: Some("Home".into()),
            sites: vec!["Home".into()],
            password: Some("secret".into()),
            ..Default::default()
        };
        let fields = super::fields(&entry_row(wifi), Utc::now(), false);
        assert_eq!(label(&fields, "Network").value, "Home");
        assert_eq!(label(&fields, "Password").value, "••••••••");
        // The network name is shown once.
        assert!(fields.iter().all(|field| field.label != "Sites"));

        let passkey = Entry {
            id: "passkey".into(),
            kind: EntryKind::Passkey,
            title: Some("example.com".into()),
            sites: vec!["example.com".into()],
            passkey: Some(Passkey {
                relying_party: Some("example.com".into()),
                created_at: Some(Utc::now()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let fields = super::fields(&entry_row(passkey), Utc::now(), false);
        assert_eq!(label(&fields, "Kind").value, "passkey");
        assert!(!label(&fields, "Created").value.is_empty());

        let card = Entry {
            id: "card".into(),
            kind: EntryKind::Card,
            title: Some("Credit Card".into()),
            sites: vec!["Credit Card".into()],
            ..Default::default()
        };
        let fields = super::fields(&entry_row(card), Utc::now(), false);
        assert_eq!(label(&fields, "Kind").value, "card");
        assert_eq!(label(&fields, "Name").value, "Credit Card");
    }

    #[test]
    fn trashed_entries_keep_the_delete_time_and_their_fields() {
        let fields = super::fields(&trash_row(login()), Utc::now(), false);
        assert_eq!(fields[0].label, "Deleted");
        assert!(fields[0].number.is_none());
        assert_eq!(fields[1].label, "Name");
        assert_eq!(label(&fields, "Username").value, "alice");
        // Deleted is not copyable, so Name is still number one.
        assert_eq!(numbered(&fields)[0], (1, "Name", "Example"));
        assert_eq!(
            row_value(CopyKind::Password, &trash_row(login())).as_deref(),
            Some("hunter2")
        );
    }

    #[test]
    fn groups_copy_their_name_and_zone() {
        let group = Group {
            id: "group-1".into(),
            name: Some("Family".into()),
            shared: true,
        };
        let row = group_row(group);
        let fields = super::fields(&row, Utc::now(), false);
        assert_eq!(
            numbered(&fields),
            vec![(1, "Name", "Family"), (2, "Zone", "group-1")]
        );
        assert_eq!(label(&fields, "Kind").value, "shared");
        assert_eq!(label(&fields, "Items").value, "2 items");
        assert_eq!(row_value(CopyKind::Name, &row).as_deref(), Some("Family"));
        assert_eq!(row_value(CopyKind::Zone, &row).as_deref(), Some("group-1"));

        // An unnamed group has nothing to copy as a name.
        let unnamed = group_row(Group {
            id: "group-2".into(),
            name: None,
            shared: false,
        });
        let fields = super::fields(&unnamed, Utc::now(), false);
        assert_eq!(numbered(&fields), vec![(1, "Zone", "group-2")]);
        assert!(row_value(CopyKind::Name, &unnamed).is_none());
    }

    #[test]
    fn pending_ops_copy_item_zone_and_id() {
        let row = pending_row();
        let fields = super::fields(&row, Utc::now(), false);
        let labels = fields
            .iter()
            .map(|field| field.label.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            labels,
            vec!["Change", "Item", "Zone", "Attempts", "Next try", "Blocked", "ID"]
        );
        assert_eq!(
            numbered(&fields),
            vec![
                (1, "Item", "item-1"),
                (2, "Zone", "Passwords"),
                (3, "ID", "9E107D9D-372B-4C81-8D21-A9C61E8F5D41"),
            ]
        );
        assert_eq!(row_value(CopyKind::Item, &row).as_deref(), Some("item-1"));
        assert_eq!(
            row_value(CopyKind::Zone, &row).as_deref(),
            Some("Passwords")
        );
        assert_eq!(
            row_value(CopyKind::Id, &row).as_deref(),
            Some("9E107D9D-372B-4C81-8D21-A9C61E8F5D41")
        );
        assert_eq!(label(&fields, "Attempts").value, "2");
        assert_eq!(label(&fields, "Blocked").value, "no");
    }

    #[test]
    fn an_empty_value_drops_its_label() {
        let entry = Entry {
            id: "one".into(),
            title: Some("Example".into()),
            username: None,
            password: None,
            ..Default::default()
        };
        let fields = super::fields(&entry_row(entry), Utc::now(), false);
        let labels = fields
            .iter()
            .map(|field| field.label.as_str())
            .collect::<Vec<_>>();
        assert_eq!(labels, vec!["Name", "Kind"]);
        assert_eq!(numbered(&fields), vec![(1, "Name", "Example")]);
    }

    #[test]
    fn a_note_omits_the_account_and_password_rows() {
        let note = Entry {
            id: "note".into(),
            kind: EntryKind::Note,
            title: Some("Recovery".into()),
            notes: Some("words".into()),
            updated_at: Some(Utc::now()),
            ..Default::default()
        };
        let fields = super::fields(&entry_row(note), Utc::now(), false);
        let labels = fields
            .iter()
            .map(|field| field.label.as_str())
            .collect::<Vec<_>>();
        assert_eq!(labels, vec!["Name", "Kind", "Notes", "Last modified"]);
        assert_eq!(
            numbered(&fields),
            vec![(1, "Name", "Recovery"), (2, "Notes", "words")]
        );

        // A value the kind does carry is never dropped.
        let with_url = Entry {
            id: "note".into(),
            kind: EntryKind::Note,
            title: Some("Recovery".into()),
            url: Some("https://example.com/recovery".into()),
            ..Default::default()
        };
        let fields = super::fields(&entry_row(with_url), Utc::now(), false);
        assert_eq!(label(&fields, "URL").value, "https://example.com/recovery");
    }

    #[test]
    fn a_masked_password_keeps_its_number_when_revealed() {
        let row = entry_row(login());
        let masked = super::fields(&row, Utc::now(), false);
        let revealed = super::fields(&row, Utc::now(), true);
        assert_eq!(label(&masked, "Password").value, "••••••••");
        assert_eq!(label(&revealed, "Password").value, "hunter2");
        assert_eq!(label(&masked, "Password").number, Some(3));
        assert_eq!(label(&revealed, "Password").number, Some(3));
    }

    #[test]
    fn copying_password_ignores_the_mask() {
        let entry = login();
        let row = entry_row(entry.clone());
        let masked = super::fields(&row, Utc::now(), false);
        assert_eq!(label(&masked, "Password").value, "••••••••");
        assert_eq!(
            copy_value(CopyKind::Password, Some(&entry)).as_deref(),
            Some("hunter2")
        );
    }

    #[test]
    fn copying_the_code_yields_six_digits() {
        let mut entry = login();
        entry.totp = Some(totp());
        let code = copy_value(CopyKind::Otp, Some(&entry)).expect("a code");
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|ch| ch.is_ascii_digit()));

        let fields = super::fields(&entry_row(entry), Utc::now(), false);
        assert_eq!(label(&fields, "One-time code").number, Some(4));
    }

    #[test]
    fn notes_and_sites_copy() {
        let entry = Entry {
            id: "one".into(),
            title: Some("Example".into()),
            sites: vec!["example.com".into(), "login.example.com".into()],
            notes: Some("first\nsecond".into()),
            ..Default::default()
        };
        assert_eq!(
            copy_value(CopyKind::Sites, Some(&entry)).as_deref(),
            Some("example.com, login.example.com")
        );
        assert_eq!(
            copy_value(CopyKind::Notes, Some(&entry)).as_deref(),
            Some("first\nsecond")
        );
    }

    #[test]
    fn every_copy_kind_resolves_against_a_full_entry() {
        let mut entry = login();
        entry.totp = Some(totp());
        for kind in [
            CopyKind::Name,
            CopyKind::Username,
            CopyKind::Password,
            CopyKind::Otp,
            CopyKind::Url,
            CopyKind::Group,
            CopyKind::Sites,
            CopyKind::Notes,
            CopyKind::Zone,
            CopyKind::Item,
            CopyKind::Id,
        ] {
            assert!(
                copy_value(kind, Some(&entry)).is_some(),
                "{kind:?} did not resolve"
            );
        }
        assert_eq!(
            copy_value(CopyKind::Zone, Some(&entry)).as_deref(),
            Some("com.apple.password-manager")
        );
        assert_eq!(
            copy_value(CopyKind::Id, Some(&entry)).as_deref(),
            Some("one")
        );
    }

    #[test]
    fn empty_items_copy_nothing() {
        let entry = Entry::default();
        for kind in [
            CopyKind::Name,
            CopyKind::Username,
            CopyKind::Password,
            CopyKind::Otp,
            CopyKind::Url,
            CopyKind::Group,
            CopyKind::Sites,
            CopyKind::Notes,
            CopyKind::Zone,
            CopyKind::Item,
            CopyKind::Id,
        ] {
            assert!(
                copy_value(kind, Some(&entry)).is_none(),
                "{kind:?} copied an empty value"
            );
        }
        assert!(copy_value(CopyKind::Name, None).is_none());
    }

    #[test]
    fn numbering_stops_after_nine() {
        let mut fields = (0..11)
            .map(|index| Field::copyable("Row", format!("value {index}"), CopyKind::Name))
            .collect::<Vec<_>>();
        number(&mut fields);
        let numbers = fields.iter().map(|field| field.number).collect::<Vec<_>>();
        assert_eq!(
            numbers,
            vec![
                Some(1),
                Some(2),
                Some(3),
                Some(4),
                Some(5),
                Some(6),
                Some(7),
                Some(8),
                Some(9),
                None,
                None
            ]
        );
        assert_eq!(fields[10].value, "value 10");
    }

    #[test]
    fn rows_are_reachable_through_the_view() {
        let row = Category::Logins
            .rows(&view(login()), "")
            .into_iter()
            .next()
            .unwrap();
        let fields = super::fields(&row, Utc::now(), false);
        assert_eq!(label(&fields, "Name").value, "Example");
    }
}
