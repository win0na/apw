# Changelog

Changes worth knowing between releases. 0.5.0 covers everything since `v0.3.0`;
0.4.0 was never tagged.

## [0.5.2] - 2026-12-11

### Added

- The macOS command line builds with `--no-default-features`: the interface,
  Secret Service, and the timer are left out, and the snapshot key is a mode
  0600 file. CI compiles and tests it on arm64 and x86_64, and the release
  attaches a tarball for each architecture.
- `apw export QUERY` writes exactly one login's password for a script,
  either to stdout or with `--out FILE` to a plaintext file with mode 0600 and
  mode 0700 parents. It requires an exact name or username, refuses `--json`,
  and never writes inside apw's directory or over an existing file without
  `--force`.

### Changed

- The terminal interface is rebuilt on opencode's chrome and the terminal
  System palette: a single `┃` rail, flat dialogs on a scrim, one line per item
  with an inline description and right-aligned metadata, a 12-cell detail label
  column, a grouped command palette, and footer hints drawn from the live keys.
- The dashboard is a centered column: wordmark, status, counts, prompt, then
  `Recent`. The category strip carries counts and overflow markers.
- The composer is a three-row box with a heavy border on all four sides. `/`
  focuses it, and typing searches the whole vault from the dashboard.
- Detail fields carry numbers 1-9; the number copies that field, and clicking
  the number does the same. Vault actions work in List and Detail focus.
- The footer and Help read one key table, and every mouse target works: tabs,
  rows, numbered fields, palette rows, the scrim, toasts, and the wheel.

### Fixed

- Apple sign-in works when the system CA bundle omits one of Apple's roots.
  `apw` adds the Apple Root CA and Apple Root CA - G3 to the trust anchors its
  HTTP client uses, so the TLS handshake succeeds before SRP and two-factor run.
- Closing the command palette restores the prompt and footer instead of leaving
  the search bar over the page. Help and forms return the layout to the base
  screen.
- Dialogs dim the page behind a full-screen scrim and hide the prompt and app
  footer while they are open.
- The command palette scrolls to the selected row and shows a scrollbar, so
  every command is reachable on short terminals.
- Forms scroll their field area on short terminals and keep the action band and
  hints in place.
- Help no longer draws the search bar over its body or clips its last group,
  and `enter` closes it back to the screen that opened it.
- Footer hints drop whole key and label pairs at narrow widths instead of
  leaving bare keys.
- Copy actions report success or a missing value in a toast. A notice replaces
  the footer line instead of covering the content, and a click restores it.
- The footer sizes the location and the hints from one width, keeps only whole
  key and label pairs, and shows the category or the query below 50 columns.
- The palette keeps its own query, so closing it restores the vault query and
  the selection it had before.
- Switching category or closing the detail pane clears its scroll and focus;
  Help returns to the screen and focus that opened it.
- A later toast no longer disappears at the first toast's deadline.
- The modal body clears after review, so returning to the form no longer keeps
  a blank body row or a stale title.
- Form fields stay reachable on short terminals, and confirm dialogs show their
  title, body, and hints at 40 columns.
- Dashboard results are searchable and navigable, open in their own category,
  and keep the query when the palette opens.
- Forms show a non-colour focus cue, clear a validation error on the first edit,
  keep the whole review on screen, and return from review to the focused field.
- The sign-in wizard shows its step and steps back before it closes.
- Confirm dialogs show a full-width action band with keep and discard, danger
  styling, and tab between the actions.
- Small text tokens meet 4.5:1 on the dialog surface in the fallback and
  Catppuccin palettes.
- A toast is a footer notice, so it never covers the detail title or the first
  rows; the list and detail stay readable while it is shown.
- The palette accepts `list notes`, keeps `quit` last, and groups stay in
  category order with commands last.
- Dashboard results scroll with the cursor, Help leaves a gap between the key
  and its description, and the composer placeholder shortens at 40 columns
  instead of clipping a key name.

## [0.5.1] - 2026-11-27

### Changed

- OpenTUI is linked statically. The executable is self-contained, so
  `cargo install --git` works in one command and packages no longer install
  `libopentui.so`. The stripped executable is 8.9 MB.
- The install script, README, and docs present the install script, Cargo, and
  package managers as one-line installs, with the terminal interface first.

### Fixed

- The install script finds the newest release when it is a pre-release.

## [0.5.0] - 2026-11-27

### Added

- A full-screen terminal interface. `apw` with no arguments browses, searches,
  adds, edits, deletes, restores, and syncs the vault; `/` opens a command
  palette and the item pane lists the keys for that item.
- Apple device identities are provisioned in process. The separate anisette
  service is no longer required; a configured server URL still takes precedence.
- A macOS identity authorizes account requests and escrow. The Windows identity
  remains the fallback when macOS provisioning fails.
- Prebuilt release assets and `scripts/install.sh`, which installs the
  executable and `libopentui.so` under `~/.local` by default.
- Interface views for passkeys, groups, Recently Deleted, and pending changes,
  plus a sign-in wizard that asks for the two-factor code.

### Changed

- The snapshot key is stored in Secret Service directly, without the `keyring`
  crate. Items use `application=apw`, `purpose=snapshot-key`, `schema=1`. An
  existing keyring item is copied once and left in place.
- `libopentui.so` is linked dynamically and installed in `lib/apw` beside the
  executable, in the tarball, the Debian package, the AUR recipe, and the Nix
  output. The tarball now carries both files.
- TLS uses rustls with ring. The AWS-LC build is gone.
- The release profile uses fat LTO, one codegen unit, abort on panic,
  `opt-level = "z"`, and stripped symbols.
- Headless runs need an unlocked Secret Service collection or
  `APW_PASSPHRASE`; the kernel keyring cache is no longer read.
- Building from source needs Zig 0.17.1 for the OpenTUI library.

### Fixed

- Escrow recovery exchanges the PET on every path, names the macOS two-factor
  prompt, and gives the Windows PET its own code.
- Identity state resolves and recovers when files are missing or half-written.
- A 434 retry keeps the remote backend.
- Interface focus after the tab bar, and sign-in dialogs that stayed open.
- Nix builds get a writable Zig cache and keep their build phase.
- Debug and test binaries find `libopentui.so`.
- `cargo install --path .` resolves the repository's OpenTUI shim without
  `--locked`.

[0.5.1]: https://github.com/win0na/apw/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/win0na/apw/compare/v0.3.0...v0.5.0
