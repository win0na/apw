# Interface

The terminal interface is apw's primary front end. This page is its visual and
interaction contract: the colors, spaces, glyphs, and keys the rewrite keeps.

The rules are reverse engineered from opencode 2.4.1 (`anomalyco/opencode` at
`68ea328`), the version the reference screenshots come from. The surfaces are
`packages/tui/src` and `packages/theme/src/tui`.

Decisions this page assumes:

- The palette follows the terminal (`System`), not a shipped hex theme.
- The reference is the current default treatment: the "new designs" rows and
  dialogs. `experimental.new-designs` defaults to on.
- apw keeps its screens: dashboard, categories, list, detail, help. opencode's
  transcript, session tabs, and sidebar are not ported.
- Keys are hybrid: opencode navigation and modal semantics, apw's single-key
  vault actions.

## Rules

1. A surface is a fill and a rail. Panels use `background.raised` and a 1-cell
   `┃` left border. No boxes around content, no rounded corners, no double
   borders. The composer is the one exception: a single heavy box on all four
   sides. opencode uses rounded corners only on its crash screen.
2. Color comes from the terminal. The page is the terminal background and body
   text is the terminal foreground. Accents are ANSI hues; every surface step
   and muted tone is derived, never hand-picked.
3. Three text tones and two weights. `text.base`, `text.muted`, `text.faint`;
   regular and bold. No italics in chrome, no color for decoration.
4. One-cell rhythm. Padding and gaps are 0, 1, 2, or 3 cells. Page padding is 2
   (1 below 44 columns), content indent is 3, and one blank row separates
   blocks.
5. Selection is a fill plus a `┃` rail in the left cell. The rail cell stays
   unfilled, so the fill starts one cell in. The current item, as opposed to the
   cursor, is `▪`.
6. Keyboard first. Every action in a footer or dialog is bound; hints resolve
   from the live key map, and an unbound action is not shown.
7. Escape unwinds one layer: the top dialog, the detail pane, the current
   screen. `ctrl+c` closes the top dialog and quits only at the base screen.
8. Chrome truncates with `…`; only prose wraps. Long labels lose their tail,
   paths lose their middle.

## Color

### Terminal derivation

apw reads the 16-color palette and the default foreground and background. The
palette is usable only when a default background or palette slot 0 exists and a
default foreground or slot 7 exists; otherwise the interface falls back to the
shipped palette rules below.

Mode is chosen from the background:

```text
luminance = 0.299 * r + 0.587 * g + 0.114 * b   (0..1)
mode      = luminance > 0.5 ? light : dark
```

The gray ramp has 12 steps, `i = 1..12`, with `L` the background luminance in
0..255 and `f = i / 12`:

```text
dark,  L < 10:   gray = floor(f * 0.4 * 255)
light, L > 245:  gray = floor(255 - f * 0.4 * 255)
otherwise:       next   = dark ? L + (255 - L) * f * 0.4 : L * (1 - f * 0.4)
                 ratio  = next / L
                 channel = floor(clamp(backgroundChannel * ratio, 0, 255))
```

Muted text:

```text
dark,  L < 10:   gray = 180
dark:            gray = min(floor(160 + L * 0.3), 200)
light, L > 245:  gray = 75
light:           gray = max(floor(100 - (255 - L) * 0.2), 60)
```

`tint(base, overlay, alpha)` interpolates sRGB channels and rounds.
Diff backgrounds use the background, the ANSI green or red, and alpha 0.22 in
dark mode or 0.14 in light mode.

### Seeds

The system theme starts as the legacy palette:

| Seed | Value |
| --- | --- |
| `primary`, `accent`, `info` | ANSI cyan, slot 6 |
| `secondary` | ANSI magenta, slot 5 |
| `error` | ANSI red, slot 1 |
| `warning` | ANSI yellow, slot 3 |
| `success` | ANSI green, slot 2 |
| `text` | default foreground, or slot 7 |
| `textMuted` | formula above |
| `background` | transparent, the terminal background shows through |
| `backgroundPanel` | gray 2 |
| `backgroundElement`, `backgroundMenu` | gray 3 |
| `borderSubtle` | gray 6 |
| `border` | gray 7 |
| `borderActive` | gray 8 |
| syntax and markdown | comments use the muted tone, keywords magenta, functions blue, strings green, numbers yellow, types cyan, operators cyan |

### Surface steps

The seeds are placed on opencode's step layout in OKLCH: text at 100, 200, and
300, the page at 900, raised surfaces at 700, 600, and 500, and each hue
anchored at 400. These profiles are exact:

| Profile | dark | light |
| --- | --- | --- |
| surface 900, 800, 700 | 0, 0.039, 0.057 | 0, -0.015, -0.039 |
| surface 600, 500, 400 | 0.11, 0.175, 0.253 | -0.102, -0.145, -0.227 |
| text 200, 300 | 0.719, 0.538 | 0.688, 0.484 |
| hue lightness 100, 200, 300 | -0.035, -0.023, -0.003 | 0.083, 0.13, 0.116 |
| hue lightness 600, 700, 800, 900 | 0.095, 0.071, 0.024, 0.012 | 0.021, -0.002, -0.004, -0.008 |
| hue chroma 100, 200, 300 | 0.1, 0.24, 0.22 | 0.19, 0.12, 0.16 |
| hue chroma 500, 600, 700 | 0.64, 0.2, 0.14 | 0.38, 0.17, 0.1 |
| hue chroma 800, 900 | 0.09, 0.07 | 0.05, 0.02 |
| hue mid | 0.55 | 0.65 |
| readable 900, 800, 700 | 0.99, 0.95, 0.92 | 0.97, 0.96, 0.89 |
| readable 600, 500 | 0.81, 0.66 | 0.74, 0.64 |
| readable hue 900, 800 | 0.99, 0.92 | 0.97, 0.93 |
| readable hue 700, 600 | 0.82, 0.7 | 0.88, 0.78 |

Step 500 sits between the hue anchor and step 600 by the hue mid factor. Steps
600 to 900 are pulled toward the page until text on them keeps a contrast share
`target = max(pageContrast * share, min(4.5, pageContrast * 0.95))`; the mix is
found with 12 bisection steps and capped at 0.6 toward the page. Surfaces 900
and 100 come straight from the terminal background and foreground. Transparent
legacy surfaces stay transparent.

Token assignment:

| Token | Value |
| --- | --- |
| `text.base`, `text.muted`, `text.faint` | neutral 100, 200, 300 |
| `text.action.primary.selected` | interactive 400 |
| `text.formfield.focused` and other formfield states | interactive 400 |
| `text.action.secondary.focused` | interactive 200 |
| `background.base` | neutral 900, the terminal background |
| `background.raised.base`, `.high`, `.max` | neutral 700, 600, 500 |
| `background.action.primary.focused` | interactive 600 |
| `background.action.primary.hovered` | neutral 700 |
| `background.action.destructive.base` | the error seed |
| `border.base` | the legacy border seed |
| `scrollbar.base` | the legacy active border seed |
| `@dialog.background.base` | raised base in dark, neutral 800 in light |
| `@dialog` hover fills | raised max in dark, neutral 600 in light |

apw uses these roles and no others:

| Role | Token |
| --- | --- |
| page | `background.base` |
| panel, prompt surface, toast | `background.raised.base` |
| hover, dialog footer band | `background.raised.high` |
| highest surface | `background.raised.max` |
| selected row fill, rail on focus | `background.action.primary.focused` |
| selected row text, body text | `text.base` |
| metadata, labels, placeholders, hints | `text.muted` |
| disabled, cancelled | `text.faint` |
| structural left rail, rules | `border.base` |
| scrollbar thumb | `scrollbar.base` |
| focused field value | `text.formfield.focused` |
| warning, error, success, info | `text.feedback.*.base` |
| destructive fill | `background.action.destructive.base` |

A computed example for the reference palette, page `#2e2d47` and text
`#cdd6f4`: panel `#323051`, hover `#3a385c`, selected `#324759`, muted
`#aeaeae`, faint `#7d82a2`, rail `#5b598d`. These are outcomes, not constants;
a different terminal produces different values from the same formulas.

## Metrics

| Element | Value |
| --- | --- |
| Page padding | 2 cells, 1 below 44 columns |
| Content indent | 3 cells from the pane edge |
| Sibling gap | 1 cell; footer groups 2 cells |
| Divider between blocks | one blank row |
| Rail | 1 cell, `┃`, heavy vertical |
| Dialog width | `min(terminal width - 2, 60)` |
| Dialog inset | 3 cells, list rows 4 |
| Dialog top | terminal height / 4, or centered |
| Dialog padding | 1 row above the header, 3 at the sides, 1 below |
| Scrim | black at alpha 150/255 |
| Palette list height | `clamp(terminal height - 4, 8, 18)` rows, 3 chrome rows inside |
| Prompt max width | 75 cells |
| Prompt text height | 1 row |
| Notice row | footer row, full width |
| Tab width | label and count; a tab that does not fit is dropped |

## Components

### Dashboard

A centered column, like opencode's home:

1. Growing spacer, then a 3-row spacer that collapses first.
2. The wordmark, a five-row block with a shadow row; hidden below 12 rows and
   compact `apw` below 44 columns.
3. One blank row.
4. A centered status line in `text.muted`: account, then ` · `, then signed in
   or out. Warnings follow on their own line in the warning color.
5. The counts, joined with ` · ` and wrapped to the column width. Under 44
   columns they wrap again inside the narrower column.
6. One blank row.
7. The filter prompt, capped at 75 cells and centered.
8. One blank row.
9. `Recent` in bold `text.base`, then up to six rows. With a query the heading
   becomes `Results` and the rows are vault-wide matches, with the category
   before the metadata on non-login rows. The heading stays when there are no
   rows; the empty line is muted, `No recent items · ctrl+p to add an item`,
   `No items yet · ctrl+p to add an item` on an empty vault, or
   `No matches for "<query>"`.
   A row is a title in `text.base`, an inline ` · ` and muted metadata, and a
   right-aligned date (`YYYY-MM-DD`) in `text.muted`. The selected row gets the
   fill and rail.
10. Growing spacer.
11. The footer bar.

The wordmark is a five-row block `apw` in bold `text.base`. Its shadow repeats
the final row one cell below in `text.shadow`, so the letters sit on a dark
base. Below 44 columns the wordmark collapses to the three letters `apw`; below
12 rows it is hidden. opencode's own art, for reference:

```text
█▀▀█ █▀▀█ █▀▀█ █▀▀▄   █▀▀▀ █▀▀█ █▀▀█ █▀▀█
█__█ █__█ █^^^ █__█   █___ █__█ █__█ █^^^
▀▀▀▀ █▀▀▀ ▀▀▀▀ ▀~~▀   ▀▀▀▀ ▀▀▀▀ ▀▀▀▀ ▀▀▀▀
```

### Category strip

One row, height 1, above the list. Each tab is a label and its count; a tab
that does not fit is dropped whole, and the right marker `›N` counts the hidden
tabs. The active tab is bold `text.base` on `background.raised.high`; inactive
tabs are `text.muted` with no fill. Tabs do not take focus; `ctrl+tab` and the
palette switch categories.

### Item list

One line per item, no separator rows, no gaps:

```text
┃ Example            alice@example.com              2m
```

- Rail cell, 1 cell, on the page surface and never filled. `┃` on the selected
  row, space elsewhere.
- One space, then the title, `text.base`, truncated with `…`.
- Inline description after one space: the username, or the domain when there is
  no username, in `text.muted`.
- Right-aligned metadata, `text.muted`, truncated from the left if needed: the
  updated date for logins and notes (`YYYY-MM-DD`), item count for groups.
- Selected row: fill from the cell after the rail to the pane edge,
  `background.action.primary.focused`, title in `text.base`, description and
  metadata in `text.action.secondary.focused`.
- The item open in the detail pane carries `▪` in the rail cell when it is not
  the cursor.

### Detail

A pane with page padding 2 and no border. Fields are label and value rows:

```text
Name        Example
Username    alice@example.com
Password    ••••••••
Code        123456  15s
```

The label column is 12 cells, `text.muted`; values are `text.base`. Fields are
contiguous, with the item title in bold above them. A secret is masked to 8 to
24 bullets.

Copyable fields carry a number in front of the label, `1` through `9`, assigned
in display order to fields with a value. The same number is the keyboard target
(`1`-`9`) and the click target; a field without a number is not copyable.
Action hints belong in the footer, not the pane.

### Palette

`ctrl+p` opens a dialog `min(terminal width - 2, 60)` cells wide (38 at 40
columns) and 8 to 18 rows tall, vertically at one quarter height, over the
scrim.

- Header row: the search input replaces the title. Placeholder `Search
  commands`, `text.muted`; close label `esc` on the right.
- The list starts after a blank row. Group headings are bold `text.muted`, one
  blank row before each group except the first.
- Row: 1-cell rail, title, inline description after a space. Title is
  `text.base`; description is `text.muted`. Selected rows use the fill and the
  rail. No bold on the selected title.
- Empty states: `No items available`, and `No results found` when a filter has
  no match.
- Matching splits the query on whitespace and requires every token, against
  the title, category, and description; a leading `list` is treated as a verb
  and ignored. Prefix matches rank first, and groups stay contiguous, ordered
  by category strip with `Commands` last. Up and down wrap; page up and down move 10; home and end jump;
  alt+up and alt+down jump groups.
- The palette query is separate from the vault query: opening the palette
  clears the vault query from the field and leaves the list behind unchanged;
  closing restores the query and the focus that opened it.

### Dialogs

Dialogs are flat rectangles on the scrim: no border, no title bar rule.

- Surface `@dialog.background.base`, width from the size table, padding 1 above
  and 3 at the sides.
- Header: title in `text.base`, bold only if the row itself needs emphasis;
  `esc` at the right in `text.muted`; optional muted description line.
- One blank row between header, body, and footer.
- Footer: a full-width band in `background.raised.high` across the dialog,
  padded 1 row and 2 cells, with `gap 2`. In a confirm the focused action is
  bracketed `[label]` and the other is plain; a single form action is plain. No
  key suffix. The key hints sit on the row above the band. Groups never stack.
- The scrim is black at alpha 150/255. The prompt and the app footer are hidden
  while a dialog is open; the page behind stays visible but dim.
- Disabled actions use `text.action.primary.disabled`.
- Mouse click on the scrim closes the dialog; a dirty form asks before
  discarding.

### Forms

The form is a dialog with fields, not a sequence of prompts.

- Label above the control, `text.muted`; the focused label is `text.base` with
  a `▸` marker, and an empty secret shows its placeholder.
- One blank row between fields. Notes use four rows (two on a short terminal).
- When the terminal is shorter than the form, the field area scrolls by whole
  fields; the header, error, action band, and hints stay in place.
- Validation error on its own row above the band, `text.error`, cleared on the
  next edit.
- Footer hints come from the key table: `tab next`, `ctrl+g` when the form can
  generate a password, `ctrl+s review`, and `esc cancel`.
- The sign-in wizard is a form with steps. Show `N of 3` in muted text under
  the title, and `esc escrow` warnings in `text.warning`. Masked fields use the
  same bullets as the detail pane. `esc` steps back while the step has input.
- Destructive confirmation is two-step. The band shows `[cancel]` when cancel
  is not focused and fills the focused action; `←` and `→` or `tab` switch;
  `enter` runs the focused action; `y` and `n` answer directly.

### Toasts

A toast is a footer notice, not a floating card, so it never covers the page or
the detail pane.

- It replaces the footer's location and hints for 5 seconds, full width, one
  row, on `background.raised.high`.
- Left and right borders `┃` in the severity color; padding 1 cell.
- One message, truncated with `…` to the row; a click dismisses it. A later
  notice replaces the current one and restarts the timer.
- Severity changes only the rail color; the fill stays `background.raised.high`.

### Help

A 60-cell centered dialog titled `Help`, close label `esc`. Groups are `Keys`,
`Search`, `Vault`, `Copy`, `Navigation`, `Palette`, `Forms`, and `Mouse`, each a
bold heading followed by rows: a shortcut column of 17 cells (13 below 60
columns) in `text.base`, then the description in `text.muted`. The body
scrolls. The app footer reads `↑↓ scroll · enter close · esc back`; `enter` and
`esc` close Help back to the screen and focus that opened it.

### Footer

One row at the bottom, page padding, `gap 2`:

- Left: location or scope in `text.muted`: `apw` on the dashboard, `help` in
  the help dialog, and `vault / <category>` with ` / <query>` while filtering.
  Below 50 columns it uses the category label, or the query while filtering.
- Right: hints as `key label`, each key in `text.base` and each label in
  `text.muted`, groups joined by ` · `.
- Below 60 columns the hints keep as many whole `key label` groups as fit and
  drop the rest; a key never appears without its label. The location keeps at
  most 28 cells, and both sides are measured against the same width so a hint
  never clips its label.

### Prompt

The composer is a three-row field with a one-cell heavy border on all four
sides, so the input always reads as a box.

```text
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃  Search the vault             ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛
```

- Border `text.faint`; `text.base` while the composer owns focus.
- Surface `panel`; padding 2 cells at the sides.
- Placeholder on the dashboard is `Search the vault, or press ctrl+p for
  commands`; on a category screen it is `Search <Category>, or press ctrl+p for
  commands`. Under 50 cells the box drops the suffix: `Search the vault`, or
  `Search <Category>`. Placeholder text is `text.muted`.
- `/` focuses the box from another pane; when the box already has focus and the
  query is empty, `/` is swallowed instead of searching for a slash.
- On the dashboard the box is the centered column's prompt; in the category and
  detail screens it sits directly above the footer.
- The palette replaces the box with its own borderless search row.

## Interaction

| Key | Action |
| --- | --- |
| `ctrl+p` | Open the command palette |
| `/` | Focus the search composer |
| `↑` `↓` | Move the cursor, with wrap |
| `pgup` `pgdn` | Page the list; scroll the detail pane |
| `home` `end` | First or last row |
| `alt+up` `alt+down` | Previous or next palette group |
| `enter` | Open the row or run the palette command |
| `esc` | Unwind one layer |
| `tab` | Move focus, skipping a closed detail pane |
| `shift+tab` | Previous field inside a dialog |
| `ctrl+c` | Close the dialog, then quit at the base screen |
| `ctrl+z` | Suspend |
| `y` | Copy the password of the selected item |
| `o` | Copy its one-time code |
| `1` `2` ... `9` | Copy the numbered detail field |
| `r` | Reveal the password for 20 seconds |
| `e` | Edit the item |
| `t` | Move to Recently Deleted |
| `s` | Restore |
| `g` | Change the group |
| `u` | Undo the last trash |
| `l` `v` | Keep the local change or take the remote version |

Typing in the composer filters the current list. On the dashboard the same
query searches Logins, Notes, Wi-Fi, Passkeys, and Groups; the heading becomes
`Results`, non-login rows carry their category, and an empty search reads
`No matches for "<query>"`. The vault actions and the number keys run in both
List and Detail focus.

Mouse: click a tab, a row, a palette row, or a numbered detail field; the
wheel scrolls the pane under the pointer, the palette, and Help; a click on the
scrim closes a dialog or the palette; a click on a toast dismisses it. Form
fields focus on click.

Modal layers are a stack, not flags. Opening a dialog pushes a modal layer that
removes every base layer from reach; closing it restores focus to the widget
that opened it. Only the top dialog renders. Escape and `ctrl+c` follow the
ladder in the rules above. Destructive actions confirm with the cancel action
focused.

## Responsive

| Width | Change |
| --- | --- |
| under 44 | Page padding 1; footer hints drop whole pairs; wordmark compacts to `apw` |
| under 60 | Tabs that do not fit are dropped with an `›N` marker; modal width clamps to terminal - 2 |
| under 96 | One pane at a time: the list, or the detail after Enter |
| 96 and up | List 42%, detail the rest |
| 120 and up | Six recents on the dashboard |

Below 44 columns the page padding drops to 1 and hints keep only the pairs that
fit. At 40x16 the browser keeps one pane at a time and the list shows the
composer, the rows that fit, and the footer.

## Truncation

| Content | Rule |
| --- | --- |
| Titles, labels, hints | Cut at the cell budget, append `…` |
| Paths | Keep the root and basename, replace the middle with `…<sep>` |
| Metadata columns | Right align; truncate from the left |
| Tab overflow | `›N` |
| Picker values | `‹ value ›` |
| Actions | `[label]`, never wrapped |

## Verification

Capture both applications at 120x36, 100x30, 80x24, 60x20, and 40x16, with the
same states: dashboard, list with a selection, detail open, palette open with a
filter, confirm dialog, form, toast, and help. Use a fixture vault in a clean
HOME, never the live vault.

```sh
tmux new-session -d -s cap -x 120 -y 36 "<command>"
tmux capture-pane -e -p -t cap > frame.ansi
```

Compare frames cell by cell. Shared structures must match: page padding, rail
position, row height, dialog width and top, footer layout, and truncation.
Colors must land on the same roles even when the terminal palette differs.

Headless tests assert the constants that screenshots cannot: dialog widths,
palette height, rail cell, label column, truncation budget, and the escape
ladder. The current tests reach into widgets and state directly; the rewrite
keeps their behavior assertions but not their private-field coupling.

## Non-goals

- The transcript, markdown, code blocks, diffs, and session tabs.
- A sidebar, a session list, and opencode's information architecture.
- A theme picker. The interface follows the terminal.
- Mouse as a required input. Selection and scroll wheel may work, but every
  action has a key.
- Animation. Spinners advance every 80 ms; nothing else moves.
