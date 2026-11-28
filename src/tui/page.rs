//! The page painter: dashboard, browser, palette, and help drawn cell by cell.
//!
//! opencode's chrome needs a rail beside filled rows, a 12-cell label column,
//! and ellipsis truncation. OpenTUI's list widgets cannot draw that, so the
//! body is painted from a model and only text entry uses a widget.
//!
//! Every rect the painter fills is published here first, so a mouse hit test
//! and the drawn page cannot drift apart. Geometry is in terminal cells, the
//! space app.rs lays its widgets out in; the painter's own rect stops one row
//! above the terminal because the app footer owns the last row, so the dialog
//! rects take a terminal height that the painters pass as `height + 1`.
//! `home_layout` is the exception: it takes the page height directly, the same
//! value `apply_layout` already gives it, so the painter's rows and the app's
//! composer rows cannot disagree on an odd terminal height.

use opentui::prelude::{App, Color, Component, Custom, Painter, Style};

use crate::tui::theme::Tokens;
use crate::tui::view::{truncate, Line};

/// The first body row, below the category strip and its blank row.
const BODY_TOP: u32 = 2;
/// Rows reserved below the body: the three prompt rows and the app footer.
const BODY_RESERVED: u32 = 4;
/// The width at which the list and the detail pane split.
const SPLIT_WIDTH: u32 = 96;
/// The detail value column, after the number, the label, and a space.
const DETAIL_VALUE_X: u32 = 17;
/// The detail label column, in cells.
const DETAIL_LABEL_WIDTH: usize = 12;
/// Left padding inside the palette rows.
const PALETTE_INSET: u32 = 3;
/// Cells reserved at the right of a palette row for the scrollbar and padding.
const PALETTE_RIGHT: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Dashboard,
    Browser,
    Help,
}

#[derive(Clone, Default)]
pub struct Home {
    pub wordmark: Vec<String>,
    pub heading: String,
    pub status: String,
    pub counts: Vec<String>,
    pub warnings: Vec<String>,
    pub recents: Vec<Line>,
    pub selected: Option<usize>,
    pub empty: String,
}

#[derive(Clone, Default)]
pub struct Browser {
    pub tabs: Vec<String>,
    pub active_tab: usize,
    pub items: Vec<Line>,
    pub selected: usize,
    pub current: Option<usize>,
    pub empty: String,
    pub detail: Vec<(String, String)>,
    pub detail_numbers: Vec<Option<u8>>,
    pub detail_title: String,
    pub detail_scroll: usize,
    pub detail_focused: bool,
}

#[derive(Clone, Default)]
pub struct Palette {
    pub rows: Vec<Line>,
    pub selected: usize,
    pub empty: String,
}

#[derive(Clone, Default)]
pub struct Help {
    pub groups: Vec<(&'static str, Vec<(&'static str, &'static str)>)>,
    pub scroll: usize,
}

#[derive(Clone, Default)]
pub struct PageModel {
    pub page: Option<Page>,
    pub home: Home,
    pub browser: Browser,
    pub palette: Option<Palette>,
    pub help: Option<Help>,
}

pub struct PageView {
    model: PageModel,
    tokens: Tokens,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HomeLayout {
    pub top: u32,
    /// Wordmark rows painted at `top`; zero when the mark was dropped.
    pub wordmark: u32,
    pub prompt: Rect,
    pub recents: Rect,
}

/// The painted spans of one browser screen.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BrowserLayout {
    /// One rect per painted tab, in tab order.
    pub tabs: Vec<Rect>,
    /// The overflow marker after the last painted tab, when tabs are hidden.
    pub marker: Option<Rect>,
    /// The list body; zero-sized when the pane is stacked on the detail pane.
    pub list: Rect,
    /// The detail body; zero-sized when no item is open.
    pub detail: Rect,
}

impl PageView {
    pub fn new(app: &App, tokens: &Tokens) -> (Custom<Self>, PageHandle) {
        let custom = Custom::new(
            app,
            Self {
                model: PageModel::default(),
                tokens: *tokens,
            },
        );
        let handle = PageHandle(custom.clone());
        (custom, handle)
    }
}

#[derive(Clone)]
pub struct PageHandle(Custom<PageView>);

impl PageHandle {
    pub fn set(&self, model: PageModel) {
        self.0.update(|page| page.model = model);
    }

    pub fn page(&self) -> Option<Page> {
        self.0.with(|page| page.model.page)
    }
}

/// The prompt's rows, and the floor every dashboard layout keeps for it.
const PROMPT_HEIGHT: u32 = 3;

/// The dashboard stack, in page rows.
///
/// `height` is the painter's own height: the terminal rows minus the footer
/// row the app owns. On a short page the wordmark block and then the blank
/// rows give way, so the heading and at least one row always stay above the
/// footer when there is anything to show. The prompt keeps three rows and
/// never reaches past the page into the footer.
pub fn home_layout(width: u32, height: u32, home: &Home) -> HomeLayout {
    let pad = if width < 44 { 1 } else { 2 };
    let column = width.saturating_sub(pad * 2).min(75);
    let x = width.saturating_sub(column) / 2;
    let status = u32::from(!home.status.is_empty());
    let warnings = home.warnings.len() as u32;
    let counts = home.counts.len() as u32;
    let heading =
        u32::from(!home.recents.is_empty() || !home.empty.is_empty() || !home.heading.is_empty());
    // The wordmark's last row is its drop shadow, so the block is one row
    // taller than the mark. It is dropped whole or not at all.
    let mark_rows = if height >= 12 {
        home.wordmark.len() as u32
    } else {
        0
    };
    let mut mark = if mark_rows > 1 {
        mark_rows + 1
    } else {
        mark_rows
    };
    let fixed = status + warnings + counts + PROMPT_HEIGHT + heading;
    // The rows are reserved from the page height alone, not from the result
    // count: app.rs positions the composer with this layout, and it does not
    // re-run that on every keystroke, so a count that changed would leave the
    // composer over the heading. One clear row between the two absorbs a
    // composer that sits a row low; the mark is kept only when two rows and
    // that gap still fit.
    let gap = 1;
    if fixed
        .saturating_add(mark)
        .saturating_add(2)
        .saturating_add(gap)
        > height
    {
        mark = 0;
    }
    let room = height.saturating_sub(fixed).saturating_sub(mark);
    let list = if heading > 0 {
        room.saturating_sub(gap).min(6)
    } else {
        0
    };
    let used = fixed.saturating_add(mark).saturating_add(list);
    let slack = height.saturating_sub(used);
    let gap_prompt = u32::from(slack >= 2);
    let gap_list = if slack >= 3 { 2 } else { u32::from(slack >= 1) };
    let total = used.saturating_add(gap_prompt).saturating_add(gap_list);
    let top = height.saturating_sub(total) / 2;
    let mut y = top.saturating_add(mark);
    y = y
        .saturating_add(status)
        .saturating_add(warnings)
        .saturating_add(counts);
    let prompt_y = y.saturating_add(gap_prompt);
    let recents_y = prompt_y
        .saturating_add(PROMPT_HEIGHT)
        .saturating_add(gap_list);
    HomeLayout {
        top,
        wordmark: if mark > 0 { mark_rows } else { 0 },
        prompt: Rect {
            x,
            y: prompt_y.min(height.saturating_sub(PROMPT_HEIGHT)),
            width: column,
            height: PROMPT_HEIGHT,
        },
        recents: Rect {
            x,
            y: recents_y.min(height),
            width: column,
            height: heading.saturating_add(list),
        },
    }
}

/// The one-line rects of the recent (or filtered) rows under the heading.
///
/// `terminal_height` is the terminal's height, the space a mouse event lands
/// in; the stack itself is laid out against the page height above the footer.
pub fn home_row_rects(width: u32, terminal_height: u32, home: &Home) -> Vec<(usize, Rect)> {
    let layout = home_layout(width, terminal_height.saturating_sub(1), home);
    let first = layout.recents.y.saturating_add(1);
    let bottom = layout
        .recents
        .y
        .saturating_add(layout.recents.height)
        .min(terminal_height.saturating_sub(1));
    let rows = (first..bottom)
        .map(|y| Rect {
            x: layout.recents.x,
            y,
            width: layout.recents.width,
            height: 1,
        })
        .collect::<Vec<_>>();
    let offset = home_offset(home, rows.len());
    rows.into_iter()
        .enumerate()
        .skip(offset)
        .take(home.recents.len().saturating_sub(offset))
        .collect()
}

/// The first visible row of the dashboard list, kept so the selection cannot
/// move off-screen at short heights.
fn home_offset(home: &Home, visible: usize) -> usize {
    let Some(selected) = home.selected else {
        return 0;
    };
    if visible == 0 || selected < visible {
        return 0;
    }
    (selected + 1 - visible).min(home.recents.len().saturating_sub(visible))
}

/// Fits the category strip into `width`, one rect per painted tab.
///
/// Labels are painted whole or not at all: a label that does not fit is left
/// to the overflow marker, so no half tab and no marker ever lands on it.
fn tab_spans(width: u32, browser: &Browser) -> (Vec<Rect>, u32) {
    let pad = if width < 44 { 1 } else { 2 };
    let mut x: u32 = pad;
    let mut tabs = Vec::new();
    for (index, label) in browser.tabs.iter().enumerate() {
        let after = browser.tabs.len().saturating_sub(index + 1) as u32;
        // "›N" for the tabs pushed off the right of the strip.
        let reserve = if after > 0 { 3 } else { 0 };
        let span = label.chars().count() as u32 + 2;
        if x.saturating_add(span).saturating_add(reserve) > width {
            break;
        }
        tabs.push(Rect {
            x,
            y: 0,
            width: span,
            height: 1,
        });
        x += span;
    }
    (tabs, x)
}

fn overflow_label(hidden: usize) -> String {
    format!(" ›{hidden}")
}

/// The painted spans of the browser: the tab strip, the list, and the detail.
pub fn browser_layout(width: u32, height: u32, browser: &Browser) -> BrowserLayout {
    let pad = if width < 44 { 1 } else { 2 };
    let body_height = height.saturating_sub(BODY_TOP + BODY_RESERVED);
    let (list, detail) = if width >= SPLIT_WIDTH {
        let split = (width * 42 / 100).max(20);
        (
            Rect {
                x: pad,
                y: BODY_TOP,
                width: split.saturating_sub(pad * 2),
                height: body_height,
            },
            Rect {
                x: split + pad,
                y: BODY_TOP,
                width: width.saturating_sub(split + pad * 2),
                height: body_height,
            },
        )
    } else if browser.current.is_some() {
        (
            Rect {
                x: pad,
                y: BODY_TOP,
                width: 0,
                height: 0,
            },
            Rect {
                x: pad,
                y: BODY_TOP,
                width: width.saturating_sub(pad * 2),
                height: body_height,
            },
        )
    } else {
        (
            Rect {
                x: pad,
                y: BODY_TOP,
                width: width.saturating_sub(pad * 2),
                height: body_height,
            },
            Rect {
                x: pad,
                y: BODY_TOP,
                width: 0,
                height: 0,
            },
        )
    };
    let (tabs, end) = tab_spans(width, browser);
    let hidden = browser.tabs.len().saturating_sub(tabs.len());
    let width_needed = overflow_label(hidden).chars().count() as u32;
    let marker = if hidden == 0 {
        None
    } else if end.saturating_add(width_needed) <= width {
        Some(Rect {
            x: end,
            y: 0,
            width: width_needed,
            height: 1,
        })
    } else {
        None
    };
    BrowserLayout {
        tabs,
        marker,
        list,
        detail,
    }
}

/// The first list row painted, so the cursor stays on screen.
///
/// The pane only moves once the cursor would leave it, and the last page
/// stops at the last item rather than scrolling into blank rows.
pub fn list_scroll(height: u32, browser: &Browser) -> usize {
    let visible = height as usize;
    if visible == 0 {
        return 0;
    }
    let first = browser.selected.saturating_sub(visible.saturating_sub(1));
    first.min(browser.items.len().saturating_sub(visible))
}

/// The one-line rects of the visible list rows, with their index in
/// `browser.items`.
pub fn list_row_rects(width: u32, height: u32, browser: &Browser) -> Vec<(usize, Rect)> {
    let list = browser_layout(width, height, browser).list;
    if list.width == 0 || list.height == 0 {
        return Vec::new();
    }
    let first = list_scroll(list.height, browser);
    browser
        .items
        .iter()
        .enumerate()
        .skip(first)
        .take(list.height as usize)
        .enumerate()
        .map(|(offset, (index, _))| {
            (
                index,
                Rect {
                    x: list.x,
                    y: list.y + offset as u32,
                    width: list.width,
                    height: 1,
                },
            )
        })
        .collect()
}

pub fn palette_rect(terminal_width: u32, terminal_height: u32) -> Rect {
    let width = terminal_width.saturating_sub(2).min(60);
    let height = terminal_height
        .saturating_sub(4)
        .clamp(8, 18)
        .min(terminal_height);
    Rect {
        x: (terminal_width.saturating_sub(width)) / 2,
        y: (terminal_height / 4).min(terminal_height.saturating_sub(height)),
        width,
        height,
    }
}

/// The dialog as the page paints it: the app footer row stays clear, and the
/// header sits on the row the app gives the search prompt.
fn palette_dialog(width: u32, height: u32) -> (Rect, usize) {
    let mut rect = palette_rect(width, height);
    let bottom = height.saturating_sub(1);
    rect.height = rect.height.min(bottom.saturating_sub(rect.y));
    let visible = rect.height.saturating_sub(3) as usize;
    (rect, visible)
}

fn palette_scroll(palette: &Palette, visible: usize) -> usize {
    if visible == 0 {
        return 0;
    }
    let scroll = if palette.selected >= visible {
        palette.selected + 1 - visible
    } else {
        0
    };
    scroll.min(palette.rows.len().saturating_sub(visible))
}

fn palette_text_width(rect: Rect) -> u32 {
    rect.width.saturating_sub(PALETTE_INSET + PALETTE_RIGHT)
}

/// The one-line rects of the visible palette rows, with their index in
/// `palette.rows` (headings and blank rows included).
pub fn palette_row_rects(width: u32, height: u32, palette: &Palette) -> Vec<(usize, Rect)> {
    let (rect, visible) = palette_dialog(width, height);
    let scroll = palette_scroll(palette, visible);
    let text_width = palette_text_width(rect);
    palette
        .rows
        .iter()
        .enumerate()
        .skip(scroll)
        .take(visible)
        .enumerate()
        .map(|(offset, (index, _))| {
            (
                index,
                Rect {
                    x: rect.x + PALETTE_INSET,
                    y: rect.y + 2 + offset as u32,
                    width: text_width,
                    height: 1,
                },
            )
        })
        .collect()
}

/// The help dialog's rect; the app footer stays outside it.
pub fn help_rect(width: u32, height: u32) -> Rect {
    let dialog_width = width.saturating_sub(2).min(60);
    let dialog_height = height.saturating_sub(2).min(28);
    Rect {
        x: (width.saturating_sub(dialog_width)) / 2,
        y: (height.saturating_sub(dialog_height)) / 2,
        width: dialog_width,
        height: dialog_height,
    }
}

fn help_capacity(rect: Rect) -> usize {
    rect.height.saturating_sub(3) as usize
}

/// The key column: narrower under 60 columns so the summary keeps its cells.
fn help_key_width(width: u32) -> u32 {
    if width < 60 {
        13
    } else {
        17
    }
}

/// One painted help row.
enum HelpLine<'a> {
    Blank,
    Group(&'a str),
    Item(&'a str, &'a str),
}

fn help_lines(help: &Help) -> Vec<HelpLine<'_>> {
    let mut lines = Vec::new();
    for (index, (group, rows)) in help.groups.iter().enumerate() {
        if index > 0 {
            lines.push(HelpLine::Blank);
        }
        lines.push(HelpLine::Group(group));
        for (keys, description) in rows {
            lines.push(HelpLine::Item(keys, description));
        }
    }
    lines
}

impl Component for PageView {
    fn paint(&self, painter: &mut Painter<'_>) {
        let (width, height) = painter.size();
        match self.model.page {
            None => {}
            Some(Page::Dashboard) => {
                draw_home(painter, &self.tokens, width, height, &self.model.home)
            }
            Some(Page::Browser) => {
                draw_browser(painter, &self.tokens, width, height, &self.model.browser)
            }
            Some(Page::Help) => draw_help(
                painter,
                &self.tokens,
                width,
                height,
                self.model.help.as_ref(),
            ),
        }
        if let (Some(palette), Some(_page)) = (&self.model.palette, self.model.page) {
            painter.fill(0, 0, width, height, Color::rgba(0, 0, 0, 150));
            // The page behind stays dim, but no glyph may bleed against a
            // dialog edge: on the dialog's rows, blank the text and keep the
            // scrim's background.
            let (rect, _) = palette_dialog(width, height + 1);
            clear_dialog_rows(painter, width, rect);
            draw_palette(painter, &self.tokens, width, height, palette);
        }
    }
}

fn draw_home(painter: &mut Painter<'_>, tokens: &Tokens, width: u32, height: u32, home: &Home) {
    let layout = home_layout(width, height, home);
    let pad = if width < 44 { 1 } else { 2 };
    let column = width.saturating_sub(pad * 2).min(75);
    let x = width.saturating_sub(column) / 2;
    let mut y = layout.top;
    if layout.wordmark > 0 && !home.wordmark.is_empty() {
        let rows = (layout.wordmark as usize).min(home.wordmark.len());
        let widest = home.wordmark[..rows]
            .iter()
            .map(|line| line.chars().count())
            .max()
            .unwrap_or(0) as u32;
        let word_x = width.saturating_sub(widest) / 2;
        if rows > 1 {
            if let Some(last) = home.wordmark.get(rows.saturating_sub(1)) {
                let row = y + rows as u32;
                if row < height {
                    painter.text(
                        word_x as i32,
                        row as i32,
                        last,
                        Style::new().fg(tokens.shadow),
                    );
                }
            }
        }
        for (index, line) in home.wordmark.iter().take(rows).enumerate() {
            painter.text(
                word_x as i32,
                (y + index as u32) as i32,
                line,
                Style::new().fg(tokens.text).bold(),
            );
        }
        y += rows as u32 + 1;
    }
    if !home.status.is_empty() {
        let text = truncate(&home.status, column as usize);
        let start = x + (column.saturating_sub(text.chars().count() as u32)) / 2;
        painter.text(start as i32, y as i32, &text, Style::new().fg(tokens.muted));
        y += 1;
    }
    for warning in &home.warnings {
        let text = truncate(warning, column as usize);
        let start = x + (column.saturating_sub(text.chars().count() as u32)) / 2;
        painter.text(
            start as i32,
            y as i32,
            &text,
            Style::new().fg(tokens.warning),
        );
        y += 1;
    }
    for counts in &home.counts {
        let text = truncate(counts, column as usize);
        let start = x + (column.saturating_sub(text.chars().count() as u32)) / 2;
        painter.text(start as i32, y as i32, &text, Style::new().fg(tokens.muted));
        y += 1;
    }
    if layout.recents.height == 0 || layout.recents.y >= height {
        return;
    }
    painter.text(
        (layout.recents.x + 2) as i32,
        layout.recents.y as i32,
        &truncate(
            if home.heading.is_empty() {
                "Recent"
            } else {
                &home.heading
            },
            layout.recents.width.saturating_sub(2) as usize,
        ),
        Style::new().fg(tokens.text).bold(),
    );
    let rows = home_row_rects(width, height + 1, home);
    if !rows.is_empty() {
        for (index, rect) in rows {
            draw_line(
                painter,
                tokens,
                rect.x,
                rect.y,
                rect.width,
                &home.recents[index],
                home.selected == Some(index),
                false,
            );
        }
    } else if !home.empty.is_empty() && layout.recents.height > 1 {
        let row = layout.recents.y + 1;
        if row < height {
            painter.text(
                (layout.recents.x + 2) as i32,
                row as i32,
                &truncate(&home.empty, layout.recents.width.saturating_sub(2) as usize),
                Style::new().fg(tokens.muted),
            );
        }
    }
}

fn draw_browser(
    painter: &mut Painter<'_>,
    tokens: &Tokens,
    width: u32,
    height: u32,
    browser: &Browser,
) {
    let layout = browser_layout(width, height + 1, browser);
    for (index, rect) in layout.tabs.iter().enumerate() {
        let label = &browser.tabs[index];
        let text = truncate(&format!(" {label} "), rect.width as usize);
        let style = if index == browser.active_tab {
            Style::new().fg(tokens.text).bg(tokens.hover).bold()
        } else {
            Style::new().fg(tokens.muted)
        };
        painter.text(rect.x as i32, rect.y as i32, &text, style);
    }
    if layout.tabs.len() < browser.tabs.len() {
        if let Some(marker) = layout.marker {
            let hidden = browser.tabs.len() - layout.tabs.len();
            painter.text(
                marker.x as i32,
                0,
                &overflow_label(hidden),
                Style::new().fg(tokens.muted),
            );
        }
    }
    let list = layout.list;
    if list.width > 0 && list.height > 0 {
        for (index, rect) in list_row_rects(width, height + 1, browser) {
            draw_line(
                painter,
                tokens,
                rect.x,
                rect.y,
                rect.width,
                &browser.items[index],
                index == browser.selected,
                browser.current == Some(index),
            );
        }
        if browser.items.is_empty() && !browser.empty.is_empty() {
            painter.text(
                (list.x + 2) as i32,
                list.y as i32,
                &truncate(&browser.empty, list.width.saturating_sub(2) as usize),
                Style::new().fg(tokens.muted),
            );
        }
    }
    let detail = layout.detail;
    if detail.width > 0 && detail.height > 0 {
        if browser.detail.is_empty() {
            // A stacked detail pane on an item with nothing to show still
            // names the empty category instead of painting a blank page.
            if width < SPLIT_WIDTH && !browser.empty.is_empty() {
                painter.text(
                    (detail.x + 2) as i32,
                    detail.y as i32,
                    &truncate(&browser.empty, detail.width.saturating_sub(2) as usize),
                    Style::new().fg(tokens.muted),
                );
            }
        } else {
            draw_detail(painter, tokens, detail, browser);
        }
    }
}

/// One field of the detail pane, at its first painted row.
struct DetailRow {
    index: usize,
    row: u32,
    lines: Vec<String>,
}

/// The detail body as painted: which fields are visible, and the scrollbar.
struct DetailPlan {
    rows: Vec<DetailRow>,
    /// Painted content rows, title included.
    total: u32,
    /// Content rows above the pane when scrolled.
    offset: u32,
    bar: bool,
}

fn detail_wrapped(browser: &Browser, value_width: u32) -> Vec<Vec<String>> {
    let width = value_width as usize;
    browser
        .detail
        .iter()
        .map(|(_, value)| {
            wrap(value, width)
                .into_iter()
                .map(|line| truncate(&line, width))
                .collect()
        })
        .collect()
}

fn field_span(lines: &[String]) -> u32 {
    lines.len().max(1) as u32
}

fn detail_plan(rect: Rect, browser: &Browser) -> DetailPlan {
    let mut value_width = rect.width.saturating_sub(DETAIL_VALUE_X);
    let mut wrapped = detail_wrapped(browser, value_width);
    let mut total = 1 + wrapped.iter().map(|lines| field_span(lines)).sum::<u32>();
    let mut bar = false;
    if total > rect.height && value_width > 1 {
        bar = true;
        value_width -= 1;
        wrapped = detail_wrapped(browser, value_width);
        total = 1 + wrapped.iter().map(|lines| field_span(lines)).sum::<u32>();
    }
    let limit = rect.y.saturating_add(rect.height);
    let scroll = browser.detail_scroll.min(wrapped.len());
    let offset = wrapped[..scroll]
        .iter()
        .map(|lines| field_span(lines))
        .sum::<u32>();
    let mut row = rect.y.saturating_add(1);
    let mut rows = Vec::new();
    for (index, lines) in wrapped.into_iter().enumerate().skip(scroll) {
        if row >= limit {
            break;
        }
        let span = field_span(&lines);
        rows.push(DetailRow { index, row, lines });
        row = row.saturating_add(span);
    }
    DetailPlan {
        rows,
        total,
        offset,
        bar,
    }
}

/// The first-row rect of every visible detail field, with its index in
/// `browser.detail` and `browser.detail_numbers`. Fields scrolled above the
/// pane are left out; the skipped prefix is `browser.detail_scroll`.
pub fn detail_field_rects(width: u32, height: u32, browser: &Browser) -> Vec<(usize, Rect)> {
    let rect = browser_layout(width, height, browser).detail;
    if rect.width <= 14 || rect.height == 0 || browser.detail.is_empty() {
        return Vec::new();
    }
    let limit = rect.y.saturating_add(rect.height);
    detail_plan(rect, browser)
        .rows
        .iter()
        .map(|row| {
            (
                row.index,
                Rect {
                    x: rect.x,
                    y: row.row,
                    width: rect.width,
                    height: field_span(&row.lines).min(limit.saturating_sub(row.row)),
                },
            )
        })
        .collect()
}

/// The field under a point in the detail pane, as an index into
/// `browser.detail` and `browser.detail_numbers`.
pub fn detail_hit(width: u32, height: u32, browser: &Browser, x: u32, y: u32) -> Option<usize> {
    detail_field_rects(width, height, browser)
        .into_iter()
        .find(|(_, rect)| {
            x >= rect.x
                && x < rect.x.saturating_add(rect.width)
                && y >= rect.y
                && y < rect.y.saturating_add(rect.height)
        })
        .map(|(index, _)| index)
}

fn draw_detail(painter: &mut Painter<'_>, tokens: &Tokens, rect: Rect, browser: &Browser) {
    if rect.width <= 14 || rect.height == 0 || browser.detail.is_empty() {
        return;
    }
    let plan = detail_plan(rect, browser);
    let inset = if browser.detail_focused { 2 } else { 0 };
    let bar_cell = u32::from(plan.bar);
    if browser.detail_focused {
        painter.text(
            rect.x as i32,
            rect.y as i32,
            "┃",
            Style::new().fg(tokens.rail),
        );
    }
    painter.text(
        (rect.x + inset) as i32,
        rect.y as i32,
        &truncate(
            &browser.detail_title,
            rect.width.saturating_sub(inset + bar_cell) as usize,
        ),
        Style::new().fg(tokens.text).bold(),
    );
    let limit = rect.y.saturating_add(rect.height);
    for row in &plan.rows {
        if let Some(number) = browser.detail_numbers.get(row.index).copied().flatten() {
            painter.text(
                rect.x as i32,
                row.row as i32,
                &format!("{number:>2}"),
                Style::new().fg(tokens.faint),
            );
        }
        painter.text(
            (rect.x + 3) as i32,
            row.row as i32,
            &truncate(&browser.detail[row.index].0, DETAIL_LABEL_WIDTH),
            Style::new().fg(tokens.muted),
        );
        for (index, line) in row.lines.iter().enumerate() {
            let y = row.row.saturating_add(index as u32);
            if y >= limit {
                break;
            }
            painter.text(
                (rect.x + DETAIL_VALUE_X) as i32,
                y as i32,
                line,
                Style::new().fg(tokens.text),
            );
        }
    }
    if plan.bar {
        let bar_x = (rect.x + rect.width - 1) as i32;
        for offset in 0..rect.height {
            painter.text(
                bar_x,
                (rect.y + offset) as i32,
                "│",
                Style::new().fg(tokens.faint),
            );
        }
        let travel = rect.height.saturating_sub(1);
        let span = plan.total.saturating_sub(rect.height).max(1);
        let thumb = (plan.offset.saturating_mul(travel) / span).min(travel);
        painter.text(
            bar_x,
            (rect.y + thumb) as i32,
            "┃",
            Style::new().fg(tokens.muted),
        );
    }
}

fn draw_help(
    painter: &mut Painter<'_>,
    tokens: &Tokens,
    width: u32,
    height: u32,
    help: Option<&Help>,
) {
    let Some(help) = help else { return };
    let rect = help_rect(width, height + 1);
    painter.fill(
        rect.x as i32,
        rect.y as i32,
        rect.width,
        rect.height,
        tokens.dialog,
    );
    painter.text(
        (rect.x + 3) as i32,
        (rect.y + 1) as i32,
        "Help",
        Style::new().fg(tokens.text).bold(),
    );
    painter.text(
        (rect.x + rect.width - 5) as i32,
        (rect.y + 1) as i32,
        "esc",
        Style::new().fg(tokens.muted),
    );
    let lines = help_lines(help);
    let capacity = help_capacity(rect);
    // The app's scroll limit leaves one more row than the dialog paints; clamp
    // so the body always ends on its last line instead of a blank row.
    let skip = help.scroll.min(lines.len().saturating_sub(capacity));
    // Below 60 columns the summary gets the cells the key column would waste,
    // and truncation with `…` says a label was cut.
    let key_width = help_key_width(width);
    let description_width = rect.width.saturating_sub(key_width + 7) as usize;
    for (offset, line) in lines.iter().skip(skip).take(capacity).enumerate() {
        let row = rect.y + 3 + offset as u32;
        match line {
            HelpLine::Blank => {}
            HelpLine::Group(group) => painter.text(
                (rect.x + 3) as i32,
                row as i32,
                group,
                Style::new().fg(tokens.muted).bold(),
            ),
            HelpLine::Item(keys, description) => {
                painter.text(
                    (rect.x + 3) as i32,
                    row as i32,
                    &truncate(keys, key_width as usize),
                    Style::new().fg(tokens.text),
                );
                painter.text(
                    (rect.x + 3 + key_width + 1) as i32,
                    row as i32,
                    &truncate(description, description_width),
                    Style::new().fg(tokens.muted),
                );
            }
        }
    }
}

/// Blanks the page glyphs on the rows a dialog covers, leaving the scrim's
/// background in place, so no dimmed text sits against the dialog's edges.
fn clear_dialog_rows(painter: &mut Painter<'_>, width: u32, rect: Rect) {
    if width == 0 || rect.height == 0 {
        return;
    }
    let blank = " ".repeat(width as usize);
    for y in rect.y..rect.y.saturating_add(rect.height) {
        painter.text(0, y as i32, &blank, Style::new());
    }
}

fn draw_palette(
    painter: &mut Painter<'_>,
    tokens: &Tokens,
    width: u32,
    height: u32,
    palette: &Palette,
) {
    let (rect, visible) = palette_dialog(width, height + 1);
    painter.fill(
        rect.x as i32,
        rect.y as i32,
        rect.width,
        rect.height,
        tokens.dialog,
    );
    painter.text(
        (rect.x + rect.width - 4) as i32,
        rect.y as i32,
        "esc",
        Style::new().fg(tokens.muted),
    );
    let scroll = palette_scroll(palette, visible);
    if palette.rows.len() > visible && visible > 0 {
        let track_x = rect.x + rect.width - 2;
        for offset in 0..visible as u32 {
            painter.text(
                track_x as i32,
                (rect.y + 2 + offset) as i32,
                "│",
                Style::new().fg(tokens.faint),
            );
        }
        let span = palette.rows.len().saturating_sub(visible).max(1);
        let thumb = (scroll * visible.saturating_sub(1) / span).min(visible - 1);
        painter.text(
            track_x as i32,
            (rect.y + 2 + thumb as u32) as i32,
            "┃",
            Style::new().fg(tokens.muted),
        );
    }
    for (index, row) in palette_row_rects(width, height + 1, palette) {
        draw_line(
            painter,
            tokens,
            row.x,
            row.y,
            row.width,
            &palette.rows[index],
            index == palette.selected,
            false,
        );
    }
    if palette.rows.is_empty() {
        // Rows put their title at the row inset plus a rail, so the empty
        // state starts there too instead of two cells to the left.
        painter.text(
            (rect.x + PALETTE_INSET + 2) as i32,
            (rect.y + 2) as i32,
            &truncate(
                &palette.empty,
                palette_text_width(rect).saturating_sub(2) as usize,
            ),
            Style::new().fg(tokens.muted),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_line(
    painter: &mut Painter<'_>,
    tokens: &Tokens,
    x: u32,
    y: u32,
    width: u32,
    line: &Line,
    selected: bool,
    current: bool,
) {
    match line {
        Line::Blank => {}
        Line::Heading(text) => painter.text(
            (x + 2) as i32,
            y as i32,
            &truncate(text, width.saturating_sub(2) as usize),
            Style::new().fg(tokens.muted).bold(),
        ),
        Line::Item {
            title,
            description,
            right,
            ..
        } => {
            if selected {
                painter.fill(
                    (x + 1) as i32,
                    y as i32,
                    width.saturating_sub(1),
                    1,
                    tokens.selected,
                );
            }
            let rail = if selected {
                ("┃", tokens.selected_text)
            } else if current {
                ("▪", tokens.muted)
            } else {
                (" ", tokens.muted)
            };
            painter.text(x as i32, y as i32, rail.0, Style::new().fg(rail.1));
            let (title_style, meta_style) = if selected {
                (
                    Style::new().fg(tokens.selected_text),
                    Style::new().fg(tokens.selected_meta),
                )
            } else {
                (Style::new().fg(tokens.text), Style::new().fg(tokens.muted))
            };
            let right_width = right.chars().count() as u32;
            let right_start = width.saturating_sub(right_width + 1);
            let available = right_start.saturating_sub(2) as usize;
            let title_text = truncate(title, available);
            painter.text((x + 2) as i32, y as i32, &title_text, title_style);
            if !description.is_empty() {
                let used = title_text.chars().count() as u32;
                let remaining = available.saturating_sub(used as usize + 3);
                if remaining > 0 {
                    painter.text(
                        (x + 2 + used) as i32,
                        y as i32,
                        " · ",
                        Style::new().fg(tokens.faint),
                    );
                    painter.text(
                        (x + 5 + used) as i32,
                        y as i32,
                        &truncate(description, remaining),
                        meta_style,
                    );
                }
            }
            if right_width > 0 {
                painter.text(
                    (x + right_start) as i32,
                    y as i32,
                    right,
                    Style::new().fg(if selected {
                        tokens.selected_meta
                    } else {
                        tokens.muted
                    }),
                );
            }
        }
    }
}

/// Word wrap for detail values and messages.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return Vec::new();
    }
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let mut line = String::new();
        for word in paragraph.split(' ') {
            if word.is_empty() {
                continue;
            }
            let needed = if line.is_empty() {
                word.chars().count()
            } else {
                line.chars().count() + 1 + word.chars().count()
            };
            if needed <= width {
                if !line.is_empty() {
                    line.push(' ');
                }
                line.push_str(word);
            } else if line.is_empty() {
                lines.push(truncate(word, width));
            } else {
                lines.push(std::mem::take(&mut line));
                line = truncate(word, width);
            }
        }
        if !line.is_empty() {
            lines.push(line);
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentui::prelude::{Container, Length, Widget};
    use opentui::testing::TestApp;

    #[test]
    fn wrapping_splits_long_words_and_keeps_short_ones() {
        assert_eq!(wrap("one two", 10), vec!["one two".to_string()]);
        assert_eq!(
            wrap("one two", 4),
            vec!["one".to_string(), "two".to_string()]
        );
        assert_eq!(wrap("abcdef", 3), vec!["ab…".to_string()]);
        assert_eq!(
            wrap("ssid guest, password in the router", 21),
            vec![
                "ssid guest, password".to_string(),
                "in the router".to_string()
            ]
        );
    }

    #[test]
    fn the_prompt_stays_inside_a_narrow_page() {
        let home = Home::default();
        let layout = home_layout(40, 16, &home);
        assert!(layout.prompt.x + layout.prompt.width <= 40);
        assert!(layout.prompt.width <= 75);
        assert!(layout.prompt.y + layout.prompt.height <= 16);
    }

    fn dashboard_home(heading: &str) -> Home {
        Home {
            wordmark: vec!["apw".into()],
            heading: heading.into(),
            status: "user@example.com · signed out".into(),
            counts: vec![
                "3 logins   1 notes   1 wi-fi   0 passkeys".into(),
                "0 trash   2 pending".into(),
            ],
            warnings: vec![
                "signed out; run login".into(),
                "2 changes waiting to sync".into(),
                "fixture data, not iCloud".into(),
            ],
            recents: (0..6)
                .map(|index| Line::item(format!("item {index}"), "alice"))
                .collect(),
            empty: "No matches".into(),
            selected: None,
        }
    }

    fn tabbed_browser() -> Browser {
        Browser {
            tabs: ["Logins 12", "Notes 3", "Wi-Fi 1", "Passkeys 2", "Groups 4"]
                .iter()
                .map(|label| label.to_string())
                .collect(),
            ..Browser::default()
        }
    }

    fn numbered_browser(scroll: usize) -> Browser {
        Browser {
            detail: vec![
                ("Name".into(), "Example".into()),
                (
                    "Username".into(),
                    "alice@example.com with a long tail that has to wrap across lines".into(),
                ),
                ("Password".into(), "••••••••".into()),
            ],
            detail_numbers: vec![Some(1), Some(2), Some(3)],
            detail_title: "Example".into(),
            detail_scroll: scroll,
            current: Some(0),
            items: vec![Line::item("Example", "alice")],
            ..Browser::default()
        }
    }

    fn inside(inner: Rect, outer: Rect) -> bool {
        inner.x >= outer.x
            && inner.y >= outer.y
            && inner.x + inner.width <= outer.x + outer.width
            && inner.y + inner.height <= outer.y + outer.height
    }

    fn long_list(count: usize, selected: usize) -> Browser {
        Browser {
            items: (0..count)
                .map(|index| Line::item(format!("item {index}"), "alice"))
                .collect(),
            selected,
            ..Browser::default()
        }
    }

    #[test]
    fn a_selection_past_the_pane_scrolls_into_view() {
        for (width, height) in [(100, 30), (40, 16), (60, 20)] {
            let browser = long_list(24, 23);
            let list = browser_layout(width, height, &browser).list;
            let rows = list_row_rects(width, height, &browser);
            assert_eq!(rows.len(), list.height as usize);
            let (last_index, last) = rows.last().expect("a last row");
            assert_eq!(*last_index, 23, "the selection is not painted");
            assert!(last.y + last.height <= list.y + list.height);
            assert!(rows.iter().all(|(_, rect)| inside(*rect, list)));
            assert!(rows.windows(2).all(|pair| pair[0].1.y < pair[1].1.y));
            assert_eq!(rows[0].0, 23 - (list.height as usize - 1));
        }
    }

    #[test]
    fn a_selection_inside_the_first_page_does_not_scroll() {
        for selected in [0, 1, 5, 9] {
            let browser = long_list(24, selected);
            let list = browser_layout(100, 30, &browser).list;
            assert_eq!(list_scroll(list.height, &browser), 0, "selected {selected}");
            let rows = list_row_rects(100, 30, &browser);
            assert_eq!(rows[0].0, 0);
        }
    }

    #[test]
    fn moving_up_keeps_the_selection_on_screen() {
        let mut browser = long_list(35, 34);
        let list = browser_layout(100, 30, &browser).list;
        let mut previous = list_scroll(list.height, &browser);
        for selected in (0..34).rev() {
            browser.selected = selected;
            let first = list_scroll(list.height, &browser);
            assert!(
                selected >= first && selected < first + list.height as usize,
                "selected {selected} left the pane starting at {first}"
            );
            assert!(first <= previous, "the pane scrolled down moving up");
            previous = first;
        }
        assert_eq!(previous, 0);
    }

    #[test]
    fn the_last_page_stops_at_the_last_item() {
        let browser = long_list(11, 10);
        let list = browser_layout(100, 30, &browser).list;
        let rows = list_row_rects(100, 30, &browser);
        assert!(!rows.is_empty());
        let (last_index, _) = rows.last().expect("a last row");
        assert_eq!(*last_index, 10);
        assert_eq!(rows.len(), 11);
        assert_eq!(list_scroll(list.height, &browser), 0);
    }

    #[test]
    fn a_stacked_browser_has_no_list_rows() {
        let browser = numbered_browser(0);
        assert!(list_row_rects(40, 16, &browser).is_empty());
    }

    #[test]
    fn a_click_maps_to_the_field_it_lands_on() {
        let browser = numbered_browser(0);
        let layout = browser_layout(120, 30, &browser);
        for (index, rect) in detail_field_rects(120, 30, &browser) {
            assert_eq!(detail_hit(120, 30, &browser, rect.x, rect.y), Some(index));
            assert_eq!(
                detail_hit(120, 30, &browser, rect.x + rect.width - 1, rect.y),
                Some(index)
            );
        }
        assert_eq!(
            detail_hit(120, 30, &browser, layout.detail.x, layout.detail.y),
            None
        );
        assert_eq!(
            detail_hit(
                120,
                30,
                &browser,
                layout.detail.x + layout.detail.width,
                layout.detail.y
            ),
            None
        );
    }

    #[test]
    fn a_scrolled_detail_maps_clicks_to_the_original_field_index() {
        let browser = Browser {
            detail: (0..8)
                .map(|index| (format!("field {index}"), format!("value {index}")))
                .collect(),
            detail_numbers: (0..8).map(|index| Some(index as u8 + 1)).collect(),
            detail_title: "Example".into(),
            detail_scroll: 5,
            current: Some(0),
            items: vec![Line::item("Example", "alice")],
            ..Browser::default()
        };
        let rects = detail_field_rects(120, 30, &browser);
        assert!(!rects.is_empty());
        for (index, rect) in &rects {
            assert_eq!(
                *index,
                detail_hit(120, 30, &browser, rect.x + 1, rect.y).unwrap()
            );
        }
        assert_eq!(rects[0].0, 5);
    }

    #[test]
    fn tab_spans_fit_the_width_and_leave_the_body_clear() {
        for width in [40, 60, 80, 100, 140] {
            let browser = tabbed_browser();
            let layout = browser_layout(width, 30, &browser);
            assert!(!layout.tabs.is_empty(), "no tab painted at {width}");
            for (index, tab) in layout.tabs.iter().enumerate() {
                assert_eq!(tab.y, 0, "tab {index} is not on the strip");
                assert_eq!(tab.height, 1);
                assert!(
                    tab.x + tab.width <= width,
                    "tab {index} overruns {width} cells"
                );
                if index > 0 {
                    assert!(
                        layout.tabs[index - 1].x + layout.tabs[index - 1].width <= tab.x,
                        "tabs overlap at {width}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_split_keeps_the_list_and_detail_apart() {
        let browser = numbered_browser(0);
        let layout = browser_layout(120, 30, &browser);
        assert!(layout.list.width > 0 && layout.list.height > 0);
        assert!(layout.detail.width > 0 && layout.detail.height > 0);
        assert!(layout.list.x + layout.list.width <= layout.detail.x);
        assert!(layout.detail.x + layout.detail.width <= 120);
        assert!(layout.list.y + layout.list.height <= 30);

        let stacked = browser_layout(80, 24, &browser);
        assert_eq!(stacked.list.width, 0);
        assert!(stacked.detail.width > 0);
        assert!(stacked.detail.x + stacked.detail.width <= 80);
    }

    #[test]
    fn a_stacked_detail_keeps_the_last_field_that_fits() {
        let browser = Browser {
            detail: vec![
                ("Name".into(), "Example".into()),
                ("Kind".into(), "login".into()),
                ("Username".into(), "alice".into()),
                ("Password".into(), "••••••••".into()),
                ("Code".into(), "927765 21s".into()),
                ("URL".into(), "https://example.com".into()),
                ("Sites".into(), "example.com, www.example.com".into()),
                ("Notes".into(), "recovery code in the drawer".into()),
            ],
            detail_numbers: vec![
                Some(1),
                None,
                Some(2),
                Some(3),
                Some(4),
                Some(5),
                Some(6),
                Some(7),
            ],
            detail_title: "Example".into(),
            current: Some(0),
            ..Browser::default()
        };
        let rect = browser_layout(40, 16, &browser).detail;
        assert_eq!(rect.height, 10);
        let rects = detail_field_rects(40, 16, &browser);
        assert_eq!(rects.len(), browser.detail.len());
        assert_eq!(rects.last().map(|(index, _)| *index), Some(7));
        let (_, last) = rects.last().expect("a last row");
        assert_eq!(last.y + last.height, rect.y + rect.height);
    }

    #[test]
    fn detail_field_rects_start_under_the_title_and_stay_inside() {
        let browser = numbered_browser(0);
        let layout = browser_layout(120, 30, &browser);
        let rects = detail_field_rects(120, 30, &browser);
        assert_eq!(rects.len(), browser.detail.len());
        assert_eq!(rects[0].0, 0);
        assert_eq!(rects[0].1.y, layout.detail.y + 1);
        for (position, (index, rect)) in rects.iter().enumerate() {
            assert_eq!(*index, position);
            assert!(inside(*rect, layout.detail), "{rect:?} outside the detail");
            assert!(rect.height >= 1);
        }
        assert!(rects[1].1.height > 1, "the long value did not wrap");
        assert!(rects.windows(2).all(|pair| pair[0].1.y < pair[1].1.y));
    }

    #[test]
    fn detail_scrolling_drops_the_fields_above_the_pane() {
        let browser = numbered_browser(2);
        let layout = browser_layout(120, 30, &browser);
        let rects = detail_field_rects(120, 30, &browser);
        assert_eq!(rects.len(), 1);
        assert_eq!(rects[0].0, 2);
        assert_eq!(rects[0].1.y, layout.detail.y + 1);
    }

    #[test]
    fn palette_rows_stay_inside_the_dialog_and_follow_the_selection() {
        let rows = (0..40)
            .map(|index| Line::item(format!("command {index}"), "does a thing"))
            .collect::<Vec<_>>();
        for (width, height) in [(40, 16), (80, 24), (100, 30)] {
            let palette = Palette {
                rows: rows.clone(),
                selected: 33,
                empty: String::new(),
            };
            let (rect, visible) = palette_dialog(width, height);
            assert!(visible >= 4, "only {visible} rows at {width}x{height}");
            assert!(rect.y + rect.height < height);
            let painted = palette_row_rects(width, height, &palette);
            assert_eq!(painted.len(), visible);
            assert!(
                painted.iter().any(|(index, _)| *index == palette.selected),
                "the selection scrolled out of view at {width}x{height}"
            );
            for (index, row) in &painted {
                assert!(inside(*row, rect), "row {index} outside the dialog");
            }
        }
    }

    #[test]
    fn palette_rows_reach_the_last_row_at_the_bottom() {
        let palette = Palette {
            rows: (0..40)
                .map(|index| Line::item(format!("command {index}"), String::new()))
                .collect(),
            selected: 39,
            empty: String::new(),
        };
        let painted = palette_row_rects(40, 16, &palette);
        assert_eq!(painted.last().map(|(index, _)| *index), Some(39));
    }

    #[test]
    fn home_rows_sit_under_the_heading() {
        let home = Home {
            recents: (0..4)
                .map(|index| Line::item(format!("item {index}"), "alice"))
                .collect(),
            ..Home::default()
        };
        for (width, terminal) in [(60, 20), (100, 30), (40, 16)] {
            let layout = home_layout(width, terminal - 1, &home);
            let rows = home_row_rects(width, terminal, &home);
            assert!(!rows.is_empty(), "no recent row at {width}x{terminal}");
            assert!(rows.len() <= layout.recents.height as usize);
            if let Some((_, first)) = rows.first() {
                assert_eq!(first.y, layout.recents.y + 1);
                assert_eq!(first.x, layout.recents.x);
                assert!(first.width <= width);
            }
            for (_, row) in &rows {
                assert!(row.y + row.height < terminal);
                assert!(row.x + row.width <= width);
            }
        }
    }

    #[test]
    fn a_selected_home_row_scrolls_into_view() {
        let mut home = Home {
            recents: (0..4)
                .map(|index| Line::item(format!("item {index}"), "alice"))
                .collect(),
            ..Home::default()
        };
        let visible = home_row_rects(40, 16, &home).len();
        assert!(visible >= 1);
        home.selected = Some(3);
        let rows = home_row_rects(40, 16, &home);
        assert!(rows.iter().any(|(index, _)| *index == 3));
        if visible < 4 {
            assert_eq!(
                rows.first().map(|(index, _)| *index),
                Some(4 - visible.min(3))
            );
        }
    }

    #[test]
    fn a_short_dashboard_keeps_the_results_above_the_footer() {
        for (width, terminal) in [(60, 20), (40, 16)] {
            let home = dashboard_home("Results");
            let layout = home_layout(width, terminal - 1, &home);
            let rows = home_row_rects(width, terminal, &home);
            assert!(
                layout.recents.height >= 2,
                "the heading and one row must fit at {width}x{terminal}"
            );
            assert!(
                layout.recents.y + layout.recents.height < terminal,
                "the block reaches the footer at {width}x{terminal}"
            );
            assert_eq!(
                rows.first().map(|(_, rect)| rect.y),
                Some(layout.recents.y + 1)
            );
            assert!(
                rows.iter().all(|(_, rect)| rect.y < terminal - 1),
                "a result row lands on the footer at {width}x{terminal}"
            );
            assert!(
                layout.prompt.y + layout.prompt.height < terminal,
                "the prompt collides with the footer at {width}x{terminal}"
            );
        }
    }

    #[test]
    fn the_layout_and_the_hit_test_agree_on_an_odd_terminal() {
        let home = dashboard_home("Recent");
        for (width, terminal) in [(41, 21), (61, 17), (101, 31)] {
            let layout = home_layout(width, terminal - 1, &home);
            let rows = home_row_rects(width, terminal, &home);
            assert_eq!(
                rows.first().map(|(_, rect)| rect.y),
                Some(layout.recents.y + 1)
            );
            assert_eq!(rows.first().map(|(_, rect)| rect.x), Some(layout.recents.x));
        }
    }

    #[test]
    fn an_empty_home_has_no_rows() {
        let home = Home {
            empty: "No matches for zzz".into(),
            ..Home::default()
        };
        assert!(home_row_rects(100, 30, &home).is_empty());
    }

    #[test]
    fn the_help_dialog_leaves_the_footer_row_alone() {
        for (width, height) in [(40, 16), (80, 24), (100, 30)] {
            let rect = help_rect(width, height);
            assert!(rect.y + rect.height < height, "help covers the footer");
            assert!(rect.height > 0 && rect.width > 0);
            assert!(rect.x + rect.width <= width);
            assert!(help_capacity(rect) >= 9, "help body too short at {height}");
        }
    }

    #[test]
    fn the_help_body_reaches_its_last_row() {
        let help = Help {
            groups: vec![
                (
                    "Vault",
                    vec![("y", "copy the password"), ("o", "copy the code")],
                ),
                ("Sync", vec![("r", "refresh")]),
            ],
            scroll: usize::MAX,
        };
        let rect = help_rect(40, 16);
        let lines = help_lines(&help);
        let skip = help
            .scroll
            .min(lines.len().saturating_sub(help_capacity(rect)));
        let painted = lines.iter().skip(skip).take(help_capacity(rect)).count();
        assert_eq!(painted, lines.len(), "the last help row is unreachable");
    }

    #[test]
    fn the_palette_grows_on_a_short_terminal() {
        let tall = palette_rect(100, 30);
        assert_eq!(tall.height, 18);
        assert!(tall.y + tall.height <= 30);
        let short = palette_rect(40, 16);
        assert!(short.height >= 8);
        assert!(short.y + short.height <= 16);
        assert_eq!(short.x, (40 - short.width) / 2);
        let (_, visible) = palette_dialog(40, 16);
        assert!(visible >= 4, "the dialog shows {visible} rows");
    }

    #[test]
    fn the_help_key_column_narrows_at_40_columns() {
        let rect = help_rect(40, 16);
        let key = help_key_width(40);
        assert_eq!(key, 13);
        let summary = rect.width.saturating_sub(key + 6) as usize;
        assert!(summary >= 19, "only {summary} cells for the summary");
        assert_eq!(help_key_width(60), 17);
        let cut = truncate("unwind one layer before the dialog closes", summary);
        assert_eq!(cut.chars().count(), summary);
        assert!(cut.ends_with('…'));
    }

    #[test]
    fn the_palette_empty_state_starts_at_the_title_column() {
        let palette = Palette {
            rows: vec![Line::item("command", "does a thing")],
            selected: 0,
            empty: "No results found".into(),
        };
        let (rect, _) = palette_dialog(40, 16);
        let (_, row) = palette_row_rects(40, 16, &palette)[0];
        assert_eq!(rect.x + PALETTE_INSET + 2, row.x + 2);
    }

    #[test]
    fn the_overflow_marker_points_right_and_leaves_a_rect() {
        let browser = tabbed_browser();
        let layout = browser_layout(40, 24, &browser);
        let hidden = browser.tabs.len() - layout.tabs.len();
        assert_eq!(hidden, 2, "the fixture strip should overflow at 40 cells");
        let marker = layout.marker.expect("a marker rect");
        assert_eq!(marker.y, 0);
        assert_eq!(marker.height, 1);
        assert!(marker.x + marker.width <= 40);
        assert_eq!(
            marker.x,
            layout.tabs.last().map(|tab| tab.x + tab.width).unwrap()
        );
        assert_eq!(overflow_label(hidden).chars().count() as u32, marker.width);
        assert!(overflow_label(hidden).trim_start().starts_with('›'));
        assert!(browser_layout(80, 24, &browser).marker.is_none());
    }

    fn paint_page(model: PageModel, width: u16, height: u16) -> Vec<String> {
        let app = TestApp::new(width, height);
        let (view, handle) = PageView::new(&app, &Tokens::fallback());
        view.height(Length::Cells(f32::from(height.saturating_sub(1))));
        app.root().add(&view);
        handle.set(model);
        app.render().text().lines().map(str::to_string).collect()
    }

    fn dashboard_model(heading: &str) -> PageModel {
        PageModel {
            page: Some(Page::Dashboard),
            home: dashboard_home(heading),
            ..PageModel::default()
        }
    }

    #[test]
    fn the_dashboard_paints_the_heading_and_a_row_on_a_short_page() {
        for (width, height, heading) in [(60u16, 20u16, "Recent"), (40, 16, "Results")] {
            let text = paint_page(dashboard_model(heading), width, height);
            let block = text
                .iter()
                .position(|row| row.contains(heading))
                .unwrap_or_else(|| panic!("{heading} not painted at {width}x{height}: {text:#?}"));
            assert!(
                block < usize::from(height - 1),
                "the heading fell on the footer row at {width}x{height}: {text:#?}"
            );
            assert!(
                text.iter().skip(block).any(|row| row.contains("item 0")),
                "no result row at {width}x{height}: {text:#?}"
            );
        }
    }

    #[test]
    fn the_palette_paints_its_last_row_with_the_bar_inside_the_dialog() {
        let palette = Palette {
            rows: (0..40)
                .map(|index| Line::item(format!("command {index}"), "does a thing"))
                .collect(),
            selected: 39,
            empty: String::new(),
        };
        let mut model = dashboard_model("Recent");
        model.palette = Some(palette);
        let text = paint_page(model, 40, 16);
        let row = text
            .iter()
            .find(|row| row.contains("command 39"))
            .unwrap_or_else(|| panic!("the last command is not painted: {text:#?}"));
        let (rect, _) = palette_dialog(40, 16);
        let track_x = (rect.x + rect.width - 2) as usize;
        assert!(track_x + 1 < (rect.x + rect.width) as usize);
        let cell = row.chars().nth(track_x).unwrap_or(' ');
        assert!(
            cell == '│' || cell == '┃',
            "no scrollbar inside the dialog on {row:?}"
        );
    }

    #[test]
    fn the_palette_blanks_the_page_beside_its_rows() {
        let mut home = dashboard_home("Recent");
        home.counts = vec![
            "3 logins   1 notes   1 wi-fi   0 passkeys   1 groups   0 trash   2 pending".into(),
        ];
        let mut model = PageModel {
            page: Some(Page::Dashboard),
            home,
            ..PageModel::default()
        };
        model.palette = Some(Palette {
            rows: vec![Line::item("command", "does a thing")],
            selected: 0,
            empty: String::new(),
        });
        let text = paint_page(model, 100, 30);
        let (rect, _) = palette_dialog(100, 30);
        for row in text.iter().skip(rect.y as usize).take(rect.height as usize) {
            let left: String = row.chars().take(rect.x as usize).collect();
            let right: String = row.chars().skip((rect.x + rect.width) as usize).collect();
            assert!(
                left.trim().is_empty() && right.trim().is_empty(),
                "page text sits against the dialog edge: {row:?}"
            );
        }
    }

    #[test]
    fn the_palette_empty_state_lines_up_with_the_title_column() {
        let mut model = dashboard_model("Recent");
        model.palette = Some(Palette {
            rows: Vec::new(),
            selected: 0,
            empty: "No results found".into(),
        });
        let text = paint_page(model, 40, 16);
        let line = text
            .iter()
            .find(|row| row.contains("No results found"))
            .unwrap_or_else(|| panic!("the empty state is not painted: {text:#?}"));
        let (rect, _) = palette_dialog(40, 16);
        assert_eq!(
            line.find("No results found"),
            Some((rect.x + PALETTE_INSET + 2) as usize),
            "{line:?}"
        );
    }
}
