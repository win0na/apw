//! Screen-space hit testing for the painted page.
//!
//! The body is one custom painter, so the only way a click can reach a row is a
//! map built from the same geometry the painter used. The app rebuilds the map
//! whenever it repaints and sends the hit to the same method a key would call.

/// What the pointer landed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Click {
    Prompt,
    Tab(usize),
    ListRow(usize),
    RecentRow(usize),
    DetailField(usize),
    PaletteRow(usize),
    PaletteGroup(usize),
    HelpRow(usize),
    DialogAction(usize),
    Scrim,
    Toast,
}

/// A rectangle in screen cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl Region {
    pub fn new(x: u16, y: u16, width: u16, height: u16) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    pub fn contains(self, x: u16, y: u16) -> bool {
        x >= self.x
            && x < self.x.saturating_add(self.width)
            && y >= self.y
            && y < self.y.saturating_add(self.height)
    }

    /// Which row of a list a point is on, if any.
    pub fn row(self, x: u16, y: u16) -> Option<usize> {
        if !self.contains(x, y) {
            return None;
        }
        Some(usize::from(y - self.y))
    }
}

/// Regions in paint order; a later region wins where they overlap.
#[derive(Clone, Default, Debug)]
pub struct HitMap {
    regions: Vec<(Region, Click)>,
}

impl HitMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.regions.clear();
    }

    pub fn push(&mut self, region: Region, click: Click) {
        if region.width > 0 && region.height > 0 {
            self.regions.push((region, click));
        }
    }

    /// A list region with one clickable row per index.
    pub fn push_rows(&mut self, region: Region, count: usize, click: impl Fn(usize) -> Click) {
        for index in 0..count {
            let row = Region::new(
                region.x,
                region.y.saturating_add(index as u16),
                region.width,
                1,
            );
            self.push(row, click(index));
        }
    }

    /// A one-row band split into equal-width cells, for a dialog footer whose
    /// actions are laid out left to right. The last cell takes the remainder so
    /// the band is filled exactly; a band narrower than the action count gives
    /// each action one cell and drops the extra ones.
    pub fn push_columns(&mut self, region: Region, count: usize, click: impl Fn(usize) -> Click) {
        if count == 0 || region.width == 0 || region.height == 0 {
            return;
        }
        let cells = count.min(usize::from(region.width));
        let width = region.width / cells as u16;
        for index in 0..cells {
            let offset = width.saturating_mul(index as u16);
            let cell_width = if index + 1 == cells {
                region.width.saturating_sub(offset)
            } else {
                width
            };
            self.push(
                Region::new(region.x.saturating_add(offset), region.y, cell_width, 1),
                click(index),
            );
        }
    }

    pub fn hit(&self, x: u16, y: u16) -> Option<Click> {
        self.regions
            .iter()
            .rev()
            .find(|(region, _)| region.contains(x, y))
            .map(|(_, click)| *click)
    }

    pub fn is_empty(&self) -> bool {
        self.regions.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_point_hits_the_last_region_that_covers_it() {
        let mut map = HitMap::new();
        map.push(Region::new(0, 0, 10, 5), Click::Prompt);
        map.push(Region::new(2, 2, 4, 1), Click::ListRow(3));
        assert_eq!(map.hit(2, 2), Some(Click::ListRow(3)));
        assert_eq!(map.hit(0, 0), Some(Click::Prompt));
        assert_eq!(map.hit(20, 20), None);
    }

    #[test]
    fn rows_are_one_cell_tall() {
        let mut map = HitMap::new();
        map.push_rows(Region::new(3, 5, 20, 3), 3, Click::PaletteRow);
        assert_eq!(map.hit(5, 5), Some(Click::PaletteRow(0)));
        assert_eq!(map.hit(5, 7), Some(Click::PaletteRow(2)));
        assert_eq!(map.hit(5, 8), None);
    }

    #[test]
    fn contains_excludes_the_far_edges() {
        let region = Region::new(4, 4, 3, 2);
        assert!(region.contains(4, 4));
        assert!(region.contains(6, 5));
        assert!(!region.contains(7, 5));
        assert!(!region.contains(4, 6));
    }

    #[test]
    fn a_later_region_covers_an_earlier_one() {
        let mut map = HitMap::new();
        map.push(Region::new(0, 0, 40, 20), Click::Scrim);
        map.push(Region::new(10, 5, 20, 10), Click::PaletteRow(4));
        assert_eq!(map.hit(15, 6), Some(Click::PaletteRow(4)));
        assert_eq!(map.hit(2, 2), Some(Click::Scrim));
    }

    #[test]
    fn columns_split_a_footer_band_equally() {
        let mut map = HitMap::new();
        map.push_columns(Region::new(0, 30, 30, 1), 3, Click::DialogAction);
        assert_eq!(map.hit(0, 30), Some(Click::DialogAction(0)));
        assert_eq!(map.hit(9, 30), Some(Click::DialogAction(0)));
        assert_eq!(map.hit(10, 30), Some(Click::DialogAction(1)));
        assert_eq!(map.hit(19, 30), Some(Click::DialogAction(1)));
        assert_eq!(map.hit(20, 30), Some(Click::DialogAction(2)));
        assert_eq!(map.hit(29, 30), Some(Click::DialogAction(2)));
        assert_eq!(map.hit(30, 30), None);
        assert_eq!(map.hit(0, 31), None);
    }

    #[test]
    fn the_last_column_takes_the_remainder() {
        let mut map = HitMap::new();
        map.push_columns(Region::new(5, 2, 31, 1), 3, Click::DialogAction);
        assert_eq!(map.hit(5, 2), Some(Click::DialogAction(0)));
        assert_eq!(map.hit(14, 2), Some(Click::DialogAction(0)));
        assert_eq!(map.hit(15, 2), Some(Click::DialogAction(1)));
        assert_eq!(map.hit(24, 2), Some(Click::DialogAction(1)));
        assert_eq!(map.hit(25, 2), Some(Click::DialogAction(2)));
        assert_eq!(map.hit(35, 2), Some(Click::DialogAction(2)));
        assert_eq!(map.hit(36, 2), None);
    }

    #[test]
    fn scrolled_rows_keep_their_index_relative_to_the_band() {
        let mut map = HitMap::new();
        map.push_rows(Region::new(4, 10, 18, 3), 2, Click::HelpRow);
        assert_eq!(map.hit(4, 10), Some(Click::HelpRow(0)));
        assert_eq!(map.hit(4, 11), Some(Click::HelpRow(1)));
        assert_eq!(map.hit(4, 12), None);
    }

    #[test]
    fn zero_size_regions_are_dropped() {
        let mut map = HitMap::new();
        map.push(Region::new(0, 0, 0, 3), Click::Toast);
        assert!(map.is_empty());

        map.push_columns(Region::new(0, 0, 0, 1), 3, Click::DialogAction);
        map.push_columns(Region::new(0, 0, 9, 0), 3, Click::DialogAction);
        map.push_columns(Region::new(0, 0, 9, 1), 0, Click::DialogAction);
        assert!(map.is_empty());
    }
}
