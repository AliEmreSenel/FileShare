//! Which of very many something is so for, if that's few of them or nearly all.

use crate::store::Bitmap;

/// So many have a place of their own in memory, once they aren't all the same.
const PAGE: u64 = if cfg!(test) { 64 } else { 1 << 15 };

#[derive(Clone, Debug, Default)]
enum Page {
    #[default]
    None,
    Some(Box<Bitmap>),
    All,
}

/// Like a [`Bitmap`], but it only takes room where it's mixed: each of the
/// others in a group has some of these for all chunks there are.
#[derive(Clone, Debug, Default)]
pub(super) struct Marks {
    len: u64,
    ones: u64,
    pages: Vec<Page>,
}

impl Marks {
    pub fn new(len: u64) -> Self {
        let pages = vec![Page::None; len.div_ceil(PAGE) as usize];
        let ones = 0;
        Self { len, ones, pages }
    }
    pub fn len(&self) -> u64 {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn count(&self) -> u64 {
        self.ones
    }
    pub fn get(&self, i: u64) -> bool {
        match self.pages.get((i / PAGE) as usize) {
            None | Some(Page::None) => false,
            Some(Page::Some(page)) => page.get(i % PAGE),
            Some(Page::All) => i < self.len,
        }
    }
    /// The pages with `start` up to, not including, `end`, and which part of
    /// each that is.
    fn within(&self, start: u64, end: u64) -> impl Iterator<Item = (usize, u64, u64)> {
        let end = end.min(self.len);
        let pages = (start / PAGE..end.div_ceil(PAGE)).map(move |p| {
            let [from, to] = [start, end].map(|at| at.clamp(p * PAGE, p * PAGE + PAGE) - p * PAGE);
            (p as usize, from, to)
        });
        pages.filter(|(_, from, to)| from < to)
    }
    fn size(&self, page: usize) -> u64 {
        (self.len - page as u64 * PAGE).min(PAGE)
    }
    fn page(&self, page: usize) -> Bitmap {
        let mut all = Bitmap::new(self.size(page));
        match &self.pages[page] {
            Page::None => {}
            Page::Some(page) => return (**page).clone(),
            Page::All => all.set_range(0, PAGE),
        }
        all
    }
    fn count_page(&self, page: usize) -> u64 {
        match &self.pages[page] {
            Page::None => 0,
            Page::Some(page) => page.count(),
            Page::All => self.size(page),
        }
    }
    fn change(&mut self, page: usize, how: impl FnOnce(&mut Bitmap)) {
        self.ones -= self.count_page(page);
        let mut is = match std::mem::take(&mut self.pages[page]) {
            Page::Some(is) => is,
            was => {
                self.pages[page] = was;
                Box::new(self.page(page))
            }
        };
        how(&mut is);
        self.ones += is.count();
        self.pages[page] = match is.count() {
            0 => Page::None,
            _ if is.is_full() => Page::All,
            _ => Page::Some(is),
        };
    }
    /// Set all from `start` up to, not including, `end`.
    pub fn set_range(&mut self, start: u64, end: u64) {
        for (p, from, to) in self.within(start, end) {
            if !matches!(self.pages[p], Page::All) {
                self.change(p, |page| page.set_range(from, to));
            }
        }
    }
    pub fn clear_range(&mut self, start: u64, end: u64) {
        for (p, from, to) in self.within(start, end) {
            if !matches!(self.pages[p], Page::None) {
                self.change(p, |page| page.clear_range(from, to));
            }
        }
    }
    /// Also those that are in one, but not in another.
    pub fn set_from(&mut self, one: &Self, not: &Self) {
        for p in 0..self.pages.len().min(one.pages.len()) {
            let has = not.pages.get(p);
            if matches!(one.pages[p], Page::None) || matches!(has, Some(Page::All)) {
                continue;
            }
            let has = has.map_or(Bitmap::default(), |_| not.page(p));
            self.change(p, |page| page.set_from(&one.page(p), &has));
        }
    }
    /// Whether one of them isn't in `other`.
    pub fn has_more(&self, other: &Self) -> bool {
        (0..self.pages.len()).any(|p| match (&self.pages[p], other.pages.get(p)) {
            (Page::None, _) | (_, Some(Page::All)) => false,
            (_, None | Some(Page::None)) => true,
            _ => (self.page(p)).has_more_in(Some(&other.page(p)), 0, PAGE),
        })
    }
    /// How many there are from `start` up to, not including, `end`.
    pub fn count_in(&self, start: u64, end: u64) -> u64 {
        let count = |(p, from, to)| match &self.pages[p] {
            Page::None => 0,
            Page::Some(page) => page.count_in(from, to),
            Page::All => to - from,
        };
        self.within(start, end).map(count).sum()
    }
    /// The first at or after `from` that isn't set.
    pub fn next_missing(&self, from: u64) -> Option<u64> {
        self.within(from, self.len)
            .find_map(|(p, from, _)| match &self.pages[p] {
                Page::None => Some(p as u64 * PAGE + from),
                Page::Some(page) => Some(p as u64 * PAGE + page.next_missing(from)?),
                Page::All => None,
            })
    }
    /// For tests: those that are set.
    #[cfg(test)]
    pub fn ones(&self) -> Vec<u64> {
        (0..self.len).filter(|i| self.get(*i)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// It's the same as a bitmap, whatever is done with it, and takes no room
    /// where all are the same.
    #[test]
    fn it_is_a_bitmap() {
        let mut last = 1u64;
        let mut dice = |sides: u64| {
            last ^= last << 13;
            last ^= last >> 7;
            last ^= last << 17;
            last % sides
        };
        for len in [0, 1, 63, 64, 65, 130, 200] {
            let mut all = [(); 3].map(|_| (Marks::new(len), Bitmap::new(len)));
            for _ in 0..3000 {
                let [mut a, mut b] = [0; 2].map(|_| dice(len + 9));
                if a > b {
                    std::mem::swap(&mut a, &mut b);
                }
                let n = dice(3) as usize;
                match dice(5) {
                    0 | 1 => (all[n].0.set_range(a, b), all[n].1.set_range(a, b)),
                    2 | 3 => (all[n].0.clear_range(a, b), all[n].1.clear_range(a, b)),
                    _ => {
                        let [one, not] = [(n + 1) % 3, (n + 2) % 3].map(|n| all[n].clone());
                        all[n].0.set_from(&one.0, &not.0);
                        (all[n].1.set_from(&one.1, &not.1), ())
                    }
                };
                let (marks, is) = &all[n];
                assert_eq!(marks.ones(), Vec::from_iter(is.ones()));
                assert_eq!(marks.count(), is.count());
                assert_eq!(marks.count_in(a, b), is.count_in(a, b));
                assert_eq!(marks.next_missing(a), is.next_missing(a));
                let other = &all[(n + 1) % 3];
                let more = is.has_more_in(Some(&other.1), 0, len);
                assert_eq!(marks.has_more(&other.0), more);
                for (p, page) in marks.pages.iter().enumerate() {
                    let n = marks.count_page(p);
                    let mixed = n > 0 && n < marks.size(p);
                    assert_eq!(matches!(page, Page::Some(_)), mixed);
                }
            }
        }
    }
}
