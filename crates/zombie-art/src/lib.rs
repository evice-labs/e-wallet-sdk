// SPDX-License-Identifier: MIT OR Apache-2.0
//! Draws the picture of a Zombies NFT from its prompt.
//!
//! A Zombies copy has no stored picture: the prompt recorded on LEZ is what it is made from, and
//! the same prompt always gives the same 80 x 80 squares. This is the painter of the Zombies app.
//! Its rules and tables must never change, or people's NFTs would look different.

use std::io::Read;
use std::sync::OnceLock;

/// Squares a side.
pub const SIDE: usize = 80;
/// The most characters [`draw`] reads; the rest is ignored. A prompt has at most 120, and [`tidy`]
/// can make that longer ("3" becomes "three"), but never this long.
pub const MAX_TEXT: usize = 1024;

/// The words of a prompt as the painter reads them: a-z and single spaces. Prompts with the same
/// words are the same zombie.
#[must_use]
pub fn tidy(typed: &str) -> String {
    let lower: Vec<char> = typed
        .to_lowercase()
        .chars()
        .filter(|c| !matches!(c, '\'' | '’'))
        .collect();
    let word = |c: Option<&char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_');
    let mut text = String::new();
    let mut i = 0;
    while i < lower.len() {
        if lower[i] == '3' && !(i > 0 && word(lower.get(i - 1))) {
            let mut j = i + 1;
            while lower.get(j).is_some_and(|c| c.is_whitespace()) {
                j += 1;
            }
            if lower.get(j) == Some(&'-') {
                j += 1;
            }
            if lower.get(j) == Some(&'d') && !word(lower.get(j + 1)) {
                text.push_str("threed");
                i = j + 1;
                continue;
            }
        }
        match lower[i] {
            '0' => text.push_str(" no "),
            '1' => text.push_str(" one "),
            '2' => text.push_str(" two "),
            '3' => text.push_str(" three "),
            c if c.is_ascii_lowercase() => text.push(c),
            _ => text.push(' '),
        }
        i += 1;
    }
    text.split_ascii_whitespace().collect::<Vec<_>>().join(" ")
}

/// The tail: 6,400 numbers under 32, worked out from the words.
fn tail(words: &str) -> impl Iterator<Item = usize> {
    let mut s = 0xcbf2_9ce4_8422_2325_u64;
    for b in words.bytes().chain(*b"#1") {
        s = (s ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
    }
    (0..SIDE * SIDE).map(move |_| {
        s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = (s ^ (s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) >> 59) as usize
    })
}

const NONE: usize = 65535;

struct Data(Vec<u8>);
static DATA: OnceLock<Data> = OnceLock::new();

fn data() -> &'static Data {
    DATA.get_or_init(|| {
        let mut all = Vec::new();
        flate2::read::GzDecoder::new(&include_bytes!("../assets/paint.dat.gz")[..])
            .read_to_end(&mut all)
            .expect("the painter's tables are whole");
        Data(all)
    })
}

impl Data {
    fn b1(&self, i: usize) -> usize {
        self.0[i] as usize
    }
    fn b2(&self, i: usize) -> usize {
        self.b1(i) | (self.b1(i + 1) << 8)
    }
    fn b4(&self, i: usize) -> usize {
        self.b2(i) | (self.b2(i + 2) << 16)
    }
    fn part(&self, n: usize) -> usize {
        self.b4(4 + n * 4)
    }

    /// What a word means (a token), or NONE.
    fn meaning(&self, word: &[u8]) -> usize {
        let s = self.part(0);
        let n = self.b4(s);
        let (offs, toks) = (s + 4, s + 4 + (n + 1) * 4);
        let text = toks + n * 2;
        let (mut lo, mut hi) = (0, n);
        while lo < hi {
            let m = (lo + hi) / 2;
            match self.0[text + self.b4(offs + m * 4)..text + self.b4(offs + m * 4 + 4)].cmp(word) {
                std::cmp::Ordering::Equal => return self.b2(toks + m * 2),
                std::cmp::Ordering::Less => lo = m + 1,
                std::cmp::Ordering::Greater => hi = m,
            }
        }
        NONE
    }
    fn flag(&self, t: usize, bit: usize) -> bool {
        t != NONE && self.b1(self.part(1) + t) & bit != 0
    }
    fn joined(&self, m: usize, n: usize) -> usize {
        let s = self.part(2);
        (0..self.b4(s))
            .map(|i| s + 4 + i * 6)
            .find(|&p| self.b2(p) == m && self.b2(p + 2) == n)
            .map_or(NONE, |p| self.b2(p + 4))
    }

    /// Tokens of the words, with colours, sizes and numbers joined to the next thing.
    fn tokens(&self, words: &str) -> Vec<usize> {
        let t: Vec<usize> = words
            .split(' ')
            .filter(|w| w.len() > 1)
            .map(|w| self.meaning(w.as_bytes()))
            .filter(|&k| !self.flag(k, 8))
            .collect();
        let mut o = Vec::new();
        for i in 0..t.len() {
            let mut mine = t[i];
            if self.flag(mine, 1) {
                for &next in t[i + 1..].iter().take(3) {
                    let two = if next == NONE {
                        NONE
                    } else {
                        self.joined(t[i], next)
                    };
                    if two != NONE {
                        mine = two;
                        break;
                    }
                    if !self.flag(next, 1) {
                        break;
                    }
                }
            }
            if !self.flag(mine, 8) {
                o.push(mine);
            }
        }
        // "no" before a thing takes the next things away too.
        for i in 0..o.len() {
            if self.flag(o[i], 16) {
                for g in 1..=3.min(i) {
                    let p = o[i - g];
                    if self.flag(p, 2) || self.flag(p, 4) {
                        o[i] = NONE;
                        break;
                    }
                    if !self.flag(p, 1) {
                        break;
                    }
                }
            }
        }
        o
    }

    /// The version of every slot: what the words ask for, else what the tail picks.
    fn choose(&self, toks: &[usize], q: &[usize]) -> Vec<usize> {
        let s = self.part(5);
        let n = self.b1(s);
        let (mut strength, mut wanted) = (vec![9; n], vec![NONE; n]);
        let ps = self.part(3);
        let list = ps + (self.b4(self.part(14)) + 1) * 2;
        for &t in toks.iter().filter(|&&t| t != NONE) {
            for p in self.b2(ps + t * 2)..self.b2(ps + t * 2 + 2) {
                let a = list + p * 4;
                let slot = self.b1(a + 1);
                if wanted[slot] == NONE || self.b1(a) <= strength[slot] {
                    strength[slot] = self.b1(a);
                    wanted[slot] = self.b2(a + 2);
                }
            }
        }
        let sets = self.part(4);
        let members = sets + 4 + (self.b4(sets) + 1) * 2;
        let mut v: Vec<usize> = (0..n)
            .map(|i| {
                let a = s + 1 + i * 5;
                let x = q[self.b1(a)];
                let (many, kind, gate) = (self.b1(a + 1), self.b1(a + 2), self.b1(a + 3));
                if wanted[i] != NONE {
                    let (from, to) = (
                        self.b2(sets + 4 + wanted[i] * 2),
                        self.b2(sets + 6 + wanted[i] * 2),
                    );
                    self.b1(members + from + x % (to - from))
                } else if gate != 255 && q[gate] >= self.b1(a + 4) {
                    many - 1
                } else if many == 64 {
                    x + 32 * (q[self.b1(a) + 1] & 1)
                } else if kind == 2 {
                    self.b1(s + 1 + n * 5 + x)
                } else if kind == 1 {
                    if x < 12 { x + 12 } else { x }
                } else {
                    x % many
                }
            })
            .collect();
        let f = self.part(6);
        let mut at = f + 1;
        for _ in 0..self.b1(f) {
            let size = self.b1(at + 4);
            let hit = (0..size).any(|m| self.b1(at + 5 + m) == v[self.b1(at)]);
            let slot = self.b1(at + 1);
            if hit && (self.b1(at + 3) == 1 || wanted[slot] == NONE) {
                v[slot] = self.b1(at + 2);
            }
            at += 5 + size;
        }
        v
    }

    /// Where a piece's box is: x, y, width, height and its first square.
    fn piece(&self, kind: usize, version: usize) -> [usize; 5] {
        let k = self.part(11);
        let b = self.part(12) + (self.b2(k + 2 + self.b1(k + 1) + kind * 2) + version) * 8;
        [
            self.b1(b),
            self.b1(b + 1),
            self.b1(b + 2),
            self.b1(b + 3),
            self.part(13) + self.b4(b + 4),
        ]
    }

    /// The painted parts over each other: what is on each square (material * 6 + shade).
    fn stack(&self, v: &[usize]) -> Vec<u8> {
        let kinds = self.part(11);
        let mut im = vec![0_u8; SIDE * SIDE];
        for l in 0..self.b1(kinds + 1) {
            let kind = self.b1(kinds + 2 + l);
            let [x0, y0, w, h, from] = self.piece(kind, v[kind]);
            for y in 0..h {
                for x in 0..w {
                    let p = self.0[from + y * w + x];
                    if p != 255 {
                        im[(y0 + y) * SIDE + x0 + x] = p;
                    }
                }
            }
        }
        im
    }

    fn paint(&self, v: &[usize], q: &[usize]) -> Vec<u8> {
        let groups = self.part(7);
        let slot0 = self.b1(groups + 23);
        let pal = self.part(8);
        let im = self.stack(v);
        let over = [13, 14, 15].map(|kind| self.piece(kind, v[kind]));
        let square = |[x0, y0, w, h, from]: [usize; 5], x: usize, y: usize| {
            if x < x0 || y < y0 || x >= x0 + w || y >= y0 + h {
                0
            } else {
                self.b1(from + (y - y0) * w + x - x0)
            }
        };
        let blood = self.splatter(v[self.b1(groups + 24)], q);
        let gore = pal + v[slot0 + self.b1(groups + 16)] * 414 + 288;
        let mut out = Vec::with_capacity(SIDE * SIDE * 3);
        for y in 0..SIDE {
            for x in 0..SIDE {
                let i = y * SIDE + x;
                let (mut m, mut s) = (im[i] as usize / 6, im[i] as usize % 6);
                if m == 3 {
                    match square(over[0], x, y) {
                        1 => m = 4,
                        2 => {
                            m = 8;
                            s /= 2
                        }
                        3 => m = 7,
                        4 => m = 1,
                        _ => {}
                    }
                }
                if m == 1 && square(over[1], x, y) == 1 {
                    m = 2;
                }
                if !matches!(m, 0 | 9 | 10 | 12 | 14 | 15) && square(over[2], x, y) == 1 {
                    m = 16;
                    s = s.saturating_sub(1);
                }
                let c = match blood[(y / 2) * 40 + x / 2] {
                    1 => gore + 9,
                    2 => gore + 3,
                    _ => pal + v[slot0 + self.b1(groups + m)] * 414 + (m * 6 + s) * 3,
                };
                out.extend_from_slice(&self.0[c..c + 3]);
            }
        }
        out
    }

    /// The small diffusion model: every spot starts undecided and settles over eight steps, from its four neighbours and the tail.
    fn splatter(&self, level: usize, q: &[usize]) -> Vec<u8> {
        let mut g = vec![0_u8; 1600];
        if level == 0 {
            return g;
        }
        let (zone, odds) = (self.part(9), self.part(10));
        for (i, spot) in g.iter_mut().enumerate() {
            if self.0[zone + i] > 0 {
                *spot = 3;
            }
        }
        for step in 0..8 {
            let before = g.clone();
            for y in 1..39 {
                for x in 1..39 {
                    let i = y * 40 + x;
                    let z = self.b1(zone + i);
                    let row = (2 * y + 1) * 80 + 2 * x;
                    if z > 0 && q[row] >> 2 == step {
                        let near = [g[i - 1], before[i - 40], g[i + 1], before[i + 40]]
                            .iter()
                            .fold(0, |n, &c| n * 4 + c as usize);
                        g[i] = self.0
                            [odds + (((level - 1) * 2 + z - 1) * 256 + near) * 32 + q[row + 1]];
                    }
                }
            }
        }
        g
    }
}

/// Draws a prompt, or its [`tidy`] words: [`SIDE`] x [`SIDE`] squares of RGB, row by row from the top.
#[must_use]
pub fn draw(prompt: &str) -> Vec<u8> {
    let short: String = prompt.chars().take(MAX_TEXT).collect();
    let words = tidy(&short);
    let d = data();
    let q: Vec<usize> = tail(&words).collect();
    let v = d.choose(&d.tokens(&words), &q);
    d.paint(&v, &q)
}
