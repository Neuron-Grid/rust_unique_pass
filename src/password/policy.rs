use clap::{Args, ValueEnum};

use crate::{GenerationError, Result};

const AMBIGUOUS: [char; 5] = ['0', 'O', '1', 'I', 'l'];

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum CharacterClass {
    Numbers,
    Uppercase,
    Lowercase,
    Symbols,
}

impl CharacterClass {
    const fn index(self) -> usize {
        match self {
            Self::Numbers => 0,
            Self::Uppercase => 1,
            Self::Lowercase => 2,
            Self::Symbols => 3,
        }
    }
}

#[derive(Args, Default)]
pub(crate) struct PolicyArgs {
    #[arg(long)]
    pub(crate) ascii_only: bool,
    #[arg(long, value_name = "CHARS")]
    pub(crate) exclude_chars: Option<String>,
    #[arg(long)]
    pub(crate) exclude_ambiguous: bool,
    #[arg(long, value_name = "COUNT")]
    pub(crate) min_numbers: Option<usize>,
    #[arg(long, value_name = "COUNT")]
    pub(crate) min_uppercase: Option<usize>,
    #[arg(long, value_name = "COUNT")]
    pub(crate) min_lowercase: Option<usize>,
    #[arg(long, value_name = "COUNT")]
    pub(crate) min_symbols: Option<usize>,
    #[arg(long, value_name = "BYTES")]
    pub(crate) max_bytes: Option<usize>,
    #[arg(long, value_name = "COUNT")]
    pub(crate) max_consecutive: Option<usize>,
    #[arg(long, value_enum, value_name = "CLASS")]
    pub(crate) first_class: Option<CharacterClass>,
    #[arg(long, value_enum, value_name = "CLASS")]
    pub(crate) last_class: Option<CharacterClass>,
}

// The three ASCII classes each have an exclusive and a shared (custom symbol)
// bucket. Symbols outside those classes have one bucket per UTF-8 width.
const MAX_GROUPS: usize = 3 * 2 + 4;

struct Group {
    chars: Vec<char>,
    width: usize,
    classes: [bool; 4],
}

pub(crate) struct Policy {
    groups: Vec<Group>,
    minimums: [usize; 4],
    max_bytes: usize,
    max_run: usize,
    first: Option<usize>,
    last: Option<usize>,
    len: usize,
}

// The shuffle path draws once per nonempty required set, then from the full alphabet.
pub(super) fn needs_byte_limit(len: usize, all: &[char], req: &[Vec<char>]) -> bool {
    if len <= crate::MAX_PASSWORD_BYTES / 4 {
        return false;
    }
    let widest = |set: &[char]| set.iter().map(|c| c.len_utf8()).max().unwrap_or(0);
    let mut free = len;
    let mut bytes = 0;
    for set in req.iter().filter(|s| !s.is_empty()) {
        free = free.saturating_sub(1);
        bytes += widest(set);
    }
    bytes + free * widest(all) > crate::MAX_PASSWORD_BYTES
}

impl PolicyArgs {
    pub(crate) fn prepare(
        &self,
        len: usize,
        all: &mut Vec<char>,
        req: &mut [Vec<char>],
        classes: &[usize],
    ) -> Result<Option<Policy>> {
        if !(2..=crate::MAX_PASSWORD_CHARS).contains(&len)
            || classes.len() != req.len()
            || classes.iter().any(|&id| id >= 4)
        {
            return Err(invalid("invalid character class configuration"));
        }
        if let Some(excluded) = &self.exclude_chars {
            crate::cli::validate_symbols_set(excluded).map_err(GenerationError::InvalidCharset)?;
        }
        let keep = |ch: &char| {
            (!self.ascii_only || ch.is_ascii())
                && !self.exclude_chars.as_ref().is_some_and(|s| s.contains(*ch))
                && !(self.exclude_ambiguous && AMBIGUOUS.contains(ch))
        };
        all.retain(keep);
        let mut minimums = [
            self.min_numbers,
            self.min_uppercase,
            self.min_lowercase,
            self.min_symbols,
        ]
        .map(|v| v.unwrap_or(0));
        let mut constrained = minimums.map(|n| n > 0);
        for class in [self.first_class, self.last_class].into_iter().flatten() {
            constrained[class.index()] = true;
        }
        for (set, &id) in req.iter_mut().zip(classes) {
            set.retain(keep);
            if set.is_empty() {
                return Err(invalid("empty required class after exclusions"));
            }
            minimums[id] = minimums[id].max(1);
        }
        if !constrained.contains(&true)
            && self.max_bytes.is_none()
            && self.max_consecutive.is_none()
            && !needs_byte_limit(len, all, req)
        {
            return Ok(None);
        }
        let max_bytes = self.max_bytes.unwrap_or(crate::MAX_PASSWORD_BYTES);
        if !(len..=crate::MAX_PASSWORD_BYTES).contains(&max_bytes)
            || self.max_consecutive == Some(0)
            || minimums.iter().any(|&count| count > len)
        {
            return Err(invalid("invalid policy limit"));
        }

        let mut groups: Vec<Group> = Vec::new();
        for &ch in all.iter() {
            let mut mask = [false; 4];
            for (set, &id) in req.iter().zip(classes) {
                mask[id] = set.contains(&ch);
            }
            if mask[3] && (0..3).any(|i| mask[i] && (constrained[i] || constrained[3])) {
                return Err(invalid("ambiguous custom symbol in constrained class"));
            }
            let width = ch.len_utf8();
            if let Some(group) = groups
                .iter_mut()
                .find(|g| g.classes == mask && g.width == width)
            {
                group.chars.push(ch);
            } else {
                groups.push(Group {
                    chars: vec![ch],
                    width,
                    classes: mask,
                });
            }
        }
        if groups.len() > MAX_GROUPS {
            return Err(invalid("unexpected class overlap"));
        }
        // Cheapest first. An overlapping ASCII symbol can meet both legacy requirements.
        groups.sort_unstable_by_key(|g| (g.width, !g.classes[3]));
        let policy = Policy {
            groups,
            minimums,
            max_bytes,
            max_run: self.max_consecutive.unwrap_or(len).min(len - 1),
            first: self.first_class.map(CharacterClass::index),
            last: self.last_class.map(CharacterClass::index),
            len,
        };
        if !policy
            .groups
            .iter()
            .enumerate()
            .any(|(id, _)| policy.step(policy.start(), id, false).is_some())
        {
            return Err(invalid("password policy cannot be satisfied"));
        }
        Ok(Some(policy))
    }
}

#[derive(Clone, Copy)]
struct Remaining {
    slots: usize,
    bytes: usize,
    needed: [usize; 4],
    previous: Option<usize>,
    run: usize,
}

impl Remaining {
    fn take(&mut self, group: &Group, count: usize) -> bool {
        if self.slots < count || self.bytes < count * group.width {
            return false;
        }
        self.slots -= count;
        self.bytes -= count * group.width;
        for (need, present) in self.needed.iter_mut().zip(group.classes) {
            if present {
                *need = need.saturating_sub(count);
            }
        }
        true
    }
}

impl Policy {
    fn start(&self) -> Remaining {
        Remaining {
            slots: self.len,
            bytes: self.max_bytes,
            needed: self.minimums,
            previous: None,
            run: 0,
        }
    }

    // With m remaining slots, x copies of a character have m-x separators.
    // The prefix uses up part of the first run. A different fixed last character
    // also removes the last run. Solving x <= r*(m-x+free_end)-prefix gives a
    // capacity for each character. Equal-width peers share it except at the edges.
    fn fits(&self, mut rest: Remaining, end: Option<usize>, same_end: bool) -> bool {
        let m = rest.slots;
        let capacity = |prefix: usize, free_end: bool| {
            (self.max_run * (m + usize::from(free_end))).saturating_sub(prefix) / (self.max_run + 1)
        };
        let normal = capacity(0, end.is_none());
        let mut available = [0; MAX_GROUPS];
        for (id, group) in self.groups.iter().enumerate() {
            let prev = rest.previous == Some(id);
            let last = end == Some(id);
            let ordinary = group.chars.len() - usize::from(prev) - usize::from(last && !same_end);
            let mut count = ordinary * normal;
            if prev {
                count += capacity(rest.run, end.is_none() || same_end);
            }
            if last {
                if !same_end {
                    count += capacity(0, true);
                }
                if count == 0 || !rest.take(group, 1) {
                    return false;
                }
                count -= 1;
            }
            available[id] = count;
        }

        // Reserve the cheapest required positions, then fill free positions.
        // Only ASCII groups can overlap, and only for minima of one.
        for class in 0..4 {
            for (group, count) in self.groups.iter().zip(&mut available) {
                if rest.needed[class] == 0 {
                    break;
                }
                if group.classes[class] {
                    let take = rest.needed[class].min(*count);
                    if !rest.take(group, take) {
                        return false;
                    }
                    *count -= take;
                }
            }
            if rest.needed[class] != 0 {
                return false;
            }
        }
        for (group, count) in self.groups.iter().zip(available) {
            if !rest.take(group, rest.slots.min(count)) {
                return false;
            }
        }
        rest.slots == 0
    }

    fn step(&self, mut rest: Remaining, id: usize, repeat: bool) -> Option<Remaining> {
        let group = &self.groups[id];
        if rest.slots == self.len && self.first.is_some_and(|c| !group.classes[c]) {
            return None;
        }
        rest.run = if repeat { rest.run + 1 } else { 1 };
        rest.previous = Some(id);
        if rest.run > self.max_run || !rest.take(group, 1) {
            return None;
        }
        let feasible = if rest.slots == 0 {
            rest.needed == [0; 4] && self.last.is_none_or(|c| group.classes[c])
        } else if let Some(last) = self.last {
            self.groups.iter().enumerate().any(|(i, g)| {
                g.classes[last]
                    && ((i == id && self.fits(rest, Some(i), true))
                        || ((i != id || g.chars.len() > 1) && self.fits(rest, Some(i), false)))
            })
        } else {
            self.fits(rest, None, false)
        };
        feasible.then_some(rest)
    }

    pub(crate) fn fill(
        &self,
        out: &mut Vec<char>,
        mut next: impl FnMut(usize) -> Result<usize>,
    ) -> Result<()> {
        if out.capacity() < self.len || !out.is_empty() {
            return Err(GenerationError::GenerationFailed);
        }
        let mut rest = self.start();
        while rest.slots > 0 {
            // All characters of a group except the previous one have identical feasibility.
            let mut counts = [0; MAX_GROUPS];
            for (id, group) in self.groups.iter().enumerate() {
                let peers = group.chars.len() - usize::from(rest.previous == Some(id));
                if peers > 0 && self.step(rest, id, false).is_some() {
                    counts[id] = peers;
                }
            }
            let repeat = rest.previous.and_then(|id| self.step(rest, id, true));
            let total = counts.iter().sum::<usize>() + usize::from(repeat.is_some());
            let mut choice = next(total)?;
            if let Some(state) = repeat {
                if choice == 0 {
                    out.push(*out.last().ok_or(GenerationError::GenerationFailed)?);
                    rest = state;
                    continue;
                }
                choice -= 1;
            }
            let id = counts
                .iter()
                .position(|&count| {
                    if choice < count {
                        return true;
                    }
                    choice -= count;
                    false
                })
                .ok_or(GenerationError::GenerationFailed)?;
            let ch = self.groups[id]
                .chars
                .iter()
                .filter(|ch| Some(*ch) != out.last())
                .nth(choice)
                .ok_or(GenerationError::GenerationFailed)?;
            rest = self
                .step(rest, id, false)
                .ok_or(GenerationError::GenerationFailed)?;
            out.push(*ch);
        }
        Ok(())
    }

    pub(crate) fn accepts(&self, chars: &[char]) -> bool {
        let mut rest = self.start();
        for (i, ch) in chars.iter().enumerate() {
            let Some(group) = self.groups.iter().find(|g| g.chars.contains(ch)) else {
                return false;
            };
            rest.run = if i > 0 && chars[i - 1] == *ch {
                rest.run + 1
            } else {
                1
            };
            if rest.run > self.max_run
                || (i == 0 && self.first.is_some_and(|c| !group.classes[c]))
                || (rest.slots == 1 && self.last.is_some_and(|c| !group.classes[c]))
                || !rest.take(group, 1)
            {
                return false;
            }
        }
        rest.slots == 0 && rest.needed == [0; 4]
    }
}

fn invalid(message: &str) -> GenerationError {
    GenerationError::InvalidCharset(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args() -> PolicyArgs {
        PolicyArgs::default()
    }

    #[test]
    fn feasibility_matches_an_exhaustive_small_alphabet() -> Result<()> {
        // Independent oracle over all four-position strings, including multi-byte symbols.
        use CharacterClass::{Numbers, Symbols};
        let alphabet = ['1', '!', '界'];
        let sequences: Vec<[char; 4]> = (0..81usize)
            .map(|n| std::array::from_fn(|i| alphabet[n / 3usize.pow(i as u32) % 3]))
            .collect();
        for first in [None, Some(Numbers), Some(Symbols)] {
            for last in [None, Some(Numbers), Some(Symbols)] {
                for max_run in 1..=3 {
                    for digits in 1..=4 {
                        for bytes in [4, 6, 8, 10] {
                            let edge = |ch: char, class: Option<CharacterClass>| {
                                class.is_none_or(|c| (c == Numbers) == ch.is_ascii_digit())
                            };
                            let possible = sequences.iter().any(|s| {
                                edge(s[0], first)
                                    && edge(s[3], last)
                                    && s.iter().filter(|c| c.is_ascii_digit()).count() >= digits
                                    && s.iter().any(|c| !c.is_ascii_digit())
                                    && s.iter().map(|c| c.len_utf8()).sum::<usize>() <= bytes
                                    && s.windows(max_run + 1).all(|w| w.iter().any(|&c| c != w[0]))
                            });
                            let options = PolicyArgs {
                                first_class: first,
                                last_class: last,
                                max_consecutive: Some(max_run),
                                min_numbers: Some(digits),
                                max_bytes: Some(bytes),
                                ..Default::default()
                            };
                            let result = options.prepare(
                                4,
                                &mut alphabet.to_vec(),
                                &mut [vec!['1'], vec!['!', '界']],
                                &[0, 3],
                            );
                            assert_eq!(
                                result.is_ok(),
                                possible,
                                "{first:?} {last:?} {max_run} {digits} {bytes}"
                            );
                            if let Ok(Some(policy)) = result {
                                for high in [false, true] {
                                    let mut out = Vec::with_capacity(4);
                                    policy.fill(&mut out, |n| Ok(if high { n - 1 } else { 0 }))?;
                                    assert!(policy.accepts(&out));
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn byte_and_run_limits_allow_overlapping_legacy_classes() -> Result<()> {
        let options = PolicyArgs {
            max_consecutive: Some(1),
            max_bytes: Some(15),
            ..Default::default()
        };
        let policy = options
            .prepare(
                15,
                &mut vec!['1', '2'],
                &mut [vec!['1', '2'], vec!['1']],
                &[0, 3],
            )?
            .ok_or(GenerationError::InvalidInput)?;
        let mut out = Vec::with_capacity(15);
        policy.fill(&mut out, |_| Ok(0))?;
        assert!(policy.accepts(&out));
        Ok(())
    }

    #[test]
    fn default_byte_limit_only_changes_at_risk_alphabets() -> Result<()> {
        for (len, alphabet, exclude, limited) in [
            (1024, "ab", None, false),
            (1024, "あい", None, false),
            (768, "あい🌊", None, false),
            (769, "あい🌊", None, true),
            (1023, "あい🌊", None, true),
            (1024, "あい🌊", None, true),
            (1024, "あい🌊", Some("🌊"), false),
        ] {
            let mut all: Vec<_> = alphabet.chars().collect();
            let mut req = [all.clone()];
            let options = PolicyArgs {
                exclude_chars: exclude.map(str::to_owned),
                ..args()
            };
            let policy = options.prepare(len, &mut all, &mut req, &[3])?;
            assert_eq!(policy.is_some(), limited, "len={len}");
            if let Some(policy) = policy {
                let mut out = Vec::with_capacity(len);
                policy.fill(&mut out, |n| Ok(n - 1))?;
                assert_eq!(out.len(), len);
                assert!(out.iter().all(|c| all.contains(c)));
                assert!(out.windows(2).any(|w| w[0] != w[1]));
                assert_eq!(out.contains(&'🌊'), len < 1024);
                assert!(
                    out.iter().map(|c| c.len_utf8()).sum::<usize>() <= crate::MAX_PASSWORD_BYTES
                );
            }
        }
        Ok(())
    }

    #[test]
    fn mixed_width_budget_reserves_required_classes() -> Result<()> {
        for max_bytes in [None, Some(3071), Some(3072)] {
            let options = PolicyArgs {
                max_bytes,
                ..args()
            };
            let mut all = vec!['1', 'é', 'あ', '🌊'];
            let mut req = [vec!['1'], vec!['é', 'あ', '🌊']];
            let policy = options.prepare(1024, &mut all, &mut req, &[0, 3])?.unwrap();
            let mut out = Vec::with_capacity(1024);
            policy.fill(&mut out, |n| Ok(n - 1))?;
            assert_eq!(out.len(), 1024);
            assert!(out.contains(&'1') && out.contains(&'🌊'));
            assert!(out.iter().all(|c| all.contains(c)));
            assert!(out.iter().map(|c| c.len_utf8()).sum::<usize>() <= max_bytes.unwrap_or(3072));
        }
        let mut all = vec!['1', 'A', '🌊'];
        let mut req = [vec!['1'], vec!['A'], vec!['🌊']];
        assert!(
            args()
                .prepare(769, &mut all, &mut req, &[0, 1, 3])?
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn filters_ascii_and_excluded_characters() {
        let mut policy_args = args();
        policy_args.ascii_only = true;
        policy_args.exclude_chars = Some("a".into());
        let mut all = vec!['a', 'b', 'é'];
        let mut req = vec![vec!['a', 'b', 'é']];
        let policy = policy_args.prepare(2, &mut all, &mut req, &[2]).unwrap();
        assert_eq!(all, ['b']);
        assert_eq!(req, [vec!['b']]);
        assert!(policy.is_none());
    }

    #[test]
    fn rejects_empty_required_set_after_filtering() {
        let mut policy_args = args();
        policy_args.exclude_ambiguous = true;
        let mut all = vec!['O', 'x'];
        let mut req = vec![vec!['O']];
        assert!(policy_args.prepare(2, &mut all, &mut req, &[1]).is_err());
    }

    #[test]
    fn fills_minimums_edges_and_run_limit() {
        let mut policy_args = args();
        policy_args.min_numbers = Some(2);
        policy_args.min_uppercase = Some(1);
        policy_args.first_class = Some(CharacterClass::Uppercase);
        policy_args.last_class = Some(CharacterClass::Numbers);
        policy_args.max_consecutive = Some(2);
        let mut all = vec!['1', '2', 'A', 'B'];
        let mut req = vec![vec!['1', '2'], vec!['A', 'B']];
        let policy = policy_args
            .prepare(4, &mut all, &mut req, &[0, 1])
            .unwrap()
            .unwrap();
        let mut out = Vec::with_capacity(4);
        policy.fill(&mut out, |_| Ok(0)).unwrap();
        assert!(policy.accepts(&out));
    }

    #[test]
    fn rejects_impossible_limits_before_generation() {
        let mut policy_args = args();
        policy_args.min_numbers = Some(3);
        policy_args.min_uppercase = Some(2);
        let mut all = vec!['1', '2', 'A'];
        let mut req = vec![vec!['1', '2'], vec!['A']];
        assert!(policy_args.prepare(4, &mut all, &mut req, &[0, 1]).is_err());
    }

    #[test]
    fn rejects_class_overlap_when_class_constraints_are_active() {
        let mut policy_args = args();
        policy_args.min_numbers = Some(1);
        let mut all = vec!['1', 'A'];
        let mut req = vec![vec!['1'], vec!['1', 'A']];
        assert!(policy_args.prepare(2, &mut all, &mut req, &[0, 3]).is_err());
    }
}
