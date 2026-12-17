//! Host evidence codec. Source snapshot versions and HEPC witness versions are
//! independent. Decoding is never an audit: consumers reconstruct and check the
//! original source, full bindings, finite order and complete captured execution.
use crate::{Acceptance, Audit, RecordId, RouteChoice, Unfold, WeaveCut, WeaveNode};

/// Owning host representation of a PROPOSED finite execution witness.
/// Decode/encode only check the file layout. `check` or `with_checked` must
/// establish correspondence to the actual original source and capture.
pub struct ExecutionEvidence {
    pub session: u32,
    pub unfolding: Vec<Unfold>,
    pub choices: Vec<RouteChoice>,
    pub order: Vec<RecordId>,
    pub occurrences: Vec<Option<usize>>,
    pub acceptances: Vec<Acceptance>,
    pub cuts: Vec<WeaveCut>,
    pub nodes: Vec<WeaveNode>,
}

fn legacy(step: &Unfold) -> bool {
    !matches!(
        step,
        Unfold::Dormant | Unfold::Between { .. } | Unfold::LiftChoice { .. }
    )
}

fn step_words(step: &Unfold) -> [u64; 10] {
    match *step {
        Unfold::Source => [0; 10],
        Unfold::Sequence([a, b]) => [1, a as u64, b as u64, 0, 0, 0, 0, 0, 0, 0],
        Unfold::Parallel([a, b]) => [2, a as u64, b as u64, 0, 0, 0, 0, 0, 0, 0],
        Unfold::Choice([a, b]) => [3, a as u64, b as u64, 0, 0, 0, 0, 0, 0, 0],
        Unfold::Once(a) => [4, a as u64, 0, 0, 0, 0, 0, 0, 0, 0],
        Unfold::More([a, b]) => [5, a as u64, b as u64, 0, 0, 0, 0, 0, 0, 0],
        Unfold::Independent([a, b]) => [6, a as u64, b as u64, 0, 0, 0, 0, 0, 0, 0],
        Unfold::After {
            retained,
            earlier,
            next,
        } => [
            7,
            retained as u64,
            earlier as u64,
            next as u64,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        Unfold::Alongside {
            retained,
            earlier,
            next,
            focus: [first, last],
        } => [
            8,
            retained as u64,
            earlier as u64,
            next as u64,
            first as u64,
            last as u64,
            0,
            0,
            0,
            0,
        ],
        Unfold::Before {
            retained,
            earlier,
            next,
            focus: [first, last],
        } => [
            9,
            retained as u64,
            earlier as u64,
            next as u64,
            first as u64,
            last as u64,
            0,
            0,
            0,
            0,
        ],
        Unfold::Dormant => [10, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        Unfold::Between {
            earlier,
            resume,
            branches: [first, split, last],
            through: [left, right],
        } => {
            let (present, scope, next) =
                resume.map_or((0, 0, 0), |(scope, next)| (1, scope as u64, next as u64));
            [
                11,
                earlier as u64,
                present,
                scope,
                next,
                first as u64,
                split as u64,
                last as u64,
                left as u64,
                right as u64,
            ]
        }
        Unfold::LiftChoice {
            earlier,
            parent: [first, split, last],
            choice_split,
            scope,
            choice_on_right,
            right,
        } => [
            12,
            earlier as u64,
            first as u64,
            split as u64,
            last as u64,
            choice_split as u64,
            scope as u64,
            u64::from(choice_on_right),
            u64::from(right),
            0,
        ],
    }
}

fn number(value: u64) -> Result<usize, String> {
    usize::try_from(value).map_err(|_| "witness integer exceeds this target".into())
}

fn scope(value: u64) -> Result<u16, String> {
    u16::try_from(value).map_err(|_| "invalid source scope".into())
}

fn flag(value: u64) -> Result<bool, String> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err("invalid witness boolean flag".into()),
    }
}

fn read_step(words: [u64; 10], version: u8) -> Result<Unfold, String> {
    let [tag, a, b, c, d, e, f, g, h, i] = words;
    let invalid = || "invalid unfolding tag, flag or reserved word".to_owned();
    let step = match tag {
        0 if words[1..].iter().all(|&word| word == 0) => Unfold::Source,
        1..=6 if words[3..].iter().all(|&word| word == 0) => {
            let pair = [number(a)?, number(b)?];
            match tag {
                1 => Unfold::Sequence(pair),
                2 => Unfold::Parallel(pair),
                3 => Unfold::Choice(pair),
                4 if b == 0 => Unfold::Once(pair[0]),
                5 => Unfold::More(pair),
                6 => Unfold::Independent(pair),
                _ => return Err(invalid()),
            }
        }
        7..=9 if words[6..].iter().all(|&word| word == 0) => {
            let retained = scope(a)?;
            let earlier = number(b)?;
            let next = number(c)?;
            match tag {
                7 if [d, e] == [0; 2] => Unfold::After {
                    retained,
                    earlier,
                    next,
                },
                8 => Unfold::Alongside {
                    retained,
                    earlier,
                    next,
                    focus: [number(d)?, number(e)?],
                },
                9 => Unfold::Before {
                    retained,
                    earlier,
                    next,
                    focus: [number(d)?, number(e)?],
                },
                _ => return Err(invalid()),
            }
        }
        10 if version == 3 && words[1..].iter().all(|&word| word == 0) => Unfold::Dormant,
        11 if version == 3 => {
            let resume = match b {
                0 if c == 0 && d == 0 => None,
                1 => Some((scope(c)?, number(d)?)),
                _ => return Err(invalid()),
            };
            Unfold::Between {
                earlier: number(a)?,
                resume,
                branches: [number(e)?, number(f)?, number(g)?],
                through: [number(h)?, number(i)?],
            }
        }
        12 if version == 3 && i == 0 => Unfold::LiftChoice {
            earlier: number(a)?,
            parent: [number(b)?, number(c)?, number(d)?],
            choice_split: number(e)?,
            scope: scope(f)?,
            choice_on_right: flag(g)?,
            right: flag(h)?,
        },
        _ => return Err(invalid()),
    };
    Ok(step)
}

impl ExecutionEvidence {
    pub fn from_audit(audit: &Audit<'_, '_>) -> Self {
        let execution = audit.execution();
        let (nodes, cuts) = audit.weave().map_or_else(
            || (Vec::new(), Vec::new()),
            |view| (view.nodes().to_vec(), view.cuts().collect()),
        );
        Self {
            session: execution.session,
            unfolding: audit.path().unfolding().derivation().to_vec(),
            choices: audit.path().selections().collect(),
            order: execution.order.to_vec(),
            occurrences: execution.occurrences.to_vec(),
            acceptances: execution.acceptances.to_vec(),
            cuts,
            nodes,
        }
    }

    fn version(&self) -> u8 {
        if self.nodes.is_empty() && self.cuts.is_empty() && self.unfolding.iter().all(legacy) {
            2
        } else {
            3
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        if self.order.len() != self.occurrences.len()
            || self.cuts.is_empty() != self.nodes.is_empty()
        {
            return Err("incomplete witness arrays".into());
        }
        if self.occurrences.contains(&Some(usize::MAX)) {
            return Err("occurrence collides with the reserved absence sentinel".into());
        }
        let version = self.version();
        let counts = [
            self.unfolding.len(),
            self.choices.len(),
            self.order.len(),
            self.acceptances.len(),
            self.cuts.len(),
            self.nodes.len(),
        ];
        let count_count = if version == 2 { 4 } else { 6 };
        let width = if version == 2 { 6 } else { 10 };
        let strides = [width * 8, 24, 24, 24, 16, 24];
        let required = counts[..count_count]
            .iter()
            .zip(strides)
            .try_fold(12 + 8 * count_count, |total: usize, (&count, stride)| {
                count.checked_mul(stride).and_then(|n| total.checked_add(n))
            })
            .ok_or("witness length overflow")?;
        let mut out = Vec::with_capacity(required);
        out.extend_from_slice(b"HEPC\0\0\0");
        out.push(version);
        out.extend_from_slice(&self.session.to_be_bytes());
        for &count in &counts[..count_count] {
            out.extend_from_slice(&(count as u64).to_be_bytes());
        }
        let mut words = |row: &[u64]| {
            for &word in row {
                out.extend_from_slice(&word.to_be_bytes());
            }
        };
        for step in &self.unfolding {
            words(&step_words(step)[..width]);
        }
        for choice in &self.choices {
            words(&[
                choice.span[0] as u64,
                choice.span[1] as u64,
                u64::from(choice.right),
            ]);
        }
        for (id, occurrence) in self.order.iter().zip(&self.occurrences) {
            words(&[
                id.producer as u64,
                id.ordinal as u64,
                occurrence.map_or(u64::MAX, |event| event as u64),
            ]);
        }
        for acceptance in &self.acceptances {
            words(&[
                acceptance.first_poll.producer as u64,
                acceptance.first_poll.ordinal as u64,
                acceptance.before as u64,
            ]);
        }
        for cut in &self.cuts {
            words(&[u64::from(cut.scope), cut.anchor as u64]);
        }
        for node in &self.nodes {
            words(&match *node {
                WeaveNode::Original(slot) => [0, slot as u64, 0],
                WeaveNode::Sequence([a, b]) => [1, a as u64, b as u64],
                WeaveNode::Parallel([a, b]) => [2, a as u64, b as u64],
            });
        }
        debug_assert_eq!(out.len(), required);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 8 || &bytes[..7] != b"HEPC\0\0\0" || !matches!(bytes[7], 2 | 3) {
            return Err("invalid execution-witness header".into());
        }
        let version = bytes[7];
        let count_count = if version == 2 { 4 } else { 6 };
        let width = if version == 2 { 6 } else { 10 };
        let header = 12 + 8 * count_count;
        if bytes.len() < header {
            return Err("incomplete execution-witness header".into());
        }
        let session = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
        let word = |offset| u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap());
        let mut counts = [0; 6];
        for (index, count) in counts.iter_mut().take(count_count).enumerate() {
            *count = number(word(12 + 8 * index))?;
        }
        let strides = [width * 8, 24, 24, 24, 16, 24];
        let length = counts[..count_count].iter().zip(strides).try_fold(
            header,
            |total: usize, (&count, stride)| {
                count.checked_mul(stride).and_then(|n| total.checked_add(n))
            },
        );
        if length != Some(bytes.len()) {
            return Err("witness counts do not match its complete byte length".into());
        }
        if (counts[4] == 0) != (counts[5] == 0) {
            return Err("incomplete finite-order witness".into());
        }
        let mut offset = header;
        let mut row = |size: usize| {
            let mut values = [0u64; 10];
            for value in &mut values[..size] {
                *value = word(offset);
                offset += 8;
            }
            values
        };
        let mut unfolding = Vec::with_capacity(counts[0]);
        for _ in 0..counts[0] {
            unfolding.push(read_step(row(width), version)?);
        }
        let mut choices = Vec::with_capacity(counts[1]);
        for _ in 0..counts[1] {
            let [first, last, right, ..] = row(3);
            choices.push(RouteChoice {
                span: [number(first)?, number(last)?],
                right: flag(right)?,
            });
        }
        let mut order = Vec::with_capacity(counts[2]);
        let mut occurrences = Vec::with_capacity(counts[2]);
        for _ in 0..counts[2] {
            let [producer, ordinal, occurrence, ..] = row(3);
            order.push(RecordId {
                producer: number(producer)?,
                ordinal: number(ordinal)?,
            });
            occurrences.push(if occurrence == u64::MAX {
                None
            } else {
                Some(number(occurrence)?)
            });
        }
        let mut acceptances = Vec::with_capacity(counts[3]);
        for _ in 0..counts[3] {
            let [producer, ordinal, before, ..] = row(3);
            acceptances.push(Acceptance {
                first_poll: RecordId {
                    producer: number(producer)?,
                    ordinal: number(ordinal)?,
                },
                before: number(before)?,
            });
        }
        let mut cuts = Vec::with_capacity(counts[4]);
        for _ in 0..counts[4] {
            let [key, anchor, ..] = row(2);
            cuts.push(WeaveCut {
                scope: scope(key)?,
                anchor: number(anchor)?,
            });
        }
        let mut nodes = Vec::with_capacity(counts[5]);
        for _ in 0..counts[5] {
            let [tag, a, b, ..] = row(3);
            nodes.push(match tag {
                0 if b == 0 => WeaveNode::Original(number(a)?),
                1 => WeaveNode::Sequence([number(a)?, number(b)?]),
                2 => WeaveNode::Parallel([number(a)?, number(b)?]),
                _ => return Err("invalid finite-order node tag or reserved word".into()),
            });
        }
        let candidate = Self {
            session,
            unfolding,
            choices,
            order,
            occurrences,
            acceptances,
            cuts,
            nodes,
        };
        if candidate.version() != version {
            return Err("noncanonical execution-witness version".into());
        }
        Ok(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty(unfolding: Vec<Unfold>) -> ExecutionEvidence {
        ExecutionEvidence {
            session: 7,
            unfolding,
            choices: Vec::new(),
            order: Vec::new(),
            occurrences: Vec::new(),
            acceptances: Vec::new(),
            cuts: Vec::new(),
            nodes: Vec::new(),
        }
    }

    fn replace(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
    }

    #[test]
    fn legacy_source_keeps_the_exact_version_two_bytes() {
        let bytes = empty(vec![Unfold::Source]).encode().unwrap();
        let mut golden = vec![0u8; 92];
        golden[..8].copy_from_slice(b"HEPC\0\0\0\x02");
        golden[11] = 7;
        golden[19] = 1;
        assert_eq!(bytes, golden);
        assert_eq!(
            ExecutionEvidence::decode(&golden)
                .unwrap()
                .encode()
                .unwrap(),
            golden
        );
        for truncated in [0, 7, 8, 43, 44, 91] {
            assert!(ExecutionEvidence::decode(&golden[..truncated]).is_err());
        }
        let mut extra = golden.clone();
        extra.push(0);
        assert!(ExecutionEvidence::decode(&extra).is_err());
        let mut reserved = golden.clone();
        replace(&mut reserved, 44 + 5 * 8, 1);
        assert!(ExecutionEvidence::decode(&reserved).is_err());
        let mut overflow = golden;
        replace(&mut overflow, 12, u64::MAX);
        assert!(ExecutionEvidence::decode(&overflow).is_err());
    }

    #[test]
    fn extended_rows_keep_every_between_and_lift_choice_field() {
        // Codec-only untrusted data. These arbitrary references are not a
        // source proof and are never passed off as an audited execution.
        let candidate = empty(vec![
            Unfold::Dormant,
            Unfold::Between {
                earlier: 13,
                resume: None,
                branches: [2, 17, 35],
                through: [7, 23],
            },
            Unfold::Between {
                earlier: 29,
                resume: Some((8197, 19)),
                branches: [3, 21, 56],
                through: [9, 37],
            },
            Unfold::LiftChoice {
                earlier: 31,
                parent: [4, 27, 65],
                choice_split: 14,
                scope: 16390,
                choice_on_right: true,
                right: false,
            },
        ]);
        let bytes = candidate.encode().unwrap();
        assert_eq!(&bytes[..8], b"HEPC\0\0\0\x03");
        assert_eq!(bytes.len(), 60 + 4 * 80);
        let words = |at: usize| {
            bytes[at..at + 80]
                .as_chunks::<8>()
                .0
                .iter()
                .map(|word| u64::from_be_bytes(*word))
                .collect::<Vec<_>>()
        };
        assert_eq!(words(140), [11, 13, 0, 0, 0, 2, 17, 35, 7, 23]);
        assert_eq!(words(220), [11, 29, 1, 8197, 19, 3, 21, 56, 9, 37]);
        assert_eq!(words(300), [12, 31, 4, 27, 65, 14, 16390, 1, 0, 0]);
        let decoded = ExecutionEvidence::decode(&bytes).unwrap();
        assert_eq!(
            format!("{:?}", decoded.unfolding),
            format!("{:?}", candidate.unfolding)
        );
        assert_eq!(decoded.encode().unwrap(), bytes);
        for (at, value) in [
            (60 + 9 * 8, 1),
            (140 + 2 * 8, 2),
            (140 + 3 * 8, 1),
            (220 + 3 * 8, 65536),
            (300 + 6 * 8, 65536),
            (300 + 7 * 8, 2),
            (300 + 8 * 8, 2),
            (300 + 9 * 8, 1),
        ] {
            let mut mutated = bytes.clone();
            replace(&mut mutated, at, value);
            assert!(
                ExecutionEvidence::decode(&mutated).is_err(),
                "field at {at}"
            );
        }
    }

    #[test]
    fn version_three_requires_an_actual_extended_feature() {
        let mut header_only_upgrade = vec![0u8; 60 + 80];
        header_only_upgrade[..8].copy_from_slice(b"HEPC\0\0\0\x03");
        header_only_upgrade[11] = 7;
        header_only_upgrade[19] = 1;
        assert!(ExecutionEvidence::decode(&header_only_upgrade).is_err());
        let mut old_new_tag = empty(vec![Unfold::Source]).encode().unwrap();
        replace(&mut old_new_tag, 44, 10);
        assert!(ExecutionEvidence::decode(&old_new_tag).is_err());
    }

    #[test]
    fn retained_choices_keep_each_original_visit_and_checked_boolean() {
        // Structural references are untrusted until the shared checker calls
        // select on the exact original derivation. Codec preserves all fields.
        let mut candidate = empty(vec![Unfold::Dormant]);
        candidate.choices = vec![
            RouteChoice {
                span: [0, 2],
                right: false,
            },
            RouteChoice {
                span: [3, 5],
                right: true,
            },
        ];
        let bytes = candidate.encode().unwrap();
        let decoded = ExecutionEvidence::decode(&bytes).unwrap();
        let choices = decoded
            .choices
            .iter()
            .map(|choice| (choice.span, choice.right))
            .collect::<Vec<_>>();
        assert_eq!(choices, [([0, 2], false), ([3, 5], true)]);
        assert_eq!(decoded.encode().unwrap(), bytes);
        let mut invalid = bytes;
        replace(&mut invalid, 60 + 80 + 16, 2);
        assert!(ExecutionEvidence::decode(&invalid).is_err());
    }

    #[test]
    fn finite_order_rows_preserve_all_fields_and_reject_reserved_corruption() {
        let mut candidate = empty(vec![Unfold::Source]);
        candidate.cuts = vec![
            WeaveCut {
                scope: 8193,
                anchor: 5,
            },
            WeaveCut {
                scope: 8193,
                anchor: 11,
            },
        ];
        candidate.nodes = vec![
            WeaveNode::Original(7),
            WeaveNode::Original(1),
            WeaveNode::Sequence([0, 1]),
            WeaveNode::Original(9),
            WeaveNode::Parallel([2, 3]),
        ];
        let bytes = candidate.encode().unwrap();
        let decoded = ExecutionEvidence::decode(&bytes).unwrap();
        assert_eq!(decoded.cuts, candidate.cuts);
        assert_eq!(decoded.nodes, candidate.nodes);
        assert_eq!(decoded.encode().unwrap(), bytes);
        let first_cut = 60 + 80;
        let first_node = first_cut + 2 * 16;
        let mut bad_scope = bytes.clone();
        replace(&mut bad_scope, first_cut, 65536);
        assert!(ExecutionEvidence::decode(&bad_scope).is_err());
        let mut reserved = bytes.clone();
        replace(&mut reserved, first_node + 16, 1);
        assert!(ExecutionEvidence::decode(&reserved).is_err());
        let mut unknown = bytes.clone();
        replace(&mut unknown, first_node, 3);
        assert!(ExecutionEvidence::decode(&unknown).is_err());
        let mut mismatch = bytes;
        replace(&mut mismatch, 44, 0);
        assert!(ExecutionEvidence::decode(&mismatch).is_err());
    }
}
