//! Check finite source unfoldings without enumerating a fixed catalogue of visits.
use super::{Layout, PathError, Protocol, SourcePath};

pub(super) mod first;
pub(super) mod generate;
pub(super) mod prospective;
pub(in crate::protocol) mod weave;

/// One postorder step of a proposed finite source unfolding.
///
/// Child indices must precede this step. The source of every child is derived
/// from the compiled protocol, starting at its root. These are audit witnesses,
/// not instructions that authorize or schedule application operations.
#[derive(Clone, Copy, Debug)]
pub enum Unfold {
    /// Borrow this compiled subtree, taking one copy of each nested roll.
    /// Its messages and constructor structure are read directly from `Protocol`.
    Source,
    /// Keep the positive source-body layout of an explicitly nullable roll,
    /// selecting no operation, transfer, route decision or visit credit.
    /// These immutable slots are padding, not an earlier completed visit.
    Dormant,
    /// Preserve a source sequence.
    Sequence([usize; 2]),
    /// Preserve a parallel composition.
    Parallel([usize; 2]),
    /// Preserve both arms of a choice.
    Choice([usize; 2]),
    /// Execute one copy of the source roll's body.
    Once(usize),
    /// Append a body to an earlier unfolding of the same roll.
    More([usize; 2]),
    /// Unfold the two parallel children of a roll independently.
    /// Physical participant separation must subsequently be checked.
    Independent([usize; 2]),
    /// Resume a retained roll after its source continuation.
    After {
        retained: u16,
        earlier: usize,
        next: usize,
    },
    /// Insert a resumed roll alongside one subtree of its continuation.
    Alongside {
        retained: u16,
        earlier: usize,
        next: usize,
        /// Subtree in the complete earlier expansion, including prior insertions.
        focus: [usize; 2],
    },
    /// Insert a resumed roll before one subtree of its continuation.
    Before {
        retained: u16,
        earlier: usize,
        next: usize,
        focus: [usize; 2],
    },
    /// Place the selected prefixes of both parallel arms before their
    /// suffixes. Each split may follow any sequence boundary in its arm.
    Between {
        earlier: usize,
        /// A retained roll and its new visit, when the cut resumes a roll.
        /// With no visit, align parts for a wider cut and keep their original dependencies.
        resume: Option<(u16, usize)>,
        /// Start, split and end of the parallel subtree.
        branches: [usize; 3],
        /// Prefix end in each arm, in the earlier expansion's event order.
        through: [usize; 2],
    },
    /// Expose a selected choice across its immediate sequence or parallel composition.
    /// Its sibling stays in the selected arm and keeps its original order.
    LiftChoice {
        earlier: usize,
        parent: [usize; 3],
        choice_split: usize,
        scope: u16,
        choice_on_right: bool,
        right: bool,
    },
}

/// A syntactically invalid unfolding or insufficient temporary space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnfoldingError {
    /// The first invalid proof step, including an unreachable extra step.
    Step { index: usize },
    /// Five temporary words are needed per proof step.
    Workspace { required: usize, actual: usize },
    /// The unfolded event count cannot be represented on this machine.
    Overflow { index: usize },
}

/// A finite unfolding checked against the actual compiled source structure.
///
/// This proves syntactic source correspondence only. Choices, original actor
/// compatibility, parallel participant separation, resumption anchors, ownership
/// and operation readiness still need checking before certifying an execution.
#[derive(Clone, Copy)]
pub struct Unfolded<'p, 'w> {
    protocol: Protocol<'p>,
    steps: &'w [Unfold],
    rows: &'w [usize],
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Region {
    start: usize,
    end: usize,
    first: usize,
    last: usize,
    // A synthetic roll wraps a parallel child for Independent. This is source
    // syntax, not an indication that the running protocol entered a visit.
    rolled: bool,
}

#[derive(Clone, Copy)]
enum Head {
    Message,
    Sequence([Region; 2]),
    Parallel([Region; 2]),
    Choice(u16, [Region; 2]),
    Roll(Region),
}

enum InsertPart {
    Earlier(usize),
    Resumed(usize),
}

fn insertion_part(event: usize, start: usize, added: usize) -> InsertPart {
    if event < start {
        InsertPart::Earlier(event)
    } else if event - start < added {
        InsertPart::Resumed(event - start)
    } else {
        InsertPart::Earlier(event - added)
    }
}

#[derive(Clone, Copy)]
struct ParallelCut {
    branches: [usize; 3],
    through: [usize; 2],
    added: usize,
}

impl ParallelCut {
    fn prefixes(self) -> [[usize; 2]; 2] {
        let [start, split, _] = self.branches;
        [[start, self.through[0]], [split, self.through[1]]]
    }

    fn suffixes(self) -> [[usize; 2]; 2] {
        let [_, split, end] = self.branches;
        [[self.through[0], split], [self.through[1], end]]
    }

    fn resumed(self) -> [usize; 2] {
        let [[left, left_end], [right, right_end]] = self.prefixes();
        let start = left + (left_end - left) + (right_end - right);
        [start, start + self.added]
    }

    fn part(self, event: usize) -> InsertPart {
        let [start, _, end] = self.branches;
        if event < start {
            return InsertPart::Earlier(event);
        }
        let [begin, finish] = self.resumed();
        if begin <= event && event < finish {
            return InsertPart::Resumed(event - begin);
        }
        let (regions, mut position) = if event < begin {
            (self.prefixes(), start)
        } else {
            (self.suffixes(), finish)
        };
        for [first, last] in regions {
            let count = last - first;
            if event < position + count {
                return InsertPart::Earlier(first + event - position);
            }
            position += count;
        }
        debug_assert!(event >= end + self.added);
        InsertPart::Earlier(event - self.added)
    }

    fn relocate(self, event: usize) -> usize {
        let [start, _, end] = self.branches;
        if event < start {
            return event;
        }
        if event >= end {
            return event + self.added;
        }
        for (regions, mut position) in [
            (self.prefixes(), start),
            (self.suffixes(), self.resumed()[1]),
        ] {
            for [lower, upper] in regions {
                if (lower..upper).contains(&event) {
                    return position + (event - lower);
                }
                position += upper - lower;
            }
        }
        unreachable!("a checked cut partitions both arms");
    }

    fn phase(self, event: usize) -> Option<u8> {
        let [start, _, end] = self.branches;
        if event < start || event >= end + self.added {
            return None;
        }
        let [begin, finish] = self.resumed();
        Some(if event < begin {
            0
        } else if event < finish {
            1
        } else {
            2
        })
    }
}

// The three input regions in the order used by the lifted choice. The old
// coordinates remain authoritative for origins and roll invocations.
#[derive(Clone, Copy)]
struct LiftedChoice {
    bounds: [usize; 2],
    segments: [[usize; 2]; 3],
    choice_split: usize,
    active_split: usize,
    active: [usize; 2],
}

impl LiftedChoice {
    fn new(
        [start, split, end]: [usize; 3],
        mid: usize,
        choice_on_right: bool,
        right: bool,
    ) -> Self {
        let [first, last] = if choice_on_right {
            [split, end]
        } else {
            [start, split]
        };
        let left = [first, mid];
        let right_arm = [mid, last];
        let sibling = if choice_on_right {
            [start, split]
        } else {
            [split, end]
        };
        let segments = match (choice_on_right, right) {
            (false, false) => [left, sibling, right_arm],
            (false, true) => [left, right_arm, sibling],
            (true, false) => [sibling, left, right_arm],
            (true, true) => [left, sibling, right_arm],
        };
        let boundary = start + (segments[0][1] - segments[0][0]);
        let next = boundary + (segments[1][1] - segments[1][0]);
        let (choice_split, active_split, active) = if right {
            (boundary, next, [boundary, end])
        } else {
            (next, boundary, [start, next])
        };
        Self {
            bounds: [start, end],
            segments,
            choice_split,
            active_split,
            active,
        }
    }

    fn original_span(self, [start, end]: [usize; 2]) -> Option<[usize; 2]> {
        let [lower, upper] = self.bounds;
        if end <= lower || upper <= start || (start <= lower && upper <= end) {
            return Some([start, end]);
        }
        let mut at = lower;
        for [a, b] in self.segments {
            let next = at + (b - a);
            if at <= start && end <= next {
                return Some([a + (start - at), a + (end - at)]);
            }
            at = next;
        }
        None
    }

    fn original(self, event: usize) -> usize {
        self.original_span([event, event + 1]).unwrap()[0]
    }

    fn relocate(self, event: usize) -> usize {
        if !(self.bounds[0]..self.bounds[1]).contains(&event) {
            return event;
        }
        let mut start = self.bounds[0];
        for [first, last] in self.segments {
            if (first..last).contains(&event) {
                return start + (event - first);
            }
            start += last - first;
        }
        unreachable!("a lifted choice permutes the complete parent subtree")
    }
}

impl<'p> Protocol<'p> {
    /// Original literal order from the already checked scope groups. Neither
    /// a selected route nor an unfolded/woven occurrence changes this relation.
    /// EPFOriginalScopeOrder derives the complete scan from Source constructors.
    pub(super) fn original_before(&self, first: usize, second: usize) -> bool {
        if first >= second {
            return false;
        }
        let layout = Layout::checked(*self);
        if second >= layout.sources.len() {
            // Preserve the original helper's complete out-of-range behavior.
            return layout.source_before(
                *self,
                Region {
                    start: 0,
                    end: layout.sources.len(),
                    first: 0,
                    last: layout.scopes.len(),
                    rolled: false,
                },
                first,
                second,
            );
        }
        let mut group = 0;
        while group < self.scope_index.len() {
            let entry = self.records[self.scope_index[group]];
            let kind = entry.causal_key() >> 13;
            // Protocol::new checked every complete group and its exact tags.
            let count = match kind {
                0 => 4,
                1 => 2,
                2 => 3,
                _ => unreachable!("checked original scope kind"),
            };
            if kind != 1 {
                let split = self.records[self.scope_index[group + 1]].arg0() as usize;
                let end = self.records[self.scope_index[group + count - 1]].arg0() as usize;
                if entry.arg0() as usize <= first
                    && first < split
                    && split <= second
                    && second < end
                {
                    return false;
                }
            }
            group += count;
        }
        true
    }

    /// Derive every logical first sender from the checked source tree. The
    /// canonical controller byte is only one such sender when views share an
    /// actor. Sequential suffixes and receive-only participants are excluded.
    /// Walking toward one source event is iterative and uses no extra storage.
    pub(super) fn source_route_controller_view(&self, key: u16, view: u8) -> bool {
        if key >> 13 != 0 {
            return false;
        }
        let Some(scope) = self.scope(key) else {
            return false;
        };
        let layout = Layout::checked(*self);
        let root = Region {
            start: scope.start as usize,
            end: scope.end as usize,
            first: scope.first - layout.scopes.start,
            last: scope.last - layout.scopes.start + 1,
            rolled: false,
        };
        for event in root.start..root.end {
            let row = self.records[layout.sources.start + event];
            if (row.arg0() >> 24) as u8 != view {
                continue;
            }
            let mut region = root;
            loop {
                match layout.head(*self, region) {
                    Some(Head::Message) => return true,
                    Some(Head::Roll(body)) => region = body,
                    Some(Head::Sequence([left, _])) => {
                        if event >= left.end {
                            break;
                        }
                        region = left;
                    }
                    Some(Head::Parallel([left, right]) | Head::Choice(_, [left, right])) => {
                        region = if event < left.end { left } else { right };
                    }
                    None => break,
                }
            }
        }
        false
    }

    /// Words retained by a checked unfolding; independent of its visit counts.
    pub fn unfolding_workspace_len(steps: &[Unfold]) -> usize {
        5 * steps.len()
    }

    /// Check all source constructors and retain a compact read-only witness.
    ///
    /// The proof has no fixed visit/depth limit. Checked arithmetic rejects an
    /// unrepresentable expansion. Shared proof steps can describe repeated
    /// copies without copying their bodies into memory. Insertion ranges must
    /// name an actual expanded subtree, not an arbitrary interval.
    pub fn unfolding<'a: 'w, 'w>(
        &self,
        steps: &'a [Unfold],
        workspace: &'w mut [usize],
    ) -> Result<Unfolded<'p, 'w>, UnfoldingError> {
        let layout = Layout::checked(*self);
        let source = self.unfolding_region(
            Region {
                start: 0,
                end: layout.sources.len(),
                first: 0,
                last: layout.scopes.len(),
                rolled: false,
            },
            steps,
            workspace,
        )?;
        if let Some(index) = source
            .rows
            .as_chunks::<5>()
            .0
            .iter()
            .rposition(|row| row[0] == usize::MAX)
        {
            return Err(UnfoldingError::Step { index });
        }
        Ok(source)
    }

    // The candidate generator can check a completed subtree before it emits
    // the enclosing step. Older sibling rows in the buffer are then unrelated
    // to this subtree. The public entry also requires every row to be reached.
    fn unfolding_region<'a: 'w, 'w>(
        &self,
        region: Region,
        steps: &'a [Unfold],
        workspace: &'w mut [usize],
    ) -> Result<Unfolded<'p, 'w>, UnfoldingError> {
        let required = Self::unfolding_workspace_len(steps);
        if workspace.len() < required {
            return Err(UnfoldingError::Workspace {
                required,
                actual: workspace.len(),
            });
        }
        if steps.is_empty() {
            return Err(UnfoldingError::Step { index: 0 });
        }
        let rows = &mut workspace[..required];
        rows.fill(usize::MAX);
        let layout = Layout::checked(*self);
        put(rows, steps.len() - 1, region);
        // Every parent follows its children. Propagate the required source
        // region from the root; a shared step must have exactly one source.
        for index in (0..steps.len()).rev() {
            if rows[5 * index] == usize::MAX {
                continue;
            }
            let expected = get(rows, index);
            let head = layout
                .head(*self, expected)
                .ok_or(UnfoldingError::Step { index })?;
            let mut assign = |child: usize, source: Region| {
                let source = layout.canonical(*self, source);
                if child >= index {
                    return Err(UnfoldingError::Step { index });
                }
                if rows[5 * child] != usize::MAX && get(rows, child) != source {
                    return Err(UnfoldingError::Step { index });
                }
                put(rows, child, source);
                Ok(())
            };
            match (steps[index], head) {
                (Unfold::Source, _) => {}
                (Unfold::Dormant, Head::Roll(body))
                    if !expected.rolled
                        && self.records[layout.scopes.start + body.first - 1].arg1() == 8 => {}
                (Unfold::Sequence(children), Head::Sequence(sources))
                | (Unfold::Parallel(children), Head::Parallel(sources))
                | (Unfold::Choice(children), Head::Choice(_, sources)) => {
                    assign(children[0], sources[0])?;
                    assign(children[1], sources[1])?;
                }
                (Unfold::Once(body), Head::Roll(source)) => assign(body, source)?,
                (Unfold::More([earlier, next]), Head::Roll(source)) => {
                    assign(earlier, expected)?;
                    assign(next, source)?;
                }
                (Unfold::Independent(children), Head::Roll(source)) => {
                    let Some(Head::Parallel(mut sources)) = layout.head(*self, source) else {
                        return Err(UnfoldingError::Step { index });
                    };
                    for source in &mut sources {
                        source.rolled = true;
                    }
                    assign(children[0], sources[0])?;
                    assign(children[1], sources[1])?;
                }
                (
                    Unfold::After {
                        retained,
                        earlier,
                        next,
                    },
                    Head::Sequence([left, _]),
                ) => {
                    let source = layout
                        .retained(*self, left, retained)
                        .ok_or(UnfoldingError::Step { index })?;
                    let Some(Head::Roll(body)) = layout.head(*self, source) else {
                        return Err(UnfoldingError::Step { index });
                    };
                    assign(earlier, expected)?;
                    assign(next, body)?;
                }
                (
                    Unfold::Alongside {
                        retained,
                        earlier,
                        next,
                        ..
                    }
                    | Unfold::Before {
                        retained,
                        earlier,
                        next,
                        ..
                    }
                    | Unfold::Between {
                        resume: Some((retained, next)),
                        earlier,
                        ..
                    },
                    Head::Sequence([left, _]),
                ) => {
                    let source = layout
                        .retained(*self, left, retained)
                        .ok_or(UnfoldingError::Step { index })?;
                    assign(earlier, expected)?;
                    assign(next, source)?;
                }
                (
                    Unfold::Between {
                        resume: None,
                        earlier,
                        ..
                    }
                    | Unfold::LiftChoice { earlier, .. },
                    _,
                ) => assign(earlier, expected)?,
                _ => return Err(UnfoldingError::Step { index }),
            }
        }
        for (index, step) in steps.iter().enumerate() {
            if rows[5 * index] == usize::MAX {
                continue;
            }
            let count = |child| rows[5 * child + 4];
            let events = match *step {
                Unfold::Source | Unfold::Dormant => {
                    let region = get(rows, index);
                    region.end - region.start
                }
                Unfold::Once(body) => count(body),
                Unfold::Sequence([a, b])
                | Unfold::Parallel([a, b])
                | Unfold::Choice([a, b])
                | Unfold::More([a, b])
                | Unfold::Independent([a, b])
                | Unfold::After {
                    earlier: a,
                    next: b,
                    ..
                } => count(a)
                    .checked_add(count(b))
                    .ok_or(UnfoldingError::Overflow { index })?,
                Unfold::Alongside {
                    earlier,
                    next,
                    focus,
                    ..
                }
                | Unfold::Before {
                    earlier,
                    next,
                    focus,
                    ..
                } => {
                    if subtree_at(*self, steps, rows, earlier, focus, focus[0]).is_none() {
                        return Err(UnfoldingError::Step { index });
                    }
                    let Some(Head::Sequence([_, right])) = layout.head(*self, get(rows, index))
                    else {
                        return Err(UnfoldingError::Step { index });
                    };
                    let prior = Unfolded {
                        protocol: *self,
                        steps: &steps[..=earlier],
                        rows: &rows[..5 * (earlier + 1)],
                    };
                    if (focus[0]..focus[1]).any(|event| {
                        !prior.origin(event).is_some_and(|origin| {
                            right.start <= usize::from(origin) && usize::from(origin) < right.end
                        })
                    }) {
                        return Err(UnfoldingError::Step { index });
                    }
                    count(earlier)
                        .checked_add(count(next))
                        .ok_or(UnfoldingError::Overflow { index })?
                }
                Unfold::Between {
                    earlier,
                    resume,
                    branches,
                    through,
                } => {
                    let [start, split, end] = branches;
                    let [left, right] = through;
                    let invalid = || UnfoldingError::Step { index };
                    let added = resume.map_or(0, |(_, next)| count(next));
                    let total = count(earlier)
                        .checked_add(added)
                        .ok_or(UnfoldingError::Overflow { index })?;
                    if !(start < split
                        && split < end
                        && end <= count(earlier)
                        && start <= left
                        && left <= split
                        && split <= right
                        && right <= end)
                    {
                        return Err(invalid());
                    }
                    let prior = Unfolded {
                        protocol: *self,
                        steps: &steps[..=earlier],
                        rows: &rows[..5 * (earlier + 1)],
                    };
                    if prior.parts([start, end]) != Some((NodeKind::Parallel, split)) {
                        return Err(invalid());
                    }
                    let cut = ParallelCut {
                        branches,
                        through,
                        added,
                    };
                    if cut.resumed()[0] == start || cut.resumed()[0] == end {
                        return Err(invalid());
                    }
                    for (prefix, suffix) in cut.prefixes().into_iter().zip(cut.suffixes()) {
                        if prefix[0] != prefix[1]
                            && suffix[0] != suffix[1]
                            && prior.sequence_boundary_after([prefix[0], suffix[1]], prefix[1] - 1)
                                != Some(prefix[1])
                        {
                            return Err(invalid());
                        }
                    }
                    if resume.is_some() {
                        let Some(Head::Sequence([_, right])) = layout.head(*self, get(rows, index))
                        else {
                            return Err(invalid());
                        };
                        if !(start..end).all(|event| {
                            prior.origin(event).is_some_and(|origin| {
                                (right.start..right.end).contains(&usize::from(origin))
                            })
                        }) {
                            return Err(invalid());
                        }
                    }
                    total
                }
                Unfold::LiftChoice {
                    earlier,
                    parent,
                    choice_split,
                    scope,
                    choice_on_right,
                    right,
                } => {
                    let invalid = || UnfoldingError::Step { index };
                    let [start, split, end] = parent;
                    let prior = Unfolded {
                        protocol: *self,
                        steps: &steps[..=earlier],
                        rows: &rows[..5 * (earlier + 1)],
                    };
                    let Some((constructor @ (NodeKind::Sequence | NodeKind::Parallel), actual)) =
                        prior.parts([start, end])
                    else {
                        return Err(invalid());
                    };
                    if actual != split {
                        return Err(invalid());
                    }
                    let (choice, mut sibling) = if choice_on_right {
                        ([split, end], start..split)
                    } else {
                        ([start, split], split..end)
                    };
                    let (kind, middle) = prior.parts(choice).ok_or_else(invalid)?;
                    if middle != choice_split
                        || !matches!(kind, NodeKind::Choice(key, fixed)
                        if key == scope && fixed.is_none_or(|arm| arm == right))
                    {
                        return Err(invalid());
                    }
                    // Preserve the decision value seen by the sibling in the
                    // original traversal. When the sibling comes first, its
                    // actor references must precede this scope in the checked
                    // decision DAG. A distinct visit cannot be lifted with it.
                    let route = self.scope(scope).ok_or_else(invalid)?;
                    let first_decision = if choice_on_right && !layout.bindings.is_empty() {
                        self.records[layout.decisions.clone()]
                            .iter()
                            .find(|decision| decision.causal_key() == scope)
                            .map_or(u32::MAX, |decision| decision.ts())
                    } else {
                        u32::MAX
                    };
                    if sibling.any(|event| {
                        let origin = prior.origin(event).unwrap();
                        if (route.start..route.end).contains(&u32::from(origin)) {
                            return true;
                        }
                        if first_decision == u32::MAX {
                            return false;
                        }
                        let binding = self.records[layout.bindings.start + usize::from(origin)];
                        binding.arg0().max(binding.arg1()) >= first_decision
                    }) {
                        return Err(invalid());
                    }
                    let events = count(earlier);
                    if constructor == NodeKind::Sequence {
                        rows[5 * index + 2] |= LIFTED_SEQUENCE;
                    }
                    events
                }
            };
            rows[5 * index + 4] = events;
        }
        Ok(Unfolded {
            protocol: *self,
            steps,
            rows,
        })
    }
}

impl<'w> Unfolded<'_, 'w> {
    /// The exact checked source derivation, including zero and retained
    /// insertion fields. Encoding this slice adds no execution authority.
    pub fn derivation(&self) -> &'w [Unfold] {
        self.steps
    }

    pub(super) fn derivation_len(&self) -> usize {
        self.steps.len()
    }

    pub(super) fn count(&self, proof: usize) -> usize {
        self.rows[5 * proof + 4]
    }
    pub(super) fn step(&self, proof: usize) -> Unfold {
        self.steps[proof]
    }

    // Expanded coordinates of a resumed invocation and the end of the
    // continuation subtree it was inserted into.
    fn graft(&self, proof: usize) -> Option<(u16, usize, [usize; 2], usize)> {
        match self.steps[proof] {
            Unfold::Alongside {
                retained,
                next,
                focus,
                ..
            }
            | Unfold::Before {
                retained,
                next,
                focus,
                ..
            } => {
                let added = self.count(next);
                Some((
                    retained,
                    next,
                    [focus[0], focus[0] + added],
                    focus[1] + added,
                ))
            }
            Unfold::Between {
                resume: Some((retained, next)),
                branches,
                through,
                ..
            } => {
                let cut = ParallelCut {
                    branches,
                    through,
                    added: self.count(next),
                };
                Some((retained, next, cut.resumed(), branches[2] + cut.added))
            }
            _ => None,
        }
    }

    pub(super) fn resumed_body(&self, proof: usize, local: usize) -> Option<usize> {
        if let Unfold::After { earlier, .. } = self.steps[proof] {
            return (local >= self.count(earlier)).then_some(self.count(earlier));
        }
        let (_, next, [start, end], _) = self.graft(proof)?;
        if !(start..end).contains(&local) {
            return None;
        }
        self.copy_range(next, local - start)
            .map(|copy| start + copy[0])
    }

    pub(super) fn reentered(&self, event: usize, key: u16) -> bool {
        let layout = Layout::checked(self.protocol);
        let records = self.protocol.records;
        let Some(target) = self.protocol.scope(key) else {
            return false;
        };
        let contains = |outer: u16| {
            self.protocol
                .scope(outer)
                .is_some_and(|bounds| bounds.first <= target.first && target.last <= bounds.last)
        };
        let mut resumed = false;
        self.contexts(event, |proof, _, local| {
            let region = get(self.rows, proof);
            let original = records.get(layout.scopes.start + region.first);
            match self.steps[proof] {
                Unfold::More([earlier, _]) if local >= self.count(earlier) => {
                    if !first::is_first_more(*self, proof)
                        && !region.rolled
                        && original.is_some_and(|row| contains(row.causal_key()))
                    {
                        resumed = true;
                    }
                }
                Unfold::Independent([left, right]) => {
                    let (child, at) = if local < self.count(left) {
                        (left, local)
                    } else {
                        (right, local - self.count(left))
                    };
                    if original.is_some_and(|row| contains(row.causal_key()))
                        && self.copy_range(child, at).is_some_and(|copy| copy[0] != 0)
                    {
                        resumed = true;
                    }
                }
                Unfold::After {
                    retained, earlier, ..
                } if local >= self.count(earlier) && contains(retained) => resumed = true,
                _ => {
                    resumed = self
                        .graft(proof)
                        .is_some_and(|(retained, _, [start, end], _)| {
                            (start..end).contains(&local) && contains(retained)
                        });
                }
            }
            !resumed
        });
        resumed
    }

    // A proof step plus its base in proof-leaf order uniquely identifies an
    // invocation even when the same DAG step is reused in several visits.
    fn context_child(&self, proof: usize, event: usize) -> Option<(usize, usize, usize)> {
        match self.steps[proof] {
            Unfold::LiftChoice {
                earlier,
                parent,
                choice_split,
                choice_on_right,
                right,
                ..
            } => Some((
                earlier,
                0,
                LiftedChoice::new(parent, choice_split, choice_on_right, right).original(event),
            )),
            Unfold::Source | Unfold::Dormant => None,
            Unfold::Once(body) => Some((body, 0, event)),
            Unfold::Sequence([a, b])
            | Unfold::Parallel([a, b])
            | Unfold::Choice([a, b])
            | Unfold::More([a, b])
            | Unfold::Independent([a, b])
            | Unfold::After {
                earlier: a,
                next: b,
                ..
            } => {
                if event < self.count(a) {
                    Some((a, 0, event))
                } else {
                    Some((b, self.count(a), event - self.count(a)))
                }
            }
            Unfold::Alongside {
                earlier,
                next,
                focus,
                ..
            }
            | Unfold::Before {
                earlier,
                next,
                focus,
                ..
            } => match insertion_part(event, focus[0], self.count(next)) {
                InsertPart::Resumed(local) => Some((next, 0, local)),
                InsertPart::Earlier(local) => Some((earlier, self.count(next), local)),
            },
            Unfold::Between {
                earlier,
                resume,
                branches,
                through,
                ..
            } => {
                let cut = ParallelCut {
                    branches,
                    through,
                    added: resume.map_or(0, |(_, next)| self.count(next)),
                };
                match cut.part(event) {
                    InsertPart::Resumed(local) => Some((resume.unwrap().1, 0, local)),
                    InsertPart::Earlier(local) => Some((earlier, cut.added, local)),
                }
            }
        }
    }

    pub(super) fn contexts(
        &self,
        mut event: usize,
        mut inspect: impl FnMut(usize, usize, usize) -> bool,
    ) {
        if event >= self.event_count() {
            return;
        }
        let mut at = self.steps.len() - 1;
        let mut base = 0;
        loop {
            if !inspect(at, base, event) {
                return;
            }
            let Some((child, offset, local)) = self.context_child(at, event) else {
                return;
            };
            at = child;
            base += offset;
            event = local;
        }
    }

    pub(super) fn has_dormant(&self) -> bool {
        self.steps
            .iter()
            .any(|step| matches!(step, Unfold::Dormant))
    }

    // This is immutable layout membership. A dormant slot has an original
    // message for indexing, but never a selected semantic occurrence.
    pub(super) fn dormant(&self, event: usize) -> bool {
        // A checked version-one snapshot cannot contain a nullable scope.
        // Preserve the ordinary positive query's constant-time fast path.
        if self.protocol.records[0].ts() & 0xffff != 2 {
            return false;
        }
        let mut dormant = false;
        self.contexts(event, |proof, _, _| {
            dormant = matches!(self.steps[proof], Unfold::Dormant);
            !dormant
        });
        dormant
    }

    /// All slots are inside ONE original dormant proof occurrence. A pair of
    /// separately empty children is not the same source/context and cannot
    /// erase their enclosing route selection. Inserted slots must not be
    /// skipped merely because the endpoints of a span share an old context.
    pub(super) fn dormant_span(&self, span: [usize; 2]) -> bool {
        if span[0] >= span[1] || span[1] > self.event_count() {
            return false;
        }
        let mut dormant = None;
        self.contexts(span[0], |proof, base, _| {
            if matches!(self.step(proof), Unfold::Dormant) {
                dormant = Some((proof, base));
                false
            } else {
                true
            }
        });
        dormant.is_some_and(|(proof, base)| {
            (span[0]..span[1]).all(|event| self.local_position(event, proof, base).is_some())
        })
    }

    // A nullable witness cannot pad an extra visit with no selected message.
    // Proof-leaf order keeps each added child's immutable slots contiguous,
    // even when a checked insertion permutes their layout positions. Inactive
    // extra visits are omitted rather than counted as hypothetical work.
    pub(super) fn empty_addition<'a>(
        &self,
        actors: &[usize],
        order: &'a [usize],
    ) -> Option<(usize, &'a [usize])> {
        if !self.has_dormant() {
            return None;
        }
        for event in 0..self.event_count() {
            let mut empty = None;
            self.contexts(event, |proof, base, local| {
                let (offset, next) = match self.steps[proof] {
                    Unfold::More([earlier, next]) | Unfold::After { earlier, next, .. } => {
                        (self.count(earlier), next)
                    }
                    Unfold::Alongside { next, .. }
                    | Unfold::Before { next, .. }
                    | Unfold::Between {
                        resume: Some((_, next)),
                        ..
                    } => (0, next),
                    _ => return true,
                };
                let first = base + offset;
                if self.leaf_position(proof, base, local) == first {
                    let domain = &order[first..first + self.count(next)];
                    if domain
                        .iter()
                        .all(|&position| actors[position] == usize::MAX)
                    {
                        empty = Some(domain);
                    }
                }
                empty.is_none()
            });
            if let Some(domain) = empty {
                return Some((event, domain));
            }
        }
        None
    }

    // Walk the two paths together once. Re-querying target membership from
    // the root at every prior ancestor would make this quadratic in depth.
    pub(super) fn common_context(
        &self,
        mut first: usize,
        mut second: usize,
    ) -> Option<(usize, usize)> {
        if first >= self.event_count() || second >= self.event_count() {
            return None;
        }
        let mut at = self.steps.len() - 1;
        let mut base = 0;
        loop {
            match (
                self.context_child(at, first),
                self.context_child(at, second),
            ) {
                (Some((a, offset_a, local_a)), Some((b, offset_b, local_b)))
                    if a == b && offset_a == offset_b =>
                {
                    at = a;
                    base += offset_a;
                    first = local_a;
                    second = local_b;
                }
                _ => return Some((at, base)),
            }
        }
    }

    pub(super) fn local_position(&self, event: usize, proof: usize, base: usize) -> Option<usize> {
        let mut position = None;
        self.contexts(event, |at, start, here| {
            if at == proof && start == base {
                position = Some(here);
                false
            } else {
                true
            }
        });
        position
    }

    /// Index of this occurrence in the checked proof-leaf permutation.
    /// The caller supplies a position in the specified invocation.
    pub(super) fn leaf_position(
        &self,
        mut proof: usize,
        mut base: usize,
        mut local: usize,
    ) -> usize {
        while let Some((child, offset, position)) = self.context_child(proof, local) {
            proof = child;
            base += offset;
            local = position;
        }
        base + local
    }

    pub(super) fn copy_range(&self, mut at: usize, event: usize) -> Option<[usize; 2]> {
        loop {
            match self.steps[at] {
                Unfold::Source => {
                    return matches!(
                        Layout::checked(self.protocol).head(self.protocol, get(self.rows, at)),
                        Some(Head::Roll(_))
                    )
                    .then_some([0, self.count(at)]);
                }
                Unfold::Once(_) | Unfold::Independent(_) => return Some([0, self.count(at)]),
                Unfold::More([earlier, next]) => {
                    if event < self.count(earlier) {
                        at = earlier;
                    } else {
                        return Some([self.count(earlier), self.count(earlier) + self.count(next)]);
                    }
                }
                _ => return None,
            }
        }
    }

    // A Before graft places a new visit before one subtree of an existing
    // continuation. Its retained anchor is still an earlier visit of this
    // same invocation, even though the common proof node is not Sequence.
    // Return only membership in that anchor; completion belongs to the
    // selected physical actor and is checked by the common visit predicate.
    pub(super) fn earlier_graft(
        &self,
        prior: usize,
        target: usize,
    ) -> Option<impl Fn(usize) -> bool + '_> {
        let (proof, base) = self.common_context(prior, target)?;
        if !matches!(
            self.steps[proof],
            Unfold::Before { .. } | Unfold::Between { .. }
        ) {
            return None;
        }
        let (_, _, [start, end], _) = self.graft(proof)?;
        if !(start..end).contains(&self.local_position(prior, proof, base)?)
            || self.local_position(target, proof, base)? < end
        {
            return None;
        }
        Some(move |event| {
            self.local_position(event, proof, base)
                .is_some_and(|local| self.resumption_anchor_contains(proof, local))
        })
    }

    // Index repeated visits whose nonempty earlier proof precedes the
    // event in proof-leaf order. Unary and empty children add no index rows;
    // the actual expansion bounds both the rows and the pending DFS stack.
    // This immutable data never records execution progress or grants credit.
    pub(super) fn index_prior_rolls(
        &self,
        order: &[usize],
        index: &mut [usize],
        parents: &mut [usize],
        stack: &mut [usize],
    ) -> Result<(), PathError> {
        let count = self.event_count();
        let (heads, rest) = index.split_at_mut(count);
        let (ranks, rows) = rest.split_at_mut(count);
        let rows = rows.as_chunks_mut::<3>().0;
        heads.fill(usize::MAX);
        ranks.fill(usize::MAX);
        let mut used = 0;
        let mut pending = 0;
        let (mut proof, mut base, mut enclosing) = (self.steps.len() - 1, 0, usize::MAX);
        loop {
            match self.steps[proof] {
                Unfold::Source | Unfold::Dormant => {
                    for (rank, &event) in
                        order.iter().enumerate().skip(base).take(self.count(proof))
                    {
                        heads[event] = enclosing;
                        ranks[event] = rank;
                    }
                }
                Unfold::Once(body)
                | Unfold::Between {
                    resume: None,
                    earlier: body,
                    ..
                }
                | Unfold::LiftChoice { earlier: body, .. } => {
                    proof = body;
                    continue;
                }
                step => {
                    let [a, b] = match step {
                        Unfold::Sequence(children)
                        | Unfold::Parallel(children)
                        | Unfold::Choice(children)
                        | Unfold::More(children)
                        | Unfold::Independent(children) => children,
                        Unfold::After { earlier, next, .. } => [earlier, next],
                        Unfold::Alongside { earlier, next, .. }
                        | Unfold::Between {
                            earlier,
                            resume: Some((_, next)),
                            ..
                        }
                        | Unfold::Before { earlier, next, .. } => [next, earlier],
                        Unfold::Source
                        | Unfold::Dormant
                        | Unfold::Once(_)
                        | Unfold::Between { resume: None, .. }
                        | Unfold::LiftChoice { .. } => {
                            unreachable!()
                        }
                    };
                    let left = self.count(a);
                    if left == 0 {
                        proof = b;
                        continue;
                    }
                    if self.count(b) == 0 {
                        proof = a;
                        continue;
                    }
                    let next_enclosing = if matches!(step, Unfold::More(_) | Unfold::After { .. }) {
                        rows[used] = [proof, base, enclosing];
                        used += 1;
                        used - 1
                    } else {
                        enclosing
                    };
                    stack[2 * pending..2 * pending + 2].copy_from_slice(&[b, base + left]);
                    parents[pending] = next_enclosing;
                    pending += 1;
                    proof = a;
                    continue;
                }
            }
            if pending == 0 {
                break;
            }
            pending -= 1;
            proof = stack[2 * pending];
            base = stack[2 * pending + 1];
            enclosing = parents[pending];
        }

        // Validate each indexed chain against the established context walk,
        // once at construction. Insertion order differs from source order,
        // so check the inverse permutation too before publishing SourcePath.
        for event in 0..count {
            let mut next = heads[event];
            let mut depth = 0;
            while next != usize::MAX {
                stack[depth] = next;
                depth += 1;
                next = rows[next][2];
            }
            let mut valid = true;
            self.contexts(event, |proof, base, local| {
                let earlier = match self.steps[proof] {
                    Unfold::More([earlier, _]) | Unfold::After { earlier, .. } => {
                        self.count(earlier)
                    }
                    _ => 0,
                };
                if earlier != 0 && local >= earlier {
                    if depth == 0 {
                        valid = false;
                        return false;
                    }
                    depth -= 1;
                    valid &= rows[stack[depth]][..2] == [proof, base];
                }
                if matches!(self.steps[proof], Unfold::Source | Unfold::Dormant) {
                    valid &= ranks[event] == base + local;
                }
                valid
            });
            if !valid || depth != 0 || ranks[event] == usize::MAX {
                return Err(PathError::Structure {
                    start: event,
                    end: event + 1,
                });
            }
        }
        Ok(())
    }

    pub(super) fn has_earlier_visits(&self) -> bool {
        self.steps.iter().any(|step| {
            matches!(
                step,
                Unfold::More(_)
                    | Unfold::After { .. }
                    | Unfold::Before { .. }
                    | Unfold::Between {
                        resume: Some(_),
                        ..
                    }
            )
        })
    }

    pub(super) fn has_suffix_resumptions(&self) -> bool {
        self.steps
            .iter()
            .any(|step| matches!(step, Unfold::After { .. }))
    }

    pub(super) fn has_independent_visits(&self) -> bool {
        self.steps
            .iter()
            .any(|step| matches!(step, Unfold::Independent(_)))
    }

    pub(super) fn resumption_target(&self, event: usize) -> bool {
        let mut target = false;
        self.contexts(event, |proof, _, local| {
            target = self
                .graft(proof)
                .is_some_and(|(_, _, [_, end], tail)| (end..tail).contains(&local));
            !target
        });
        target
    }

    pub(super) fn same_resumption(
        &self,
        mut prior: usize,
        mut target: usize,
        mut entered: usize,
    ) -> bool {
        if [prior, target, entered]
            .iter()
            .any(|&event| event >= self.event_count())
        {
            return false;
        }
        let mut proof = self.steps.len() - 1;
        loop {
            if let Some((_, next, [start, end], tail)) = self.graft(proof)
                && (start..end).contains(&prior)
                && (start..end).contains(&entered)
                && (end..tail).contains(&target)
                && self
                    .copy_range(next, prior - start)
                    .is_some_and(|copy| self.copy_range(next, entered - start) == Some(copy))
            {
                return true;
            }
            match [prior, target, entered].map(|event| self.context_child(proof, event)) {
                [Some((a, x, p)), Some((b, y, t)), Some((c, z, e))]
                    if a == b && b == c && x == y && y == z =>
                {
                    proof = a;
                    [prior, target, entered] = [p, t, e];
                }
                _ => return false,
            }
        }
    }

    pub(super) fn resumption_anchor_contains(&self, proof: usize, event: usize) -> bool {
        match self.steps[proof] {
            Unfold::After {
                retained, earlier, ..
            } => event < self.count(earlier) && self.anchor_contains(earlier, retained, event),
            Unfold::Alongside {
                retained, earlier, ..
            }
            | Unfold::Before {
                retained, earlier, ..
            }
            | Unfold::Between {
                resume: Some((retained, _)),
                earlier,
                ..
            } => self
                .context_child(proof, event)
                .is_some_and(|(child, _, local)| {
                    child == earlier && self.anchor_contains(earlier, retained, local)
                }),
            _ => false,
        }
    }

    fn anchor_contains(&self, mut at: usize, retained: u16, mut event: usize) -> bool {
        let layout = Layout::checked(self.protocol);
        let Some(scope) = layout.retained(self.protocol, get(self.rows, at), retained) else {
            return false;
        };
        let target = layout.canonical(self.protocol, scope);
        loop {
            if event >= self.count(at) {
                return false;
            }
            if get(self.rows, at) == target {
                return match self.steps[at] {
                    Unfold::Source | Unfold::Once(_) => true,
                    Unfold::More([earlier, _]) => self.count(earlier) <= event,
                    _ => false,
                };
            }
            match self.steps[at] {
                Unfold::Dormant => return false,
                Unfold::Sequence([a, b])
                | Unfold::Parallel([a, b])
                | Unfold::Choice([a, b])
                | Unfold::Independent([a, b]) => {
                    if layout
                        .retained(self.protocol, get(self.rows, a), retained)
                        .is_some()
                    {
                        at = a;
                    } else if layout
                        .retained(self.protocol, get(self.rows, b), retained)
                        .is_some()
                    {
                        if event < self.count(a) {
                            return false;
                        }
                        event -= self.count(a);
                        at = b;
                    } else {
                        return false;
                    }
                }
                Unfold::Source => {
                    let region = get(self.rows, at);
                    return scope.start - region.start <= event && event < scope.end - region.start;
                }
                Unfold::Once(body) => at = body,
                Unfold::More([earlier, next]) => {
                    if event < self.count(earlier) {
                        return false;
                    }
                    event -= self.count(earlier);
                    at = next;
                }
                Unfold::After {
                    retained: resumed,
                    earlier,
                    next,
                } => {
                    if resumed == retained {
                        return self.count(earlier) <= event;
                    }
                    if layout
                        .retained(self.protocol, get(self.rows, next), retained)
                        .is_some()
                    {
                        if event < self.count(earlier) {
                            return false;
                        }
                        event -= self.count(earlier);
                        at = next;
                    } else {
                        at = earlier;
                    }
                }
                Unfold::Alongside { next, .. }
                | Unfold::Before { next, .. }
                | Unfold::Between {
                    resume: Some((_, next)),
                    ..
                } => {
                    let (child, _, local) = self.context_child(at, event).unwrap();
                    let inside_resume = layout
                        .retained(self.protocol, get(self.rows, next), retained)
                        .is_some();
                    if (child == next) != inside_resume {
                        return false;
                    }
                    at = child;
                    event = local;
                }
                Unfold::Between { resume: None, .. } | Unfold::LiftChoice { .. } => {
                    let (child, _, local) = self.context_child(at, event).unwrap();
                    at = child;
                    event = local;
                }
            }
        }
    }

    pub(super) fn kind(&self, span: [usize; 2]) -> Option<NodeKind> {
        let root = self.steps.len() - 1;
        subtree_at(self.protocol, self.steps, self.rows, root, span, span[0]).map(|(kind, _)| kind)
    }

    pub(super) fn parts(&self, span: [usize; 2]) -> Option<(NodeKind, usize)> {
        let root = self.steps.len() - 1;
        let kind = self.kind(span)?;
        if matches!(kind, NodeKind::Message) {
            return Some((kind, span[1]));
        }
        // Each binary subtree has two contiguous, nonempty children. Classify
        // an event through the derivation instead of testing every possible
        // split by reconstructing two subtrees from the root.
        let mut first = span[0] + 1;
        let mut last = span[1];
        while first < last {
            let middle = first + (last - first) / 2;
            let (_, left) = subtree_at(self.protocol, self.steps, self.rows, root, span, middle)?;
            if left {
                first = middle + 1;
            } else {
                last = middle;
            }
        }
        (first < span[1]).then_some((kind, first))
    }

    fn sequence_boundary_after(&self, mut span: [usize; 2], after: usize) -> Option<usize> {
        let mut boundary = None;
        while let Some((NodeKind::Sequence | NodeKind::LayoutCut, split)) = self.parts(span) {
            if after < split {
                boundary = Some(split);
                span[1] = split;
            } else {
                span[0] = split;
            }
        }
        boundary
    }

    pub(super) fn independent_between(&self, first: usize, second: usize) -> bool {
        first < second
            && self
                .common_context(first, second)
                .is_some_and(|(proof, _)| matches!(self.steps[proof], Unfold::Independent(_)))
    }

    /// Number of distinct positive-layout positions in this finite expansion.
    /// Dormant and unselected-choice slots are not semantic occurrences.
    pub fn event_count(&self) -> usize {
        self.rows[5 * (self.steps.len() - 1) + 4]
    }

    /// Original 16-bit source event for one positive-layout slot.
    /// `SourcePath::actors` determines whether the slot is selected.
    pub fn origin(&self, mut event: usize) -> Option<u16> {
        if event >= self.event_count() {
            return None;
        }
        let mut proof = self.steps.len() - 1;
        while let Some((child, _, local)) = self.context_child(proof, event) {
            proof = child;
            event = local;
        }
        Some((get(self.rows, proof).start + event) as u16)
    }

    /// Source sequence order of two expanded events. Parallel siblings and
    /// different choice arms have no sequence edge. This is not actor readiness.
    pub fn before(&self, mut first: usize, mut second: usize) -> bool {
        if first >= self.event_count() || second >= self.event_count() || first >= second {
            return false;
        }
        let mut at = self.steps.len() - 1;
        loop {
            let count = |node| self.rows[5 * node + 4];
            match self.steps[at] {
                Unfold::Source | Unfold::Dormant => {
                    return Layout::checked(self.protocol).source_before(
                        self.protocol,
                        get(self.rows, at),
                        first,
                        second,
                    );
                }
                Unfold::Once(body) => at = body,
                Unfold::LiftChoice {
                    earlier,
                    parent,
                    choice_split,
                    choice_on_right,
                    right,
                    ..
                } => {
                    let lift = LiftedChoice::new(parent, choice_split, choice_on_right, right);
                    if (lift.bounds[0]..lift.bounds[1]).contains(&first)
                        && (lift.bounds[0]..lift.bounds[1]).contains(&second)
                        && first < lift.choice_split
                        && lift.choice_split <= second
                    {
                        return false;
                    }
                    first = lift.original(first);
                    second = lift.original(second);
                    if first >= second {
                        return false;
                    }
                    at = earlier;
                }
                Unfold::Sequence([a, b])
                | Unfold::More([a, b])
                | Unfold::After {
                    earlier: a,
                    next: b,
                    ..
                }
                | Unfold::Parallel([a, b])
                | Unfold::Choice([a, b])
                | Unfold::Independent([a, b]) => {
                    if second < count(a) {
                        at = a;
                    } else if first >= count(a) {
                        first -= count(a);
                        second -= count(a);
                        at = b;
                    } else {
                        return matches!(
                            self.steps[at],
                            Unfold::Sequence(_) | Unfold::More(_) | Unfold::After { .. }
                        );
                    }
                }
                Unfold::Alongside {
                    earlier,
                    next,
                    focus,
                    ..
                }
                | Unfold::Before {
                    earlier,
                    next,
                    focus,
                    ..
                } => {
                    let preceding = matches!(self.steps[at], Unfold::Before { .. });
                    match (
                        insertion_part(first, focus[0], count(next)),
                        insertion_part(second, focus[0], count(next)),
                    ) {
                        (InsertPart::Earlier(a), InsertPart::Earlier(b)) => {
                            first = a;
                            second = b;
                            at = earlier;
                        }
                        (InsertPart::Resumed(a), InsertPart::Resumed(b)) => {
                            first = a;
                            second = b;
                            at = next;
                        }
                        (InsertPart::Resumed(_), InsertPart::Earlier(b)) => {
                            if b < focus[1] {
                                return preceding;
                            }
                            first = focus[0];
                            second = b;
                            at = earlier;
                        }
                        (InsertPart::Earlier(a), InsertPart::Resumed(_)) => {
                            first = a;
                            second = focus[0];
                            at = earlier;
                        }
                    }
                }
                Unfold::Between {
                    earlier,
                    resume,
                    branches,
                    through,
                    ..
                } => {
                    let cut = ParallelCut {
                        branches,
                        through,
                        added: resume.map_or(0, |(_, next)| count(next)),
                    };
                    if resume.is_some()
                        && let (Some(a), Some(b)) = (cut.phase(first), cut.phase(second))
                        && a < b
                    {
                        return true;
                    }
                    match (cut.part(first), cut.part(second)) {
                        (InsertPart::Earlier(a), InsertPart::Earlier(b)) => {
                            if a >= b {
                                return false;
                            }
                            first = a;
                            second = b;
                            at = earlier;
                        }
                        (InsertPart::Resumed(a), InsertPart::Resumed(b)) => {
                            first = a;
                            second = b;
                            at = resume.unwrap().1;
                        }
                        (InsertPart::Resumed(_), InsertPart::Earlier(b)) => {
                            first = branches[0];
                            second = b;
                            at = earlier;
                        }
                        (InsertPart::Earlier(a), InsertPart::Resumed(_)) => {
                            first = a;
                            second = branches[0];
                            at = earlier;
                        }
                    }
                }
            }
        }
    }

    /// The unchanged compiled snapshot this witness was checked against.
    pub fn protocol(&self) -> Protocol<'_> {
        self.protocol
    }
}

// The checked parent constructor of a lifted choice shares the source
// region's packed word, above its 16-bit first marker and roll marker.
const LIFTED_SEQUENCE: usize = 1 << 17;

fn put(rows: &mut [usize], index: usize, region: Region) {
    rows[5 * index..5 * index + 4].copy_from_slice(&[
        region.start,
        region.end,
        region.first | (usize::from(region.rolled) << 16),
        region.last,
    ]);
}
fn get(rows: &[usize], index: usize) -> Region {
    Region {
        start: rows[5 * index],
        end: rows[5 * index + 1],
        first: rows[5 * index + 2] & 0xffff,
        last: rows[5 * index + 3],
        rolled: rows[5 * index + 2] & (1 << 16) != 0,
    }
}

impl SourcePath<'_, '_, '_> {
    // Locate earlier visits in the same source-sequence invocation.
    // The chain contains only resumed bodies that contain prior. A resumed
    // body containing target as well is not a preceding visit of that target.
    pub(super) fn earlier_rolls(
        &self,
        prior: usize,
        target: usize,
        mut complete: impl FnMut(usize, usize, Option<usize>) -> bool,
    ) -> bool {
        let source = self.unfolding();
        let count = source.event_count();
        let Some((common, _)) = source.common_context(prior, target) else {
            return false;
        };
        if !matches!(source.steps[common], Unfold::Sequence(_)) {
            return false;
        }
        let target_origin = usize::from(self.origin(target).unwrap());
        let region = get(source.rows, common);
        let layout = Layout::checked(source.protocol);
        let index = &self.index[Layout::source_index_words(count).unwrap()..];
        let (heads, rest) = index.split_at(count);
        let (ranks, rows) = rest.split_at(count);
        let rows = rows.as_chunks::<3>().0;
        let mut next = heads[prior];
        while next != usize::MAX {
            let [proof, base, parent] = rows[next];
            next = parent;
            if base <= ranks[target] && ranks[target] - base < source.count(proof) {
                continue;
            }
            let (body, copies) = match source.steps[proof] {
                Unfold::More([earlier, _]) => (get(source.rows, proof), Some(earlier)),
                Unfold::After { next, .. } => (get(source.rows, next), None),
                _ => unreachable!("indexed resumed visits"),
            };
            if region.start <= body.start
                && body.end <= region.end
                && body.end <= target_origin
                && target_origin < region.end
                && layout.source_before(
                    source.protocol,
                    region,
                    body.end - 1 - region.start,
                    target_origin - region.start,
                )
                && complete(proof, base, copies)
            {
                return true;
            }
        }
        false
    }
}

impl Layout {
    fn canonical(&self, protocol: Protocol<'_>, region: Region) -> Region {
        let records = protocol.records;
        let mut first = region.last;
        let mut last = 0;
        let candidates =
            &records[self.scopes.start + region.first..self.scopes.start + region.last];
        let skip = candidates.partition_point(|row| (row.arg0() as usize) < region.start);
        for marker in region.first + skip..region.last {
            let index = self.scopes.start + marker;
            let row = records[index];
            if row.arg1() & 3 != 0 {
                continue;
            }
            let Some(scope) = protocol.scope(row.causal_key()) else {
                continue;
            };
            if scope.first != index
                || scope.last >= self.scopes.start + region.last
                || (scope.start as usize) < region.start
                || scope.end as usize > region.end
            {
                continue;
            }
            first = first.min(marker);
            last = last.max(scope.last - self.scopes.start + 1);
        }
        if last == 0 {
            first = 0;
        }
        Region {
            first,
            last,
            ..region
        }
    }

    fn head(&self, protocol: Protocol<'_>, region: Region) -> Option<Head> {
        let records = protocol.records;
        if region.start >= region.end {
            return None;
        }
        if region.rolled {
            return Some(Head::Roll(Region {
                rolled: false,
                ..region
            }));
        }
        let candidates =
            &records[self.scopes.start + region.first..self.scopes.start + region.last];
        let skip = candidates.partition_point(|row| (row.arg0() as usize) < region.start);
        for marker in region.first + skip..region.last {
            let index = self.scopes.start + marker;
            let row = records[index];
            if row.arg0() as usize > region.start {
                break;
            }
            if row.arg1() & 3 != 0 || row.arg0() as usize != region.start {
                continue;
            }
            let scope = protocol.scope(row.causal_key())?;
            if scope.first != index
                || scope.last >= self.scopes.start + region.last
                || scope.end as usize > region.end
            {
                continue;
            }
            if (scope.end as usize) < region.end {
                return Some(Head::Sequence([
                    Region {
                        end: scope.end as usize,
                        ..region
                    },
                    Region {
                        start: scope.end as usize,
                        ..region
                    },
                ]));
            }
            let inside = Region {
                first: marker + 1,
                last: scope.last - self.scopes.start,
                ..region
            };
            return match row.causal_key() >> 13 {
                0 | 2 => {
                    let split = scope.split? as usize;
                    let children = [
                        Region {
                            end: split,
                            ..inside
                        },
                        Region {
                            start: split,
                            ..inside
                        },
                    ];
                    Some(if row.causal_key() >> 13 == 0 {
                        Head::Choice(row.causal_key(), children)
                    } else {
                        Head::Parallel(children)
                    })
                }
                1 => Some(Head::Roll(inside)),
                _ => None,
            };
        }
        Some(if region.end - region.start == 1 {
            Head::Message
        } else {
            Head::Sequence([
                Region {
                    end: region.start + 1,
                    ..region
                },
                Region {
                    start: region.start + 1,
                    ..region
                },
            ])
        })
    }

    fn source_at(
        &self,
        protocol: Protocol<'_>,
        mut region: Region,
        mut span: [usize; 2],
        mut event: usize,
        sliced_sequence: bool,
    ) -> Option<(NodeKind, bool)> {
        loop {
            if span[0] >= span[1] || span[1] > region.end - region.start {
                return None;
            }
            let head = self.head(protocol, region)?;
            match head {
                Head::Roll(body) => region = body,
                Head::Message => return (span == [0, 1]).then_some((NodeKind::Message, false)),
                Head::Sequence(children) | Head::Parallel(children) | Head::Choice(_, children) => {
                    let split = children[0].end - children[0].start;
                    if span == [0, region.end - region.start]
                        || sliced_sequence
                            && matches!(head, Head::Sequence(_))
                            && span[0] < split
                            && split < span[1]
                    {
                        let kind = match head {
                            Head::Sequence(_) => NodeKind::Sequence,
                            Head::Parallel(_) => NodeKind::Parallel,
                            Head::Choice(key, _) => NodeKind::Choice(key, None),
                            Head::Message | Head::Roll(_) => unreachable!(),
                        };
                        return Some((kind, event < children[0].end - children[0].start));
                    }
                    if span[1] <= split {
                        region = children[0];
                    } else if span[0] >= split {
                        span[0] -= split;
                        span[1] -= split;
                        event -= split;
                        region = children[1];
                    } else {
                        return None;
                    }
                }
            }
        }
    }

    fn source_before(
        &self,
        protocol: Protocol<'_>,
        mut region: Region,
        mut first: usize,
        mut second: usize,
    ) -> bool {
        loop {
            let Some(head) = self.head(protocol, region) else {
                return false;
            };
            match head {
                Head::Roll(body) => region = body,
                Head::Message => return false,
                Head::Sequence(children) | Head::Parallel(children) | Head::Choice(_, children) => {
                    let split = children[0].end - children[0].start;
                    if second < split {
                        region = children[0];
                    } else if first >= split {
                        first -= split;
                        second -= split;
                        region = children[1];
                    } else {
                        return matches!(head, Head::Sequence(_));
                    }
                }
            }
        }
    }

    fn retained(&self, protocol: Protocol<'_>, parent: Region, key: u16) -> Option<Region> {
        if key >> 13 != 1 {
            return None;
        }
        let scope = protocol.scope(key)?;
        let first = scope.first - self.scopes.start;
        let last = scope.last - self.scopes.start + 1;
        (parent.start <= scope.start as usize
            && scope.end as usize <= parent.end
            && parent.first <= first
            && last <= parent.last)
            .then_some(Region {
                start: scope.start as usize,
                end: scope.end as usize,
                first,
                last,
                rolled: false,
            })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NodeKind {
    Message,
    Sequence,
    Parallel,
    /// An ordering of leaves for further slicing, with the original dependencies.
    LayoutCut,
    Choice(u16, Option<bool>),
}

#[cfg(test)]
mod tests;

fn subtree_at(
    protocol: Protocol<'_>,
    steps: &[Unfold],
    rows: &[usize],
    mut at: usize,
    mut span: [usize; 2],
    mut event: usize,
) -> Option<(NodeKind, bool)> {
    if !(span[0] <= event && event < span[1]) {
        return None;
    }
    let mut sliced_sequence = false;
    loop {
        let count = |node| rows[5 * node + 4];
        if span[0] >= span[1] || span[1] > count(at) {
            return None;
        }
        if span == [0, count(at)]
            && !matches!(
                steps[at],
                Unfold::Alongside { .. }
                    | Unfold::Before { .. }
                    | Unfold::Between { .. }
                    | Unfold::LiftChoice { .. }
            )
        {
            return Some(match steps[at] {
                Unfold::Source | Unfold::Dormant => {
                    return Layout::checked(protocol).source_at(
                        protocol,
                        get(rows, at),
                        span,
                        event,
                        sliced_sequence,
                    );
                }
                Unfold::Once(body) => {
                    at = body;
                    continue;
                }
                Unfold::Sequence([a, _])
                | Unfold::More([a, _])
                | Unfold::After { earlier: a, .. } => (NodeKind::Sequence, event < count(a)),
                Unfold::Parallel([a, _]) | Unfold::Independent([a, _]) => {
                    (NodeKind::Parallel, event < count(a))
                }
                Unfold::Choice([a, _]) => (
                    NodeKind::Choice(
                        protocol.records
                            [Layout::checked(protocol).scopes.start + get(rows, at).first]
                            .causal_key(),
                        None,
                    ),
                    event < count(a),
                ),
                Unfold::Alongside { .. }
                | Unfold::Before { .. }
                | Unfold::Between { .. }
                | Unfold::LiftChoice { .. } => {
                    unreachable!("insertions use the graft traversal below");
                }
            });
        }
        match steps[at] {
            Unfold::Source | Unfold::Dormant => {
                return Layout::checked(protocol).source_at(
                    protocol,
                    get(rows, at),
                    span,
                    event,
                    sliced_sequence,
                );
            }
            Unfold::Once(body) => at = body,
            Unfold::LiftChoice {
                earlier,
                parent,
                choice_split,
                scope,
                choice_on_right,
                right,
            } => {
                let lift = LiftedChoice::new(parent, choice_split, choice_on_right, right);
                if span == lift.bounds {
                    return Some((
                        NodeKind::Choice(scope, Some(right)),
                        event < lift.choice_split,
                    ));
                }
                if span == lift.active
                    || (sliced_sequence
                        && lift.active[0] <= span[0]
                        && span[0] < lift.active_split
                        && lift.active_split < span[1]
                        && span[1] <= lift.active[1])
                {
                    let sequence = rows[5 * at + 2] & LIFTED_SEQUENCE != 0;
                    let kind = if sequence {
                        NodeKind::Sequence
                    } else {
                        NodeKind::Parallel
                    };
                    return (span == lift.active || sequence)
                        .then_some((kind, event < lift.active_split));
                }
                span = lift.original_span(span)?;
                event = lift.original(event);
                at = earlier;
            }
            Unfold::Sequence([a, b])
            | Unfold::Parallel([a, b])
            | Unfold::Choice([a, b])
            | Unfold::More([a, b])
            | Unfold::Independent([a, b])
            | Unfold::After {
                earlier: a,
                next: b,
                ..
            } => {
                if span[1] <= count(a) {
                    at = a;
                } else if span[0] >= count(a) {
                    span[0] -= count(a);
                    span[1] -= count(a);
                    event -= count(a);
                    at = b;
                } else if sliced_sequence
                    && matches!(
                        steps[at],
                        Unfold::Sequence(_) | Unfold::More(_) | Unfold::After { .. }
                    )
                {
                    return Some((NodeKind::Sequence, event < count(a)));
                } else {
                    return None;
                }
            }
            Unfold::Alongside {
                earlier,
                next,
                focus,
                ..
            }
            | Unfold::Before {
                earlier,
                next,
                focus,
                ..
            } => {
                let added = count(next);
                if span == [focus[0], focus[1] + added] {
                    return Some((
                        if matches!(steps[at], Unfold::Before { .. }) {
                            NodeKind::Sequence
                        } else {
                            NodeKind::Parallel
                        },
                        event < focus[0] + added,
                    ));
                }
                if focus[0] <= span[0] && span[1] <= focus[0] + added {
                    span[0] -= focus[0];
                    span[1] -= focus[0];
                    event -= focus[0];
                    at = next;
                } else {
                    if span[1] <= focus[0] {
                    } else if span[0] >= focus[0] + added {
                        span[0] -= added;
                        span[1] -= added;
                        event -= added;
                    } else if span[0] <= focus[0] && span[1] >= focus[1] + added {
                        span[1] -= added;
                        if event >= focus[0] {
                            event = focus[0] + event.saturating_sub(focus[0] + added);
                        }
                    } else {
                        return None;
                    }
                    at = earlier;
                }
            }
            Unfold::Between {
                earlier,
                resume,
                branches,
                through,
                ..
            } => {
                let cut = ParallelCut {
                    branches,
                    through,
                    added: resume.map_or(0, |(_, next)| count(next)),
                };
                let start = branches[0];
                let end = branches[2] + cut.added;
                let [begin, finish] = cut.resumed();
                match span {
                    [a, b]
                        if (a == start && b == end)
                            || (sliced_sequence
                                && start <= a
                                && a < begin
                                && begin < b
                                && b <= end) =>
                    {
                        let kind = if resume.is_some() {
                            NodeKind::Sequence
                        } else {
                            NodeKind::LayoutCut
                        };
                        return Some((kind, event < begin));
                    }
                    [a, b]
                        if cut.added != 0
                            && ((a == begin && b == end)
                                || (sliced_sequence
                                    && begin <= a
                                    && a < finish
                                    && finish < b
                                    && b <= end)) =>
                    {
                        return Some((NodeKind::Sequence, event < finish));
                    }
                    [a, b] if begin <= a && b <= finish => {
                        span = [a - begin, b - begin];
                        event -= begin;
                        at = resume.unwrap().1;
                    }
                    [a, b] if b <= start || end <= a || (a <= start && end <= b) => {
                        if end <= a {
                            span[0] -= cut.added;
                        }
                        if end <= b {
                            span[1] -= cut.added;
                        }
                        event = match cut.part(event) {
                            InsertPart::Earlier(local) => local,
                            InsertPart::Resumed(_) => start,
                        };
                        at = earlier;
                    }
                    [a, b] if sliced_sequence && a < start && start < b && b < end => {
                        // An enclosing sequence slice may keep only the first
                        // part of this cut. One original leaf locates the
                        // same ancestor boundary as the entire cut.
                        span[1] = start + 1;
                        event = event.min(start);
                        at = earlier;
                    }
                    [a, b] if sliced_sequence && start < a && a < end && end < b => {
                        span = [branches[2] - 1, b - cut.added];
                        event = if event < end {
                            span[0]
                        } else {
                            event - cut.added
                        };
                        at = earlier;
                    }
                    [a, b] => {
                        let (regions, phase_start, phase_end) = if b <= begin && a >= start {
                            (cut.prefixes(), start, begin)
                        } else if a >= finish && b <= end {
                            (cut.suffixes(), finish, end)
                        } else {
                            return None;
                        };
                        let [left, right] = regions;
                        let split = phase_start + (left[1] - left[0]);
                        if span == [phase_start, phase_end]
                            && phase_start < split
                            && split < phase_end
                        {
                            return Some((NodeKind::Parallel, event < split));
                        }
                        let (old_start, new_start) = if b <= split {
                            (left[0], phase_start)
                        } else if split <= a {
                            (right[0], split)
                        } else {
                            return None;
                        };
                        span = [old_start + (a - new_start), old_start + (b - new_start)];
                        event = old_start + (event - new_start);
                        sliced_sequence = true;
                        at = earlier;
                    }
                }
            }
        }
    }
}
