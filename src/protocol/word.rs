//! Check occurrence words using source actor order and retained-body dependencies.
use super::{Layout, RootedMemo, SourcePath, Unfold};

// Query-local structural order, separate from choice and observation bits.
pub(super) const SOURCE_ORDER: usize = 64;

#[cfg(test)]
mod tests;

/// Original-order queries bound to one immutable checked path. The regular
/// constructor scan runs once when this view is made, outside pair scans.
#[derive(Clone, Copy)]
pub(super) struct OriginalSourceOrder<'p, 'u, 'w> {
    path: SourcePath<'p, 'u, 'w>,
    indexed: bool,
}

impl OriginalSourceOrder<'_, '_, '_> {
    pub(super) fn before(&self, first: usize, second: usize) -> bool {
        if self.indexed {
            self.path.indexed_source_before(first, second)
        } else {
            self.path.unfolding().before(first, second)
        }
    }

    #[cfg(test)]
    pub(super) fn uses_index(&self) -> bool {
        self.indexed
    }
}

impl<'p, 'u, 'w> SourcePath<'p, 'u, 'w> {
    pub(super) fn original_order(self) -> OriginalSourceOrder<'p, 'u, 'w> {
        // EPFOriginalOrderIndex derives the full regular constructor/index
        // equality. Every special or future constructor retains the original
        // raw query. Inactive and Dormant literals are never filtered out.
        let indexed = self.unfolding().derivation().iter().all(|step| {
            matches!(
                step,
                Unfold::Source
                    | Unfold::Dormant
                    | Unfold::Once(_)
                    | Unfold::Sequence(_)
                    | Unfold::More(_)
                    | Unfold::After { .. }
                    | Unfold::Parallel(_)
                    | Unfold::Independent(_)
                    | Unfold::Choice(_)
            )
        });
        OriginalSourceOrder {
            path: self,
            indexed,
        }
    }
}

/// One point of a proposed source execution, indexed in its checked unfolding.
///
/// Acceptance, sender publication and receiver commit are separate points.
/// `Accepted` witnesses transport acceptance, not a `SEND_POLL` observation.
/// Correspondence to actual captures is a separate obligation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourcePoint {
    /// Transport accepted this wire-message occurrence.
    Accepted(usize),
    /// Its sender committed publication locally.
    Sent(usize),
    /// Its receiver validated the frame and committed receipt.
    Received(usize),
    /// One logical self-message, without a wire send/receive pair.
    Local(usize),
}

/// A finite source word violates the checked selected path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordError {
    /// A point is outside the path or has the wrong operation direction.
    Point { index: usize },
    /// This exact occurrence point was already executed.
    Duplicate { index: usize, earlier: usize },
    /// A required source or resumption predecessor has not committed.
    Predecessor { index: usize, prior: SourcePoint },
    /// The nullable owner cut lacks its original-input or actual-return evidence.
    NullableCut { index: usize, role: u8 },
}

impl SourcePoint {
    pub(super) fn event(self) -> usize {
        match self {
            Self::Accepted(event)
            | Self::Sent(event)
            | Self::Received(event)
            | Self::Local(event) => event,
        }
    }

    // Low two bits belong to temporary choice domains in readiness queries.
    pub(super) fn bit(self) -> usize {
        match self {
            Self::Accepted(_) => 4,
            Self::Sent(_) => 8,
            Self::Received(_) => 16,
            Self::Local(_) => 32,
        }
    }

    // Necessary prefix conditions only. Full source readiness is checked
    // separately, including actor bindings, choices and retained visits.
    pub(super) fn query_preconditions(self, contains: impl Fn(Self) -> bool) -> bool {
        let finish = match self {
            Self::Accepted(event) => Self::Sent(event),
            other => other,
        };
        !contains(finish)
            && match self {
                Self::Sent(event) | Self::Received(event) => contains(Self::Accepted(event)),
                _ => true,
            }
    }
}

impl SourcePath<'_, '_, '_> {
    /// Check every prefix of a finite source execution from empty.
    ///
    /// Checks actor-local source order, acceptance before both wire halves,
    /// uniqueness and outgoing-continuation prerequisites activated by this
    /// actor's committed resumed body. An old incoming continuation acquires
    /// no new outgoing prerequisite.
    ///
    /// This checks a source word, not runtime-record provenance. Physical
    /// acceptance and application effects cannot be inferred from a supplied
    /// word. Capture correspondence must establish those boundaries as well.
    pub fn check_word(&self, word: &[SourcePoint]) -> Result<(), WordError> {
        let source = self.unfolding();
        let mut memo = RootedMemo::new(source.protocol());
        for (index, &point) in word.iter().enumerate() {
            let prefix = &word[..index];
            self.check_next(
                prefix.iter().copied(),
                (point, index),
                |prior| prefix.contains(&prior),
                &mut memo,
            )?;
        }
        Ok(())
    }

    pub(super) fn check_next(
        &self,
        history: impl Clone + Iterator<Item = SourcePoint>,
        (point, index): (SourcePoint, usize),
        contains: impl Fn(SourcePoint) -> bool,
        memo: &mut RootedMemo<'_>,
    ) -> Result<(), WordError> {
        if self.point_actor(point).is_none() {
            return Err(WordError::Point { index });
        }
        if contains(point) {
            let earlier = history
                .clone()
                .position(|prior| prior == point)
                .expect("membership describes the same source prefix");
            return Err(WordError::Duplicate { index, earlier });
        }
        if let Some(prior) = self.missing(history.clone(), point, &contains) {
            return Err(WordError::Predecessor { index, prior });
        }
        if let Some(role) = self.cut_failure(history, point, &contains, memo) {
            return Err(WordError::NullableCut { index, role });
        }
        Ok(())
    }

    pub(super) fn cut_failure(
        &self,
        history: impl Clone + Iterator<Item = SourcePoint>,
        point: SourcePoint,
        contains: &impl Fn(SourcePoint) -> bool,
        memo: &mut RootedMemo<'_>,
    ) -> Option<u8> {
        self.terminal_cut_failure(point, history.clone(), contains, memo)
            .or_else(|| {
                self.order
                    .and_then(|order| order.cut_failure(*self, point, history, contains))
            })
    }

    // A readiness query does not append a source point. In particular, another
    // poll of an already accepted send checks admission without duplicating it.
    pub(super) fn missing(
        &self,
        history: impl Clone + Iterator<Item = SourcePoint>,
        point: SourcePoint,
        contains: impl Fn(SourcePoint) -> bool,
    ) -> Option<SourcePoint> {
        self.missing_with(
            point,
            &contains,
            self.prerequisite(history, point, &contains),
        )
    }

    pub(super) fn missing_with(
        &self,
        point: SourcePoint,
        contains: impl Fn(SourcePoint) -> bool,
        required: impl Fn(SourcePoint, u8) -> bool,
    ) -> Option<SourcePoint> {
        if let SourcePoint::Sent(event) | SourcePoint::Received(event) = point
            && !contains(SourcePoint::Accepted(event))
        {
            return Some(SourcePoint::Accepted(event));
        }
        // Publication depends only on the already checked acceptance. Source
        // and resumed-body prerequisites belong to that acceptance, not to
        // another scan of every event when its sender publishes.
        if matches!(point, SourcePoint::Sent(_)) {
            return None;
        }
        let target_actor = self.point_actor(point);
        // Both source order and resumption prerequisites point forward in
        // this expansion. Keep the target itself for the send/receive pair.
        let count = self.unfolding().event_count();
        let end = if self.order.is_some() {
            count
        } else {
            count.min(point.event().saturating_add(1))
        };
        for event in 0..end {
            // Most source rows belong to other physical participants. Their
            // indexed actors suffice to skip all direction/header decoding.
            if !self
                .actors(event)
                .is_some_and(|actors| actors.into_iter().any(|actor| Some(actor) == target_actor))
            {
                continue;
            }
            for prior in [
                SourcePoint::Local(event),
                SourcePoint::Sent(event),
                SourcePoint::Received(event),
            ] {
                // Fixed-prefix membership can skip the immutable actor
                // decode; EPFAcceptedPrefixFilter preserves the full search.
                if contains(prior) {
                    continue;
                }
                let Some(actor) = self.point_actor(prior) else {
                    continue;
                };
                if Some(actor) != target_actor {
                    continue;
                }
                if required(prior, actor) {
                    return Some(prior);
                }
            }
        }
        None
    }

    // The same prerequisite predicate is used by complete-path checking and
    // partial-choice search. Its resumption inputs are committed history,
    // whose actors every compatible alternative must preserve.
    pub(super) fn prerequisite(
        &self,
        history: impl Clone + Iterator<Item = SourcePoint>,
        point: SourcePoint,
        contains: impl Fn(SourcePoint) -> bool,
    ) -> impl Fn(SourcePoint, u8) -> bool {
        let required = self.prerequisite_ordered(history, point, contains);
        move |prior, actor| {
            let ordered = !matches!(point, SourcePoint::Sent(_))
                && prior.event() != point.event()
                && self.source_before(prior.event(), point.event());
            required(prior, actor, ordered)
        }
    }

    pub(super) fn prerequisite_ordered(
        &self,
        history: impl Clone + Iterator<Item = SourcePoint>,
        point: SourcePoint,
        contains: impl Fn(SourcePoint) -> bool,
    ) -> impl Fn(SourcePoint, u8, bool) -> bool {
        let source = self.unfolding();
        let can_resume =
            matches!(point, SourcePoint::Accepted(_)) && source.resumption_target(point.event());
        move |prior, actor, source_before| {
            let ordered = match point {
                SourcePoint::Sent(_) => false,
                _ if prior.event() == point.event() => matches!(
                    (prior, point),
                    (SourcePoint::Sent(_), SourcePoint::Received(_))
                ),
                _ => source_before,
            };
            (ordered
                && !(matches!(point, SourcePoint::Received(_))
                    && prior.event() != point.event()
                    && self.completed_incoming_visit(
                        prior.event(),
                        point.event(),
                        actor,
                        &contains,
                    ))
                && !(matches!(point, SourcePoint::Accepted(_))
                    && prior.event() != point.event()
                    && self.reply_keeps_earlier_visit(
                        prior.event(),
                        point.event(),
                        actor,
                        history.clone(),
                        &contains,
                    )))
                || can_resume
                    && prior.event() < point.event()
                    && history.clone().any(|entry| {
                        !matches!(entry, SourcePoint::Accepted(_))
                            && self.point_actor(entry) == Some(actor)
                            && source.same_resumption(prior.event(), point.event(), entry.event())
                    })
        }
    }

    fn reply_keeps_earlier_visit(
        &self,
        prior: usize,
        target: usize,
        actor: u8,
        history: impl Clone + Iterator<Item = SourcePoint>,
        contains: impl Fn(SourcePoint) -> bool,
    ) -> bool {
        let source = self.unfolding();
        let protocol = source.protocol();
        let layout = Layout::checked(protocol);
        let role = |event: usize, direction| {
            let origin = usize::from(self.origin(event).expect("selected event"));
            (protocol.records[layout.sources.start + origin].arg0() >> direction) & 255u32
        };
        self.earlier_rolls(prior, target, |proof, base, copies| {
            if copies.is_some() {
                return false;
            }
            let invocation = source.common_context(prior, target);
            let committed_receipt = history.clone().any(|point| {
                let SourcePoint::Received(event) = point else {
                    return false;
                };
                self.point_actor(point) == Some(actor)
                    && role(event, 16) == role(target, 24)
                    && source.common_context(prior, event) == invocation
                    && self.source_before(event, target)
            });
            if !committed_receipt {
                return false;
            }
            let active = history.clone().any(|point| {
                source.local_position(point.event(), proof, base)
                    .is_some_and(|local| source.resumed_body(proof, local).is_some())
                    && (self.point_actor(point) == Some(actor)
                        || matches!(point, SourcePoint::Accepted(event) if self.actors(event).is_some_and(|[_, receiver]| receiver == actor)))
            });
            !active && self.completed_visit((prior, actor), &contains, |event| {
                source.local_position(event, proof, base)
                    .is_some_and(|local| source.resumption_anchor_contains(proof, local))
            })
        })
    }

    // Completion belongs to this physical actor in one selected earlier
    // visit. Both halves of a colocated wire message must have committed;
    // transport acceptance alone, another actor, or an empty arm gives no credit.
    pub(super) fn completed_incoming_visit(
        &self,
        prior: usize,
        target: usize,
        actor: u8,
        contains: impl Fn(SourcePoint) -> bool,
    ) -> bool {
        let source = self.unfolding();
        if let Some(anchor) = source.earlier_graft(prior, target)
            && self.completed_visit((prior, actor), &contains, anchor)
        {
            return true;
        }
        self.earlier_rolls(prior, target, |proof, base, copies| {
            let Some(earlier) = copies else {
                return self.completed_visit((prior, actor), &contains, |event| {
                    source
                        .local_position(event, proof, base)
                        .is_some_and(|local| source.resumption_anchor_contains(proof, local))
                });
            };
            let mut first = 0;
            while first < source.count(earlier) {
                let Some(span) = source.copy_range(earlier, first) else {
                    if first == 0
                        && let Some(end) =
                            super::unfolding::first::dormant_prefix_len(source, earlier)
                        && end > 0
                        && end <= source.count(earlier)
                    {
                        // Padding is not a completed visit. Skip only its
                        // layout, then inspect every later actual copy.
                        first = end;
                        continue;
                    }
                    break;
                };
                if self.completed_visit((prior, actor), &contains, |event| {
                    source
                        .local_position(event, proof, base)
                        .is_some_and(|local| span[0] <= local && local < span[1])
                }) {
                    return true;
                }
                first = span[1];
            }
            false
        })
    }

    fn completed_visit(
        &self,
        (before, actor): (usize, u8),
        contains: impl Fn(SourcePoint) -> bool,
        member: impl Fn(usize) -> bool,
    ) -> bool {
        let mut present = false;
        for event in 0..before {
            if !self
                .actors(event)
                .is_some_and(|actors| actors.contains(&actor))
                || !member(event)
            {
                continue;
            }
            for point in [
                SourcePoint::Local(event),
                SourcePoint::Sent(event),
                SourcePoint::Received(event),
            ] {
                if self.point_actor(point) == Some(actor) {
                    present = true;
                    if !contains(point) {
                        return false;
                    }
                }
            }
        }
        present
    }

    pub(super) fn may_use_earlier_visit(&self, prior: SourcePoint, target: SourcePoint) -> bool {
        if prior.event() == target.event() {
            return false;
        }
        match target {
            SourcePoint::Received(_) => {
                self.unfolding()
                    .earlier_graft(prior.event(), target.event())
                    .is_some()
                    || self.earlier_rolls(prior.event(), target.event(), |_, _, _| true)
            }
            SourcePoint::Accepted(_) => {
                self.earlier_rolls(prior.event(), target.event(), |_, _, copies| {
                    copies.is_none()
                })
            }
            _ => false,
        }
    }

    // For a fixed target, the nearest boundary at or after `first` whose
    // subtree contains the target is their lowest common ancestor. Sweep
    // backwards once instead of climbing the same parent chain per pair.
    // All paths of this unfolding share this immutable structural relation.
    pub(super) fn mark_source_before(&self, target: usize, rows: &mut [usize]) {
        if let Some(order) = self.order {
            for (event, row) in rows.iter_mut().enumerate() {
                *row = (*row & !SOURCE_ORDER)
                    | if order.before(event, target) {
                        SOURCE_ORDER
                    } else {
                        0
                    };
            }
            return;
        }
        let mut boundary = 1;
        for first in (0..rows.len()).rev() {
            if first < target && target < self.index[3 * first + 1] {
                boundary = self.index[3 * first + 2];
            }
            let ordered = first < target
                && match boundary {
                    0 => true,
                    super::path::LAYOUT_CUT => self.unfolding().before(first, target),
                    _ => false,
                };
            rows[first] = (rows[first] & !SOURCE_ORDER) | if ordered { SOURCE_ORDER } else { 0 };
        }
    }

    // Ancestors extend the ordered suffix in disjoint intervals. Leave
    // unrelated parallel and choice intervals out of the iterator entirely.
    pub(super) fn source_after(
        &self,
        target: usize,
        count: usize,
    ) -> impl Iterator<Item = core::ops::Range<usize>> + '_ {
        let mut start = target + 1;
        let mut boundary = (start < count).then_some(target);
        let mut layout_suffix = 0..0;
        let mut mapped = 0;
        core::iter::from_fn(move || {
            if let Some(order) = self.order {
                while mapped < count {
                    let event = mapped;
                    mapped += 1;
                    if order.before(target, event) {
                        return Some(event..event + 1);
                    }
                }
                return None;
            }
            loop {
                if let Some(next) =
                    layout_suffix.find(|&next| self.unfolding().before(target, next))
                {
                    return Some(next..next + 1);
                }
                let at = boundary?;
                let row = &self.index[3 * at..3 * at + 3];
                let range = start..row[1];
                boundary = (row[0] != usize::MAX).then_some(row[0]);
                start = range.end;
                match row[2] {
                    0 if !range.is_empty() => return Some(range),
                    super::path::LAYOUT_CUT => layout_suffix = range,
                    _ => {}
                }
            }
        })
    }

    #[cfg(test)]
    pub(super) fn mark_source_after(&self, target: usize, rows: &mut [usize]) {
        for row in rows.iter_mut() {
            *row &= !SOURCE_ORDER;
        }
        for range in self.source_after(target, rows.len()) {
            for row in &mut rows[range] {
                *row |= SOURCE_ORDER;
            }
        }
    }

    // Boundary `first` separates leaves first and first + 1. Its first
    // ancestor whose end contains `second` is their lowest common ancestor;
    // only a sequence boundary contributes source order across its children.
    pub(super) fn source_before(&self, first: usize, second: usize) -> bool {
        if let Some(order) = self.order {
            return order.before(first, second);
        }
        self.indexed_source_before(first, second)
    }

    // This traversal reads the immutable original index, independently of
    // optional woven order. Its bounds and LayoutCut raw fallback are shared
    // with the existing source_before operation above.
    fn indexed_source_before(&self, first: usize, second: usize) -> bool {
        if first >= second || second >= self.unfolding().event_count() {
            return false;
        }
        let mut boundary = first;
        loop {
            let row = &self.index[3 * boundary..3 * boundary + 3];
            if second < row[1] {
                return match row[2] {
                    0 => true,
                    super::path::LAYOUT_CUT => self.unfolding().before(first, second),
                    _ => false,
                };
            }
            boundary = row[0];
        }
    }

    // A predecessor can be omitted only by a choice below the leaves' common
    // ancestor. Such a choice must retain its arm when that arm already has
    // a committed point. The caller supplies exact prefix membership; the
    // current selection alone is never evidence that an arm is forced.
    pub(super) fn unavoidable_before(
        &self,
        first: usize,
        second: usize,
        committed: impl Fn([usize; 2]) -> bool,
    ) -> bool {
        if let Some(order) = self.order {
            if !order.before(first, second) {
                return false;
            }
            // The weave changes order, not original route membership. A
            // predecessor can disappear only through an original enclosing
            // arm that the target does not itself require and no preserved
            // accepted/committed point has forced.
            let source = self.unfolding();
            let protocol = source.protocol();
            let layout = Layout::checked(protocol);
            for choice in &protocol.records[layout.choices.clone()] {
                let key = choice.causal_key();
                let Some((span, right)) = self.route_at(first, key) else {
                    continue;
                };
                if self.route_at(second, key) == Some((span, right)) {
                    continue;
                }
                let Some((_, split)) = source.indexed_parts(span, self.index) else {
                    return false;
                };
                let arm = if right {
                    [split, span[1]]
                } else {
                    [span[0], split]
                };
                if !committed(arm) {
                    return false;
                }
            }
            return true;
        }
        if first >= second || second >= self.unfolding().event_count() {
            return false;
        }
        // A leaf's parent is one of its adjacent boundaries. The left one is
        // its direct parent precisely when that subtree ends after this leaf.
        let mut boundary = if first > 0 && self.index[3 * (first - 1) + 1] == first + 1 {
            first - 1
        } else {
            first
        };
        loop {
            let row = &self.index[3 * boundary..3 * boundary + 3];
            if second < row[1] {
                return match row[2] {
                    0 => true,
                    super::path::LAYOUT_CUT => self.unfolding().before(first, second),
                    _ => false,
                };
            }
            if row[2] >= 2 && row[2] != super::path::LAYOUT_CUT {
                let span = if first > boundary {
                    [boundary + 1, row[1]]
                } else {
                    let mut ancestor = boundary;
                    let mut start = 0;
                    loop {
                        let parent = self.index[3 * ancestor];
                        if parent == usize::MAX {
                            break;
                        }
                        if ancestor > parent {
                            start = parent + 1;
                            break;
                        }
                        ancestor = parent;
                    }
                    [start, boundary + 1]
                };
                if !committed(span) {
                    return false;
                }
            }
            boundary = row[0];
        }
    }

    pub(super) fn point_actor(&self, point: SourcePoint) -> Option<u8> {
        let (side, _) = self.point_binding(point)?;
        Some(self.actors(point.event())?[side])
    }

    // Direction is fixed by the logical source message, independently of the
    // selected arm or current holder. A terminal binding is likewise constant.
    pub(super) fn point_binding(&self, point: SourcePoint) -> Option<(usize, u32)> {
        let event = point.event();
        let source = self.unfolding();
        // Unlike an unselected route arm, dormant padding cannot become an
        // operation by changing a choice. Its original layout message is not
        // a binding for readiness, capture acceptance or completion credit.
        if source.dormant(event) {
            return None;
        }
        let protocol = source.protocol();
        let layout = Layout::checked(protocol);
        let origin = usize::from(self.origin(event)?);
        let row = protocol.records[layout.sources.start + origin];
        let local = row.arg0() >> 24 == (row.arg0() >> 16) & 255;
        let side = match point {
            SourcePoint::Local(_) if local => 0,
            SourcePoint::Accepted(_) | SourcePoint::Sent(_) if !local => 0,
            SourcePoint::Received(_) if !local => 1,
            _ => return None,
        };
        let binding = if layout.bindings.is_empty() {
            if side == 0 {
                row.arg0() >> 24
            } else {
                (row.arg0() >> 16) & 255
            }
        } else {
            let row = protocol.records[layout.bindings.start + origin];
            if side == 0 { row.arg0() } else { row.arg1() }
        };
        Some((side, binding))
    }
}
