//! Finite partial-visit weave witnesses over one already checked source path.
//!
//! Every leaf references an original positive-layout slot. The two checked
//! permutations retain its source origin, dormant metadata, selectedness,
//! original route context and physical Binding. This module does not publish
//! a SourcePath or authorize an Endpoint call. Actual owner-head admission,
//! the incoming-input cut, real return and complete captured-history replay
//! remain mandatory before a weave can become an execution witness.
use super::Layout;
#[cfg(test)]
use super::{NodeKind, Unfold, Unfolded};
use crate::SourcePath;
#[cfg(test)]
use crate::SourcePoint;

mod execution;
mod invocation;
pub(in crate::protocol) use execution::CheckedOrder;
use invocation::roll_invocation;

// Private query scratch: low bits 1|2 hold arm domains and bit64 holds
// structural source order. These bits rule out leaves only for this weave.
pub(in crate::protocol) const IMPOSSIBLE_OWNER: usize = 4;
pub(in crate::protocol) const IMPOSSIBLE_TARGET_EDGE: usize = 8;

/// A finite retrospective order over the original unfolding's slots.
/// Every source slot must occur exactly once, including unselected padding.
/// These nodes never authorize an Endpoint operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Node {
    Original(usize),
    Sequence([usize; 2]),
    Parallel([usize; 2]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Empty,
    AlreadyWoven,
    NoCuts,
    CutStorage {
        required: usize,
        actual: usize,
    },
    DuplicateCut {
        first: usize,
        second: usize,
    },
    Overflow,
    Workspace {
        required: usize,
        actual: usize,
    },
    Node {
        index: usize,
    },
    Slot {
        node: usize,
        original: usize,
    },
    Duplicate {
        original: usize,
    },
    Count {
        expected: usize,
        actual: usize,
    },
    Scope {
        scope: u16,
    },
    Invocation {
        event: usize,
    },
    Edge {
        before: usize,
        after: usize,
    },
    Binding {
        original: usize,
        relocated: usize,
    },
    Owner {
        event: usize,
        role: u8,
    },
    ParallelResource {
        first: usize,
        second: usize,
        role: u8,
    },
}

/// A source-DAG invocation, independent of its mutable layout position.
/// Source represents one copy of every contained original Roll; the ScopeId
/// separately distinguishes identically bounded nested original scopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Invocation {
    Source { proof: usize, base: usize },
    Once { proof: usize, base: usize },
    More { proof: usize, base: usize },
    After { proof: usize, base: usize },
}

/// An untrusted locator in the original compiled source and actual unfolding.
/// `anchor` identifies a selected occurrence in that Roll invocation; it does
/// not assert completion, admission or visit credit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut {
    pub scope: u16,
    pub anchor: usize,
}

/// Caller-owned space for immutable, checked source-cut facts. Initial values
/// confer no authority and are overwritten by the checker.
#[derive(Clone, Copy, Debug)]
pub struct CutEvidence {
    locator: Cut,
    invocation: Invocation,
    zero_catalogues: [u64; 4],
}

impl CutEvidence {
    pub const fn new() -> Self {
        Self {
            locator: Cut {
                scope: 0,
                anchor: 0,
            },
            invocation: Invocation::Source { proof: 0, base: 0 },
            zero_catalogues: [0; 4],
        }
    }

    pub(in crate::protocol) const fn locator(&self) -> Cut {
        self.locator
    }
}

impl Default for CutEvidence {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
pub(super) struct BoundCut<'p, 'u, 'w> {
    path: SourcePath<'p, 'u, 'w>,
    scope: u16,
    anchor: usize,
    invocation: Invocation,
}

/// Checked geometry and immutable reference to the original selected path.
/// It deliberately has no conversion to SourcePath or ExecutionWitness.
#[derive(Clone, Copy)]
pub(in crate::protocol) struct Weave<'p, 'u, 'w> {
    prior: SourcePath<'p, 'u, 'w>,
    nodes: &'w [Node],
    counts: &'w [usize],
    forward: &'w [usize],
    inverse: &'w [usize],
}

impl<'p, 'u, 'w> Weave<'p, 'u, 'w> {
    pub(in crate::protocol) fn workspace_len(nodes: usize, slots: usize) -> Option<usize> {
        nodes.checked_mul(4)?.checked_add(slots.checked_mul(2)?)
    }

    pub(in crate::protocol) fn check(
        prior: SourcePath<'p, 'u, 'w>,
        nodes: &'w [Node],
        storage: &'w mut [usize],
    ) -> Result<Self, Error> {
        let slots = prior.unfolding().event_count();
        if prior.order.is_some() {
            return Err(Error::AlreadyWoven);
        }
        if nodes.is_empty() || slots == 0 {
            return Err(Error::Empty);
        }
        let required = Self::workspace_len(nodes.len(), slots).ok_or(Error::Overflow)?;
        if storage.len() < required {
            return Err(Error::Workspace {
                required,
                actual: storage.len(),
            });
        }
        let (counts, rest) = storage[..required].split_at_mut(nodes.len());
        let (reached, rest) = rest.split_at_mut(nodes.len());
        let (forward, rest) = rest.split_at_mut(slots);
        let (inverse, stack) = rest.split_at_mut(slots);
        reached.fill(0);
        forward.fill(usize::MAX);
        inverse.fill(usize::MAX);
        for (index, node) in nodes.iter().enumerate() {
            counts[index] = match *node {
                Node::Original(original) if original < slots => 1,
                Node::Original(original) => {
                    return Err(Error::Slot {
                        node: index,
                        original,
                    });
                }
                Node::Sequence([left, right]) | Node::Parallel([left, right]) => {
                    if left >= index || right >= index {
                        return Err(Error::Node { index });
                    }
                    counts[left]
                        .checked_add(counts[right])
                        .ok_or(Error::Overflow)?
                }
            };
        }
        let root = nodes.len() - 1;
        if counts[root] != slots {
            return Err(Error::Count {
                expected: slots,
                actual: counts[root],
            });
        }
        stack[..2].copy_from_slice(&[root, 0]);
        let mut pending = 2;
        while pending != 0 {
            pending -= 2;
            let node = stack[pending];
            let start = stack[pending + 1];
            if reached[node] != 0 {
                return Err(Error::Node { index: node });
            }
            reached[node] = 1;
            match nodes[node] {
                Node::Original(original) => {
                    if forward[original] != usize::MAX {
                        return Err(Error::Duplicate { original });
                    }
                    forward[original] = start;
                    inverse[start] = original;
                }
                Node::Sequence([left, right]) | Node::Parallel([left, right]) => {
                    stack[pending..pending + 4].copy_from_slice(&[
                        right,
                        start + counts[left],
                        left,
                        start,
                    ]);
                    pending += 4;
                }
            }
        }
        if let Some(index) = reached.iter().position(|&seen| seen == 0) {
            return Err(Error::Node { index });
        }
        for (original, &relocated) in forward.iter().enumerate() {
            if relocated >= slots || inverse[relocated] != original {
                return Err(Error::Slot {
                    node: root,
                    original,
                });
            }
        }
        for (relocated, &original) in inverse.iter().enumerate() {
            if original >= slots || forward[original] != relocated {
                return Err(Error::Slot {
                    node: root,
                    original,
                });
            }
        }
        Ok(Self {
            prior,
            nodes,
            counts,
            forward,
            inverse,
        })
    }

    pub(super) fn event_count(&self) -> usize {
        self.inverse.len()
    }
    #[cfg(test)]
    pub(super) fn relocate(&self, original: usize) -> Option<usize> {
        self.forward.get(original).copied()
    }
    pub(super) fn original(&self, relocated: usize) -> Option<usize> {
        self.inverse.get(relocated).copied()
    }
    pub(super) fn origin(&self, relocated: usize) -> Option<u16> {
        self.prior.unfolding().origin(self.original(relocated)?)
    }
    pub(super) fn actors(&self, relocated: usize) -> Option<[u8; 2]> {
        self.prior.actors(self.original(relocated)?)
    }
    #[cfg(test)]
    pub(super) fn dormant(&self, relocated: usize) -> bool {
        self.original(relocated)
            .is_some_and(|old| self.prior.unfolding().dormant(old))
    }

    /// Only the position changes; actual capture records and producer
    /// ordinals stay untouched. Unselected/padding points cannot be mapped.
    #[cfg(test)]
    pub(super) fn relocate_point(&self, point: SourcePoint) -> Option<SourcePoint> {
        self.prior.point_actor(point)?;
        let event = self.relocate(point.event())?;
        Some(match point {
            SourcePoint::Accepted(_) => SourcePoint::Accepted(event),
            SourcePoint::Sent(_) => SourcePoint::Sent(event),
            SourcePoint::Received(_) => SourcePoint::Received(event),
            SourcePoint::Local(_) => SourcePoint::Local(event),
        })
    }

    pub(super) fn before(&self, mut first: usize, mut second: usize) -> bool {
        if first >= second || second >= self.event_count() {
            return false;
        }
        let mut at = self.nodes.len() - 1;
        loop {
            let (sequence, [left, right]) = match self.nodes[at] {
                Node::Original(_) => return false,
                Node::Sequence(children) => (true, children),
                Node::Parallel(children) => (false, children),
            };
            let split = self.counts[left];
            if second < split {
                at = left;
            } else if first >= split {
                first -= split;
                second -= split;
                at = right;
            } else {
                return sequence;
            }
        }
    }

    /// Mark the exact incoming relation in immutable Original coordinates.
    /// Checked counts and the literal bijection identify the target child.
    /// Only a Sequence's left sibling precedes a target in its right child;
    /// a Parallel sibling supplies no predecessor. The marked sibling ranges
    /// are disjoint, so this uses one linear pass and no additional storage.
    /// SourceParallelSafeForest proves this target-descent characterization.
    pub(in crate::protocol) fn mark_original_before(
        &self,
        original: usize,
        storage: &mut [usize],
    ) -> Option<()> {
        let marks = storage.get_mut(..self.event_count())?;
        marks.fill(0);
        let mut target = *self.forward.get(original)?;
        let mut at = self.nodes.len().checked_sub(1)?;
        let mut start = 0usize;
        loop {
            let (sequence, [left, right]) = match *self.nodes.get(at)? {
                Node::Original(slot) => return (slot == original).then_some(()),
                Node::Sequence(children) => (true, children),
                Node::Parallel(children) => (false, children),
            };
            let split = *self.counts.get(left)?;
            if target < split {
                at = left;
            } else {
                let end = start.checked_add(split)?;
                if sequence {
                    for &slot in self.inverse.get(start..end)? {
                        *marks.get_mut(slot)? = 1;
                    }
                }
                target -= split;
                start = end;
                at = right;
            }
        }
    }

    #[cfg(test)]
    pub(super) fn parts(&self, span: [usize; 2]) -> Option<(NodeKind, usize)> {
        if span[0] >= span[1] || span[1] > self.event_count() {
            return None;
        }
        let mut at = self.nodes.len() - 1;
        let mut start = 0;
        loop {
            let end = start + self.counts[at];
            let (kind, [left, right]) = match self.nodes[at] {
                Node::Original(_) => {
                    return (span == [start, end]).then_some((NodeKind::Message, end));
                }
                Node::Sequence(children) => (NodeKind::Sequence, children),
                Node::Parallel(children) => (NodeKind::Parallel, children),
            };
            let split = start + self.counts[left];
            if span == [start, end] {
                return Some((kind, split));
            }
            if span[1] <= split {
                at = left;
            } else if span[0] >= split {
                start = split;
                at = right;
            } else {
                return None;
            }
        }
    }

    pub(super) fn bind_cut(
        &self,
        scope: u16,
        anchor: usize,
    ) -> Result<BoundCut<'_, '_, '_>, Error> {
        let source = self.prior.unfolding();
        let protocol = source.protocol;
        let bounds = protocol.scope(scope).ok_or(Error::Scope { scope })?;
        if scope >> 13 != 1 || protocol.records[bounds.first].arg1() != 8 {
            return Err(Error::Scope { scope });
        }
        self.prior
            .actors(anchor)
            .ok_or(Error::Invocation { event: anchor })?;
        let invocation = roll_invocation(self.prior, scope, anchor)
            .ok_or(Error::Invocation { event: anchor })?;
        Ok(BoundCut {
            path: self.prior,
            scope,
            anchor,
            invocation,
        })
    }

    /// Preserve every old selected source edge except the actual min0 body
    /// to continuation boundary in the same complete enclosing context.
    #[cfg(test)]
    pub(super) fn check_source_edges(&self, cut: &BoundCut<'_, '_, '_>) -> Result<(), Error> {
        let source = self.prior.unfolding();
        if !same_source(source, cut.path.unfolding())
            || roll_invocation(self.prior, cut.scope, cut.anchor) != Some(cut.invocation)
            || self.prior.actors(cut.anchor).is_none()
        {
            return Err(Error::Invocation { event: cut.anchor });
        }
        for before in 0..self.event_count() {
            if self.prior.actors(before).is_none() {
                continue;
            }
            for after in 0..self.event_count() {
                if self.prior.actors(after).is_none()
                    || !source.before(before, after)
                    || self.before(self.forward[before], self.forward[after])
                {
                    continue;
                }
                if !cut.discharges(before, after) {
                    return Err(Error::Edge { before, after });
                }
            }
        }
        Ok(())
    }

    /// All cuts bind this same immutable original expansion. There is no
    /// repeated weakening of a previously woven image. Every removed edge
    /// must have a checked actual invocation in this finite catalogue.
    pub(super) fn check_source_edges_many(&self, cuts: &[CutEvidence]) -> Result<(), Error> {
        let source = self.prior.unfolding();
        if cuts.is_empty() {
            return Err(Error::NoCuts);
        }
        for (index, evidence) in cuts.iter().enumerate() {
            let Cut { scope, anchor } = evidence.locator;
            let selected = (0..source.event_count()).find(|&event| {
                self.prior.actors(event).is_some()
                    && roll_invocation(self.prior, scope, event) == Some(evidence.invocation)
            });
            let candidate =
                self.bind_cut(scope, selected.ok_or(Error::Invocation { event: anchor })?)?;
            if candidate.invocation != evidence.invocation
                || roll_invocation(self.prior, scope, anchor) != Some(evidence.invocation)
            {
                return Err(Error::Invocation { event: anchor });
            }
            if let Some(first) = cuts[..index].iter().position(|prior| {
                prior.locator.scope == scope && prior.invocation == evidence.invocation
            }) {
                return Err(Error::DuplicateCut {
                    first,
                    second: index,
                });
            }
        }
        // EPFOriginalOrderIndex proves this immutable original query equal
        // to the raw constructor walk for the whole unchanged consumer.
        // Keep the woven-side query and every cut/actor check independent.
        let original_order = self.prior.original_order();
        for before in 0..self.event_count() {
            if self.prior.actors(before).is_none() {
                continue;
            }
            for after in 0..self.event_count() {
                if self.prior.actors(after).is_none()
                    || !original_order.before(before, after)
                    || self.before(self.forward[before], self.forward[after])
                {
                    continue;
                }
                if !cuts.iter().any(|evidence| {
                    BoundCut {
                        path: self.prior,
                        scope: evidence.locator.scope,
                        anchor: evidence.locator.anchor,
                        invocation: evidence.invocation,
                    }
                    .discharges(before, after)
                }) {
                    return Err(Error::Edge { before, after });
                }
            }
        }
        Ok(())
    }

    /// A concrete Binding rejection can rule out a whole suffix of source
    /// choices. Keep the failed literal row and the last write of one actually
    /// mismatching resource, including every absent potential write after it.
    /// EPFOwnershipRejectionPrefix proves that no successful selection with
    /// this callback prefix can pass the unchanged ownership checker.
    pub(super) fn rejected_choice_prefix(&self, error: Error) -> Option<usize> {
        let Error::Binding {
            original,
            relocated,
        } = error
        else {
            return None;
        };
        let path = self.prior;
        let protocol = path.unfolding().protocol;
        let layout = Layout::checked(protocol);
        let records = protocol.records;
        let expected = path.actors(original)?;
        let row_bound = |event| {
            if path.actors(event).is_some() && !layout.bindings.is_empty() {
                let binding = records[layout.bindings.start + usize::from(path.origin(event)?)];
                // A resolved actor is always small; literalness is a property
                // of both immutable references, not their current values.
                if binding.arg0() >= 256 || binding.arg1() >= 256 {
                    return None;
                }
            }
            Some(
                path.selections()
                    .filter(|choice| choice.span[0] <= event && event < choice.span[1])
                    .map(|choice| choice.span[0])
                    .max()
                    .unwrap_or(0),
            )
        };
        let failed_bound = row_bound(original)?;
        let failed = records[layout.sources.start + usize::from(path.origin(original)?)];
        for (side, role) in [(failed.arg0() >> 24) as u8, (failed.arg0() >> 16) as u8]
            .into_iter()
            .enumerate()
        {
            let mut holder = records[layout.initial.clone()]
                .iter()
                .find(|initial| initial.arg0() == u32::from(role))
                .map_or(role, |initial| initial.arg1() as u8);
            let mut bound = failed_bound;
            let mut certified = true;
            for earlier in (0..relocated).rev() {
                let event = self.inverse[earlier];
                let row = records[layout.sources.start + usize::from(path.origin(event)?)];
                if row.causal_key() >> 8 != 1 || row.arg1() as u8 != role {
                    continue;
                }
                // An absent intervening loan could be enabled by another
                // route. Its excluding full-span ancestor must also remain.
                let Some(dependency) = row_bound(event) else {
                    certified = false;
                    break;
                };
                bound = bound.max(dependency);
                if let Some(actors) = path.actors(event) {
                    // Any successful fold checked this complete Binding
                    // before overwriting the resource with its receiver.
                    holder = actors[1];
                    break;
                }
            }
            if certified && holder != expected[side] {
                // selections() is boundary-index order, not callback order.
                // Count the whole iterator, including forced/root choices.
                return Some(
                    path.selections()
                        .filter(|choice| choice.span[0] <= bound)
                        .count(),
                );
            }
        }
        None
    }

    /// A necessary literal-Binding filter for alternative source paths admitted
    /// by these choice domains under this exact weave. Known owners approximate
    /// every successful concrete fold; optional loans include absent arms.
    /// The original fallible ownership checker is still required afterwards.
    pub(super) fn mark_impossible_owners(
        &self,
        domains: &mut [usize],
        coverage: &mut [usize],
        storage: &mut [usize],
    ) {
        let source = self.prior.unfolding();
        let count = source.event_count();
        let protocol = source.protocol();
        let layout = Layout::checked(protocol);
        let records = protocol.records;
        let coverage = &mut coverage[..count];
        coverage.fill(0);
        // The complete boundary catalogue need not be ordered by span start.
        // A prefix maximum forms the exact union of its full two-arm spans,
        // including the outer route of an unselected nested alternative.
        for choice in self.prior.selections() {
            let (_, split) = source
                .indexed_parts(choice.span, self.prior.index)
                .expect("a retained choice has its immutable source boundary");
            if domains[split - 1] & 3 == 1 << usize::from(choice.right) {
                // Only this exact current arm is immutable. Keep zero,
                // opposite-singleton and open domains covering their full
                // spans, even if inner current callbacks are unreachable.
                continue;
            }
            coverage[choice.span[0]] = coverage[choice.span[0]].max(choice.span[1]);
        }
        let mut through = 0;
        for (event, covered) in coverage.iter_mut().enumerate() {
            through = through.max(*covered);
            *covered = usize::from(event < through);
            domains[event] &= !IMPOSSIBLE_OWNER;
        }
        let owners = &mut storage[..layout.initial.len()];
        for (owner, initial) in owners.iter_mut().zip(&records[layout.initial.clone()]) {
            *owner = initial.arg1() as usize;
        }
        for &event in self.inverse {
            let optional = coverage[event] != 0;
            if !optional && self.prior.actors(event).is_none() {
                // With no retained enclosing choice, absence is immutable.
                continue;
            }
            let origin = usize::from(self.prior.origin(event).unwrap());
            let row = records[layout.sources.start + origin];
            let roles = [(row.arg0() >> 24) as u8, (row.arg0() >> 16) as u8];
            let binding = if layout.bindings.is_empty() {
                roles.map(u32::from)
            } else {
                let binding = records[layout.bindings.start + origin];
                [binding.arg0(), binding.arg1()]
            };
            let literal = binding.iter().all(|&reference| reference < 256);
            if literal && !source.dormant(event) {
                let mismatch = roles.into_iter().enumerate().any(|(side, role)| {
                    let owner = records[layout.initial.clone()]
                        .iter()
                        .position(|initial| initial.arg0() == u32::from(role))
                        .map_or(usize::from(role), |index| owners[index]);
                    owner != usize::MAX && owner != binding[side] as usize
                });
                if mismatch {
                    domains[event] |= IMPOSSIBLE_OWNER;
                }
            }
            if row.causal_key() >> 8 == 1 {
                let role = row.arg1() as u8;
                let resource = records[layout.initial.clone()]
                    .iter()
                    .position(|initial| initial.arg0() == u32::from(role))
                    .expect("the original protocol checks each endpoint payload issuance");
                let receiver = if literal {
                    binding[1] as usize
                } else {
                    usize::MAX
                };
                // A mandatory successful loan resets even Unknown. An
                // optional loan joins absence and its successful receiver.
                // Keep this conservative update even for a rejected leaf.
                owners[resource] = if optional && owners[resource] != receiver {
                    usize::MAX
                } else {
                    receiver
                };
            }
        }
    }

    /// Re-run the same selected ownership fold using the original immutable
    /// issuance. Require each physical actor pair to equal the prior checked
    /// Binding; normalization cannot substitute a borrower for an old sender.
    pub(super) fn check_ownership(&self, storage: &mut [usize]) -> Result<(), Error> {
        let protocol = self.prior.unfolding().protocol;
        let layout = Layout::checked(protocol);
        let records = protocol.records;
        if storage.len() < layout.initial.len() {
            return Err(Error::Workspace {
                required: layout.initial.len(),
                actual: storage.len(),
            });
        }
        let owners = &mut storage[..layout.initial.len()];
        for (owner, initial) in owners.iter_mut().zip(&records[layout.initial.clone()]) {
            *owner = initial.arg1() as usize;
        }
        for relocated in 0..self.event_count() {
            let original = self.inverse[relocated];
            let Some(expected) = self.prior.actors(original) else {
                continue;
            };
            let row = records[layout.sources.start + usize::from(self.origin(relocated).unwrap())];
            let from = (row.arg0() >> 24) as u8;
            let to = (row.arg0() >> 16) as u8;
            let held = |role: u8| {
                records[layout.initial.clone()]
                    .iter()
                    .position(|initial| initial.arg0() == u32::from(role))
                    .map_or(usize::from(role), |index| owners[index])
            };
            let actual = [held(from), held(to)];
            if actual != expected.map(usize::from) {
                return Err(Error::Binding {
                    original,
                    relocated,
                });
            }
            if row.causal_key() >> 8 == 1 {
                let role = row.arg1() as u8;
                let resource = records[layout.initial.clone()]
                    .iter()
                    .position(|initial| initial.arg0() == u32::from(role))
                    .expect("the original protocol checks each endpoint payload issuance");
                if owners[resource] != actual[0] {
                    return Err(Error::Owner {
                        event: relocated,
                        role,
                    });
                }
                owners[resource] = actual[1];
            }
        }
        for transfer in 0..self.event_count() {
            if self.actors(transfer).is_none() {
                continue;
            }
            let loan = records[layout.sources.start + usize::from(self.origin(transfer).unwrap())];
            if loan.causal_key() >> 8 != 1 {
                continue;
            }
            let role = loan.arg1() as u8;
            for other in 0..self.event_count() {
                if transfer == other || self.actors(other).is_none() {
                    continue;
                }
                let row = records[layout.sources.start + usize::from(self.origin(other).unwrap())];
                let used = (row.arg0() >> 24) as u8 == role
                    || (row.arg0() >> 16) as u8 == role
                    || (row.causal_key() >> 8 == 1 && row.arg1() as u8 == role);
                let first = transfer.min(other);
                let second = transfer.max(other);
                if used && !self.before(first, second) {
                    return Err(Error::ParallelResource {
                        first,
                        second,
                        role,
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
fn same_source(left: Unfolded<'_, '_>, right: Unfolded<'_, '_>) -> bool {
    core::ptr::eq(left.protocol.records, right.protocol.records)
        && core::ptr::eq(left.steps, right.steps)
        && core::ptr::eq(left.rows, right.rows)
}

/// Enumerate each selected actual invocation of each original nullable Roll
/// once. These are finite structural locators, never visit-completion credit.
pub(in crate::protocol) fn source_cut_locators(
    path: SourcePath<'_, '_, '_>,
    out: &mut [Cut],
) -> Result<usize, Error> {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    let mut count = 0;
    for row in &protocol.records[layout.scopes.clone()] {
        if row.causal_key() >> 13 != 1 || row.arg1() != 8 {
            continue;
        }
        let scope = row.causal_key();
        for anchor in 0..source.event_count() {
            if path.actors(anchor).is_none() {
                continue;
            }
            let Some(invocation) = roll_invocation(path, scope, anchor) else {
                continue;
            };
            if out[..count].iter().any(|prior| {
                prior.scope == scope
                    && roll_invocation(path, scope, prior.anchor) == Some(invocation)
            }) {
                continue;
            }
            let actual = out.len();
            let Some(slot) = out.get_mut(count) else {
                return Err(Error::CutStorage {
                    required: count + 1,
                    actual,
                });
            };
            *slot = Cut { scope, anchor };
            count += 1;
        }
    }
    Ok(count)
}

/// A negative filter for the first condition of the existing discharge query.
/// Bind the same original anchors and retain every literal, including inactive
/// and Dormant slots. A positive body match still needs the full pair query.
pub(in crate::protocol) fn source_cut_body_member(
    path: SourcePath<'_, '_, '_>,
    cuts: &[Cut],
    event: usize,
) -> bool {
    cuts.iter().any(|&Cut { scope, anchor }| {
        roll_invocation(path, scope, anchor).is_some_and(|invocation| {
            BoundCut {
                path,
                scope,
                anchor,
                invocation,
            }
            .body_member(event)
        })
    })
}

/// Candidate construction uses the same immutable discharge relation as the
/// independent checker. The candidate still has to pass every check again.
pub(in crate::protocol) fn source_cut_discharges(
    path: SourcePath<'_, '_, '_>,
    cuts: &[Cut],
    before: usize,
    after: usize,
) -> bool {
    cuts.iter().any(|&Cut { scope, anchor }| {
        roll_invocation(path, scope, anchor).is_some_and(|invocation| {
            BoundCut {
                path,
                scope,
                anchor,
                invocation,
            }
            .discharges(before, after)
        })
    })
}

impl BoundCut<'_, '_, '_> {
    fn body_member(&self, event: usize) -> bool {
        roll_invocation(self.path, self.scope, event) == Some(self.invocation)
    }

    fn same_enclosing_rolls(&self, target: usize) -> bool {
        let protocol = self.path.unfolding().protocol;
        let layout = Layout::checked(protocol);
        let inner = protocol.scope(self.scope).unwrap();
        for row in &protocol.records[layout.scopes.clone()] {
            if row.causal_key() >> 13 != 1 || row.arg1() & 3 != 0 {
                continue;
            }
            let outer = protocol.scope(row.causal_key()).unwrap();
            if outer.first < inner.first && inner.last < outer.last {
                let before = roll_invocation(self.path, row.causal_key(), self.anchor);
                if before.is_none()
                    || before != roll_invocation(self.path, row.causal_key(), target)
                {
                    return false;
                }
            }
        }
        true
    }

    fn discharges(&self, before: usize, after: usize) -> bool {
        if !self.body_member(before) || self.body_member(after) || !self.same_enclosing_rolls(after)
        {
            return false;
        }
        let source = self.path.unfolding();
        let protocol = source.protocol;
        let layout = Layout::checked(protocol);
        let body = protocol.scope(self.scope).unwrap();
        let Some(target) = source.origin(after).map(usize::from) else {
            return false;
        };
        if target < body.end as usize || target >= layout.sources.len() {
            return false;
        }
        // Both coordinates are original literals of the complete source.
        // EPFObservedCutCache connects the exact checked scope scan to this
        // unchanged all-body join, including every earlier invocation veto.
        (body.start as usize..body.end as usize)
            .all(|event| protocol.original_before(event, target))
    }
}

#[cfg(test)]
mod tests;
