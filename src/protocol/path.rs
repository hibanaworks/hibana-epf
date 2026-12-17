//! Select a finite source path and reconstruct its physical actor bindings.
use super::{Layout, Unfold, Unfolded, unfolding::NodeKind};

/// One route visit and an arm in a finite source unfolding.
///
/// The half-open event range identifies a real expanded choice subtree.
/// Different visits of one original route have different ranges.
/// As input to `Unfolded::select`, this selects the arm. As the result of
/// `SourcePath::route_visit`, it describes structural membership only.
#[derive(Clone, Copy, Debug)]
pub struct RouteChoice {
    /// Expanded subtree containing both arms of this route visit.
    pub span: [usize; 2],
    /// The right arm; false identifies the left arm.
    pub right: bool,
}

/// The proposed path disagrees with its source or physical actor bindings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    /// Caller-owned words needed for the actual expansion size.
    Workspace { required: usize, actual: usize },
    /// The expansion's storage requirement is not representable on this target.
    Overflow,
    /// A choice is duplicated, inactive, missing or not a route subtree.
    Choice { index: usize },
    /// A source actor binding is unresolved or disagrees with source ownership.
    Binding { event: usize },
    /// A source transfer is made by someone other than the resource's holder.
    Owner { event: usize, role: u8 },
    /// A transfer conflicts with an unordered operation on the same resource.
    ParallelResource {
        first: usize,
        second: usize,
        role: u8,
    },
    /// Independently unfolded parallel visits share a physical participant.
    ParallelActor { first: usize, second: usize },
    /// A checked unfolding failed to expose its expected binary subtree.
    Structure { start: usize, end: usize },
    /// A resumed body has no selected earlier entry in this source path.
    Anchor { event: usize },
    /// A resource used by a resumed operation changed holder since its entry.
    EntryOwner { event: usize, role: u8 },
    /// An additional nullable visit contains no selected source operation.
    EmptyVisit { event: usize },
}

/// A selected source path with reconstructed, compiler-matched physical actors.
///
/// This checks source-path ownership and parallel separation, not execution
/// history. Retained entries and their ownership are checked against this same
/// selected path. Operation readiness remains an additional obligation before
/// a dynamic execution can be certified.
#[derive(Clone, Copy)]
pub struct SourcePath<'p, 'u, 'w> {
    source: Unfolded<'p, 'u>,
    actors: &'w [usize],
    // One retained selection per original binary boundary. Empty selected
    // arms still retain their parent choice; Dormant-internal routes do not.
    route_arms: &'w [usize],
    pub(super) index: &'w [usize],
    pub(super) order: Option<super::unfolding::weave::CheckedOrder<'w>>,
}

// The binary index keeps layout-only cuts separate from source sequences
// and the ordinary range of encoded route tags.
pub(super) const LAYOUT_CUT: usize = usize::MAX;

// The completed DFS's raw retained-arm catalogue. This is also usable after
// an EmptyVisit rejection, before a checked SourcePath exists. The caller
// must not substitute an interrupted DFS's partially written actor storage.
fn retained_selections<'a>(
    count: usize,
    route_arms: &'a [usize],
    index: &'a [usize],
) -> impl Iterator<Item = RouteChoice> + 'a {
    route_arms[..count.saturating_sub(1)]
        .iter()
        .copied()
        .enumerate()
        .filter_map(move |(node, arm)| {
            if arm > 1 {
                return None;
            }
            let mut ancestor = node;
            let mut start = 0;
            loop {
                let parent = index[3 * ancestor];
                if parent == usize::MAX {
                    break;
                }
                if ancestor > parent {
                    start = parent + 1;
                    break;
                }
                ancestor = parent;
            }
            Some(RouteChoice {
                span: [start, index[3 * node + 1]],
                right: arm == 1,
            })
        })
}

impl<'p, 'u> Unfolded<'p, 'u> {
    /// Caller-owned actor rows, retained route choices, immutable binary index
    /// and selection scratch.
    pub fn path_workspace_len(&self) -> Result<usize, PathError> {
        let layout = Layout::checked(self.protocol());
        layout
            .path_words(self.event_count())
            .ok_or(PathError::Overflow)
    }

    /// Check the active choices and reconstruct actors from the source's sole
    /// initial bindings and its selected transfers. The completed source rows
    /// are also compared with the compiled conditional actor references using
    /// the same selected source choices, rather than candidate-set membership.
    ///
    /// Sequence and parallel children are visited in source order. Conflicting
    /// parallel transfer/use pairs are then rejected, and independent visit
    /// counts require disjoint physical participants. No execution authority
    /// or Endpoint is created by this retrospective computation.
    pub fn select<'w>(
        &self,
        choices: &[RouteChoice],
        workspace: &'w mut [usize],
    ) -> Result<SourcePath<'p, 'u, 'w>, PathError> {
        let required = self.path_workspace_len()?;
        if workspace.len() < required {
            return Err(PathError::Workspace {
                required,
                actual: workspace.len(),
            });
        }
        let (actors, scratch) = workspace[..required].split_at_mut(2 * self.event_count());
        let (parts, scratch) =
            scratch.split_at_mut(Layout::path_index_words(self.event_count()).unwrap());
        self.index_source(parts, actors, scratch)?;
        self.select_in(choices.iter().copied(), actors, parts, scratch)
    }

    pub(super) fn select_in<'w>(
        &self,
        choices: impl ExactSizeIterator<Item = RouteChoice> + Clone,
        actors: &'w mut [usize],
        parts: &'w [usize],
        scratch: &mut [usize],
    ) -> Result<SourcePath<'p, 'u, 'w>, PathError> {
        for (index, choice) in choices.clone().enumerate() {
            if choices
                .clone()
                .take(index)
                .any(|prior| prior.span == choice.span)
                || !matches!(
                    self.indexed_parts(choice.span, parts),
                    Some((NodeKind::Choice(..), _))
                )
            {
                return Err(PathError::Choice { index });
            }
        }
        let mut used = 0;
        let path = self.select_by(
            |span, _, _| {
                let choice = choices.clone().find(|choice| choice.span == span).ok_or(
                    PathError::Choice {
                        index: choices.len(),
                    },
                )?;
                used += 1;
                Ok(choice.right)
            },
            |_, _| true,
            actors,
            parts,
            scratch,
            None,
        )?;
        if used != choices.len() {
            return Err(PathError::Choice {
                index: choices.len(),
            });
        }
        Ok(path)
    }

    pub(super) fn select_by<'w>(
        &self,
        mut choose: impl FnMut([usize; 2], u16, usize) -> Result<bool, PathError>,
        mut accept: impl FnMut(usize, [u8; 2]) -> bool,
        actors: &'w mut [usize],
        parts: &'w [usize],
        workspace: &mut [usize],
        mut rejected_prefix: Option<&mut Option<usize>>,
    ) -> Result<SourcePath<'p, 'u, 'w>, PathError> {
        if let Some(prefix) = rejected_prefix.as_deref_mut() {
            *prefix = None;
        }
        let required = self.path_workspace_len()?;
        let count = self.event_count();
        let layout = Layout::checked(self.protocol());
        let temporary = layout.path_scratch_words(count).unwrap();
        if actors.len() < 2 * count
            || parts.len() < Layout::path_index_words(count).unwrap()
            || workspace.len() < temporary
        {
            return Err(PathError::Workspace {
                required,
                actual: workspace.len() + actors.len() + parts.len(),
            });
        }
        let protocol = self.protocol();
        let records = protocol.records;
        let (actors, route_arms) = actors[..2 * count].split_at_mut(count);
        let parts = &parts[..Layout::path_index_words(count).unwrap()];
        let locators = &parts[Layout::binary_words(count).unwrap()..][..2 * count];
        let (origins, order) = locators.split_at(count);
        let (stack, rest) = workspace[..temporary].split_at_mut(2 * count);
        let (owners, rest) = rest.split_at_mut(layout.initial.len());
        let (selected, last) = rest.split_at_mut(layout.choices.len());
        actors.fill(usize::MAX);
        route_arms.fill(usize::MAX);
        selected.fill(0);
        for (owner, initial) in owners.iter_mut().zip(&records[layout.initial.clone()]) {
            *owner = initial.arg1() as usize;
        }
        stack[..2].copy_from_slice(&[0, count]);
        let mut depth = 2;
        let has_dormant = self.has_dormant();
        while depth != 0 {
            depth -= 2;
            let span = [stack[depth], stack[depth + 1]];
            // Skip only inside one original Dormant proof/context. Two
            // separately dormant choice arms must not erase their enclosing
            // route. No choice, actor equation or callback is read inside
            // the actual dormant body itself.
            if has_dormant && self.dormant_span(span) {
                continue;
            }
            let (kind, split) = self
                .indexed_parts(span, parts)
                .ok_or(PathError::Structure {
                    start: span[0],
                    end: span[1],
                })?;
            match kind {
                NodeKind::Message => {
                    let event = span[0];
                    let origin = origins[event];
                    let source = records[layout.sources.start + origin];
                    let from = (source.arg0() >> 24) as u8;
                    let to = (source.arg0() >> 16) as u8;
                    let held = |role: u8| {
                        records[layout.initial.clone()]
                            .iter()
                            .position(|initial| initial.arg0() == u32::from(role))
                            .map_or(usize::from(role), |index| owners[index])
                    };
                    let sender = held(from);
                    let receiver = held(to);
                    let expected = if layout.bindings.is_empty() {
                        [usize::from(from), usize::from(to)]
                    } else {
                        let binding = records[layout.bindings.start + origin];
                        [
                            layout
                                .actor(records, selected, binding.arg0())
                                .ok_or(PathError::Binding { event })?,
                            layout
                                .actor(records, selected, binding.arg1())
                                .ok_or(PathError::Binding { event })?,
                        ]
                    };
                    if expected != [sender, receiver] {
                        return Err(PathError::Binding { event });
                    }
                    // A query can reject this already determined actor row
                    // before constructing unrelated choices in its suffix.
                    if !accept(event, [sender as u8, receiver as u8]) {
                        return Err(PathError::Binding { event });
                    }
                    actors[event] = sender << 8 | receiver;
                    if source.causal_key() >> 8 == 1 {
                        let role = source.arg1() as u8;
                        let resource = records[layout.initial.clone()]
                            .iter()
                            .position(|initial| initial.arg0() == u32::from(role))
                            .expect("compiled endpoint payload has one initial binding");
                        if owners[resource] != sender {
                            return Err(PathError::Owner { event, role });
                        }
                        owners[resource] = receiver;
                    }
                }
                NodeKind::Choice(scope, fixed) => {
                    let right = choose(span, scope, split)?;
                    if fixed.is_some_and(|arm| arm != right) {
                        return Err(PathError::Choice { index: span[0] });
                    }
                    route_arms[split - 1] = usize::from(right);
                    let ordinal = records[layout.choices.clone()]
                        .iter()
                        .position(|row| row.causal_key() == scope)
                        .ok_or(PathError::Choice { index: 0 })?;
                    selected[ordinal] = 1 + usize::from(right);
                    stack[depth..depth + 2].copy_from_slice(&if right {
                        [split, span[1]]
                    } else {
                        [span[0], split]
                    });
                    depth += 2;
                }
                NodeKind::Sequence | NodeKind::Parallel | NodeKind::LayoutCut => {
                    stack[depth..depth + 4].copy_from_slice(&[split, span[1], span[0], split]);
                    depth += 4;
                }
            }
        }
        if let Some((event, domain)) = self.empty_addition(actors, order) {
            if let Some(rejected_prefix) = rejected_prefix {
                // Every actor/route row is complete here. Preserve absence of the
                // ENTIRE mapped added-child domain, including noncontiguous graft
                // positions. The representative error event alone is insufficient.
                let bound = retained_selections(count, route_arms, parts)
                    .filter(|choice| {
                        domain
                            .iter()
                            .any(|&event| choice.span[0] <= event && event < choice.span[1])
                    })
                    .map(|choice| choice.span[0])
                    .max()
                    .unwrap_or(0);
                *rejected_prefix = Some(
                    retained_selections(count, route_arms, parts)
                        .filter(|choice| choice.span[0] <= bound)
                        .count(),
                );
            }
            return Err(PathError::EmptyVisit { event });
        }
        if self.has_independent_visits()
            && let Some((first, second)) = self.independent_conflict(actors, order, last)
        {
            return Err(PathError::ParallelActor { first, second });
        }
        for transfer in 0..count {
            if actors[transfer] == usize::MAX {
                continue;
            }
            let loan = records[layout.sources.start + origins[transfer]];
            if loan.causal_key() >> 8 != 1 {
                continue;
            }
            let role = loan.arg1() as u8;
            for other in 0..count {
                if other == transfer || actors[other] == usize::MAX {
                    continue;
                }
                let row = records[layout.sources.start + origins[other]];
                let used = (row.arg0() >> 24) as u8 == role
                    || (row.arg0() >> 16) as u8 == role
                    || (row.causal_key() >> 8 == 1 && row.arg1() as u8 == role);
                if !used {
                    continue;
                }
                let first = transfer.min(other);
                let second = transfer.max(other);
                if !self.before(first, second) {
                    return Err(PathError::ParallelResource {
                        first,
                        second,
                        role,
                    });
                }
            }
        }
        let path = SourcePath {
            source: *self,
            actors,
            route_arms,
            index: parts,
            order: None,
        };
        path.check_entries()?;
        Ok(path)
    }

    // One row per binary boundary: parent boundary, subtree end and kind;
    // followed by source origins, the permutations into proof-leaf and
    // source-identity order, and outermost route intervals sorted by scope.
    // All are immutable path data.
    // The actor output is not live yet, so it supplies the DFS's parent slots.
    pub(super) fn index_source(
        &self,
        parts: &mut [usize],
        parents: &mut [usize],
        stack: &mut [usize],
    ) -> Result<(), PathError> {
        let count = self.event_count();
        let required = self.path_workspace_len()?;
        if parts.len() < Layout::path_index_words(count).unwrap()
            || parents.len() < count
            || stack.len() < 2 * count
        {
            return Err(PathError::Workspace {
                required,
                actual: parts.len() + parents.len() + stack.len(),
            });
        }
        let (source_index, rolls) = parts[..Layout::path_index_words(count).unwrap()]
            .split_at_mut(Layout::source_index_words(count).unwrap());
        let (parts, locators) = source_index.split_at_mut(Layout::binary_words(count).unwrap());
        let (locators, routes) = locators.split_at_mut(3 * count);
        let (route_count, routes) = routes.split_first_mut().unwrap();
        let mut used_routes = 0;
        stack[..2].copy_from_slice(&[0, count]);
        parents[0] = usize::MAX;
        let mut depth = 2;
        while depth != 0 {
            depth -= 2;
            let span = [stack[depth], stack[depth + 1]];
            let parent = parents[depth / 2];
            let (kind, split) = self.parts(span).ok_or(PathError::Structure {
                start: span[0],
                end: span[1],
            })?;
            let tag = match kind {
                NodeKind::Message => continue,
                NodeKind::Sequence => 0,
                NodeKind::Parallel => 1,
                NodeKind::LayoutCut => LAYOUT_CUT,
                NodeKind::Choice(scope, fixed) => {
                    let arm = fixed.map_or(0, |right| 1 + usize::from(right));
                    (usize::from(scope) << 2 | arm) + 2
                }
            };
            let node = split - 1;
            parts[3 * node..3 * node + 3].copy_from_slice(&[parent, span[1], tag]);
            if let NodeKind::Choice(scope, _) = kind {
                routes[4 * used_routes..4 * used_routes + 4].copy_from_slice(&[
                    usize::from(scope),
                    span[0],
                    span[1],
                    node,
                ]);
                used_routes += 1;
            }
            stack[depth..depth + 4].copy_from_slice(&[split, span[1], span[0], split]);
            parents[depth / 2..depth / 2 + 2].fill(node);
            depth += 4;
        }
        let rows = &mut routes.as_chunks_mut::<4>().0[..used_routes];
        rows.sort_unstable_by(|a, b| a[0].cmp(&b[0]).then(a[1].cmp(&b[1])).then(b[2].cmp(&a[2])));
        let mut kept = 0;
        for index in 0..rows.len() {
            let row = rows[index];
            if kept != 0 && rows[kept - 1][0] == row[0] && row[1] < rows[kept - 1][2] {
                // Same-scope subtrees are laminar. The root descent uses the
                // outermost matching occurrence, including repeated scope IDs.
                if row[2] > rows[kept - 1][2] {
                    return Err(PathError::Structure {
                        start: row[1],
                        end: row[2],
                    });
                }
                continue;
            }
            rows[kept] = row;
            kept += 1;
        }
        *route_count = kept;
        let (origins, rest) = locators.split_at_mut(count);
        let (order, by_origin) = rest.split_at_mut(count);
        order.fill(usize::MAX);
        for (event, origin) in origins.iter_mut().enumerate() {
            *origin = usize::from(self.origin(event).unwrap());
            self.contexts(event, |proof, base, position| {
                if matches!(self.step(proof), Unfold::Source | Unfold::Dormant) {
                    order[base + position] = event;
                    false
                } else {
                    true
                }
            });
        }
        parents[..count].fill(0);
        for (position, &event) in order.iter().enumerate() {
            if event >= count || parents[event] != 0 {
                return Err(PathError::Structure {
                    start: position,
                    end: position + 1,
                });
            }
            parents[event] = 1;
        }
        for (event, slot) in by_origin.iter_mut().enumerate() {
            *slot = event;
        }
        by_origin.sort_unstable_by_key(|&event| (origins[event], event));
        self.index_prior_rolls(order, rolls, parents, stack)?;
        Ok(())
    }

    // The caller visits actual subtrees of the checked root. The boundary
    // between its first two leaves is inside it; climb until its end matches.
    // Below that root every such ancestor is a left child, so ends increase.
    pub(super) fn indexed_parts(
        &self,
        span: [usize; 2],
        parts: &[usize],
    ) -> Option<(NodeKind, usize)> {
        if span[0] >= span[1] || span[1] > self.event_count() {
            return None;
        }
        if span[1] - span[0] == 1 {
            return Some((NodeKind::Message, span[1]));
        }
        let mut node = span[0];
        loop {
            let row = parts.get(3 * node..3 * node + 3)?;
            if row[1] == span[1] {
                return self
                    .indexed_branch(node, parts)
                    .map(|(kind, split, _)| (kind, split));
            }
            if row[1] > span[1] || row[0] == usize::MAX {
                return None;
            }
            node = row[0];
        }
    }

    /// Read a known binary boundary without searching for its enclosing span.
    pub(super) fn indexed_branch(
        &self,
        node: usize,
        parts: &[usize],
    ) -> Option<(NodeKind, usize, usize)> {
        if node >= self.event_count().saturating_sub(1) {
            return None;
        }
        let row = parts.get(3 * node..3 * node + 3)?;
        Some((
            match row[2] {
                0 => NodeKind::Sequence,
                1 => NodeKind::Parallel,
                LAYOUT_CUT => NodeKind::LayoutCut,
                tag => {
                    let encoded = tag - 2;
                    let fixed = match encoded & 3 {
                        0 => None,
                        1 => Some(false),
                        2 => Some(true),
                        _ => return None,
                    };
                    NodeKind::Choice((encoded >> 2) as u16, fixed)
                }
            },
            node + 1,
            row[1],
        ))
    }

    fn independent_conflict(
        &self,
        actors: &[usize],
        order: &[usize],
        last: &mut [usize],
    ) -> Option<(usize, usize)> {
        last.fill(usize::MAX);
        // Proof-leaf order keeps every independent child contiguous, including
        // tails split by an insertion. A shared actor across such a cut has
        // adjacent occurrences straddling it in this order.
        for &event in order.iter() {
            if actors[event] == usize::MAX {
                continue;
            }
            let sides = [actors[event] >> 8, actors[event] & 255];
            for (side, actor) in sides.into_iter().enumerate() {
                if side == 1 && sides[0] == actor {
                    continue;
                }
                let previous = last[actor];
                if previous != usize::MAX {
                    let first = previous.min(event);
                    let second = previous.max(event);
                    if self.independent_between(first, second) {
                        return Some((first, second));
                    }
                }
                last[actor] = event;
            }
        }
        None
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod selection_tests;

impl<'p, 'u> SourcePath<'p, 'u, '_> {
    /// Every occurrence of this original message, in expanded event order.
    /// Inactive arms remain in the domain; this is a lookup, not readiness.
    pub(super) fn origin_events(&self, origin: u16) -> &[usize] {
        let count = self.source.event_count();
        let start = Layout::binary_words(count).unwrap();
        let origins = &self.index[start..start + count];
        let by_origin = &self.index[start + 2 * count..start + 3 * count];
        let origin = usize::from(origin);
        let first = by_origin.partition_point(|&event| origins[event] < origin);
        let end = first + by_origin[first..].partition_point(|&event| origins[event] == origin);
        &by_origin[first..end]
    }

    pub(super) fn choice_at(&self, event: usize, scope: u16) -> Option<bool> {
        let (span, right) = self.route_at(event, scope)?;
        if self.actors(event).is_some() {
            // A live occurrence already identifies the selected arm of this
            // checked choice visit. Do not scan its inactive sibling again.
            Some(right)
        } else {
            self.selection(span)
        }
    }

    pub(super) fn selection(&self, span: [usize; 2]) -> Option<bool> {
        let (NodeKind::Choice(..), split) = self.source.indexed_parts(span, self.index)? else {
            return None;
        };
        match self.route_arms[split - 1] {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    /// Exact finite source-route selections, including a selected empty arm.
    /// These are witness choices, not a claim that an unobserved route was
    /// committed by an Endpoint. Every index refers to this original checked
    /// unfolding; repeated routes keep their distinct original visit contexts.
    pub fn selections(&self) -> impl Iterator<Item = RouteChoice> + '_ {
        retained_selections(self.source.event_count(), self.route_arms, self.index)
    }

    fn check_entries(&self) -> Result<(), PathError> {
        let source = self.source;
        let protocol = source.protocol();
        let layout = Layout::checked(protocol);
        let count = source.event_count();
        let start = Layout::binary_words(count).unwrap() + count;
        let order = &self.index[start..start + count];
        for event in 0..source.event_count() {
            if self.actors(event).is_none() {
                continue;
            }
            let mut result = Ok(());
            source.contexts(event, |proof, base, local| {
                let Some(body) = source.resumed_body(proof, local) else {
                    return true;
                };
                let occurrence = |position| order[source.leaf_position(proof, base, position)];
                let mut first = None;
                let mut selected = false;
                for position in 0..source.count(proof) {
                    if source.resumption_anchor_contains(proof, position) {
                        if position >= body {
                            result = Err(PathError::Anchor { event });
                            return false;
                        }
                        let candidate = occurrence(position);
                        first.get_or_insert(candidate);
                        selected |= self.actors(candidate).is_some();
                    }
                }
                let Some(first) = first.filter(|_| selected) else {
                    result = Err(PathError::Anchor { event });
                    return false;
                };
                let next = occurrence(body);
                let row = protocol.records
                    [layout.sources.start + usize::from(self.origin(event).unwrap())];
                let from = (row.arg0() >> 24) as u8;
                let to = (row.arg0() >> 16) as u8;
                let uses = core::iter::once(from)
                    .chain((to != from).then_some(to))
                    .chain((row.causal_key() >> 8 == 1).then_some(row.arg1() as u8));
                for role in uses {
                    if self.owner_before(first, role) != self.owner_before(next, role) {
                        result = Err(PathError::EntryOwner { event, role });
                        return false;
                    }
                }
                true
            });
            result?;
        }
        Ok(())
    }

    pub(super) fn owner_before(&self, boundary: usize, role: u8) -> usize {
        let protocol = self.source.protocol();
        let layout = Layout::checked(protocol);
        let mut owner = protocol.records[layout.initial.clone()]
            .iter()
            .find(|initial| initial.arg0() == u32::from(role))
            .map_or(usize::from(role), |initial| initial.arg1() as usize);
        for event in 0..boundary {
            let Some([_, receiver]) = self.actors(event) else {
                continue;
            };
            let row =
                protocol.records[layout.sources.start + usize::from(self.origin(event).unwrap())];
            if row.causal_key() >> 8 == 1 && row.arg1() == u32::from(role) {
                owner = usize::from(receiver);
            }
        }
        owner
    }

    /// Physical sender and receiver of a selected expanded event.
    /// Unselected arms and out-of-range positions return None.
    pub fn actors(&self, event: usize) -> Option<[u8; 2]> {
        let &packed = self.actors.get(event)?;
        (packed != usize::MAX).then_some([(packed >> 8) as u8, packed as u8])
    }

    /// The same source witness, without changing or copying its expansion.
    pub fn unfolding(&self) -> Unfolded<'p, 'u> {
        self.source
    }

    /// The expanded visit and arm of an original route containing `event`.
    ///
    /// `scope` identifies the route in the compiled source. The returned span
    /// distinguishes separate unfolded visits of that same route. Events in
    /// either arm may identify the same visit, including interior events rather
    /// than only the arm's first message.
    ///
    /// This is a structural observation of the existing checked source index.
    /// It does not establish selection, readiness or a committed operation.
    /// An event retained from outside this original route, an unknown scope,
    /// or an out-of-range event returns `None`.
    pub fn route_visit(&self, event: usize, scope: u16) -> Option<RouteChoice> {
        let (span, right) = self.route_at(event, scope)?;
        Some(RouteChoice { span, right })
    }

    pub(super) fn origin(&self, event: usize) -> Option<u16> {
        let count = self.source.event_count();
        if event >= count {
            return None;
        }
        Some(self.index[Layout::binary_words(count).unwrap() + event] as u16)
    }
}

impl SourcePath<'_, '_, '_> {
    /// The first occurrence of this original message at or after `first`.
    /// The sorted permutation includes inactive arms and every retained visit;
    /// matching identity alone never establishes that a call is allowed.
    pub(super) fn next_origin_event(&self, origin: u16, first: usize) -> Option<usize> {
        let count = self.source.event_count();
        let start = Layout::binary_words(count).unwrap();
        let origins = &self.index[start..start + count];
        let by_origin = &self.index[start + 2 * count..start + 3 * count];
        let origin = usize::from(origin);
        let at = by_origin.partition_point(|&event| (origins[event], event) < (origin, first));
        let event = *by_origin.get(at)?;
        (origins[event] == origin).then_some(event)
    }

    /// The concrete visit containing this original route event.
    pub(super) fn route_at(&self, event: usize, scope: u16) -> Option<([usize; 2], bool)> {
        let count = self.source.event_count();
        if event >= count || count < 2 {
            return None;
        }
        let offset = Layout::binary_words(count).unwrap() + 3 * count;
        let rows = &self.index[offset + 1..].as_chunks::<4>().0[..self.index[offset]];
        let key = usize::from(scope);
        let next = rows.partition_point(|row| row[0] < key || row[0] == key && row[1] <= event);
        let row = rows.get(next.checked_sub(1)?)?;
        if row[0] != key || event >= row[2] {
            return None;
        }
        // A retained visit can be inserted within the expanded arm while its
        // original events still belong to a different part of the source.
        // Such events cannot supply observations or knowledge of this choice.
        let bounds = self.source.protocol().scope(scope)?;
        let origin = u32::from(self.origin(event)?);
        let right = event > row[3];
        ((bounds.start..bounds.end).contains(&origin) && (origin >= bounds.split?) == right)
            .then_some(([row[1], row[2]], right))
    }
}

impl Layout {
    fn actor(
        &self,
        records: &[hibana::runtime::tap::TapEvent],
        selected: &[usize],
        mut reference: u32,
    ) -> Option<usize> {
        while reference >= 256 {
            let decision = records[self.decisions.start + (reference - 256) as usize];
            let choice = records[self.choices.clone()]
                .iter()
                .position(|choice| choice.causal_key() == decision.causal_key())?;
            reference = match selected[choice] {
                1 => decision.arg0(),
                2 => decision.arg1(),
                _ => return None,
            };
        }
        Some(reference as usize)
    }
}
