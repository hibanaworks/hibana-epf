//! Separately checked admission for a noncommitting temporary resolver refusal.
use super::{
    AuditError, ExecutionError, Layout, PathError, Protocol, RootedMemo, SourcePath, SourcePoint,
    Unfold, execution, unfolding::prospective,
};
use crate::Capture;
use hibana::runtime::tap;

pub(super) fn has_unavailable(captures: &[Capture<'_>]) -> bool {
    captures
        .iter()
        .flat_map(|capture| capture.records())
        .any(|row| row.id() == tap::RESOLVER_AUDIT && row.causal_key() as u8 == 254)
}

impl Layout {
    pub(super) fn prospective_capacity(&self, derivation: usize) -> Option<usize> {
        derivation
            .checked_mul(2)?
            .checked_add(self.sources.len().checked_mul(2)?)?
            .checked_add(self.scopes.len())?
            .checked_add(3)
    }

    pub(super) fn control_query_words(
        &self,
        events: usize,
        derivation: usize,
        records: usize,
        temporary: bool,
    ) -> Option<usize> {
        let ordinary = self.query_words(events)?;
        if !temporary {
            return Some(ordinary);
        }
        let proposed = events.checked_add(self.sources.len())?;
        let steps = self.prospective_capacity(derivation)?;
        let extra = steps
            .checked_mul(5)?
            .checked_add(self.path_words(proposed)?)?
            .checked_add(proposed.checked_mul(2)?)?
            .checked_add(records.checked_mul(4)?)?
            .checked_add(self.query_words(proposed)?)?;
        Some(ordinary.max(extra))
    }
}

impl Protocol<'_> {
    /// Typed temporary proof storage for queries that commit no roll visit.
    /// The bound derives from the supplied proof capacity and compiled source.
    pub fn prospective_unfolding_capacity(
        &self,
        derivation_capacity: usize,
    ) -> Result<usize, AuditError> {
        Layout::checked(*self)
            .prospective_capacity(derivation_capacity)
            .ok_or(AuditError::Overflow)
    }
}

impl SourcePath<'_, '_, '_> {
    /// Typed transient steps needed by independent execution checking.
    pub fn prospective_unfolding_capacity(&self) -> Result<usize, ExecutionError> {
        let source = self.unfolding();
        Layout::checked(source.protocol())
            .prospective_capacity(source.derivation_len())
            .ok_or(ExecutionError::Overflow)
    }

    pub(super) fn control_query_workspace_len(&self, captures: &[Capture<'_>]) -> Option<usize> {
        if !has_unavailable(captures) {
            return self.query_workspace_len();
        }
        let source = self.unfolding();
        let records = captures
            .iter()
            .try_fold(0usize, |n, capture| n.checked_add(capture.records().len()))?;
        let ordinary = Layout::checked(source.protocol()).control_query_words(
            source.event_count(),
            source.derivation_len(),
            records,
            true,
        )?;
        Some(ordinary.max(self.query_workspace_len()?))
    }

    /// Only an unavailable audit reaches this rule. A proposal never appends
    /// an acceptance, actor commit, route selection or reset to the actual word.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn unavailable_ready(
        &self,
        (history, prefix): (impl Clone + Iterator<Item = SourcePoint>, &[usize]),
        event: usize,
        actor: u8,
        scope: u16,
        current_agrees: bool,
        steps: &mut [Unfold],
        workspace: &mut [usize],
        memo: &mut RootedMemo<'_>,
    ) -> bool {
        if current_agrees
            && [
                SourcePoint::Local(event),
                SourcePoint::Accepted(event),
                SourcePoint::Received(event),
            ]
            .into_iter()
            .any(|point| {
                self.query_ready((history.clone(), prefix), (point, actor), workspace, memo)
            })
        {
            return true;
        }
        // The positive graft below has its own occurrence insertion map.
        // Composing it with a nonmonotone weave requires a separately checked
        // map and cut context; dropping this order would erase prior cuts.
        // Keep this unpublished adapter conservative until that composition
        // is implemented and checked against the complete captured prefix.
        if self.order.is_some() {
            return false;
        }
        let actual_source = self.unfolding();
        let protocol = actual_source.protocol();
        let layout = Layout::checked(protocol);
        let Some(guard) = protocol.scope(scope) else {
            return false;
        };
        let capacity = self
            .prospective_unfolding_capacity()
            .expect("checked query capacity");
        let steps = &mut steps[..capacity];
        let (proof, rest) = workspace.split_at_mut(5 * capacity);
        for (at, marker) in protocol.records[layout.scopes.clone()].iter().enumerate() {
            let key = marker.causal_key();
            if key >> 13 != 1 {
                continue;
            }
            let Some(roll) = protocol.scope(key) else {
                continue;
            };
            if roll.first != layout.scopes.start + at
                || roll.start > guard.start
                || guard.end > roll.end
            {
                continue;
            }
            let Some(graft) = prospective::graft(actual_source, event, key, steps, proof) else {
                continue;
            };
            let Ok(source) = protocol.unfolding(&steps[..graft.steps], proof) else {
                continue;
            };
            let count = source.event_count();
            if count != actual_source.event_count() + graft.width {
                continue;
            }
            let (path_space, rest) =
                rest.split_at_mut(source.path_workspace_len().expect("checked path capacity"));
            let (actors, scratch) = path_space.split_at_mut(2 * count);
            let (index, scratch) = scratch.split_at_mut(Layout::path_index_words(count).unwrap());
            if source.index_source(index, actors, scratch).is_err() {
                continue;
            }
            let (choices, rest) = rest.split_at_mut(count);
            let (seen, rest) = rest.split_at_mut(count);
            let points = history.clone().count();
            let (mapped, query_space) = rest.split_at_mut(2 * points);
            seen.fill(0);
            let mut identities = true;
            for (position, point) in history.clone().enumerate() {
                let mapped_event = graft.map(point.event());
                if source.origin(mapped_event) != self.origin(point.event()) {
                    identities = false;
                    break;
                }
                let mapped_point = map_point(point, mapped_event);
                execution::put(&mut mapped[2 * position..2 * position + 2], mapped_point);
                seen[mapped_event] |= mapped_point.bit();
            }
            if !identities {
                continue;
            }
            choices.fill(0);
            loop {
                // Restore the exact prefix bits after a prior replay attempt.
                seen.fill(0);
                for point in execution::points(mapped) {
                    seen[point.event()] |= point.bit();
                }
                let mut used = 0;
                let candidate = source.select_by(
                    |span, _, split| {
                        let slot = &mut choices[used];
                        let choice_index = used;
                        used += 1;
                        // Preserve every old selected leaf, including a
                        // materialized branch with no source advance yet.
                        let old_selected = |range: core::ops::Range<usize>| {
                            range.into_iter().any(|event| {
                                graft
                                    .original(event)
                                    .is_some_and(|old| self.actors(old).is_some())
                            })
                        };
                        let left =
                            old_selected(span[0]..split) || (span[0]..split).contains(&graft.query);
                        let right =
                            old_selected(split..span[1]) || (split..span[1]).contains(&graft.query);
                        match (left, right) {
                            (true, true) => Err(PathError::Choice {
                                index: choice_index,
                            }),
                            (true, false) => {
                                *slot = 2;
                                Ok(false)
                            }
                            (false, true) => {
                                *slot = 3;
                                Ok(true)
                            }
                            (false, false) => Ok(*slot == 1),
                        }
                    },
                    |event, physical| {
                        graft
                            .original(event)
                            .is_none_or(|old| self.actors(old) == Some(physical))
                    },
                    actors,
                    index,
                    scratch,
                    None,
                );
                if let Ok(path) = candidate {
                    let fresh = path.route_at(graft.query, scope).is_some_and(|(span, _)| {
                        graft.boundary <= span[0] && span[1] <= graft.boundary + graft.width
                    });
                    if fresh
                        && self.preserves_existing_path(&path, &graft)
                        && path.point_actor(SourcePoint::Accepted(graft.query)) == Some(actor)
                    {
                        seen.fill(0);
                        let compatible =
                            execution::points(mapped)
                                .enumerate()
                                .all(|(position, point)| {
                                    if path
                                        .check_next(
                                            execution::points(&mapped[..2 * position]),
                                            (point, position),
                                            |prior| seen[prior.event()] & prior.bit() != 0,
                                            memo,
                                        )
                                        .is_err()
                                    {
                                        return false;
                                    }
                                    seen[point.event()] |= point.bit();
                                    true
                                });
                        if compatible
                            && path.query_ready(
                                (execution::points(mapped), seen),
                                (SourcePoint::Accepted(graft.query), actor),
                                query_space,
                                memo,
                            )
                        {
                            return true;
                        }
                    }
                }
                let Some(choice) = choices[..used].iter().rposition(|&choice| choice == 0) else {
                    break;
                };
                choices[choice] = 1;
                choices[choice + 1..].fill(0);
            }
        }
        false
    }

    // The actual complete path remains fixed outside the fresh interval.
    // Original route keys disambiguate scopes sharing source event positions.
    // This condition does not rely on a selection having produced a commit.
    fn preserves_existing_path(
        &self,
        candidate: &SourcePath<'_, '_, '_>,
        graft: &prospective::Graft,
    ) -> bool {
        let count = self.unfolding().event_count();
        if (0..count).any(|event| {
            candidate.origin(graft.map(event)) != self.origin(event)
                || candidate.actors(graft.map(event)) != self.actors(event)
        }) {
            return false;
        }
        let offset = Layout::binary_words(count).unwrap() + 3 * count;
        let routes = &self.index[offset + 1..].as_chunks::<4>().0[..self.index[offset]];
        for &[scope, start, end, _] in routes {
            let Some(arm) = self.selection([start, end]) else {
                continue;
            };
            let Some(anchor) = (start..end).find(|&event| self.actors(event).is_some()) else {
                return false;
            };
            let Some((span, mapped_arm)) = candidate.route_at(graft.map(anchor), scope as u16)
            else {
                return false;
            };
            if mapped_arm != arm || candidate.selection(span) != Some(arm) {
                return false;
            }
        }
        true
    }
}

fn map_point(point: SourcePoint, event: usize) -> SourcePoint {
    match point {
        SourcePoint::Accepted(_) => SourcePoint::Accepted(event),
        SourcePoint::Sent(_) => SourcePoint::Sent(event),
        SourcePoint::Received(_) => SourcePoint::Received(event),
        SourcePoint::Local(_) => SourcePoint::Local(event),
    }
}

#[cfg(test)]
mod tests;
