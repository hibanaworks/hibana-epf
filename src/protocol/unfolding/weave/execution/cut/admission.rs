//! Candidate composition for a terminal operation at its real coordinator.
//!
//! This keeps the raw source catalogues, actual receipt domains and actual
//! affine custody separate. It supplies no runtime rows, reset or visit credit.
//! Remote controlled-sender certificates are a separate adapter obligation;
//! this module must not alone be described as the complete terminal checker.

use super::{Layout, SourcePath, SourcePoint, arm, logical, message, source_head, transfers, uses};
use super::{custody, original, scope};
use crate::protocol::RootedMemo;

#[cfg(test)]
#[path = "admission_tests.rs"]
mod tests;

fn raw_range(path: SourcePath<'_, '_, '_>, body: u16) -> Option<core::ops::Range<usize>> {
    let source = path.unfolding();
    let bounds = source.protocol().scope(body)?;
    (bounds.start < bounds.end).then_some(bounds.start as usize..bounds.end as usize)
}

fn no_future_restoration(
    path: SourcePath<'_, '_, '_>,
    (body, departure): (u16, Option<usize>),
    (role, excluded): (u8, u8),
    (owner, allow_later): (u8, bool),
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
    memo: &mut RootedMemo<'_>,
) -> bool {
    if !allow_later {
        return original::no_restore(path, body, departure, role, excluded);
    }
    let Some(body_range) = raw_range(path, body) else {
        return false;
    };
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    // Reuse only a complete successful certificate at this same fixed cut.
    // Every original row still passes the skips and actor checks below first.
    let mut checked_later: Option<core::ops::Range<usize>> = None;
    (0..layout.sources.len()).all(|event| {
        if body_range.contains(&event)
            || !transfers(message(path, event), role)
            || departure.is_some_and(|departure| {
                original::nonrepeating(path, event)
                    && super::original_before(path, event, departure)
            })
        {
            return true;
        }
        match original::actors(path, event) {
            Some([_, receiver]) if receiver != excluded => true,
            Some(_) => {
                if checked_later
                    .as_ref()
                    .is_some_and(|range| range.contains(&event))
                {
                    return true;
                }
                let Some(range) =
                    later_leaf_closed(path, body, event, owner, history.clone(), contains, memo)
                else {
                    return false;
                };
                checked_later = Some(range);
                true
            }
            None => false,
        }
    })
}

fn resource_excludes_sender(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    (role, excluded): (u8, u8),
    (owner, allow_later): (u8, bool),
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
    memo: &mut RootedMemo<'_>,
) -> bool {
    let Some(location) = custody::location(path, role, history.clone()) else {
        return false;
    };
    if location == custody::Location::Held(owner) {
        return no_future_restoration(
            path,
            (body, None),
            (role, excluded),
            (owner, allow_later),
            history,
            contains,
            memo,
        );
    }
    if matches!(location,
        custody::Location::Held(holder) if holder == excluded)
        || matches!(location,
            custody::Location::InFlight { receiver, .. } if receiver == excluded)
    {
        return false;
    }
    (0..path.unfolding().event_count()).any(|departure| {
        let Some([sender, receiver]) = path.actors(departure) else {
            return false;
        };
        let Some(origin) = path.origin(departure).map(usize::from) else {
            return false;
        };
        sender == owner
            && receiver != owner
            && receiver != excluded
            && transfers(message(path, origin), role)
            && contains(SourcePoint::Sent(departure))
            && original::nonrepeating(path, origin)
            && custody::whole_body_before(path, body, origin)
            && no_future_restoration(
                path,
                (body, Some(origin)),
                (role, excluded),
                (owner, allow_later),
                history.clone(),
                contains,
                memo,
            )
    })
}

fn foreign_children_closed(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    owner: u8,
    allow_later: bool,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
    memo: &mut RootedMemo<'_>,
) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let Some(outer) = protocol.scope(body) else {
        return false;
    };
    let layout = Layout::checked(protocol);
    for marker in &protocol.records[layout.scopes.clone()] {
        let child = marker.causal_key();
        if child >> 13 != 1 || marker.arg1() & 3 != 0 || child == body {
            continue;
        }
        let Some(inner) = protocol.scope(child) else {
            return false;
        };
        if !(outer.first < inner.first && inner.last < outer.last) {
            continue;
        }
        // Keep the initial proved subset: another nullable child needs its
        // own hypothetical context/entry certificate rather than old bits.
        if marker.arg1() == 8 {
            return false;
        }
        for head in inner.start as usize..inner.end as usize {
            if !source_head(path, inner.start as usize, head) {
                continue;
            }
            let Some([sender, _]) = original::actors(path, head) else {
                return false;
            };
            if sender == owner {
                continue;
            }
            let row = message(path, head);
            let carrier = logical(row)[0];
            let payload = (row.causal_key() >> 8 == 1).then_some(row.arg1() as u8);
            if !core::iter::once(carrier).chain(payload).any(|role| {
                resource_excludes_sender(
                    path,
                    body,
                    (role, sender),
                    (owner, allow_later),
                    history.clone(),
                    contains,
                    memo,
                )
            }) {
                return false;
            }
        }
    }
    true
}

/// A complete terminal certificate for every actual invocation of this
/// original scope. AllActual is a conjunction over distinct full contexts;
/// an absent target-parent context is never treated as an empty visit.
pub(super) fn closed(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    owner: u8,
    allow_later: bool,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
    memo: &mut RootedMemo<'_>,
) -> bool {
    if !scope::nullable_scope(path, body)
        || !original::rooted_catalogue_cached(path, body, owner, memo)
        || !custody::heads_departed(path, body, owner, history.clone(), contains)
    {
        return false;
    }
    let Ok(visits) = scope::actual_visit_receipts_in_context(
        path,
        body,
        scope::Context::AllActual,
        owner,
        history.clone(),
        contains,
    ) else {
        return false;
    };
    if visits == 0 {
        // This branch is independent of selected padding. The raw rooted
        // catalogue, actual globally retired heads and absence of ANY actual
        // accepted/committed body point are all required at this same cut.
        return history
            .clone()
            .all(|point| !scope::original_member(path, body, point.event()));
    }
    foreign_children_closed(path, body, owner, allow_later, history, contains, memo)
}

fn later_leaf_closed(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    restoring: usize,
    owner: u8,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
    memo: &mut RootedMemo<'_>,
) -> Option<core::ops::Range<usize>> {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    protocol.records[layout.scopes.clone()]
        .iter()
        .find_map(|marker| {
            let later = marker.causal_key();
            if later >> 13 != 1 || marker.arg1() != 8 || later == body {
                return None;
            }
            let range = raw_range(path, later)?;
            if !range.contains(&restoring)
                || !custody::whole_body_before(path, body, range.start)
                || !original::leaf_regions(path, later, owner, memo)
            {
                return None;
            }
            let heads = original::wire_head_roles(path, later, owner)?;
            ((0u16..256).all(|role| {
                let role = role as u8;
                heads[usize::from(role) / 64] & (1u64 << (role % 64)) == 0
                    || custody::leaf_head_permanent(path, range.start, role, owner, contains)
            }) && closed(path, later, owner, false, history.clone(), contains, memo))
            .then_some(range)
        })
}

fn independent_head_withdrawal(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    target: usize,
    owner: u8,
    contains: &impl Fn(SourcePoint) -> bool,
) -> bool {
    let Some(origin) = path.origin(target).map(usize::from) else {
        return false;
    };
    let row = message(path, origin);
    if row.causal_key() >> 8 != 1
        || !original::nonrepeating(path, origin)
        || path
            .actors(target)
            .is_none_or(|actors| actors[0] != owner || actors[1] == owner)
    {
        return false;
    }
    let role = row.arg1() as u8;
    let Some(body_range) = raw_range(path, body) else {
        return false;
    };
    if body_range
        .clone()
        .any(|event| uses(message(path, event), role))
    {
        return false;
    }
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    if protocol.records[layout.choices.clone()]
        .iter()
        .any(|choice| {
            protocol
                .scope(choice.causal_key())
                .is_none_or(|bounds| arm(&bounds, origin).is_some())
        })
    {
        return false;
    }
    protocol.records[layout.scopes.clone()]
        .iter()
        .any(|marker| {
            let later = marker.causal_key();
            if later >> 13 != 1 || marker.arg1() != 8 || later == body {
                return false;
            }
            let Some(range) = raw_range(path, later) else {
                return false;
            };
            custody::whole_body_before(path, body, range.start)
                && custody::whole_body_before(path, later, origin)
                && custody::leaf_head_permanent(path, range.start, role, owner, contains)
                && range.clone().any(|head| {
                    let row = message(path, head);
                    let endpoints = logical(row);
                    source_head(path, range.start, head)
                        && endpoints[0] == role
                        && endpoints[0] != endpoints[1]
                        && row.causal_key() >> 8 == 0
                        && original::actors(path, head).is_some_and(|actors| actors[0] == owner)
                })
        })
}

/// Additional coordinator-side rule for ordinary wire or value continuations.
/// Existing source/word/ownership checks stay in force, and late publication
/// of an already accepted send is deliberately not re-admitted.
pub(super) fn coordinator_failure(
    path: SourcePath<'_, '_, '_>,
    point: SourcePoint,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
    memo: &mut RootedMemo<'_>,
) -> Option<u8> {
    if matches!(point, SourcePoint::Sent(_)) {
        return None;
    }
    let owner = path.point_actor(point)?;
    let target = point.event();
    let origin = path.origin(target).map(usize::from)?;
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    for marker in &protocol.records[layout.scopes.clone()] {
        let body = marker.causal_key();
        if body >> 13 != 1 || marker.arg1() != 8 {
            continue;
        }
        let inside = scope::original_member(path, body, target);
        if !inside && !custody::whole_body_before(path, body, origin) {
            continue;
        }
        let Some(heads) = original::wire_head_roles(path, body, owner) else {
            continue;
        };
        if !custody::heads_departed_in_source(
            path,
            body,
            owner,
            (!inside).then_some(origin),
            history.clone(),
            contains,
        ) {
            continue;
        }
        if !inside && independent_head_withdrawal(path, body, target, owner, contains) {
            continue;
        }
        let is_closed = closed(path, body, owner, true, history.clone(), contains, memo);
        if inside == is_closed {
            return (0u16..256).find_map(|role| {
                let role = role as u8;
                (heads[usize::from(role) / 64] & (1u64 << (role % 64)) != 0).then_some(role)
            });
        }
    }
    None
}
