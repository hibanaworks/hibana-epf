//! Immutable terminal catalogues over every original source alternative.
//!
//! Intended private location: execution/cut/original.rs. These queries do not
//! read an execution history, a final selected arm, or any live owner table.
//! NullableHardOrigins, NullableTerminalCut, NullableTerminalSearch,
//! NullableTerminalTarget and NullableTerminalCustody supply the corresponding
//! source predicates and finite witness constructors. Actual visit identity,
//! quiet, receipts and real head departure remain separate obligations.

use super::{
    Layout, SourcePath, arm, enclosing_roll, innermost_roll, logical, message,
    original_actors_in_context, original_before, required_in_context, source_head, transfers,
};
use crate::protocol::RootedMemo;

#[cfg(test)]
#[path = "original_tests.rs"]
mod tests;

fn bounds(path: SourcePath<'_, '_, '_>, scope: u16) -> Option<core::ops::Range<usize>> {
    if scope >> 13 != 1 {
        return None;
    }
    let bounds = path.unfolding().protocol().scope(scope)?;
    (bounds.start < bounds.end).then_some(bounds.start as usize..bounds.end as usize)
}

/// No actual or final choice resolves an unrelated original actor decision.
pub(super) fn actors(path: SourcePath<'_, '_, '_>, origin: usize) -> Option<[u8; 2]> {
    original_actors_in_context(path, origin, origin)
}

/// A literal original edge may not cross out of any nullable source roll.
/// This includes the queried body itself; an outer discharge is not a hard
/// receipt edge merely because an inner catalogue happens to be complete.
pub(super) fn hard_edge(path: SourcePath<'_, '_, '_>, before: usize, after: usize) -> bool {
    if !original_before(path, before, after) {
        return false;
    }
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    protocol.records[layout.scopes.clone()].iter().all(|row| {
        if row.causal_key() >> 13 != 1 || row.arg1() != 8 {
            return true;
        }
        let Some(range) = bounds(path, row.causal_key()) else {
            return false;
        };
        !range.contains(&before) || range.contains(&after)
    })
}

/// An earlier row inside any original roll can run again after this cut.
pub(super) fn nonrepeating(path: SourcePath<'_, '_, '_>, origin: usize) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    if origin >= layout.sources.len() {
        return false;
    }
    protocol.records[layout.scopes.clone()].iter().all(|row| {
        row.causal_key() >> 13 != 1
            || row.arg1() & 3 != 0
            || bounds(path, row.causal_key()).is_some_and(|range| !range.contains(&origin))
    })
}

/// Every original requirement of this head must hold throughout the arm.
/// One selected row of a nested Route cannot establish this implication.
fn range_requires(path: SourcePath<'_, '_, '_>, first: usize, stop: usize, head: usize) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    protocol.records[layout.choices.clone()]
        .iter()
        .all(|choice| {
            let bounds = protocol.scope(choice.causal_key()).expect("checked route");
            let Some(right) = arm(&bounds, head) else {
                return true;
            };
            let split = bounds.split.expect("an arm has a split") as usize;
            if right {
                split <= first && stop <= bounds.end as usize
            } else {
                bounds.start as usize <= first && stop <= split
            }
        })
}

/// Apart from this exact join, the owner point must retain every head Route.
fn inherited_join_context(
    path: SourcePath<'_, '_, '_>,
    join: u16,
    point: usize,
    head: usize,
) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    protocol.records[layout.choices.clone()]
        .iter()
        .all(|choice| {
            if choice.causal_key() == join {
                return true;
            }
            let bounds = protocol.scope(choice.causal_key()).expect("checked route");
            arm(&bounds, head).is_none_or(|needed| arm(&bounds, point) == Some(needed))
        })
}

/// EPFOriginalOwnerJoin connects this finite immutable search to the existing
/// NullableTerminalJoin witness. Both full arms supply a real owner wire head;
/// no selected arm, actual receipt or custody fact is supplied by this query.
fn owner_join(
    path: SourcePath<'_, '_, '_>,
    first: usize,
    catalogue_stop: usize,
    point: usize,
    owner: u8,
) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    if point == 0 || point >= catalogue_stop || catalogue_stop > layout.sources.len() {
        return false;
    }
    let Some(body) = innermost_roll(path, point) else {
        return false;
    };
    let body_bounds = protocol.scope(body).expect("checked Roll");
    if body_bounds.start as usize != first
        || first > point
        || point >= body_bounds.end as usize
        || body_bounds.end as usize > catalogue_stop
    {
        return false;
    }
    let row = message(path, point);
    let endpoints = logical(row);
    if endpoints[0] == endpoints[1]
        || row.causal_key() >> 8 != 0
        || actors(path, point).is_none_or(|binding| binding[0] != owner)
    {
        return false;
    }
    protocol.records[layout.choices.clone()]
        .iter()
        .any(|choice| {
            let join = choice.causal_key();
            let bounds = protocol.scope(join).expect("checked route");
            let Some(split) = bounds.split.map(|value| value as usize) else {
                return false;
            };
            let start = bounds.start as usize;
            let stop = bounds.end as usize;
            if !(first <= start && start < split && split < stop && stop <= point)
                || !(body_bounds.first < bounds.first && bounds.last < body_bounds.last)
                || enclosing_roll(path, join) != Some(body)
            {
                return false;
            }
            [(start, split), (split, stop)]
                .into_iter()
                .all(|(arm_first, arm_stop)| {
                    (arm_first..arm_stop).any(|head| {
                        let row = message(path, head);
                        let endpoints = logical(row);
                        endpoints[0] != endpoints[1]
                            && row.causal_key() >> 8 == 0
                            && actors(path, head).is_some_and(|binding| binding[0] == owner)
                            && innermost_roll(path, head) == Some(body)
                            && source_head(path, first, head)
                            && range_requires(path, arm_first, arm_stop, head)
                            && inherited_join_context(path, join, point, head)
                            && hard_edge(path, head, point)
                    })
                })
        })
}

/// Each frontier is only an erased, checked source path from a real owner
/// head. It is rebuilt for this target and is never retained as progress.
fn rooted_origin(
    path: SourcePath<'_, '_, '_>,
    first: usize,
    stop: usize,
    target: usize,
    owner: u8,
) -> bool {
    let mut known = [usize::MAX; 256];
    for event in first..=target {
        if event != target
            && (!required_in_context(path, target, event) || !hard_edge(path, event, target))
        {
            continue;
        }
        let Some([sender, receiver]) = actors(path, event) else {
            continue;
        };
        let prior = known[usize::from(sender)];
        let seed = sender == owner && source_head(path, first, event);
        let reached = seed || (prior != usize::MAX && hard_edge(path, prior, event));
        let joined = !reached && sender == owner && owner_join(path, first, stop, event, owner);
        let reached = reached || joined;
        if seed || joined {
            known[usize::from(sender)] = event;
        }
        if reached {
            known[usize::from(receiver)] = event;
        }
        if event == target {
            return reached;
        }
    }
    false
}

/// Every raw target is checked, including both arms and currently dormant
/// inner repetitions. An empty selected expansion is never substituted here.
pub(super) fn rooted_catalogue(path: SourcePath<'_, '_, '_>, scope: u16, owner: u8) -> bool {
    let Some(range) = bounds(path, scope) else {
        return false;
    };
    range
        .clone()
        .all(|target| rooted_origin(path, range.start, range.end, target, owner))
}

/// Reuse only the exact immutable predicate above. Actual terminal history,
/// selected bindings and the complete leaf certificate are never retained.
pub(super) fn rooted_catalogue_cached(
    path: SourcePath<'_, '_, '_>,
    scope: u16,
    owner: u8,
    memo: &mut RootedMemo<'_>,
) -> bool {
    let source = path.unfolding();
    memo.check(source.protocol(), scope, owner, || {
        rooted_catalogue(path, scope, owner)
    })
}

/// The complete raw head catalogue, expressed as immutable source-key bits.
/// Multiple raw heads may use the same key; every one must independently be
/// a wire operation whose original sender is this owner. No empty catalogue
/// or unknown conditional owner can establish retirement.
pub(super) fn wire_head_roles(
    path: SourcePath<'_, '_, '_>,
    scope: u16,
    owner: u8,
) -> Option<[u64; 4]> {
    let range = bounds(path, scope)?;
    let mut roles = [0u64; 4];
    let mut present = false;
    for head in range.clone() {
        if !source_head(path, range.start, head) {
            continue;
        }
        let row = message(path, head);
        let [sender, receiver] = logical(row);
        if sender == receiver || row.causal_key() >> 8 != 0 || actors(path, head)?[0] != owner {
            return None;
        }
        present = true;
        roles[usize::from(sender) / 64] |= 1u64 << (sender % 64);
    }
    present.then_some(roles)
}

/// Literal future-source custody catalogue. Only a nonrepeating strict
/// predecessor of the actual departure is omitted. Earlier retained rolls,
/// independent branches and unselected future transfers remain included.
/// The caller separately proves this body's drained cut and real departure.
pub(super) fn no_restore(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    departure: Option<usize>,
    role: u8,
    excluded: u8,
) -> bool {
    let Some(body) = bounds(path, body) else {
        return false;
    };
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    if departure.is_some_and(|event| event >= layout.sources.len()) {
        return false;
    }
    (0..layout.sources.len()).all(|event| {
        if body.contains(&event)
            || !transfers(message(path, event), role)
            || departure.is_some_and(|departure| {
                nonrepeating(path, event) && original_before(path, event, departure)
            })
        {
            return true;
        }
        actors(path, event).is_some_and(|binding| binding[1] != excluded)
    })
}

/// Static part of the strict later-body leaf certificate. Each original
/// positive child is checked in its own reset domain; its heads must use the
/// same owner/key catalogue as the outer body. Actual permanent custody and
/// the later body's current base cut are deliberately not implied here.
pub(super) fn leaf_regions(
    path: SourcePath<'_, '_, '_>,
    later: u16,
    owner: u8,
    memo: &mut RootedMemo<'_>,
) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let Some(outer) = protocol.scope(later) else {
        return false;
    };
    let Some(outer_heads) = wire_head_roles(path, later, owner) else {
        return false;
    };
    if !rooted_catalogue_cached(path, later, owner, memo) {
        return false;
    }
    let layout = Layout::checked(protocol);
    for row in &protocol.records[layout.scopes.clone()] {
        let child = row.causal_key();
        if child >> 13 != 1 || row.arg1() & 3 != 0 || child == later {
            continue;
        }
        let Some(inner) = protocol.scope(child) else {
            return false;
        };
        if !(outer.first < inner.first && inner.last < outer.last) {
            continue;
        }
        if row.arg1() == 8 || !rooted_catalogue_cached(path, child, owner, memo) {
            return false;
        }
        let Some(child_heads) = wire_head_roles(path, child, owner) else {
            return false;
        };
        if (0..4).any(|word| child_heads[word] & !outer_heads[word] != 0) {
            return false;
        }
    }
    true
}
