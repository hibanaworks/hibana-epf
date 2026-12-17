//! Read-only retained-child operation refinement for an active outer loan.
//!
//! NullableRetainedOperation proves the actual local carrier, all-used-key
//! selected-entry requirement and unchanged outgoing resumption obligations.
//! NullableRetainedBridge supplies the exact selected anchor and outer visit.
//! This candidate only refines the outer resource classification; ordinary
//! source-word readiness, actual ownership and full capture replay still run.

use super::custody::{self, Location};
use super::{
    BoundCut, Layout, SourcePath, SourcePoint, enclosing_roll, innermost_roll, logical, message,
    original_actors_in_context, roll_invocation, source_head, transfers,
};
use crate::Unfold;

/// Identify this exact retained child's selected old anchor and new body
/// entry. A generic `reentered` query would also include an enclosing restart,
/// which cannot supply the child's old entry certificate here.
fn exact_selected_entry(
    path: SourcePath<'_, '_, '_>,
    outer: &BoundCut<'_, '_, '_>,
    child: u16,
    target: usize,
) -> Option<(usize, usize)> {
    let source = path.unfolding();
    let count = source.event_count();
    let index = Layout::binary_words(count)?.checked_add(count)?;
    let order = path.index.get(index..index.checked_add(count)?)?;
    let current = roll_invocation(path, child, target)?;
    let mut found = None;
    source.contexts(target, |proof, base, local| {
        let earlier = match source.steps[proof] {
            Unfold::After {
                retained, earlier, ..
            } if retained == child && local >= source.count(earlier) => Some(earlier),
            Unfold::Before { earlier, .. }
            | Unfold::Alongside { earlier, .. }
            | Unfold::Between { earlier, .. }
                if source
                    .graft(proof)
                    .is_some_and(|(retained, _, [start, end], _)| {
                        retained == child && (start..end).contains(&local)
                    }) =>
            {
                Some(earlier)
            }
            _ => None,
        };
        let Some(earlier) = earlier else { return true };
        let Some(entry_position) = source.resumed_body(proof, local) else {
            return true;
        };
        let Some(&entry) = order.get(source.leaf_position(proof, base, entry_position)) else {
            return true;
        };
        for position in 0..source.count(proof) {
            if !source.resumption_anchor_contains(proof, position) {
                continue;
            }
            let Some(&anchor) = order.get(source.leaf_position(proof, base, position)) else {
                return false;
            };
            if path.actors(anchor).is_none() {
                continue;
            }
            if !matches!(source.context_child(proof, position), Some((at, _, _)) if at == earlier)
                || !outer.body_member(anchor)
                || roll_invocation(path, child, anchor).is_none_or(|old| old == current)
            {
                return false;
            }
            found = Some((anchor, entry));
            return false;
        }
        true
    });
    found
}

/// Every key of every selected operation in this actual child keeps the
/// checked old entry owner. Replaying actual transfers additionally refuses a
/// key now held elsewhere or still in flight. Scratch is only an immutable
/// used-key set; no owner or progress state is published or retained.
fn all_used_owners(
    path: SourcePath<'_, '_, '_>,
    child: &BoundCut<'_, '_, '_>,
    anchor: usize,
    entry: usize,
    history: impl Clone + Iterator<Item = SourcePoint>,
) -> bool {
    let mut used = [0u64; 4];
    for event in 0..path.unfolding().event_count() {
        if path.actors(event).is_none() || !child.body_member(event) {
            continue;
        }
        let Some(origin) = path.origin(event).map(usize::from) else {
            return false;
        };
        let row = message(path, origin);
        let roles = logical(row)
            .into_iter()
            .chain((row.causal_key() >> 8 == 1).then_some(row.arg1() as u8));
        for role in roles {
            used[usize::from(role) / 64] |= 1u64 << (role % 64);
        }
    }
    (0u16..256).all(|role| {
        let role = role as u8;
        if used[usize::from(role) / 64] & (1u64 << (role % 64)) == 0 {
            return true;
        }
        let expected = path.owner_before(anchor, role);
        expected == path.owner_before(entry, role)
            && u8::try_from(expected).ok().is_some_and(|owner| {
                custody::location(path, role, history.clone()) == Some(Location::Held(owner))
            })
    })
}

/// A sufficient source-checked retained operation. This never grants an
/// operation on the lent key itself. It only prevents a peer/prerequisite use
/// of that key from being confused with the actual local carrier or payload.
pub(super) fn restored_operation(
    path: SourcePath<'_, '_, '_>,
    outer: &BoundCut<'_, '_, '_>,
    departure: usize,
    point: SourcePoint,
    resource: u8,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> bool {
    if matches!(point, SourcePoint::Sent(_)) || !outer.body_member(point.event()) {
        return false;
    }
    let Some([owner, borrower]) = path.actors(departure) else {
        return false;
    };
    if owner == borrower || path.point_actor(point) != Some(owner) {
        return false;
    }
    let target = point.event();
    let Some(origin) = path.origin(target).map(usize::from) else {
        return false;
    };
    let row = message(path, origin);
    let [sender_key, receiver_key] = logical(row);
    let carrier = if matches!(point, SourcePoint::Received(_)) {
        receiver_key
    } else {
        sender_key
    };
    if carrier == resource || transfers(row, resource) {
        return false;
    }
    let Some(child) = innermost_roll(path, origin) else {
        return false;
    };
    if child == outer.scope || enclosing_roll(path, child) != Some(outer.scope) {
        return false;
    }
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    let Some(bounds) = protocol.scope(child) else {
        return false;
    };
    let first = bounds.start as usize;
    let stop = bounds.end as usize;
    if first >= stop
        || !protocol.records[layout.scopes.clone()]
            .iter()
            .any(|row| row.causal_key() == child && row.arg1() & 3 == 0 && row.arg1() != 8)
    {
        return false;
    }
    for row in &protocol.records[layout.scopes.clone()] {
        if row.causal_key() >> 13 != 1 || row.arg1() & 3 != 0 || row.causal_key() == child {
            continue;
        }
        let Some(nested) = protocol.scope(row.causal_key()) else {
            return false;
        };
        if bounds.first < nested.first && nested.last < bounds.last {
            return false;
        }
    }
    let mut has_head = false;
    for original in first..stop {
        let row = message(path, original);
        if row.causal_key() >> 8 != 0 {
            return false;
        }
        if source_head(path, first, original) {
            has_head = true;
            let [from, to] = logical(row);
            if from != resource
                || from == to
                || original_actors_in_context(path, original, original)
                    .is_none_or(|actors| actors[0] != borrower)
            {
                return false;
            }
        }
    }
    let Some((anchor, entry)) = exact_selected_entry(path, outer, child, target) else {
        return false;
    };
    let Some(invocation) = roll_invocation(path, child, target) else {
        return false;
    };
    if !has_head
        || path.owner_before(anchor, resource) != usize::from(borrower)
        || roll_invocation(path, child, entry) != Some(invocation)
    {
        return false;
    }
    let current = BoundCut {
        path,
        scope: child,
        anchor: target,
        invocation,
    };
    let actually_started = (0..source.event_count()).any(|event| {
        current.body_member(event)
            && path
                .actors(event)
                .is_some_and(|actors| actors[0] == borrower)
            && path
                .origin(event)
                .is_some_and(|origin| source_head(path, first, usize::from(origin)))
            && contains(SourcePoint::Accepted(event))
    });
    actually_started && all_used_owners(path, &current, anchor, entry, history)
}
