//! Original-source facts for a retrospective nullable-owner cut.
//! Actual history predicates are separate from this finite catalogue.
use super::{CheckedOrder, CutEvidence, Error};
use crate::protocol::unfolding::weave::{BoundCut, Invocation, roll_invocation};
use crate::protocol::{Layout, RootedMemo, Scope, SourcePath, SourcePoint};
use hibana::runtime::tap::TapEvent;

// Original-source terminal/retained checks. This isolated feature remains
// behind the core's public nullable lowering gate pending full qualification.
mod terminal;

impl SourcePath<'_, '_, '_> {
    pub(in crate::protocol) fn terminal_cut_failure(
        &self,
        point: SourcePoint,
        history: impl Clone + Iterator<Item = SourcePoint>,
        contains: &impl Fn(SourcePoint) -> bool,
        memo: &mut RootedMemo<'_>,
    ) -> Option<u8> {
        terminal::failure(*self, point, history, contains, memo)
    }
}

#[derive(Clone, Copy)]
struct Interval {
    head: usize,
    returned: usize,
}

fn message(path: SourcePath<'_, '_, '_>, origin: usize) -> TapEvent {
    let source = path.unfolding();
    let protocol = source.protocol();
    protocol.records[Layout::checked(protocol).sources.start + origin]
}

fn logical(row: TapEvent) -> [u8; 2] {
    [(row.arg0() >> 24) as u8, (row.arg0() >> 16) as u8]
}

fn transfers(row: TapEvent, role: u8) -> bool {
    row.causal_key() >> 8 == 1 && row.arg1() == u32::from(role)
}

fn uses(row: TapEvent, role: u8) -> bool {
    logical(row).contains(&role) || transfers(row, role)
}

fn original_before(path: SourcePath<'_, '_, '_>, first: usize, second: usize) -> bool {
    path.unfolding().protocol().original_before(first, second)
}

fn arm(bounds: &Scope, origin: usize) -> Option<bool> {
    let split = bounds.split? as usize;
    (bounds.start as usize <= origin && origin < bounds.end as usize).then_some(origin >= split)
}

fn compatible(path: SourcePath<'_, '_, '_>, first: usize, second: usize) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    protocol.records[layout.choices.clone()]
        .iter()
        .all(|choice| {
            let bounds = protocol
                .scope(choice.causal_key())
                .expect("checked original route");
            !matches!((arm(&bounds, first), arm(&bounds, second)), (Some(a), Some(b)) if a != b)
        })
}

/// Final selected arms cannot replace original mandatory route ancestry.
fn required_in_context(path: SourcePath<'_, '_, '_>, premise: usize, needed: usize) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    protocol.records[layout.choices.clone()]
        .iter()
        .all(|choice| {
            let bounds = protocol
                .scope(choice.causal_key())
                .expect("checked original route");
            arm(&bounds, needed).is_none_or(|needed| arm(&bounds, premise) == Some(needed))
        })
}

fn innermost_roll(path: SourcePath<'_, '_, '_>, origin: usize) -> Option<u16> {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    protocol.records[layout.scopes.clone()]
        .iter()
        .filter(|row| row.causal_key() >> 13 == 1 && row.arg1() & 3 == 0)
        .filter_map(|row| {
            let bounds = protocol.scope(row.causal_key())?;
            (bounds.start as usize <= origin && origin < bounds.end as usize)
                .then_some((bounds.last - bounds.first, row.causal_key()))
        })
        .min()
        .map(|(_, key)| key)
}

fn source_head(path: SourcePath<'_, '_, '_>, first: usize, event: usize) -> bool {
    (first..event).all(|before| !original_before(path, before, event))
}

fn enclosing_roll(path: SourcePath<'_, '_, '_>, child: u16) -> Option<u16> {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    let child = protocol.scope(child)?;
    protocol.records[layout.scopes.clone()]
        .iter()
        .filter(|row| row.causal_key() >> 13 == 1 && row.arg1() & 3 == 0)
        .filter_map(|row| {
            let bounds = protocol.scope(row.causal_key())?;
            (bounds.first < child.first && child.last < bounds.last)
                .then_some((bounds.last - bounds.first, row.causal_key()))
        })
        .min()
        .map(|(_, key)| key)
}

/// Chronological owner progress includes accepted but unpublished sends.
/// An older inner visit cannot supply this invocation's arm or receipt.
fn current_invocation(
    path: SourcePath<'_, '_, '_>,
    cut: &BoundCut<'_, '_, '_>,
    scope: u16,
    owner: u8,
    history: impl Iterator<Item = SourcePoint>,
) -> Option<Invocation> {
    if scope == cut.scope {
        return Some(cut.invocation);
    }
    history
        .filter(|point| cut.body_member(point.event()) && path.point_actor(*point) == Some(owner))
        .filter_map(|point| roll_invocation(path, scope, point.event()))
        .last()
}

fn selected_slot(
    path: SourcePath<'_, '_, '_>,
    scope: u16,
    invocation: Invocation,
    origin: usize,
) -> Option<usize> {
    let source = path.unfolding();
    let mut found = None;
    for event in 0..source.event_count() {
        if path.actors(event).is_some()
            && path.origin(event) == Some(origin as u16)
            && roll_invocation(path, scope, event) == Some(invocation)
        {
            if found.is_some() {
                return None;
            }
            found = Some(event);
        }
    }
    found
}

fn interval(path: SourcePath<'_, '_, '_>, departure: usize) -> Option<Interval> {
    let origin = usize::from(path.origin(departure)?);
    let loan = message(path, origin);
    if loan.causal_key() >> 8 != 1 {
        return None;
    }
    let role = loan.arg1() as u8;
    let [owner, borrower] = path.actors(departure)?;
    if owner == borrower {
        return None;
    }
    let scope = innermost_roll(path, origin)?;
    let source = path.unfolding();
    let invocation = roll_invocation(path, scope, departure)?;
    let bounds = source.protocol().scope(scope)?;
    let first = bounds.start as usize;
    let end = bounds.end as usize;
    let mut in_branch = (first..end)
        .filter(|&event| compatible(path, origin, event) && transfers(message(path, event), role));
    if in_branch.next()? != origin {
        return None;
    }
    let returned_origin = in_branch.next()?;
    if in_branch.next().is_some()
        || innermost_roll(path, returned_origin) != Some(scope)
        || !original_before(path, origin, returned_origin)
        || !required_in_context(path, origin, returned_origin)
    {
        return None;
    }
    let returned = selected_slot(path, scope, invocation, returned_origin)?;
    if path.actors(returned)? != [borrower, owner] {
        return None;
    }
    for head_origin in first..origin {
        let row = message(path, head_origin);
        if !compatible(path, origin, head_origin)
            || logical(row)[0] == logical(row)[1]
            || row.causal_key() >> 8 != 0
            || innermost_roll(path, head_origin) != Some(scope)
            || !source_head(path, first, head_origin)
            || !required_in_context(path, head_origin, origin)
            || !required_in_context(path, head_origin, returned_origin)
            || !(first..end).all(|event| {
                event == head_origin
                    || !compatible(path, origin, event)
                    || original_before(path, head_origin, event)
            })
        {
            continue;
        }
        let Some(head) = selected_slot(path, scope, invocation, head_origin) else {
            continue;
        };
        if path.actors(head)?[0] == owner {
            return Some(Interval { head, returned });
        }
    }
    None
}

/// A final path selection does not exclude a potential original input. Only
/// an actual committed operation in this body invocation can force its arm.
fn potential(
    path: SourcePath<'_, '_, '_>,
    cut: &BoundCut<'_, '_, '_>,
    origin: usize,
    owner: u8,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    let body = protocol.scope(cut.scope).expect("checked body");
    for choice in &protocol.records[layout.choices.clone()] {
        let bounds = protocol.scope(choice.causal_key()).expect("checked route");
        if !(body.first < bounds.first && bounds.last < body.last) {
            continue;
        }
        let Some(expected) = arm(&bounds, origin) else {
            continue;
        };
        let Some(scope) = enclosing_roll(path, choice.causal_key()) else {
            continue;
        };
        let Some(current) = current_invocation(path, cut, scope, owner, history.clone()) else {
            continue;
        };
        for event in 0..source.event_count() {
            if !cut.body_member(event) || roll_invocation(path, scope, event) != Some(current) {
                continue;
            }
            let committed = [
                SourcePoint::Sent(event),
                SourcePoint::Received(event),
                SourcePoint::Local(event),
            ]
            .into_iter()
            .any(|point| path.point_actor(point) == Some(owner) && contains(point));
            if committed
                && arm(&bounds, usize::from(path.origin(event).unwrap()))
                    .is_some_and(|actual| actual != expected)
            {
                return false;
            }
        }
    }
    true
}

fn received_original(
    path: SourcePath<'_, '_, '_>,
    cut: &BoundCut<'_, '_, '_>,
    origin: usize,
    owner: u8,
    history: impl Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> bool {
    let row = message(path, origin);
    let Some(scope) = innermost_roll(path, origin) else {
        return false;
    };
    let Some(current) = current_invocation(path, cut, scope, owner, history) else {
        return false;
    };
    (0..path.unfolding().event_count()).any(|event| {
        cut.body_member(event)
            && path.origin(event) == Some(origin as u16)
            && path.actors(event).is_some()
            && roll_invocation(path, scope, event) == Some(current)
            && contains(if logical(row)[0] == logical(row)[1] {
                SourcePoint::Local(event)
            } else {
                SourcePoint::Received(event)
            })
    })
}

fn original_actors_in_context(
    path: SourcePath<'_, '_, '_>,
    origin: usize,
    context: usize,
) -> Option<[u8; 2]> {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    if layout.bindings.is_empty() {
        return Some(logical(message(path, origin)));
    }
    let binding = protocol.records[layout.bindings.start + origin];
    let resolve = |mut reference: u32| {
        while reference >= 256 {
            let decision = *protocol
                .records
                .get(layout.decisions.start + (reference - 256) as usize)?;
            let bounds = protocol.scope(decision.causal_key())?;
            // An unresolved unrelated decision supplies no owner certificate.
            reference = if arm(&bounds, context)? {
                decision.arg1()
            } else {
                decision.arg0()
            };
        }
        Some(reference as u8)
    };
    Some([resolve(binding.arg0())?, resolve(binding.arg1())?])
}

fn nonempty_prerequisite(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    predecessor: usize,
    target: usize,
) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    protocol.records[layout.scopes.clone()].iter().all(|row| {
        if row.causal_key() >> 13 != 1 || row.arg1() != 8 || row.causal_key() == body {
            return true;
        }
        let bounds = protocol.scope(row.causal_key()).expect("checked Roll");
        !(bounds.start as usize <= predecessor && predecessor < bounds.end as usize)
            || (bounds.start as usize <= target && target < bounds.end as usize)
    })
}

fn owner_catalogue(
    path: SourcePath<'_, '_, '_>,
    cut: &BoundCut<'_, '_, '_>,
    role: u8,
    owner: u8,
    parents: &mut [usize],
) -> bool {
    let bounds = path
        .unfolding()
        .protocol()
        .scope(cut.scope)
        .expect("checked body");
    let first = bounds.start as usize;
    let end = bounds.end as usize;
    for target in first..end {
        if logical(message(path, target))[1] != role {
            continue;
        }
        parents[first..end].fill(usize::MAX);
        for event in first..=target {
            let row = message(path, event);
            if logical(row)[0] == logical(row)[1]
                || !required_in_context(path, target, event)
                || !nonempty_prerequisite(path, cut.scope, event, target)
            {
                continue;
            }
            let Some([sender, _]) = original_actors_in_context(path, event, target) else {
                continue;
            };
            if sender == owner {
                parents[event] = event;
            } else {
                for prior in first..event {
                    if parents[prior] != usize::MAX
                        && original_before(path, prior, event)
                        && nonempty_prerequisite(path, cut.scope, prior, event)
                        && original_actors_in_context(path, prior, target)
                            .is_some_and(|actors| actors[1] == sender)
                    {
                        parents[event] = prior;
                        break;
                    }
                }
            }
        }
        // Independently recheck the finite parent certificate. Its exact
        // owner seed must precede this target, not merely the previous hop.
        let mut at = target;
        let mut proved = false;
        for _ in first..end {
            if at < first || at >= end {
                break;
            }
            let prior = parents[at];
            if prior == at {
                proved = original_actors_in_context(path, at, target)
                    .is_some_and(|actors| actors[0] == owner)
                    && (at == target
                        || (original_before(path, at, target)
                            && nonempty_prerequisite(path, cut.scope, at, target)));
                break;
            }
            if prior < first
                || prior >= at
                || !original_before(path, prior, at)
                || !nonempty_prerequisite(path, cut.scope, prior, at)
                || original_actors_in_context(path, prior, target)
                    .zip(original_actors_in_context(path, at, target))
                    .is_none_or(|(a, b)| a[1] != b[0])
            {
                break;
            }
            at = prior;
        }
        if !proved {
            return false;
        }
    }
    true
}

/// Immutable source-certificate bits, not a live owner or progress table.
/// The graph scratch derives from the complete original source count.
pub(super) fn zero_catalogues(
    path: SourcePath<'_, '_, '_>,
    cut: &BoundCut<'_, '_, '_>,
    scratch: &mut [usize],
) -> Result<[u64; 4], Error> {
    let source = path.unfolding();
    let protocol = source.protocol();
    let required = Layout::checked(protocol).sources.len();
    if scratch.len() < required {
        return Err(Error::Workspace {
            required,
            actual: scratch.len(),
        });
    }
    let mut checked = [0u64; 4];
    let mut valid = [0u64; 4];
    let first = (0..source.event_count())
        .find(|&event| cut.body_member(event))
        .ok_or(Error::Invocation { event: cut.anchor })?;
    for departure in 0..source.event_count() {
        if !cut.discharges(cut.anchor, departure) || path.actors(departure).is_none() {
            continue;
        }
        let row = message(path, usize::from(path.origin(departure).unwrap()));
        if row.causal_key() >> 8 != 1 {
            continue;
        }
        let role = row.arg1() as u8;
        let (word, bit) = (usize::from(role) / 64, 1u64 << (role % 64));
        if checked[word] & bit != 0 {
            continue;
        }
        checked[word] |= bit;
        let owner = path.owner_before(first, role) as u8;
        if owner_catalogue(path, cut, role, owner, scratch) {
            valid[word] |= bit;
        }
    }
    Ok(valid)
}

fn owner_complete(
    path: SourcePath<'_, '_, '_>,
    cut: &BoundCut<'_, '_, '_>,
    owner: u8,
    resource: Option<u8>,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> bool {
    let body = path
        .unfolding()
        .protocol()
        .scope(cut.scope)
        .expect("checked body");
    (body.start as usize..body.end as usize).all(|origin| {
        if resource.is_some_and(|role| !uses(message(path, origin), role)) {
            return true;
        }
        if !potential(path, cut, origin, owner, history.clone(), contains) {
            return true;
        }
        let Some(actors) = original_actors_in_context(path, origin, origin) else {
            return false;
        };
        if !actors.contains(&owner) {
            return true;
        }
        let Some(scope) = innermost_roll(path, origin) else {
            return false;
        };
        let Some(current) = current_invocation(path, cut, scope, owner, history.clone()) else {
            return false;
        };
        let Some(event) = selected_slot(path, scope, current, origin) else {
            return false;
        };
        if !cut.body_member(event) || path.actors(event) != Some(actors) {
            return false;
        }
        let row = message(path, origin);
        if logical(row)[0] == logical(row)[1] {
            return contains(SourcePoint::Local(event));
        }
        (actors[0] != owner || contains(SourcePoint::Sent(event)))
            && (actors[1] != owner || contains(SourcePoint::Received(event)))
    })
}

fn partial_drained(
    path: SourcePath<'_, '_, '_>,
    cut: &BoundCut<'_, '_, '_>,
    role: u8,
    owner: u8,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let body = protocol.scope(cut.scope).expect("checked body");
    let mut bounds = body.start as usize..body.end as usize;
    if bounds.clone().any(|origin| {
        transfers(message(path, origin), role)
            && potential(path, cut, origin, owner, history.clone(), contains)
    }) {
        return false;
    }
    let layout = Layout::checked(protocol);
    for row in &protocol.records[layout.scopes.clone()] {
        if row.causal_key() >> 13 != 1 || row.arg1() & 3 != 0 || row.causal_key() == cut.scope {
            continue;
        }
        let inner = protocol.scope(row.causal_key()).expect("checked Roll");
        if body.first < inner.first
            && inner.last < body.last
            && (inner.start as usize..inner.end as usize).any(|origin| {
                uses(message(path, origin), role)
                    && potential(path, cut, origin, owner, history.clone(), contains)
            })
        {
            return false;
        }
    }
    bounds.all(|origin| {
        logical(message(path, origin))[1] != role
            || !potential(path, cut, origin, owner, history.clone(), contains)
            || received_original(path, cut, origin, owner, history.clone(), contains)
    })
}

fn blocks_body_entry(
    path: SourcePath<'_, '_, '_>,
    cut: &BoundCut<'_, '_, '_>,
    target: usize,
    role: u8,
) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let body = protocol.scope(cut.scope).expect("checked body");
    let origin = usize::from(path.origin(target).expect("actual point"));
    if uses(message(path, origin), role) {
        return true;
    }
    if (body.start as usize..body.end as usize).any(|next| {
        let row = message(path, next);
        (logical(row)[1] == role || transfers(row, role)) && original_before(path, origin, next)
    }) {
        return true;
    }
    innermost_roll(path, origin).is_some_and(|scope| {
        let inner = protocol.scope(scope).expect("checked Roll");
        body.first <= inner.first
            && inner.last <= body.last
            && source_head(path, inner.start as usize, origin)
            && (inner.start as usize..inner.end as usize)
                .any(|next| compatible(path, origin, next) && uses(message(path, next), role))
    })
}

impl CheckedOrder<'_> {
    pub(in crate::protocol) fn cut_failure(
        &self,
        path: SourcePath<'_, '_, '_>,
        point: SourcePoint,
        history: impl Clone + Iterator<Item = SourcePoint>,
        contains: &impl Fn(SourcePoint) -> bool,
    ) -> Option<u8> {
        self.cuts
            .as_slice()
            .iter()
            .find_map(|evidence| cut_failure_one(evidence, path, point, history.clone(), contains))
    }
}

fn cut_failure_one(
    evidence: &CutEvidence,
    path: SourcePath<'_, '_, '_>,
    point: SourcePoint,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> Option<u8> {
    if matches!(point, SourcePoint::Sent(_)) {
        return None;
    }
    let actor = path.point_actor(point)?;
    let source = path.unfolding();
    let protocol = source.protocol();
    let cut = BoundCut {
        path,
        scope: evidence.locator.scope,
        anchor: evidence.locator.anchor,
        invocation: evidence.invocation,
    };
    let body = protocol
        .scope(evidence.locator.scope)
        .expect("checked original body");
    let bounds = body.start as usize..body.end as usize;
    let first = (0..source.event_count()).find(|&event| cut.body_member(event))?;
    let target = point.event();
    let target_origin = usize::from(path.origin(target)?);
    for departure in 0..source.event_count() {
        // The unchanged owner checks below imply this same sender. Inactive
        // rows and another sender cannot make this actor's cut fail.
        if path
            .actors(departure)
            .is_none_or(|actors| actors[0] != actor)
        {
            continue;
        }
        let Some(origin) = path.origin(departure) else {
            continue;
        };
        let origin = usize::from(origin);
        let loan = message(path, origin);
        // Only an endpoint transfer can be a departure. Read that immutable
        // source tag before traversing the same full nullable discharge.
        if loan.causal_key() >> 8 != 1 || !cut.discharges(cut.anchor, departure) {
            continue;
        }
        let role = loan.arg1() as u8;
        let owner = path.owner_before(first, role) as u8;
        if actor != owner
            || path
                .actors(departure)
                .is_none_or(|actors| actors[0] != owner)
            || !bounds.clone().any(|event| uses(message(path, event), role))
        {
            continue;
        }
        let interval = interval(path, departure);
        if cut.body_member(target) {
            if let Some(interval) = interval
                && contains(SourcePoint::Accepted(interval.head))
                && !contains(SourcePoint::Received(interval.returned))
                && blocks_body_entry(path, &cut, target, role)
                && !terminal::restored_operation(
                    path,
                    &cut,
                    departure,
                    point,
                    role,
                    history.clone(),
                    contains,
                )
            {
                return Some(role);
            }
            continue;
        }
        let temporary = innermost_roll(path, origin);
        let fallback_head = interval.is_none()
            && target_origin < origin
            && temporary.is_some()
            && innermost_roll(path, target_origin) == temporary
            && temporary
                .and_then(|scope| protocol.scope(scope))
                .is_some_and(|scope| source_head(path, scope.start as usize, target_origin))
            && original_before(path, target_origin, origin)
            && required_in_context(path, target_origin, origin);
        let is_head = interval.is_some_and(|interval| interval.head == target);
        if target != departure && !is_head && !fallback_head {
            continue;
        }
        // An unreceived frame or accepted outgoing lease cannot be erased
        // by a quiet bitmap, another route or a previous visit's receipt.
        let held = (0..source.event_count()).any(|event| {
            // EPFAcceptedPrefixFilter preserves this complete fixed-prefix
            // scan. Unaccepted slots need no immutable invocation descent.
            if !contains(SourcePoint::Accepted(event)) || !cut.body_member(event) {
                return false;
            }
            let row = message(path, usize::from(path.origin(event).unwrap()));
            ((logical(row)[0] == role || transfers(row, role))
                && !contains(SourcePoint::Sent(event)))
                || ((logical(row)[1] == role || transfers(row, role))
                    && !contains(SourcePoint::Received(event)))
        });
        if held {
            return Some(role);
        }
        // This same original nonrepeating wire was actually received. Its
        // Accepted point already passed the sender's complete terminal cut
        // in this checked prefix; a queued or merely published wire cannot
        // establish this receiver-side certificate.
        if terminal::controlled_received(path, cut.scope, role, departure, history.clone()) {
            continue;
        }
        if owner_complete(path, &cut, owner, None, history.clone(), contains) {
            continue;
        }
        if interval.is_none() && temporary.is_some() {
            return Some(role);
        }
        let quiet = history.clone().all(|prior| {
            !cut.body_member(prior.event())
                || if matches!(prior, SourcePoint::Accepted(_)) {
                    path.actors(prior.event())
                        .is_none_or(|actors| !actors.contains(&owner))
                } else {
                    path.point_actor(prior) != Some(owner)
                }
        });
        let zero_proved =
            evidence.zero_catalogues[usize::from(role) / 64] & (1u64 << (role % 64)) != 0;
        if interval.is_some() && quiet && zero_proved {
            continue;
        }
        let allowed = if interval.is_some() {
            partial_drained(path, &cut, role, owner, history.clone(), contains)
        } else {
            owner_complete(path, &cut, owner, Some(role), history.clone(), contains)
        };
        if !allowed {
            return Some(role);
        }
    }
    None
}
