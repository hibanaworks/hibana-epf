//! Original-source geometry and actual-prefix hooks for a remote terminal wire.
//!
//! NullableControlledReceipt03 and NullableControlledAlternatives03 establish
//! the relay obligations before this adapter. A real wire acceptance must pass
//! its sender's current terminal cut. Receiver permission requires the actual
//! Received point of that same nonrepeating source wire.

use super::{
    Layout, SourcePath, SourcePoint, logical, message, required_in_context, source_head, transfers,
    uses,
};

#[cfg(test)]
#[path = "controlled_tests.rs"]
mod tests;
use super::{custody, original, scope};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Geometry {
    pub coordinator: u8,
    pub receiver: u8,
}

fn range(path: SourcePath<'_, '_, '_>, body: u16) -> Option<core::ops::Range<usize>> {
    let source = path.unfolding();
    let bounds = source.protocol().scope(body)?;
    (bounds.start < bounds.end).then_some(bounds.start as usize..bounds.end as usize)
}

fn head_retirement_shape(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    role: u8,
    retirement: usize,
    receipt: usize,
) -> bool {
    transfers(message(path, retirement), role)
        && original::nonrepeating(path, retirement)
        && custody::whole_body_before(path, body, retirement)
        && original::hard_edge(path, retirement, receipt)
}

/// Determine applicability before physical actors. Unknown actors of a
/// possible relay must refuse, not silently remove the sender guard.
fn shape(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    role: u8,
    departure: usize,
    receipt: usize,
) -> bool {
    let Some(body_range) = range(path, body) else {
        return false;
    };
    let wire = message(path, receipt);
    let endpoints = logical(wire);
    if wire.causal_key() >> 8 != 0
        || endpoints[0] == endpoints[1]
        || !transfers(message(path, departure), role)
        || !original::nonrepeating(path, receipt)
        || !original::nonrepeating(path, departure)
        || !custody::whole_body_before(path, body, receipt)
        || !custody::whole_body_before(path, body, departure)
        || !original::hard_edge(path, receipt, departure)
        || !required_in_context(path, departure, receipt)
    {
        return false;
    }
    let mut present = false;
    for head in body_range.clone() {
        if !source_head(path, body_range.start, head) {
            continue;
        }
        present = true;
        let row = message(path, head);
        let endpoints = logical(row);
        if row.causal_key() >> 8 != 0
            || endpoints[0] == endpoints[1]
            || !(body_range.end..receipt).any(|retirement| {
                head_retirement_shape(path, body, endpoints[0], retirement, receipt)
            })
        {
            return false;
        }
    }
    present
}

fn entry_owner(path: SourcePath<'_, '_, '_>, body: u16, role: u8) -> Option<u8> {
    for event in range(path, body)? {
        let row = message(path, event);
        let endpoints = logical(row);
        let side = if endpoints[0] == role || transfers(row, role) {
            0
        } else if endpoints[1] == role {
            1
        } else {
            continue;
        };
        return Some(original::actors(path, event)?[side]);
    }
    None
}

/// Every raw head and possible restoration remains visible. Conditional
/// actors use their literal original route context; unknowns cannot predict
/// a future selection. Actual selected retirement commits are separate.
pub(super) fn geometry(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    role: u8,
    departure: usize,
    receipt: usize,
) -> Result<Option<Geometry>, ()> {
    if !scope::nullable_scope(path, body) || !shape(path, body, role, departure, receipt) {
        return Ok(None);
    }
    let body_range = range(path, body).ok_or(())?;
    let [coordinator, receiver] = original::actors(path, receipt).ok_or(())?;
    let [sender, destination] = original::actors(path, departure).ok_or(())?;
    let entry = entry_owner(path, body, role).ok_or(())?;
    if coordinator == receiver || receiver != sender || receiver != entry || sender == destination {
        return Ok(None);
    }
    for head in body_range.clone() {
        if !source_head(path, body_range.start, head) {
            continue;
        }
        if original::actors(path, head).ok_or(())?[0] != coordinator {
            return Ok(None);
        }
        let head_role = logical(message(path, head))[0];
        let mut established = false;
        for retirement in body_range.end..receipt {
            if !head_retirement_shape(path, body, head_role, retirement, receipt) {
                continue;
            }
            let [from, to] = original::actors(path, retirement).ok_or(())?;
            if from == coordinator
                && to != coordinator
                && original::no_restore(path, body, Some(retirement), head_role, coordinator)
            {
                established = true;
                break;
            }
        }
        if !established {
            return Err(());
        }
    }
    Ok(Some(Geometry {
        coordinator,
        receiver,
    }))
}

/// Each raw head needs a real selected retirement before this wire. A
/// departure in another arm, a queue entry or an unrelated key is not enough.
fn actual_heads(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    receipt: usize,
    coordinator: u8,
    contains: &impl Fn(SourcePoint) -> bool,
) -> bool {
    let Some(body_range) = range(path, body) else {
        return false;
    };
    body_range
        .clone()
        .filter(|&head| source_head(path, body_range.start, head))
        .all(|head| {
            let role = logical(message(path, head))[0];
            (body_range.end..receipt).any(|retirement| {
                if !head_retirement_shape(path, body, role, retirement, receipt)
                    || original::actors(path, retirement)
                        .is_none_or(|actors| actors[0] != coordinator || actors[1] == coordinator)
                    || !original::no_restore(path, body, Some(retirement), role, coordinator)
                {
                    return false;
                }
                (0..path.unfolding().event_count()).any(|event| {
                    path.origin(event) == Some(retirement as u16)
                        && path.actors(event) == original::actors(path, retirement)
                        && contains(SourcePoint::Sent(event))
                })
            })
        })
}

/// Run at actual Accepted, before adding it to the checked prefix. `closed`
/// evaluates the full terminal cut in exactly that prefix. Existing word,
/// entry and resumption guards remain earlier checks. Late Sent publication
/// is not a second acceptance.
pub(super) fn sender_failure(
    path: SourcePath<'_, '_, '_>,
    point: SourcePoint,
    contains: &impl Fn(SourcePoint) -> bool,
    mut closed: impl FnMut(u16, u8) -> bool,
) -> Option<u8> {
    let SourcePoint::Accepted(receipt_event) = point else {
        return None;
    };
    let receipt = path.origin(receipt_event).map(usize::from)?;
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    for marker in &protocol.records[layout.scopes.clone()] {
        let body = marker.causal_key();
        if marker.arg1() != 8 || !scope::nullable_scope(path, body) {
            continue;
        }
        let Some(body_range) = range(path, body) else {
            continue;
        };
        for departure in receipt + 1..layout.sources.len() {
            let row = message(path, departure);
            if row.causal_key() >> 8 != 1 {
                continue;
            }
            let role = row.arg1() as u8;
            if !body_range
                .clone()
                .any(|event| uses(message(path, event), role))
            {
                continue;
            }
            let certificate = match geometry(path, body, role, departure, receipt) {
                Ok(None) => continue,
                Ok(Some(certificate)) => certificate,
                Err(()) => return Some(role),
            };
            if path.actors(receipt_event) != Some([certificate.coordinator, certificate.receiver])
                || !actual_heads(path, body, receipt, certificate.coordinator, contains)
                || !closed(body, certificate.coordinator)
            {
                return Some(role);
            }
        }
    }
    None
}

/// Query an already checked prefix whose Accepted points passed the sender
/// hook. The normal execution checker retains that induction. This query
/// constructs no receipt and cannot independently certify an arbitrary TAP.
pub(super) fn received(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    role: u8,
    departure_event: usize,
    history: impl Iterator<Item = SourcePoint>,
) -> bool {
    let Some(departure) = path.origin(departure_event).map(usize::from) else {
        return false;
    };
    let Some(body_range) = range(path, body) else {
        return false;
    };
    if !scope::nullable_scope(path, body) || !original::nonrepeating(path, departure) {
        return false;
    }
    history
        .filter_map(|point| match point {
            SourcePoint::Received(event) => Some(event),
            _ => None,
        })
        .any(|event| {
            let Some(receipt) = path.origin(event).map(usize::from) else {
                return false;
            };
            if !(body_range.end..departure).contains(&receipt) {
                return false;
            }
            geometry(path, body, role, departure, receipt)
                .ok()
                .flatten()
                .is_some_and(|certificate| {
                    path.actors(event) == Some([certificate.coordinator, certificate.receiver])
                        && path
                            .actors(departure_event)
                            .is_some_and(|actors| actors[0] == certificate.receiver)
                })
        })
}
