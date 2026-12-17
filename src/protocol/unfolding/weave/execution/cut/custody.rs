//! Candidate read-only custody queries for the terminal adapter.
//!
//! These fold original issuance and actual accepted/received transfers in one
//! already checked execution prefix. Sender publication never rewinds custody.
//! This is not a second application owner table or an admission service.

use super::original;
use super::{Layout, SourcePath, SourcePoint, logical, message, original_before, transfers};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Location {
    Held(u8),
    InFlight {
        event: usize,
        sender: u8,
        receiver: u8,
    },
}

/// The same original issuance used by the existing SourcePath normalizer.
fn initial_owner(path: SourcePath<'_, '_, '_>, role: u8) -> u8 {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    protocol.records[layout.initial.clone()]
        .iter()
        .find(|row| row.arg0() == u32::from(role))
        .map_or(role, |row| row.arg1() as u8)
}

/// Actual transfer acceptance and receiver commit are separate transitions.
/// A late SEND publication of an older transfer performs neither transition.
/// All keys here belong to the same checked original source and session.
pub(super) fn location(
    path: SourcePath<'_, '_, '_>,
    role: u8,
    history: impl Iterator<Item = SourcePoint>,
) -> Option<Location> {
    let mut location = Location::Held(initial_owner(path, role));
    for point in history {
        let event = point.event();
        let origin = usize::from(path.origin(event)?);
        let row = message(path, origin);
        if !transfers(row, role) {
            continue;
        }
        let [sender, receiver] = path.actors(event)?;
        match point {
            SourcePoint::Accepted(_) => {
                if logical(row)[0] == logical(row)[1] || location != Location::Held(sender) {
                    return None;
                }
                location = Location::InFlight {
                    event,
                    sender,
                    receiver,
                };
            }
            SourcePoint::Received(_) => {
                if location
                    != (Location::InFlight {
                        event,
                        sender,
                        receiver,
                    })
                {
                    return None;
                }
                location = Location::Held(receiver);
            }
            SourcePoint::Local(_) => {
                if logical(row)[0] != logical(row)[1]
                    || sender != receiver
                    || location != Location::Held(sender)
                {
                    return None;
                }
            }
            SourcePoint::Sent(_) => {}
        }
    }
    Some(location)
}

pub(super) fn whole_body_before(path: SourcePath<'_, '_, '_>, body: u16, after: usize) -> bool {
    let Some(bounds) = path.unfolding().protocol().scope(body) else {
        return false;
    };
    bounds.start < bounds.end
        && bounds.end as usize <= after
        && (bounds.start as usize..bounds.end as usize)
            .all(|before| original_before(path, before, after))
}

/// Find a real selected nonrepeating departure after this original body. The
/// source catalogue rules out every future restoration to this owner; the
/// actual transfer fold also checks that an already executed body did not
/// return the key after this departure.
fn head_departed_before(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    role: u8,
    owner: u8,
    after: Option<usize>,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> bool {
    let Some(current) = location(path, role, history) else {
        return false;
    };
    if current == Location::Held(owner) {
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
            && transfers(message(path, origin), role)
            && contains(SourcePoint::Sent(departure))
            && original::nonrepeating(path, origin)
            && whole_body_before(path, body, origin)
            && after.is_none_or(|after| original::hard_edge(path, origin, after))
            && original::no_restore(path, body, Some(origin), role, owner)
    })
}

/// All original raw heads must have genuine source carriers and real
/// departures. No selected empty expansion, missing view or quiet bitmap can
/// manufacture this result.
pub(super) fn heads_departed(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    owner: u8,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> bool {
    heads_departed_in_source(path, body, owner, None, history, contains)
}

/// An ordinary continuation sees a terminal head retirement only when that
/// exact nonrepeating original transfer is a hard predecessor of the target.
/// Its earlier wall-clock execution cannot create this source edge.
pub(super) fn heads_departed_in_source(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    owner: u8,
    after: Option<usize>,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> bool {
    let Some(roles) = original::wire_head_roles(path, body, owner) else {
        return false;
    };
    (0u16..256).all(|role| {
        let role = role as u8;
        roles[usize::from(role) / 64] & (1u64 << (role % 64)) == 0
            || head_departed_before(path, body, role, owner, after, history.clone(), contains)
    })
}

/// Strong raw future leaf test. Only a nonrepeating restoring row strictly
/// before the later body, actually selected and actually received, may be
/// removed. An unselected or hypothetical restoration is kept and refuses.
pub(super) fn leaf_head_permanent(
    path: SourcePath<'_, '_, '_>,
    first: usize,
    role: u8,
    owner: u8,
    contains: &impl Fn(SourcePoint) -> bool,
) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    (0..layout.sources.len()).all(|origin| {
        if !transfers(message(path, origin), role) {
            return true;
        }
        let Some([_, receiver]) = original::actors(path, origin) else {
            return false;
        };
        receiver != owner
            || (original::nonrepeating(path, origin)
                && original_before(path, origin, first)
                && (0..path.unfolding().event_count()).any(|event| {
                    path.origin(event) == Some(origin as u16)
                        && path.actors(event).is_some()
                        && contains(SourcePoint::Received(event))
                }))
    })
}
