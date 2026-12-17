//! Candidate adapter for NullableTerminalVisit::visitReceiptsAcross.
//!
//! Intended private location: protocol/unfolding/weave/execution/cut/receipts.rs.
//! This file does not grant admission or expose a SourcePath. Its inputs are a
//! checked original path, one exact BoundCut, and the same actual prefix which
//! the execution checker is replaying. No producer record is manufactured.
//!
//! Obligation rows belong to the exact original visit, including each retained
//! child occurrence. Proof paths may end at an actual owner receipt outside
//! that domain, such as a real later resource return. Every hop keeps the same
//! original Binding and is checked against the original source-word predicate.
//! An old parent receipt cannot stand in for a missing current-child receipt.

use super::{BoundCut, SourcePath, SourcePoint, logical, message};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReceiptError {
    /// Empty selected padding is not a terminal zero certificate.
    EmptyVisit,
    /// The actual occurrence has no receiver commit in this prefix.
    MissingReceive { event: usize },
    /// The coordinator still owns an accepted but unpublished operation.
    UnpublishedOwner { event: usize },
    /// No checked actual path reaches this coordinator's committed sink.
    NoOwnerSink { event: usize },
    /// A supposedly selected catalogue row is not a source operation.
    InvalidBinding { event: usize },
}

fn receipt(path: SourcePath<'_, '_, '_>, event: usize) -> Option<SourcePoint> {
    path.actors(event)?;
    let row = message(path, usize::from(path.origin(event)?));
    Some(if logical(row)[0] == logical(row)[1] {
        SourcePoint::Local(event)
    } else {
        SourcePoint::Received(event)
    })
}

fn entry(path: SourcePath<'_, '_, '_>, event: usize) -> Option<SourcePoint> {
    path.actors(event)?;
    let row = message(path, usize::from(path.origin(event)?));
    Some(if logical(row)[0] == logical(row)[1] {
        SourcePoint::Local(event)
    } else {
        SourcePoint::Accepted(event)
    })
}

/// A finite linearization of the already checked actual layout. This changes
/// no occurrence coordinate and supplies no order between parallel siblings.
fn event_at(path: SourcePath<'_, '_, '_>, position: usize) -> Option<usize> {
    match path.order {
        Some(order) => order.inverse.get(position).copied(),
        None => (position < path.unfolding().event_count()).then_some(position),
    }
}

/// One actual receive/local -> later acceptance/local hop. Source.before alone
/// is insufficient: the same source-word prerequisite must remain required.
/// In particular, completed earlier incoming visits cannot discharge this hop.
/// The actual observations explicitly supply the hard-path closure premise.
fn actual_hop(
    path: SourcePath<'_, '_, '_>,
    before: usize,
    after: usize,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> bool {
    let (Some(prior), Some(next)) = (receipt(path, before), entry(path, after)) else {
        return false;
    };
    let Some(actor) = path.point_actor(prior) else {
        return false;
    };
    if before == after
        || path.point_actor(next) != Some(actor)
        || !path.source_before(before, after)
        || !contains(prior)
        || !contains(next)
    {
        return false;
    }
    let required = path.prerequisite_ordered(history, next, contains);
    required(prior, actor, true)
}

/// Search scratch is a finite actor frontier, never a runtime owner/progress
/// table. Each stored row has an actual checked suffix to an owner receipt.
/// Only rows after this exact target are considered, so an independent branch
/// cannot replace its frontier with an unrelated old parent sink.
fn reaches_owner(
    path: SourcePath<'_, '_, '_>,
    target: usize,
    owner: u8,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> bool {
    let Some(target_receipt) = receipt(path, target) else {
        return false;
    };
    if !contains(target_receipt) {
        return false;
    }
    let mut known = [usize::MAX; 256];
    for position in (0..path.unfolding().event_count()).rev() {
        let Some(event) = event_at(path, position) else {
            return false;
        };
        if event != target && !path.source_before(target, event) {
            continue;
        }
        let Some([sender, receiver]) = path.actors(event) else {
            continue;
        };
        let (Some(committed), Some(started)) = (receipt(path, event), entry(path, event)) else {
            continue;
        };
        if !contains(committed) || !contains(started) {
            continue;
        }
        let next = known[usize::from(receiver)];
        let reached = receiver == owner
            || (next != usize::MAX && actual_hop(path, event, next, history.clone(), contains));
        if reached {
            known[usize::from(sender)] = event;
        }
        if event == target {
            return reached;
        }
    }
    false
}

/// Verify all selected rows of one exact source invocation, without choosing
/// the last owner-visible event or replacing a child by its original ordinal.
///
/// This is a receipt certificate, not the complete terminal admission rule.
/// Original hypothetical zero catalogues, real head retirement, future source
/// restoration, and later-body closure are independent checks at the caller.
/// Sender publication at other actors remains an ordinary source obligation;
/// receipt is never used to invent it.
pub(super) fn visit_receipts(
    path: SourcePath<'_, '_, '_>,
    cut: &BoundCut<'_, '_, '_>,
    owner: u8,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> Result<usize, ReceiptError> {
    let mut selected = 0usize;
    for event in 0..path.unfolding().event_count() {
        let Some([sender, _]) = path.actors(event) else {
            continue;
        };
        if !cut.body_member(event) {
            continue;
        }
        selected += 1;
        let committed = receipt(path, event).ok_or(ReceiptError::InvalidBinding { event })?;
        if !contains(committed) {
            return Err(ReceiptError::MissingReceive { event });
        }
        if sender == owner
            && matches!(committed, SourcePoint::Received(_))
            && contains(SourcePoint::Accepted(event))
            && !contains(SourcePoint::Sent(event))
        {
            return Err(ReceiptError::UnpublishedOwner { event });
        }
        if !reaches_owner(path, event, owner, history.clone(), contains) {
            return Err(ReceiptError::NoOwnerSink { event });
        }
    }
    if selected == 0 {
        return Err(ReceiptError::EmptyVisit);
    }
    Ok(selected)
}
