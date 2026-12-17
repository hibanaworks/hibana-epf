//! Exact original-scope and actual-invocation enumeration for terminal checks.
//!
//! A zero/minimum body has no selected completion anchor. Its hypothetical
//! source catalogue is checked separately. Actual bodies are enumerated from
//! every accepted/committed source point, retaining all enclosing Roll stamps.
//! Neither the latest owner-local row nor the latest publication is a visit.

use super::receipts::{self, ReceiptError};
use super::{BoundCut, Layout, SourcePath, SourcePoint, roll_invocation};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ScopeReceiptError {
    NotNullableScope,
    #[cfg(hibana_epf_terminal_diagnostic)]
    UnknownContext,
    UnboundActualOccurrence {
        event: usize,
    },
    Visit {
        anchor: usize,
        error: ReceiptError,
    },
}

/// Global terminal retirement may occur outside an enclosing positive roll.
/// AllActual quantifies each real invocation with its own complete identity;
/// it does not replace an unknown parent with an empty enclosing context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Context {
    #[cfg(hibana_epf_terminal_diagnostic)]
    SameAs(usize),
    AllActual,
}

pub(super) fn nullable_scope(path: SourcePath<'_, '_, '_>, scope: u16) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    scope >> 13 == 1
        && protocol.records[layout.scopes.clone()]
            .iter()
            .any(|row| row.causal_key() == scope && row.arg1() == 8)
}

/// Scope identity uses original marker ancestry and complete checked parent
/// invocations. An expanded span is never substituted for that identity.
#[cfg(hibana_epf_terminal_diagnostic)]
pub(super) fn same_outer_context(
    path: SourcePath<'_, '_, '_>,
    scope: u16,
    first: usize,
    second: usize,
) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let Some(inner) = protocol.scope(scope) else {
        return false;
    };
    let layout = Layout::checked(protocol);
    for row in &protocol.records[layout.scopes.clone()] {
        if row.causal_key() >> 13 != 1 || row.arg1() & 3 != 0 {
            continue;
        }
        let Some(outer) = protocol.scope(row.causal_key()) else {
            return false;
        };
        if outer.first < inner.first && inner.last < outer.last {
            let parent = roll_invocation(path, row.causal_key(), first);
            if parent.is_none() || parent != roll_invocation(path, row.causal_key(), second) {
                return false;
            }
        }
    }
    true
}

pub(super) fn original_member(path: SourcePath<'_, '_, '_>, scope: u16, event: usize) -> bool {
    let Some(bounds) = path.unfolding().protocol().scope(scope) else {
        return false;
    };
    path.origin(event)
        .is_some_and(|origin| bounds.start <= u32::from(origin) && u32::from(origin) < bounds.end)
}

/// `context` is a real selected target/anchor used only to identify the
/// enclosing invocation. It is never treated as an event of an omitted body.
/// A return value of zero means no actual visit was observed, not that the
/// original hypothetical body was checked or its heads were retired.
#[cfg(hibana_epf_terminal_diagnostic)]
pub(super) fn actual_visit_receipts(
    path: SourcePath<'_, '_, '_>,
    scope: u16,
    context: usize,
    owner: u8,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> Result<usize, ScopeReceiptError> {
    actual_visit_receipts_in_context(
        path,
        scope,
        Context::SameAs(context),
        owner,
        history,
        contains,
    )
}

pub(super) fn actual_visit_receipts_in_context(
    path: SourcePath<'_, '_, '_>,
    scope: u16,
    context: Context,
    owner: u8,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> Result<usize, ScopeReceiptError> {
    if !nullable_scope(path, scope) {
        return Err(ScopeReceiptError::NotNullableScope);
    }
    #[cfg(hibana_epf_terminal_diagnostic)]
    if let Context::SameAs(context) = context
        && (path.actors(context).is_none() || !same_outer_context(path, scope, context, context))
    {
        return Err(ScopeReceiptError::UnknownContext);
    }
    let mut visits = 0usize;
    // EPFVisitEarlierReuse: this exact key already has a successful receipt
    // check at an earlier row of this same immutable history and fixed scope.
    // It is discarded at the end of this call; misses retain the raw scan.
    let mut checked_invocation = None;
    for (at, point) in history.clone().enumerate() {
        let anchor = point.event();
        if !original_member(path, scope, anchor)
            || match context {
                #[cfg(hibana_epf_terminal_diagnostic)]
                Context::SameAs(context) => !same_outer_context(path, scope, context, anchor),
                Context::AllActual => false,
            }
        {
            continue;
        }
        let Some(invocation) = roll_invocation(path, scope, anchor) else {
            return Err(ScopeReceiptError::UnboundActualOccurrence { event: anchor });
        };
        if path.point_actor(point).is_none() {
            return Err(ScopeReceiptError::UnboundActualOccurrence { event: anchor });
        }
        if checked_invocation == Some(invocation) {
            continue;
        }
        let earlier = history
            .clone()
            .take(at)
            .any(|prior| roll_invocation(path, scope, prior.event()) == Some(invocation));
        if earlier {
            continue;
        }
        let cut = BoundCut {
            path,
            scope,
            anchor,
            invocation,
        };
        receipts::visit_receipts(path, &cut, owner, history.clone(), contains)
            .map_err(|error| ScopeReceiptError::Visit { anchor, error })?;
        checked_invocation = Some(invocation);
        visits += 1;
    }
    Ok(visits)
}
