//! Private retrospective terminal and retained-operation source checks.
//! The extra observation entry is compiled only with its explicit cfg.

use super::{
    BoundCut, Layout, SourcePath, SourcePoint, arm, enclosing_roll, innermost_roll, logical,
    message, original_actors_in_context, original_before, required_in_context, source_head,
    transfers, uses,
};
use crate::protocol::RootedMemo;
use crate::protocol::unfolding::weave::roll_invocation;

#[path = "admission.rs"]
mod admission;
#[path = "controlled.rs"]
mod controlled;
#[path = "custody.rs"]
mod custody;
#[path = "original.rs"]
mod original;
#[path = "receipts.rs"]
mod receipts;
#[path = "retained.rs"]
mod retained;
#[path = "scope.rs"]
mod scope;

pub(super) fn failure(
    path: SourcePath<'_, '_, '_>,
    point: SourcePoint,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
    memo: &mut RootedMemo<'_>,
) -> Option<u8> {
    controlled::sender_failure(path, point, contains, |body, owner| {
        admission::closed(path, body, owner, true, history.clone(), contains, memo)
    })
    .or_else(|| admission::coordinator_failure(path, point, history, contains, memo))
}

pub(super) fn controlled_received(
    path: SourcePath<'_, '_, '_>,
    body: u16,
    resource: u8,
    departure: usize,
    history: impl Iterator<Item = SourcePoint>,
) -> bool {
    controlled::received(path, body, resource, departure, history)
}

pub(super) fn restored_operation(
    path: SourcePath<'_, '_, '_>,
    outer: &BoundCut<'_, '_, '_>,
    departure: usize,
    point: SourcePoint,
    resource: u8,
    history: impl Clone + Iterator<Item = SourcePoint>,
    contains: &impl Fn(SourcePoint) -> bool,
) -> bool {
    retained::restored_operation(path, outer, departure, point, resource, history, contains)
}

#[cfg(hibana_epf_terminal_diagnostic)]
#[derive(Clone, Copy, Debug)]
pub struct TerminalDiagnostic {
    pub original_rooted: bool,
    pub head_roles: Option<[u64; 4]>,
    pub actual_heads_departed: bool,
    pub original_leaf_regions: bool,
    /// Error code, actual occurrence. This is a query over a source word,
    /// never a new receipt, audit certificate, or session completion claim.
    pub actual_visit_receipts: Result<usize, (u8, usize)>,
}

#[cfg(hibana_epf_terminal_diagnostic)]
impl SourcePath<'_, '_, '_> {
    /// Observation-only candidate query. The caller separately establishes
    /// actual capture provenance with the existing complete execution checker.
    /// This method also rechecks the exact supplied source word unchanged.
    pub fn diagnostic_terminal_catalogue(
        &self,
        body: u16,
        context: usize,
        owner: u8,
        word: &[SourcePoint],
    ) -> Result<TerminalDiagnostic, crate::WordError> {
        self.check_word(word)?;
        let contains = |point| word.contains(&point);
        let actual_visit_receipts = scope::actual_visit_receipts(
            *self,
            body,
            context,
            owner,
            word.iter().copied(),
            &contains,
        )
        .map_err(|error| match error {
            scope::ScopeReceiptError::NotNullableScope => (1, usize::MAX),
            scope::ScopeReceiptError::UnknownContext => (2, context),
            scope::ScopeReceiptError::UnboundActualOccurrence { event } => (3, event),
            scope::ScopeReceiptError::Visit { anchor, error } => match error {
                receipts::ReceiptError::EmptyVisit => (4, anchor),
                receipts::ReceiptError::MissingReceive { event } => (5, event),
                receipts::ReceiptError::UnpublishedOwner { event } => (6, event),
                receipts::ReceiptError::NoOwnerSink { event } => (7, event),
                receipts::ReceiptError::InvalidBinding { event } => (8, event),
            },
        });
        Ok(TerminalDiagnostic {
            original_rooted: original::rooted_catalogue(*self, body, owner),
            head_roles: original::wire_head_roles(*self, body, owner),
            actual_heads_departed: custody::heads_departed(
                *self,
                body,
                owner,
                word.iter().copied(),
                &contains,
            ),
            original_leaf_regions: original::leaf_regions(
                *self,
                body,
                owner,
                &mut RootedMemo::new(self.unfolding().protocol()),
            ),
            actual_visit_receipts,
        })
    }
}
