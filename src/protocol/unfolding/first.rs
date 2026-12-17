//! Fresh actual first copy beside an unchanged dormant positive skeleton.
//!
//! NullableExpansionFirst proof01 derives this exact encoding from zero+more:
//! ordinal zero, original body/site/context, no previous active visit or credit.
//! This builder supplies no admission. The caller must preserve old selected
//! rows/captures and check the original owner cut and full execution replay.
#[cfg(test)]
use super::prospective::{self, Entry, Graft};
use super::{Head, Layout, Unfold, Unfolded, get};

/// A layout locator is used only to find the exact dormant source invocation.
/// It is not a selected occurrence or a completed resumption anchor.
#[cfg(test)]
pub(super) fn graft(
    source: Unfolded<'_, '_>,
    dormant_slot: usize,
    scope: u16,
    steps: &mut [Unfold],
    workspace: &mut [usize],
) -> Option<Graft> {
    prospective::build(source, dormant_slot, scope, steps, workspace, Entry::First)
}

pub(super) fn is_first_more(source: Unfolded<'_, '_>, proof: usize) -> bool {
    let Unfold::More([earlier, _]) = source.step(proof) else {
        return false;
    };
    if !matches!(source.step(earlier), Unfold::Dormant) {
        return false;
    }
    let region = get(source.rows, proof);
    let layout = Layout::checked(source.protocol);
    let Some(Head::Roll(body)) = layout.head(source.protocol, region) else {
        return false;
    };
    !region.rolled
        && source.protocol.records[layout.scopes.start + body.first - 1].arg1() == 8
        && get(source.rows, earlier) == region
}

/// Layout-only skip for the existing completed-visit iterator. Returning this
/// end supplies no visit: copy_range(Dormant, _) still returns None and its
/// actor/point domain stays empty. Later real copies must still be inspected.
pub(in crate::protocol) fn dormant_prefix_len(
    source: Unfolded<'_, '_>,
    mut proof: usize,
) -> Option<usize> {
    loop {
        match source.step(proof) {
            Unfold::Dormant => return Some(source.count(proof)),
            Unfold::More([earlier, _]) => proof = earlier,
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests;
