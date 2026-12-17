//! Original Roll invocation identity through checked retained-child grafts.
//!
//! A new retained child keeps the selected earlier anchor's enclosing visits,
//! while its own invocation remains fresh. Recover that ancestry from the
//! checked SourcePath, never from an unselected structural placeholder. The
//! original retained entry-owner checks remain in SourcePath::check_entries.
use super::Invocation;
use crate::SourcePath;
use crate::protocol::unfolding::{Head, Layout, Unfold, Unfolded, get};

/// The supplied position is inside the new child of this retained graft.
/// Coordinates are physical layout positions within this proof node.
fn resumed_child(source: Unfolded<'_, '_>, proof: usize, local: usize) -> Option<(u16, usize)> {
    if let Unfold::After {
        retained, earlier, ..
    } = source.steps[proof]
    {
        return (local >= source.count(earlier)).then_some((retained, earlier));
    }
    let (retained, _, [start, end], _) = source.graft(proof)?;
    if !(start..end).contains(&local) {
        return None;
    }
    let earlier = match source.steps[proof] {
        Unfold::Before { earlier, .. }
        | Unfold::Alongside { earlier, .. }
        | Unfold::Between { earlier, .. } => earlier,
        _ => return None,
    };
    Some((retained, earlier))
}

/// Select an actual Binding-bearing anchor in the exact earlier retained copy.
/// The structural first slot used by the separate owner-entry check can be
/// unselected; it is deliberately not reused as a selected anchor here.
fn selected_anchor(
    path: SourcePath<'_, '_, '_>,
    proof: usize,
    base: usize,
    earlier: usize,
) -> Option<(usize, usize)> {
    let source = path.unfolding();
    let count = source.event_count();
    let start = Layout::binary_words(count)?.checked_add(count)?;
    let order = path.index.get(start..start.checked_add(count)?)?;
    for position in 0..source.count(proof) {
        if !source.resumption_anchor_contains(proof, position) {
            continue;
        }
        let leaf = source.leaf_position(proof, base, position);
        let event = *order.get(leaf)?;
        if path.actors(event).is_none() {
            continue;
        }
        let (child, offset, local) = source.context_child(proof, position)?;
        if child != earlier || child >= proof {
            return None;
        }
        return Some((offset, local));
    }
    None
}

/// Bind an original Roll to one checked source-DAG invocation. This confers no
/// completion, admission or visit credit. Independent outer-roll coordinates
/// remain unsupported; absent or unselected ancestry fails closed.
pub(super) fn roll_invocation(
    path: SourcePath<'_, '_, '_>,
    scope: u16,
    event: usize,
) -> Option<Invocation> {
    let source = path.unfolding();
    let protocol = source.protocol;
    let layout = Layout::checked(protocol);
    let bounds = protocol.scope(scope)?;
    let origin = usize::from(path.origin(event)?);
    if origin < bounds.start as usize || origin >= bounds.end as usize {
        return None;
    }
    let mut proof = source.steps.len().checked_sub(1)?;
    let mut base = 0usize;
    let mut local = event;
    loop {
        let region = get(source.rows, proof);
        let exact = match layout.head(protocol, region) {
            Some(Head::Roll(body)) if !region.rolled => {
                protocol.records[layout.scopes.start + body.first - 1].causal_key() == scope
            }
            _ => false,
        };
        match source.steps[proof] {
            Unfold::Source if layout.retained(protocol, region, scope).is_some() => {
                return Some(Invocation::Source { proof, base });
            }
            Unfold::Once(_) if exact => return Some(Invocation::Once { proof, base }),
            Unfold::More([earlier, _]) if exact && local >= source.count(earlier) => {
                return Some(Invocation::More { proof, base });
            }
            Unfold::After {
                retained, earlier, ..
            } if retained == scope && local >= source.count(earlier) => {
                return Some(Invocation::After { proof, base });
            }
            Unfold::Dormant | Unfold::Independent(_) if exact => return None,
            _ => {}
        }
        if let Some((retained, earlier)) = resumed_child(source, proof, local) {
            let inner = protocol.scope(retained)?;
            // These are validated original marker scopes, not expanded spans.
            // The retained child itself keeps its new proof/base identity.
            if bounds.first < inner.first && inner.last < bounds.last {
                let (offset, anchor) = selected_anchor(path, proof, base, earlier)?;
                proof = earlier;
                base = base.checked_add(offset)?;
                local = anchor;
                continue;
            }
        }
        let (child, offset, next) = source.context_child(proof, local)?;
        if child >= proof {
            return None;
        }
        proof = child;
        base = base.checked_add(offset)?;
        local = next;
    }
}
