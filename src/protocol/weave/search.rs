//! Source/capture proposals only. Every candidate is independently checked.
//! A poll is used as a time preference only for an actually published call;
//! receipt-only and local operations use their real committed observations.
use super::{WeaveCut, WeaveNode};
use crate::protocol::{
    Layout,
    unfolding::{
        NodeKind,
        weave::{Weave, source_cut_body_member, source_cut_discharges},
    },
    word::{OriginalSourceOrder, SOURCE_ORDER},
};
use crate::{Capture, SourcePath};
use hibana::runtime::tap;

fn observed_workspace_len(path: SourcePath<'_, '_, '_>, capture: Capture<'_>) -> Option<usize> {
    let source = path.unfolding();
    let count = source.event_count();
    let layout = Layout::checked(source.protocol());
    count
        .checked_mul(4)?
        .checked_add(layout.sources.len())?
        .checked_add(layout.initial.len())?
        .checked_add(source.protocol().call_words(capture.records().len())?)
}

pub(in crate::protocol) fn workspace_len(
    path: SourcePath<'_, '_, '_>,
    capture: Capture<'_>,
) -> Option<usize> {
    let nodes = path
        .unfolding()
        .event_count()
        .checked_mul(2)?
        .checked_sub(1)?;
    observed_workspace_len(path, capture)?.checked_add(nodes.checked_mul(3)?)
}

fn nth_selected(path: SourcePath<'_, '_, '_>, origin: u16, rank: usize) -> Option<usize> {
    path.origin_events(origin)
        .iter()
        .copied()
        .filter(|&event| path.actors(event).is_some())
        .nth(rank)
}

fn conflict(path: SourcePath<'_, '_, '_>, first: usize, second: usize) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    let row =
        |event| protocol.records[layout.sources.start + usize::from(path.origin(event).unwrap())];
    let first = row(first);
    let second = row(second);
    let transfer_use = |loan: tap::TapEvent, used: tap::TapEvent| {
        loan.causal_key() >> 8 == 1
            && (used.arg0() >> 24 == loan.arg1()
                || (used.arg0() >> 16) & 255 == loan.arg1()
                || (used.causal_key() >> 8 == 1 && used.arg1() == loan.arg1()))
    };
    transfer_use(first, second) || transfer_use(second, first)
}

// Proposal ordering must respect the very same original issuance and complete
// normalized Binding used by the independent checker. In particular an
// unobserved owner-side tail cannot be placed inside a foreign loan interval.
fn binding_ready(path: SourcePath<'_, '_, '_>, event: usize, owners: &[usize]) -> bool {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    let Some(expected) = path.actors(event) else {
        return false;
    };
    let row = protocol.records[layout.sources.start + usize::from(path.origin(event).unwrap())];
    let held = |role: u8| {
        protocol.records[layout.initial.clone()]
            .iter()
            .position(|initial| initial.arg0() == u32::from(role))
            .map_or(usize::from(role), |index| owners[index])
    };
    let actual = [
        held((row.arg0() >> 24) as u8),
        held((row.arg0() >> 16) as u8),
    ];
    actual == expected.map(usize::from)
        && (row.causal_key() >> 8 != 1 || held(row.arg1() as u8) == actual[0])
}

fn advance_ownership(path: SourcePath<'_, '_, '_>, event: usize, owners: &mut [usize]) {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    let row = protocol.records[layout.sources.start + usize::from(path.origin(event).unwrap())];
    if row.causal_key() >> 8 == 1 {
        let resource = protocol.records[layout.initial]
            .iter()
            .position(|initial| initial.arg0() == row.arg1())
            .expect("checked original issuance");
        owners[resource] = usize::from(path.actors(event).expect("selected candidate")[1]);
    }
}

/// One source-sized proposal for a complete single producer. Its observation
/// order is not a distributed clock and does not assert transport acceptance.
/// Other producer arrangements retain the original finite search.
pub(in crate::protocol) fn observed(
    path: SourcePath<'_, '_, '_>,
    capture: Capture<'_>,
    session: u32,
    cuts: &[WeaveCut],
    nodes: &mut [WeaveNode],
    workspace: &mut [usize],
) -> Option<usize> {
    let required = workspace_len(path, capture)?;
    if workspace.len() < required || cuts.is_empty() {
        return None;
    }
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    let count = source.event_count();
    let node_count = count.checked_mul(2)?.checked_sub(1)?;
    if nodes.len() < node_count {
        return None;
    }
    let (observed, saved) =
        workspace[..required].split_at_mut(observed_workspace_len(path, capture)?);
    let (first, rest) = observed.split_at_mut(count);
    let (last, rest) = rest.split_at_mut(count);
    let (state_and_degree, rest) = rest.split_at_mut(count.checked_mul(2)?);
    let (state, degree) = state_and_degree.split_at_mut(count);
    let (ranks, rest) = rest.split_at_mut(layout.sources.len());
    let (owners, calls) = rest.split_at_mut(layout.initial.len());
    for (owner, initial) in owners
        .iter_mut()
        .zip(&protocol.records[layout.initial.clone()])
    {
        *owner = initial.arg1() as usize;
    }
    first.fill(usize::MAX);
    last.fill(0);
    ranks.fill(0);
    // Count genuine publications, not polls or call preparations. Multiple
    // retries and an abandoned open call supply no extra source visit.
    for call in protocol.send_calls(capture, calls).ok()? {
        let Some(published) = call.publication().filter(|row| row.arg0() == session) else {
            continue;
        };
        let poll = call.first_poll();
        let origin = published.arg1() as u16;
        let rank = ranks.get_mut(usize::from(origin))?;
        let event = nth_selected(path, origin, *rank);
        *rank = rank.checked_add(1)?;
        if let Some(event) = event
            && path.actors(event)?[0] == (published.causal_key() >> 8) as u8
        {
            first[event] = first[event].min(poll.ts() as usize);
            last[event] = last[event].max(published.ts() as usize);
        }
    }
    ranks.fill(0);
    for record in capture.records().iter().copied() {
        if record.arg0() != session
            || !matches!(record.id(), tap::ENDPOINT_RECV | tap::ENDPOINT_SESSION)
        {
            continue;
        }
        let origin = record.arg1() as u16;
        let rank = ranks.get_mut(usize::from(origin))?;
        let event = nth_selected(path, origin, *rank);
        *rank = rank.checked_add(1)?;
        if let Some(event) = event {
            let row = protocol.records[layout.sources.start + usize::from(origin)];
            let side = usize::from(row.arg0() >> 24 != (row.arg0() >> 16) & 255);
            if path.actors(event)?[side] == (record.causal_key() >> 8) as u8 {
                first[event] = first[event].min(record.ts() as usize);
                last[event] = last[event].max(record.ts() as usize);
            }
        }
    }
    degree.fill(0);
    for (event, state) in state.iter_mut().enumerate() {
        *state = if path.actors(event).is_some() { 0 } else { 3 };
    }
    // The successful snapshot overwrites all 3*(2*count-1) saved words.
    // Until then, its dead scratch holds two exact count-sized cut masks.
    // EPFObservedCutCache proves capacity, both complete edge scans and the
    // final snapshot unchanged. A failed proposal never consumes its snapshot.
    let cut_cache = {
        let (bodies, targets) = saved.split_at_mut(count);
        prepare_cut_cache(path, cuts, bodies, targets)
    };
    // Cache absence retains the complete original predicate; no cut is lost
    // when the catalogue exceeds a native word. Source order is bound once.
    let original_order = path.original_order();
    let edge = |before, after| {
        path.actors(before).is_some()
            && path.actors(after).is_some()
            && original_order.before(before, after)
            && !cut_cache.map_or_else(
                || source_cut_discharges(path, cuts, before, after),
                |cache| cache.bodies[before] & cache.targets[after] != 0,
            )
    };
    for (before, &state) in state.iter().enumerate() {
        if state == 3 {
            continue;
        }
        for (after, degree) in degree.iter_mut().enumerate() {
            if !edge(before, after) {
                continue;
            }
            *degree = degree.checked_add(1)?;
        }
    }
    let mut output = 0;
    let append = |node, output: &mut usize, nodes: &mut [WeaveNode]| {
        let at = *output;
        *nodes.get_mut(at)? = node;
        *output += 1;
        Some(at)
    };
    let mut root = None;
    while let Some(leader) = (0..count)
        .filter(|&event| {
            state[event] == 0 && degree[event] == 0 && binding_ready(path, event, owners)
        })
        .min_by_key(|&event| (first[event], event))
    {
        state[leader] = 2;
        let mut batch = append(WeaveNode::Original(leader), &mut output, nodes)?;
        let start = first[leader];
        let mut end = last[leader];
        if start != usize::MAX {
            // A long ready call must not pull later operations past an
            // earlier pending frontier whose prerequisites are in this batch.
            // Degree and owners stay fixed until flush, so one minimum is
            // valid for the whole scan. The unchanged leader always advances.
            // EPFObservedFrontier proves the finite append-fold invariant;
            // observation order remains a proposal preference, not evidence.
            let blocked_first = (0..count)
                .filter(|&event| {
                    state[event] == 0
                        && first[event] != usize::MAX
                        && (degree[event] != 0 || !binding_ready(path, event, owners))
                })
                .map(|event| first[event])
                .min()
                .unwrap_or(usize::MAX);
            for event in 0..count {
                if state[event] != 0
                    || degree[event] != 0
                    || !binding_ready(path, event, owners)
                    || first[event] == usize::MAX
                    || first[event] > blocked_first
                    || first[event] > end
                    || last[event] < start
                    || (0..count).any(|prior| state[prior] == 2 && conflict(path, prior, event))
                {
                    continue;
                }
                state[event] = 2;
                end = end.max(last[event]);
                let leaf = append(WeaveNode::Original(event), &mut output, nodes)?;
                batch = append(WeaveNode::Parallel([batch, leaf]), &mut output, nodes)?;
            }
        }
        root = Some(if let Some(prior) = root {
            append(WeaveNode::Sequence([prior, batch]), &mut output, nodes)?
        } else {
            batch
        });
        for (before, state) in state.iter_mut().enumerate() {
            if *state != 2 {
                continue;
            }
            advance_ownership(path, before, owners);
            *state = 1;
            for (after, degree) in degree.iter_mut().enumerate() {
                if edge(before, after) {
                    *degree = degree.checked_sub(1)?;
                }
            }
        }
    }
    if state.contains(&0) {
        return None;
    }
    // All unused arms and Dormant metadata remain as original slots. They
    // carry no selected action, ownership equation or completion credit.
    for (event, &state) in state.iter().enumerate() {
        if state != 3 {
            continue;
        }
        let leaf = append(WeaveNode::Original(event), &mut output, nodes)?;
        root = Some(if let Some(prior) = root {
            append(WeaveNode::Sequence([prior, leaf]), &mut output, nodes)?
        } else {
            leaf
        });
    }
    if root != output.checked_sub(1) || output != node_count {
        return None;
    }
    // Preserve this exact proposal while the independent interpreter uses
    // separate scratch. The copy is linear in actual expanded slots. Later
    // refusal proposals always start from these nodes, never a prior rewrite.
    for (row, node) in saved
        .as_chunks_mut::<3>()
        .0
        .iter_mut()
        .zip(&nodes[..output])
    {
        row.copy_from_slice(&match *node {
            WeaveNode::Original(slot) => [0, slot, 0],
            WeaveNode::Sequence([first, second]) => [1, first, second],
            WeaveNode::Parallel([first, second]) => [2, first, second],
        });
    }
    Some(output)
}

/// Exact singleton-cut masks over every original literal, including inactive
/// and Dormant slots. SourceCutMaskCache proves the original discharge equals
/// a nonempty intersection. Larger catalogues retain the complete predicate.
#[derive(Clone, Copy)]
pub(in crate::protocol) struct CutCache<'a> {
    bodies: &'a [usize],
    targets: &'a [usize],
}

#[derive(Clone, Copy)]
struct RefinementCuts<'cuts, 'cache, 'p, 'u, 'w> {
    cuts: &'cuts [WeaveCut],
    cache: Option<CutCache<'cache>>,
    original_order: OriginalSourceOrder<'p, 'u, 'w>,
}

pub(in crate::protocol) fn prepare_cut_cache<'a>(
    path: SourcePath<'_, '_, '_>,
    cuts: &[WeaveCut],
    bodies: &'a mut [usize],
    targets: &'a mut [usize],
) -> Option<CutCache<'a>> {
    if cuts.len() > usize::BITS as usize {
        return None;
    }
    let count = path.unfolding().event_count();
    let bodies = bodies.get_mut(..count)?;
    let targets = targets.get_mut(..count)?;
    bodies.fill(0);
    targets.fill(0);
    for (index, cut) in cuts.iter().enumerate() {
        let bit = 1usize << index;
        let singleton = core::slice::from_ref(cut);
        for (slot, (body, target)) in bodies.iter_mut().zip(targets.iter_mut()).enumerate() {
            if source_cut_body_member(path, singleton, slot) {
                *body |= bit;
            }
            if source_cut_discharges(path, singleton, cut.anchor, slot) {
                *target |= bit;
            }
        }
    }
    Some(CutCache { bodies, targets })
}

/// Refine the complete prepared proposal after preview, frontier and forest.
/// No later constructor may add pairs before the independent full checker.
/// Every original literal participates, including inactive and Dormant rows.
/// The caller must rebuild observed before fallback after any result or miss.
pub(in crate::protocol) fn refine_prepared_proposal(
    path: SourcePath<'_, '_, '_>,
    capture: Capture<'_>,
    cuts: &[WeaveCut],
    nodes: &mut [WeaveNode],
    workspace: &mut [usize],
) -> Option<usize> {
    let size = path
        .unfolding()
        .event_count()
        .checked_mul(2)?
        .checked_sub(1)?;
    let required = workspace_len(path, capture)?;
    let (observed, saved) = workspace
        .get_mut(..required)?
        .split_at_mut(observed_workspace_len(path, capture)?);
    // Forest construction is finished with these rows. Each complete round
    // uses the same parent and snapshot storage, restoring physical postorder
    // between the unchanged forward, reverse and grouping passes.
    let (parents, cache_rows) = observed.split_at_mut(size);
    let count = path.unfolding().event_count();
    let (bodies, targets) = cache_rows
        .get_mut(..count.checked_mul(2)?)?
        .split_at_mut(count);
    let nodes = nodes.get_mut(..size)?;
    let mut potential = refinement_pair_potential(count, nodes, parents, saved)?;
    // (2n-1) parent words plus n membership and n target words fit the
    // existing observed >= 4n workspace. The path and cuts do not change
    // between complete F/G/R/G rounds, so these masks are built only once.
    let cut_cache = prepare_cut_cache(path, cuts, bodies, targets);
    let cut_queries = RefinementCuts {
        cuts,
        cache: cut_cache,
        original_order: path.original_order(),
    };
    let mut steps = 0usize;
    loop {
        let forward = if cut_cache.is_some() {
            refine_observed_batches_oriented(path, cut_queries, nodes, size, parents, saved, false)?
        } else {
            refine_observed_batches(path, cuts, nodes, size, parents, saved)?
        };
        // Group an exposed boundary before reverse association can hide it
        // behind a shared sequence prefix again.
        let forward_groups = if cut_cache.is_some() {
            refine_parallel_groups_cached(path, cuts, nodes, parents, saved, cut_cache)?
        } else {
            refine_parallel_groups(path, cuts, nodes, parents, saved)?
        };
        let reverse =
            refine_observed_batches_oriented(path, cut_queries, nodes, size, parents, saved, true)?;
        let groups = if cut_cache.is_some() {
            refine_parallel_groups_cached(path, cuts, nodes, parents, saved, cut_cache)?
        } else {
            refine_parallel_groups(path, cuts, nodes, parents, saved)?
        };
        let added = forward
            .checked_add(forward_groups)?
            .checked_add(reverse)?
            .checked_add(groups)?;
        steps = steps.checked_add(added)?;
        let next =
            refinement_pair_potential(path.unfolding().event_count(), nodes, parents, saved)?;
        // SourceBatchRounds permits another round only on strict descent of
        // the exact all-literal Before count. Equality does not assert an AST
        // fixed point or completeness. Any miss keeps the existing fallback.
        if next > potential {
            return None;
        }
        if next == potential {
            return Some(steps);
        }
        potential = next;
    }
}

/// Count distinct Before pairs in a complete physical tree. Global original
/// bijection and unique parents justify SourceBatchRounds's exact recurrence.
/// This uses only dead proposal scratch and makes no source/cut/guard query.
pub(in crate::protocol) fn refinement_pair_potential(
    count: usize,
    nodes: &[WeaveNode],
    parents: &mut [usize],
    saved: &mut [usize],
) -> Option<usize> {
    let size = count.checked_mul(2)?.checked_sub(1)?;
    if nodes.len() != size {
        return None;
    }
    let parents = parents.get_mut(..size)?;
    let saved = saved.get_mut(..size.checked_mul(3)?)?;
    // For n >= 1, counts[m] + pairs[m] + seen[n] fits saved[3m], m=2n-1.
    let (counts, rest) = saved.split_at_mut(size);
    let (pairs, rest) = rest.split_at_mut(size);
    let seen = rest.get_mut(..count)?;
    parents.fill(usize::MAX);
    seen.fill(0);
    for (index, &node) in nodes.iter().enumerate() {
        let (leaves, before) = match node {
            WeaveNode::Original(slot) => {
                let present = seen.get_mut(slot)?;
                if *present != 0 {
                    return None;
                }
                *present = 1;
                (1, 0)
            }
            WeaveNode::Sequence([left, right]) | WeaveNode::Parallel([left, right]) => {
                for child in [left, right] {
                    if child >= index || parents[child] != usize::MAX {
                        return None;
                    }
                    parents[child] = index;
                }
                let cross = if matches!(node, WeaveNode::Sequence(_)) {
                    counts[left].checked_mul(counts[right])?
                } else {
                    0
                };
                (
                    counts[left].checked_add(counts[right])?,
                    pairs[left].checked_add(pairs[right])?.checked_add(cross)?,
                )
            }
        };
        counts[index] = leaves;
        pairs[index] = before;
    }
    if seen.iter().any(|&present| present != 1)
        || parents[..size - 1].contains(&usize::MAX)
        || parents[size - 1] != usize::MAX
        || counts[size - 1] != count
    {
        return None;
    }
    Some(pairs[size - 1])
}

fn refinement_children(node: WeaveNode) -> Option<[usize; 2]> {
    match node {
        WeaveNode::Original(_) => None,
        WeaveNode::Sequence(children) | WeaveNode::Parallel(children) => Some(children),
    }
}

// SourceBatchDualRefinement's involutive view changes Sequence order only.
// Use the same view to read and write rewrites; physical traversal and final
// emission still enumerate the actual graph and all of its original IDs.
fn refinement_oriented(node: WeaveNode, reverse: bool) -> WeaveNode {
    match node {
        WeaveNode::Sequence([left, right]) if reverse => WeaveNode::Sequence([right, left]),
        _ => node,
    }
}

// A Parallel frontier stops at each whole non-Parallel component. A literal
// frontier descends through both constructors. Parent links allow either walk
// without recursion, even while child indices are temporarily not postorder.
fn refinement_first(nodes: &[WeaveNode], mut root: usize, literals: bool) -> Option<usize> {
    for _ in 0..nodes.len() {
        match *nodes.get(root)? {
            WeaveNode::Parallel([left, _]) => root = left,
            WeaveNode::Sequence([left, _]) if literals => root = left,
            _ => return Some(root),
        }
    }
    None
}

fn refinement_next(
    nodes: &[WeaveNode],
    parents: &[usize],
    root: usize,
    mut current: usize,
    literals: bool,
) -> Option<Option<usize>> {
    for _ in 0..nodes.len() {
        if current == root {
            return Some(None);
        }
        let parent = *parents.get(current)?;
        let [left, right] = refinement_children(*nodes.get(parent)?)?;
        if current == left {
            return refinement_first(nodes, right, literals).map(Some);
        }
        if current != right {
            return None;
        }
        current = parent;
    }
    None
}

fn refinement_safe(
    path: SourcePath<'_, '_, '_>,
    cut_queries: RefinementCuts<'_, '_, '_, '_, '_>,
    nodes: &[WeaveNode],
    parents: &[usize],
    body_members: &[usize],
    [first, second]: [usize; 2],
    reverse: bool,
) -> Option<bool> {
    let RefinementCuts {
        cuts,
        cache: cut_cache,
        original_order,
    } = cut_queries;
    let mut one = Some(refinement_first(nodes, first, true)?);
    for _ in 0..nodes.len() {
        let Some(one_node) = one else {
            return Some(true);
        };
        let WeaveNode::Original(before) = *nodes.get(one_node)? else {
            return None;
        };
        let mut two = Some(refinement_first(nodes, second, true)?);
        for _ in 0..nodes.len() {
            let Some(two_node) = two else {
                break;
            };
            let WeaveNode::Original(after) = *nodes.get(two_node)? else {
                return None;
            };
            // An oriented x -> y edge denotes actual y -> x in the reverse
            // view. Keep BOTH the source and same-cut discharge in actual
            // coordinates, including the actual-before body-cache key.
            let (before, after) = if reverse {
                (after, before)
            } else {
                (before, after)
            };
            // Exact all-literal cutGuard: no selected-actor filter. The body
            // predicate is the previously proved necessary condition for D.
            // A certified discharge already removes the source-order veto.
            // Both callers validate every literal and exact cache bounds
            // before rewriting; rewrites retain these same literal IDs.
            // Keep the complete uncached predicate and its evaluation order.
            let required = match cut_cache {
                Some(cache) => {
                    cache.bodies[before] & cache.targets[after] == 0
                        && original_order.before(before, after)
                }
                None => {
                    original_order.before(before, after)
                        && !(body_members[before] != 0
                            && source_cut_discharges(path, cuts, before, after))
                }
            };
            if required {
                return Some(false);
            }
            // Source/cut obligations above apply to every literal. Static
            // transfer/use conflicts constrain this proposal's selected path;
            // a different selection must pass the independent ownership and
            // cut checks again in CheckedOrder::reselect. Unknown original
            // metadata remains an unconditional conservative veto.
            if path.origin(before).is_none()
                || path.origin(after).is_none()
                || (path.actors(before).is_some()
                    && path.actors(after).is_some()
                    && conflict(path, before, after))
            {
                return Some(false);
            }
            two = refinement_next(nodes, parents, second, two_node, true)?;
        }
        if two.is_some() {
            return None;
        }
        one = refinement_next(nodes, parents, first, one_node, true)?;
    }
    if one.is_none() { Some(true) } else { None }
}

fn refinement_saved(saved: &[usize], index: usize) -> Option<WeaveNode> {
    let start = index.checked_mul(3)?;
    match *saved.get(start..start.checked_add(3)?)? {
        [0, slot, 0] => Some(WeaveNode::Original(slot)),
        [1, left, right] => Some(WeaveNode::Sequence([left, right])),
        [2, left, right] => Some(WeaveNode::Parallel([left, right])),
        _ => None,
    }
}

/// Remove coarse batch edges using SourceBatchRefinement's checked rules.
/// Every removed C x B pair lacks the original required relation, using the
/// same cuts and all literal IDs. No rule adds a pair, even to protected arms.
/// This grants no execution admission: the ordinary full checker still runs.
///
/// Input is a complete contiguous postorder tree. The closed prefix subtree
/// `selected_nodes` may be the whole tree, as in the prepared proposal pass.
/// A smaller prefix leaves its enclosing context untouched. `parents` needs
/// one word per node and `saved` three, from existing dead proposal scratch.
pub(in crate::protocol) fn refine_observed_batches(
    path: SourcePath<'_, '_, '_>,
    cuts: &[WeaveCut],
    nodes: &mut [WeaveNode],
    selected_nodes: usize,
    parents: &mut [usize],
    saved: &mut [usize],
) -> Option<usize> {
    refine_observed_batches_oriented(
        path,
        RefinementCuts {
            cuts,
            cache: None,
            original_order: path.original_order(),
        },
        nodes,
        selected_nodes,
        parents,
        saved,
        false,
    )
}

fn refine_observed_batches_oriented(
    path: SourcePath<'_, '_, '_>,
    cut_queries: RefinementCuts<'_, '_, '_, '_, '_>,
    nodes: &mut [WeaveNode],
    selected_nodes: usize,
    parents: &mut [usize],
    saved: &mut [usize],
    reverse: bool,
) -> Option<usize> {
    let RefinementCuts {
        cuts,
        cache: cut_cache,
        ..
    } = cut_queries;
    let count = path.unfolding().event_count();
    let size = count.checked_mul(2)?.checked_sub(1)?;
    if nodes.len() != size
        || selected_nodes > size
        || parents.len() < size
        || saved.len() < size.checked_mul(3)?
    {
        return None;
    }
    let parents = &mut parents[..size];
    parents.fill(usize::MAX);
    saved[..count].fill(0);
    for (index, &node) in nodes.iter().enumerate() {
        match node {
            WeaveNode::Original(slot) => {
                let seen = saved.get_mut(slot).filter(|_| slot < count)?;
                if *seen != 0 {
                    return None;
                }
                *seen = 1;
            }
            WeaveNode::Sequence(children) | WeaveNode::Parallel(children) => {
                for child in children {
                    if child >= index || parents[child] != usize::MAX {
                        return None;
                    }
                    parents[child] = index;
                }
            }
        }
    }
    if saved[..count].iter().any(|&seen| seen != 1)
        || parents[..size - 1].contains(&usize::MAX)
        || parents[size - 1] != usize::MAX
    {
        return None;
    }
    if selected_nodes == 0 {
        return Some(0);
    }
    if parents[..selected_nodes - 1]
        .iter()
        .any(|&parent| parent >= selected_nodes)
        || parents[selected_nodes - 1] < selected_nodes
    {
        return None;
    }
    if cut_cache.is_none() {
        for (slot, member) in saved[..count].iter_mut().enumerate() {
            *member = usize::from(source_cut_body_member(path, cuts, slot));
        }
    }
    let (body_members, pending) = saved.split_at_mut(count);
    let pending = pending.get_mut(..selected_nodes)?;
    let mut steps = 0usize;
    let mut remaining = selected_nodes
        .checked_mul(selected_nodes)?
        .checked_add(selected_nodes)?;
    // Later original joins are untouched until reached. Each join descends
    // into a smaller left subtree. Association saves its outer context so
    // both the tail/B join and the remaining prefix are considered.
    // The sum of oriented left-leaf counts over Sequence nodes strictly
    // decreases at each association, rotation or release. Parallel regrouping
    // preserves it. Each sweep has its own budget; pending resumes are bounded
    // by associations, and the bound also covers the fixed original-node scan.
    // No global fixed point or alternating-until-stable loop is sought.
    for initial in 0..selected_nodes {
        let mut join = initial;
        let mut pending_len = 0usize;
        'context: loop {
            remaining = remaining.checked_sub(1)?;
            'rewrite: {
                let WeaveNode::Sequence([left, right]) = refinement_oriented(nodes[join], reverse)
                else {
                    break 'rewrite;
                };
                if refinement_safe(
                    path,
                    cut_queries,
                    nodes,
                    parents,
                    body_members,
                    [left, right],
                    reverse,
                )? {
                    nodes[join] = WeaveNode::Parallel([left, right]);
                    steps = steps.checked_add(1)?;
                    break 'rewrite;
                }
                match refinement_oriented(nodes[left], reverse) {
                    WeaveNode::Original(_) => break 'rewrite,
                    WeaveNode::Sequence([prefix, tail]) => {
                        // Seq(Seq(prefix,tail),B) = Seq(prefix,Seq(tail,B)).
                        *pending.get_mut(pending_len)? = join;
                        pending_len += 1;
                        nodes[left] =
                            refinement_oriented(WeaveNode::Sequence([tail, right]), reverse);
                        nodes[join] =
                            refinement_oriented(WeaveNode::Sequence([prefix, left]), reverse);
                        parents[prefix] = join;
                        parents[tail] = left;
                        parents[right] = left;
                        parents[left] = join;
                        join = left;
                        continue 'context;
                    }
                    WeaveNode::Parallel(_) => {
                        let mut component = Some(refinement_first(nodes, left, false)?);
                        let mut free = None;
                        for _ in 0..selected_nodes {
                            let Some(candidate) = component else {
                                break;
                            };
                            if refinement_safe(
                                path,
                                cut_queries,
                                nodes,
                                parents,
                                body_members,
                                [candidate, right],
                                reverse,
                            )? {
                                free = Some(candidate);
                                break;
                            }
                            component = refinement_next(nodes, parents, left, candidate, false)?;
                        }
                        let Some(free) = free else {
                            break 'rewrite;
                        };
                        // Bring one WHOLE Parallel component to the root. Each
                        // lift is Par association/commutation only, preserving
                        // every pair inside the old left subtree exactly.
                        for _ in 0..selected_nodes {
                            let parent = parents[free];
                            if parent == left {
                                break;
                            }
                            let grand = parents[parent];
                            let WeaveNode::Parallel(pair) = nodes[parent] else {
                                return None;
                            };
                            let WeaveNode::Parallel(outer) = nodes[grand] else {
                                return None;
                            };
                            let other = if pair[0] == free {
                                pair[1]
                            } else if pair[1] == free {
                                pair[0]
                            } else {
                                return None;
                            };
                            let sibling = if outer[0] == parent {
                                outer[1]
                            } else if outer[1] == parent {
                                outer[0]
                            } else {
                                return None;
                            };
                            nodes[parent] = WeaveNode::Parallel([other, sibling]);
                            nodes[grand] = WeaveNode::Parallel([parent, free]);
                            parents[other] = parent;
                            parents[sibling] = parent;
                            parents[parent] = grand;
                            parents[free] = grand;
                        }
                        if parents[free] != left {
                            return None;
                        }
                        let WeaveNode::Parallel(pair) = nodes[left] else {
                            return None;
                        };
                        let kept = if pair[0] == free {
                            pair[1]
                        } else if pair[1] == free {
                            pair[0]
                        } else {
                            return None;
                        };
                        // Seq(Par(A,C),B) -> Par(Seq(A,B),C).
                        nodes[left] =
                            refinement_oriented(WeaveNode::Sequence([kept, right]), reverse);
                        nodes[join] = WeaveNode::Parallel([left, free]);
                        parents[kept] = left;
                        parents[right] = left;
                        parents[left] = join;
                        parents[free] = join;
                        steps = steps.checked_add(1)?;
                        join = left;
                        continue 'context;
                    }
                }
            }
            if pending_len == 0 {
                break 'context;
            }
            pending_len -= 1;
            join = pending[pending_len];
        }
    }
    // Only this private graph snapshot permits forward references. Restore
    // ordinary contiguous postorder before any existing consumer can see it.
    for (row, &node) in saved.as_chunks_mut::<3>().0.iter_mut().zip(nodes.iter()) {
        row.copy_from_slice(&match node {
            WeaveNode::Original(slot) => [0, slot, 0],
            WeaveNode::Sequence(pair) => [1, pair[0], pair[1]],
            WeaveNode::Parallel(pair) => [2, pair[0], pair[1]],
        });
    }
    let mut current = size - 1;
    let mut descend = true;
    let mut output = 0usize;
    for _ in 0..size {
        if descend {
            for _ in 0..size {
                match refinement_saved(saved, current)? {
                    WeaveNode::Original(_) => break,
                    WeaveNode::Sequence([left, _]) | WeaveNode::Parallel([left, _]) => {
                        current = left
                    }
                }
            }
            if !matches!(refinement_saved(saved, current)?, WeaveNode::Original(_)) {
                return None;
            }
        }
        let parent = *parents.get(current)?;
        let remap = |child: usize| parents.get(child).copied().filter(|&index| index < output);
        let node = match refinement_saved(saved, current)? {
            WeaveNode::Original(slot) => WeaveNode::Original(slot),
            WeaveNode::Sequence([left, right]) => {
                WeaveNode::Sequence([remap(left)?, remap(right)?])
            }
            WeaveNode::Parallel([left, right]) => {
                WeaveNode::Parallel([remap(left)?, remap(right)?])
            }
        };
        nodes[output] = node;
        parents[current] = output;
        output += 1;
        if parent == usize::MAX {
            break;
        }
        let [left, right] = refinement_children(refinement_saved(saved, parent)?)?;
        if current == left {
            current = right;
            descend = true;
        } else if current == right {
            current = parent;
            descend = false;
        } else {
            return None;
        }
    }
    (output == size).then_some(steps)
}

// Enumerate SourceBatchGrouping.parts, retaining each non-Parallel subtree.
// The pending stack holds only right branches of this Parallel skeleton.
fn grouping_frontier(
    nodes: &[WeaveNode],
    root: usize,
    roots: &mut [usize],
    root_count: &mut usize,
    connectors: &mut [usize],
    connector_count: &mut usize,
    pending: &mut [usize],
) -> Option<()> {
    let mut current = root;
    let mut pending_count = 0usize;
    for _ in 0..nodes.len() {
        match *nodes.get(current)? {
            WeaveNode::Parallel([left, right]) => {
                *connectors.get_mut(*connector_count)? = current;
                *connector_count = connector_count.checked_add(1)?;
                *pending.get_mut(pending_count)? = right;
                pending_count += 1;
                current = left;
            }
            _ => {
                *roots.get_mut(*root_count)? = current;
                *root_count = root_count.checked_add(1)?;
                if pending_count == 0 {
                    return Some(());
                }
                pending_count -= 1;
                current = pending[pending_count];
            }
        }
    }
    None
}

fn grouping_link(
    nodes: &mut [WeaveNode],
    parents: &mut [usize],
    index: usize,
    node: WeaveNode,
) -> Option<()> {
    let [left, right] = refinement_children(node)?;
    if left == right || left == index || right == index {
        return None;
    }
    *nodes.get_mut(index)? = node;
    *parents.get_mut(left)? = index;
    *parents.get_mut(right)? = index;
    Some(())
}

fn grouping_append(
    nodes: &mut [WeaveNode],
    parents: &mut [usize],
    connectors: &[usize],
    used: &mut usize,
    node: WeaveNode,
) -> Option<usize> {
    let index = *connectors.get(*used)?;
    *used = used.checked_add(1)?;
    grouping_link(nodes, parents, index, node)?;
    Some(index)
}

/// Partition complete Parallel frontiers at each original Sequence root once.
/// SourceBatchGrouping proves this exact right-fold grouping is remove-only
/// and retains the same all-literal required relation. A false existing guard
/// joins labels, including its unchanged ownership/conflict veto. No result
/// grants readiness or admission; the independent full checker still follows.
pub(in crate::protocol) fn refine_parallel_groups(
    path: SourcePath<'_, '_, '_>,
    cuts: &[WeaveCut],
    nodes: &mut [WeaveNode],
    parents: &mut [usize],
    saved: &mut [usize],
) -> Option<usize> {
    refine_parallel_groups_cached(path, cuts, nodes, parents, saved, None)
}

fn refine_parallel_groups_cached(
    path: SourcePath<'_, '_, '_>,
    cuts: &[WeaveCut],
    nodes: &mut [WeaveNode],
    parents: &mut [usize],
    saved: &mut [usize],
    cut_cache: Option<CutCache<'_>>,
) -> Option<usize> {
    let count = path.unfolding().event_count();
    let size = count.checked_mul(2)?.checked_sub(1)?;
    if nodes.len() != size || parents.len() < size || saved.len() < size.checked_mul(3)? {
        return None;
    }
    let parents = &mut parents[..size];
    parents.fill(usize::MAX);
    saved[..count].fill(0);
    for (index, &node) in nodes.iter().enumerate() {
        match node {
            WeaveNode::Original(slot) => {
                let seen = saved.get_mut(slot).filter(|_| slot < count)?;
                if *seen != 0 {
                    return None;
                }
                *seen = 1;
            }
            WeaveNode::Sequence(children) | WeaveNode::Parallel(children) => {
                for child in children {
                    if child >= index || parents[child] != usize::MAX {
                        return None;
                    }
                    parents[child] = index;
                }
            }
        }
    }
    if saved[..count].iter().any(|&seen| seen != 1)
        || parents[..size - 1].contains(&usize::MAX)
        || parents[size - 1] != usize::MAX
    {
        return None;
    }
    let original_order = path.original_order();
    let changes = {
        // n + n + n + (n-1) + (n-1) <= 3*(2n-1). After this sweep the
        // same saved rows become the full graph snapshot for final emission.
        let (body_members, rest) = saved.split_at_mut(count);
        let (roots, rest) = rest.split_at_mut(count);
        let (labels, rest) = rest.split_at_mut(count);
        let (connectors, rest) = rest.split_at_mut(count - 1);
        let pending = rest.get_mut(..count - 1)?;
        if cut_cache.is_none() {
            for (slot, member) in body_members.iter_mut().enumerate() {
                *member = usize::from(source_cut_body_member(path, cuts, slot));
            }
        }
        let mut changes = 0usize;
        // Rewrites retain the current root and reuse only its lower original
        // IDs. Later original roots are therefore unchanged until visited.
        // Newly created Sequence connectors are not revisited in this pass.
        for join in 0..size {
            let WeaveNode::Sequence([left, right]) = nodes[join] else {
                continue;
            };
            let mut root_count = 0usize;
            let mut connector_count = 0usize;
            grouping_frontier(
                nodes,
                left,
                roots,
                &mut root_count,
                connectors,
                &mut connector_count,
                pending,
            )?;
            let split = root_count;
            grouping_frontier(
                nodes,
                right,
                roots,
                &mut root_count,
                connectors,
                &mut connector_count,
                pending,
            )?;
            if split == 0
                || split == root_count
                || root_count > count
                || roots[..root_count].iter().any(|&root| root >= join)
                || connectors[..connector_count]
                    .iter()
                    .any(|&index| index >= join)
            {
                return None;
            }
            *connectors.get_mut(connector_count)? = join;
            connector_count += 1;
            if connector_count != root_count - 1 {
                return None;
            }
            let roots = &roots[..root_count];
            let labels = &mut labels[..root_count];
            for (index, label) in labels.iter_mut().enumerate() {
                *label = index;
            }
            // Freeze all components until every cross guard has been read.
            // Larger-to-smaller replacement is the proved labels scan.
            for one in 0..split {
                for two in split..root_count {
                    if !refinement_safe(
                        path,
                        RefinementCuts {
                            cuts,
                            cache: cut_cache,
                            original_order,
                        },
                        nodes,
                        parents,
                        body_members,
                        [roots[one], roots[two]],
                        false,
                    )? {
                        let old = labels[one].max(labels[two]);
                        let new = labels[one].min(labels[two]);
                        // GroupingIdentityMerge proves exact scan equality:
                        // the guard was evaluated, but an identity rewrite
                        // need not scan every label again.
                        if old != new {
                            for label in labels.iter_mut() {
                                if *label == old {
                                    *label = new;
                                }
                            }
                        }
                    }
                }
            }
            if labels[0] != 0
                || labels
                    .iter()
                    .any(|&label| label >= root_count || labels[label] != label)
            {
                return None;
            }
            let groups = labels
                .iter()
                .enumerate()
                .filter(|&(index, &label)| index == label)
                .count();
            if groups == 1 {
                continue;
            }
            let outside = parents[join];
            // Reserve the old Sequence root for the final outer Parallel.
            // All other old skeleton connectors are consumed exactly once.
            let pool = &connectors[..connector_count - 1];
            let mut used = 0usize;
            let mut rendered = None;
            for group in (0..root_count).rev() {
                if labels[group] != group {
                    continue;
                }
                let mut left_group = None;
                for index in (0..split).rev() {
                    if labels[index] == group {
                        left_group = Some(match left_group {
                            None => roots[index],
                            Some(rest) => grouping_append(
                                nodes,
                                parents,
                                pool,
                                &mut used,
                                WeaveNode::Parallel([roots[index], rest]),
                            )?,
                        });
                    }
                }
                let mut right_group = None;
                for index in (split..root_count).rev() {
                    if labels[index] == group {
                        right_group = Some(match right_group {
                            None => roots[index],
                            Some(rest) => grouping_append(
                                nodes,
                                parents,
                                pool,
                                &mut used,
                                WeaveNode::Parallel([roots[index], rest]),
                            )?,
                        });
                    }
                }
                let group_root = match (left_group, right_group) {
                    (Some(left), Some(right)) => grouping_append(
                        nodes,
                        parents,
                        pool,
                        &mut used,
                        WeaveNode::Sequence([left, right]),
                    )?,
                    (Some(root), None) | (None, Some(root)) => root,
                    (None, None) => return None,
                };
                rendered = Some(match rendered {
                    None => group_root,
                    Some(rest) if group == 0 => {
                        grouping_link(
                            nodes,
                            parents,
                            join,
                            WeaveNode::Parallel([group_root, rest]),
                        )?;
                        join
                    }
                    Some(rest) => grouping_append(
                        nodes,
                        parents,
                        pool,
                        &mut used,
                        WeaveNode::Parallel([group_root, rest]),
                    )?,
                });
            }
            if rendered != Some(join) || used != pool.len() {
                return None;
            }
            parents[join] = outside;
            changes = changes.checked_add(1)?;
        }
        changes
    };
    // Same physical snapshot/emission as the two existing sweeps. Temporary
    // forward references never escape this helper into an ordinary consumer.
    for (row, &node) in saved.as_chunks_mut::<3>().0.iter_mut().zip(nodes.iter()) {
        row.copy_from_slice(&match node {
            WeaveNode::Original(slot) => [0, slot, 0],
            WeaveNode::Sequence(pair) => [1, pair[0], pair[1]],
            WeaveNode::Parallel(pair) => [2, pair[0], pair[1]],
        });
    }
    let mut current = size - 1;
    let mut descend = true;
    let mut output = 0usize;
    for _ in 0..size {
        if descend {
            for _ in 0..size {
                match refinement_saved(saved, current)? {
                    WeaveNode::Original(_) => break,
                    WeaveNode::Sequence([left, _]) | WeaveNode::Parallel([left, _]) => {
                        current = left
                    }
                }
            }
            if !matches!(refinement_saved(saved, current)?, WeaveNode::Original(_)) {
                return None;
            }
        }
        let parent = *parents.get(current)?;
        let remap = |child: usize| parents.get(child).copied().filter(|&index| index < output);
        let node = match refinement_saved(saved, current)? {
            WeaveNode::Original(slot) => WeaveNode::Original(slot),
            WeaveNode::Sequence([left, right]) => {
                WeaveNode::Sequence([remap(left)?, remap(right)?])
            }
            WeaveNode::Parallel([left, right]) => {
                WeaveNode::Parallel([remap(left)?, remap(right)?])
            }
        };
        nodes[output] = node;
        parents[current] = output;
        output += 1;
        if parent == usize::MAX {
            break;
        }
        let [left, right] = refinement_children(refinement_saved(saved, parent)?)?;
        if current == left {
            current = right;
            descend = true;
        } else if current == right {
            current = parent;
            descend = false;
        } else {
            return None;
        }
    }
    (output == size).then_some(changes)
}

fn saved_node(saved: &[usize], index: usize) -> Option<WeaveNode> {
    let first = index.checked_mul(3)?;
    let row = saved.get(first..first.checked_add(3)?)?;
    match [row[0], row[1], row[2]] {
        [0, slot, 0] => Some(WeaveNode::Original(slot)),
        [1, first, second] if first < index && second < index => {
            Some(WeaveNode::Sequence([first, second]))
        }
        [2, first, second] if first < index && second < index => {
            Some(WeaveNode::Parallel([first, second]))
        }
        _ => None,
    }
}

fn leftmost(saved: &[usize], mut root: usize) -> Option<usize> {
    loop {
        match saved_node(saved, root)? {
            WeaveNode::Original(_) => return Some(root),
            WeaveNode::Sequence([first, _]) | WeaveNode::Parallel([first, _]) => root = first,
        }
    }
}

fn append_node(nodes: &mut [WeaveNode], used: &mut usize, node: WeaveNode) -> Option<usize> {
    let index = *used;
    *nodes.get_mut(index)? = node;
    *used = used.checked_add(1)?;
    Some(index)
}

// The saved observed builder emits contiguous postorder subtrees. Copy the
// whole block, including any internal Parallel, with literal leaf slots.
fn copy_block(
    saved: &[usize],
    root: usize,
    nodes: &mut [WeaveNode],
    used: &mut usize,
) -> Option<usize> {
    let start = leftmost(saved, root)?;
    let output_start = *used;
    let relocate = |child: usize| child.checked_sub(start)?.checked_add(output_start);
    let mut output = None;
    for index in start..=root {
        let node = match saved_node(saved, index)? {
            WeaveNode::Original(slot) => WeaveNode::Original(slot),
            WeaveNode::Sequence([first, second]) => {
                WeaveNode::Sequence([relocate(first)?, relocate(second)?])
            }
            WeaveNode::Parallel([first, second]) => {
                WeaveNode::Parallel([relocate(first)?, relocate(second)?])
            }
        };
        output = Some(append_node(nodes, used, node)?);
    }
    output
}

fn copy_blocks(
    saved: &[usize],
    blocks: &[usize],
    nodes: &mut [WeaveNode],
    used: &mut usize,
) -> Option<Option<usize>> {
    let mut result = None;
    for &block in blocks {
        let copied = copy_block(saved, block, nodes, used)?;
        result = Some(match result {
            None => copied,
            Some(prior) => append_node(nodes, used, WeaveNode::Sequence([prior, copied]))?,
        });
    }
    Some(result)
}

// A preview may name an inactive arm, but it cannot identify which visit of
// a repeated route was queried. Decline that ambiguity. In particular the
// raw checked Choice rows, not just the coalesced route index, must be unique.
fn inactive_route_arm(
    path: SourcePath<'_, '_, '_>,
    scope: u16,
    right: bool,
) -> Option<([usize; 2], [usize; 2])> {
    let source = path.unfolding();
    let count = source.event_count();
    let mut branch = None;
    for boundary in 0..count.saturating_sub(1) {
        let (kind, split, end) = source.indexed_branch(boundary, path.index)?;
        if let NodeKind::Choice(found, fixed) = kind
            && found == scope
        {
            if branch.is_some() {
                return None;
            }
            branch = Some((fixed, split, end));
        }
    }
    let (None, split, end) = branch? else {
        return None;
    };
    let (span, _) = (0..count).find_map(|event| {
        path.route_at(event, scope)
            .filter(|(_, side)| *side == right)
    })?;
    if span[1] != end
        || source.indexed_parts(span, path.index) != Some((NodeKind::Choice(scope, None), split))
    {
        return None;
    }
    let arm = if right {
        [split, span[1]]
    } else {
        [span[0], split]
    };
    if arm[0] >= arm[1] || arm[1] > count {
        return None;
    }
    let mut real = false;
    for event in arm[0]..arm[1] {
        if path.actors(event).is_some() || path.route_at(event, scope) != Some((span, right)) {
            return None;
        }
        real |= !source.dormant(event);
    }
    // Mixed padding stays literal. A wholly Dormant arm supplies no actual
    // operation to query and does not cause a proposal.
    real.then_some((arm, span))
}

/// Compose positive resolver previews as preferences on the saved proposal.
/// A full, unselected route arm can move left only as singleton Original
/// blocks from the remaining inactive suffix. No Parallel block is opened.
/// Publication/receipt/local observations choose a whole-block boundary;
/// a poll or resolver callback supplies no operation, visit or acceptance.
/// The unchanged independent checker remains the authority for every record.
pub(in crate::protocol) fn preview_inactive_route_arms(
    path: SourcePath<'_, '_, '_>,
    capture: Capture<'_>,
    session: u32,
    nodes: &mut [WeaveNode],
    workspace: &mut [usize],
) -> Option<usize> {
    preview_inactive_route_arms_with_contexts(path, capture, session, nodes, workspace, None)
}

/// Preserve the complete Choice context of each actual successful move.
/// None clears this ledger: the caller must restore observed before proceeding.
pub(in crate::protocol) fn preview_inactive_route_arms_for_forest(
    path: SourcePath<'_, '_, '_>,
    capture: Capture<'_>,
    session: u32,
    nodes: &mut [WeaveNode],
    workspace: &mut [usize],
    forest_workspace: &mut [usize],
) -> Option<usize> {
    let (_, _, contexts) = forest_storage(path.unfolding().event_count(), forest_workspace)?;
    contexts.fill([usize::MAX; 2]);
    let result = preview_inactive_route_arms_with_contexts(
        path,
        capture,
        session,
        nodes,
        workspace,
        Some(&mut *contexts),
    );
    if result.is_none() {
        contexts.fill([usize::MAX; 2]);
    }
    result
}

fn remember_preview_context(contexts: &mut [[usize; 2]], context: [usize; 2]) -> Option<()> {
    for recorded in contexts {
        if *recorded == context {
            return Some(());
        }
        if *recorded == [usize::MAX; 2] {
            *recorded = context;
            return Some(());
        }
    }
    None
}

fn preview_inactive_route_arms_with_contexts(
    path: SourcePath<'_, '_, '_>,
    capture: Capture<'_>,
    session: u32,
    nodes: &mut [WeaveNode],
    workspace: &mut [usize],
    mut contexts: Option<&mut [[usize; 2]]>,
) -> Option<usize> {
    let source = path.unfolding();
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    let count = source.event_count();
    let node_count = count.checked_mul(2)?.checked_sub(1)?;
    let required = workspace_len(path, capture)?;
    if workspace.len() < required || nodes.len() < node_count {
        return None;
    }
    let (observed, saved) =
        workspace[..required].split_at_mut(observed_workspace_len(path, capture)?);
    let (_, rest) = observed.split_at_mut(count);
    let (committed, rest) = rest.split_at_mut(count);
    let (blocks, rest) = rest.split_at_mut(count);
    let (stack, rest) = rest.split_at_mut(count);
    let (ranks, rest) = rest.split_at_mut(layout.sources.len());
    let (_, calls) = rest.split_at_mut(layout.initial.len());

    // Keep observed's original first-poll preferences intact for its existing
    // refusal fallback. This separate scratch records only real observations.
    committed.fill(usize::MAX);
    ranks.fill(0);
    for call in protocol.send_calls(capture, calls).ok()? {
        let Some(published) = call.publication().filter(|row| row.arg0() == session) else {
            continue;
        };
        let origin = published.arg1() as u16;
        let rank = ranks.get_mut(usize::from(origin))?;
        let event = nth_selected(path, origin, *rank);
        *rank = rank.checked_add(1)?;
        if let Some(event) = event
            && path.actors(event)?[0] == (published.causal_key() >> 8) as u8
        {
            committed[event] = committed[event].min(published.ts() as usize);
        }
    }
    ranks.fill(0);
    for record in capture.records().iter().copied() {
        if record.arg0() != session
            || !matches!(record.id(), tap::ENDPOINT_RECV | tap::ENDPOINT_SESSION)
        {
            continue;
        }
        let origin = record.arg1() as u16;
        let rank = ranks.get_mut(usize::from(origin))?;
        let event = nth_selected(path, origin, *rank);
        *rank = rank.checked_add(1)?;
        if let Some(event) = event {
            let row = protocol.records[layout.sources.start + usize::from(origin)];
            let side = usize::from(row.arg0() >> 24 != (row.arg0() >> 16) & 255);
            if path.actors(event)?[side] == (record.causal_key() >> 8) as u8 {
                committed[event] = committed[event].min(record.ts() as usize);
            }
        }
    }

    // Only the top sequential spine is flattened; all old Parallel roots
    // remain indivisible postorder subtrees in the immutable saved tree.
    let mut pending = 1;
    stack[0] = node_count - 1;
    let mut block_count = 0;
    while pending != 0 {
        pending -= 1;
        let node = stack[pending];
        match saved_node(saved, node)? {
            WeaveNode::Sequence([first, second]) => {
                *stack.get_mut(pending)? = second;
                *stack.get_mut(pending.checked_add(1)?)? = first;
                pending = pending.checked_add(2)?;
            }
            WeaveNode::Original(_) | WeaveNode::Parallel(_) => {
                *blocks.get_mut(block_count)? = node;
                block_count += 1;
            }
        }
    }
    let blocks = &mut blocks[..block_count];
    let mut moved = false;
    let mut prior_hint_end = 0;
    for row in capture.records().iter().copied() {
        if row.id() != tap::RESOLVER_AUDIT || row.arg0() != session {
            continue;
        }
        let right = match row.causal_key() as u8 {
            0 => false,
            1 => true,
            _ => continue,
        };
        let Some(([first, stop], context)) =
            inactive_route_arm(path, (row.arg1() >> 16) as u16, right)
        else {
            continue;
        };
        let Some(arm_at) = blocks
            .iter()
            .position(|&node| saved_node(saved, node) == Some(WeaveNode::Original(first)))
        else {
            continue;
        };
        let arm_len = stop - first;
        let Some(arm_end) = arm_at
            .checked_add(arm_len)
            .filter(|&end| end <= block_count)
        else {
            continue;
        };
        if !blocks[arm_at..arm_end]
            .iter()
            .enumerate()
            .all(|(offset, &node)| {
                saved_node(saved, node) == Some(WeaveNode::Original(first + offset))
            })
        {
            continue;
        }

        let mut inactive_start = 0;
        let mut insert = prior_hint_end;
        for (at, &block) in blocks.iter().enumerate() {
            for index in leftmost(saved, block)?..=block {
                if let WeaveNode::Original(event) = saved_node(saved, index)? {
                    if path.actors(event).is_some() {
                        inactive_start = at + 1;
                    }
                    if *committed.get(event)? < row.ts() as usize {
                        insert = insert.max(at + 1);
                    }
                }
            }
        }
        if arm_at < inactive_start || insert >= arm_at {
            continue;
        }
        // P ; M ; B ; S -> P ; B ; M ; S, where every B leaf is absent
        // from the original Binding. Later hints cannot cross this one.
        blocks[insert..arm_end].rotate_right(arm_len);
        if let Some(contexts) = contexts.as_deref_mut() {
            remember_preview_context(contexts, context)?;
        }
        prior_hint_end = insert + arm_len;
        moved = true;
    }
    if !moved {
        return None;
    }
    let mut used = 0;
    let root = copy_blocks(saved, blocks, nodes, &mut used)??;
    (root == used.checked_sub(1)? && used == node_count).then_some(used)
}

// Recover the actual full span from the checked immutable parent index.
// Reject the wrong kind before walking any ancestors.
fn checked_source_span(
    path: SourcePath<'_, '_, '_>,
    boundary: usize,
    expected_kind: NodeKind,
) -> Option<[usize; 3]> {
    let source = path.unfolding();
    let count = source.event_count();
    let (kind, split, end) = source.indexed_branch(boundary, path.index)?;
    if kind != expected_kind {
        return None;
    }
    let mut current = boundary;
    let mut start = None;
    for _ in 0..count {
        let parent = *path.index.get(current.checked_mul(3)?)?;
        if parent == usize::MAX {
            start = Some(0);
            break;
        }
        if parent >= count.saturating_sub(1) || parent == current {
            return None;
        }
        if parent < current {
            start = Some(parent.checked_add(1)?);
            break;
        }
        current = parent;
    }
    let start = start?;
    (start < split
        && split < end
        && end <= count
        && source.indexed_parts([start, end], path.index) == Some((expected_kind, split)))
    .then_some([start, split, end])
}

fn checked_parallel_span(path: SourcePath<'_, '_, '_>, boundary: usize) -> Option<[usize; 3]> {
    checked_source_span(path, boundary, NodeKind::Parallel)
}

type ForestStorage<'a> = (&'a mut [usize], &'a mut [usize], &'a mut [[usize; 2]]);

// The existing replay space is dead until the complete checker runs. Keep two
// n-word maps and n protected-context pairs in a checked 4n-word prefix.
// Discovery temporarily caches ancestry in closure, then clears it. At handoff
// both maps contain only 0/1 until closure is compacted into boundary IDs.
// Context pairs are packed from the front; [MAX, MAX] marks every unused pair.
fn forest_storage(count: usize, workspace: &mut [usize]) -> Option<ForestStorage<'_>> {
    let (targets, rest) = workspace
        .get_mut(..count.checked_mul(4)?)?
        .split_at_mut(count);
    let (closure, contexts) = rest.split_at_mut(count);
    let (contexts, remainder) = contexts.as_chunks_mut::<2>();
    if !remainder.is_empty() {
        return None;
    }
    Some((targets, closure, contexts))
}

fn inside_one_parallel_arm(inner: [usize; 3], outer: [usize; 3]) -> bool {
    outer[0] <= inner[0]
        && inner[2] <= outer[2]
        && (outer[0] < inner[0] || inner[2] < outer[2])
        && (inner[2] <= outer[1] || outer[1] <= inner[0])
}

/// Cache every binary ancestor, including non-Parallel links. The checked
/// source index is produced from exact child spans by index_source. Decode
/// root-to-target once, rather than recovering each start by another climb.
fn checked_parallel_chain(
    path: SourcePath<'_, '_, '_>,
    target: [usize; 3],
    boundaries: &mut [usize],
    mut starts: Option<&mut [usize]>,
) -> Option<(usize, [usize; 3])> {
    let source = path.unfolding();
    let count = source.event_count();
    let binary_count = count.checked_sub(1)?;
    if target[0] >= target[1] || target[1] >= target[2] || target[2] > count {
        return None;
    }
    let mut boundary = target[1].checked_sub(1)?;
    let mut cached = 0usize;
    loop {
        if cached >= binary_count || boundary >= binary_count {
            return None;
        }
        *boundaries.get_mut(cached)? = boundary;
        cached = cached.checked_add(1)?;
        let parent = *path.index.get(boundary.checked_mul(3)?)?;
        if parent == usize::MAX {
            break;
        }
        if parent >= binary_count || parent == boundary {
            return None;
        }
        boundary = parent;
    }

    let mut span = [0, count];
    let mut envelope = None;
    let mut enclosing_parallel = None;
    for index in (0..cached).rev() {
        let boundary = boundaries[index];
        let (kind, split, end) = source.indexed_branch(boundary, path.index)?;
        let parent = if index + 1 == cached {
            usize::MAX
        } else {
            boundaries[index + 1]
        };
        if path.index.get(boundary.checked_mul(3)?) != Some(&parent)
            || matches!(kind, NodeKind::Message)
            || span[0] >= split
            || split >= end
            || end != span[1]
        {
            return None;
        }
        if let Some(starts) = starts.as_deref_mut() {
            *starts.get_mut(index)? = span[0];
        }
        let actual = [span[0], split, end];
        if matches!(kind, NodeKind::Parallel) {
            if enclosing_parallel.is_some_and(|outer| !inside_one_parallel_arm(actual, outer)) {
                return None;
            }
            envelope.get_or_insert(actual);
            enclosing_parallel = Some(actual);
        }
        if index == 0 {
            if !matches!(kind, NodeKind::Parallel) || actual != target {
                return None;
            }
        } else {
            let child = boundaries[index - 1];
            span = if child < boundary {
                [span[0], split]
            } else if child > boundary {
                [split, end]
            } else {
                return None;
            };
        }
    }
    Some((cached, envelope?))
}

/// Enumerate every checked source Parallel as a restoration candidate.
/// Timing preferences can serialize independent source children even when
/// their intervals do not overlap. The restorer still checks every complete
/// chain against the actual input, protected contexts and incoming-edge guard;
/// enumeration supplies no operation, acceptance or completed-history evidence.
pub(in crate::protocol) fn source_parallel_forest(
    path: SourcePath<'_, '_, '_>,
    forest_workspace: &mut [usize],
) -> Option<usize> {
    let count = path.unfolding().event_count();
    let binary_count = count.checked_sub(1)?;
    let (targets, closure, contexts) = forest_storage(count, forest_workspace)?;
    targets.fill(0);
    closure.fill(0);
    contexts.fill([usize::MAX; 2]);
    // Closure has no consumer until restoration. Its n words can hold the
    // checked ancestry now; reset them before returning the candidate map.
    // Observed first/last preferences and saved nodes are never touched.
    let mut eligible = 0usize;
    for boundary in 0..binary_count {
        let Some(target) = checked_parallel_span(path, boundary) else {
            continue;
        };
        if checked_parallel_chain(path, target, closure, None).is_none() {
            continue;
        }
        *targets.get_mut(boundary)? = 1;
        eligible = eligible.checked_add(1)?;
    }
    closure.fill(0);
    Some(eligible)
}

/// Repair source placement of exact inactive occurrence arms. Every move is
/// checked against all original literals, including inactive and Dormant rows,
/// using the same immutable cut-discharge relation as the observed proposal.
/// This constructs a candidate only; it grants no selection or operation credit.
/// The caller must fully recompute observed on a miss, since saved triples now
/// describe the actual adjusted input rather than the original observed tree.
pub(in crate::protocol) fn complete_inactive_source_frontiers(
    path: SourcePath<'_, '_, '_>,
    capture: Capture<'_>,
    cuts: &[WeaveCut],
    nodes: &mut [WeaveNode],
    workspace: &mut [usize],
    forest_workspace: &mut [usize],
) -> Option<(usize, bool)> {
    if path.order.is_some() {
        return None;
    }
    let source = path.unfolding();
    let count = source.event_count();
    let node_count = count.checked_mul(2)?.checked_sub(1)?;
    let required = workspace_len(path, capture)?;
    if nodes.len() < node_count {
        return None;
    }
    let (_, _, contexts) = forest_storage(count, forest_workspace)?;
    let protected = checked_preview_contexts(path, contexts)?;
    let contexts = &contexts[..protected];
    let (observed, saved) = workspace
        .get_mut(..required)?
        .split_at_mut(observed_workspace_len(path, capture)?);

    // Check the complete rooted tree before flattening or copying blocks.
    // All generated subtrees are contiguous postorder, as copy_block requires.
    let validation = observed.get_mut(..node_count)?;
    validation.fill(0);
    for (index, &node) in nodes[..node_count].iter().enumerate() {
        let row = match node {
            WeaveNode::Original(slot) if slot < count => [0, slot, 0],
            WeaveNode::Sequence([first, second]) | WeaveNode::Parallel([first, second])
                if first < index && second < index =>
            {
                for child in [first, second] {
                    let parents = validation.get_mut(child)?;
                    if *parents != 0 {
                        return None;
                    }
                    *parents = 1;
                }
                [
                    usize::from(matches!(node, WeaveNode::Parallel(_))) + 1,
                    first,
                    second,
                ]
            }
            _ => return None,
        };
        let offset = index.checked_mul(3)?;
        saved
            .get_mut(offset..offset.checked_add(3)?)?
            .copy_from_slice(&row);
    }
    if validation[..node_count - 1]
        .iter()
        .any(|&parents| parents != 1)
        || validation[node_count - 1] != 0
    {
        return None;
    }
    for index in 0..node_count {
        validation[index] = match saved_node(saved, index)? {
            WeaveNode::Original(_) => index,
            WeaveNode::Sequence([first, second]) | WeaveNode::Parallel([first, second]) => {
                if second != index.checked_sub(1)? || validation[second] != first.checked_add(1)? {
                    return None;
                }
                validation[first]
            }
        };
    }
    if validation[node_count - 1] != 0 {
        return None;
    }

    // Original interval preferences are dead after preview. No new workspace
    // or persistent state is needed: use the original four n-word rows.
    let (positions, rest) = observed.split_at_mut(count);
    let (relations, rest) = rest.split_at_mut(count);
    let (blocks, rest) = rest.split_at_mut(count);
    let (stack, _) = rest.split_at_mut(count);
    positions.fill(usize::MAX);
    let mut pending = 1usize;
    stack[0] = node_count - 1;
    let mut block_count = 0usize;
    while pending != 0 {
        pending -= 1;
        let root = stack[pending];
        match saved_node(saved, root)? {
            WeaveNode::Sequence([first, second]) => {
                *stack.get_mut(pending)? = second;
                *stack.get_mut(pending.checked_add(1)?)? = first;
                pending = pending.checked_add(2)?;
            }
            WeaveNode::Original(_) | WeaveNode::Parallel(_) => {
                *blocks.get_mut(block_count)? = root;
                for index in leftmost(saved, root)?..=root {
                    if let WeaveNode::Original(slot) = saved_node(saved, index)? {
                        let position = positions.get_mut(slot)?;
                        if *position != usize::MAX {
                            return None;
                        }
                        *position = block_count;
                    }
                }
                block_count = block_count.checked_add(1)?;
            }
        }
    }
    if positions.contains(&usize::MAX) {
        return None;
    }
    let blocks = &mut blocks[..block_count];
    const PREDECESSOR: usize = 1;
    const SUCCESSOR: usize = 2;
    const PROTECTED: usize = 4;
    relations.fill(0);
    for &[first, stop] in contexts {
        for relation in relations.get_mut(first..stop)? {
            *relation |= PROTECTED;
        }
    }
    let mut preceding_stop = 0usize;
    let mut moved = false;
    let mut cut_bodies_ready = false;
    for selection in path.selections() {
        let (kind @ NodeKind::Choice(_, fixed), split) =
            source.indexed_parts(selection.span, path.index)?
        else {
            return None;
        };
        let [start, actual_split, end] = checked_source_span(path, split.checked_sub(1)?, kind)?;
        if [start, end] != selection.span
            || split != actual_split
            || path.selection(selection.span) != Some(selection.right)
        {
            return None;
        }
        let [first, stop] = if selection.right {
            [start, split]
        } else {
            [split, end]
        };
        if first < preceding_stop || first >= stop || stop > count {
            return None;
        }
        preceding_stop = stop;
        if fixed.is_some() {
            continue;
        }
        let mut real = false;
        for event in first..stop {
            if path.actors(event).is_some() {
                return None;
            }
            real |= !source.dormant(event);
        }
        // A preview may have fragmented a larger inactive context. Freeze the
        // complete intersecting arm; never reconstruct it from actor absence.
        if !real
            || relations[first..stop]
                .iter()
                .any(|row| row & PROTECTED != 0)
        {
            continue;
        }
        let arm_at = *positions.get(first)?;
        let arm_len = stop - first;
        let arm_end = arm_at.checked_add(arm_len)?;
        let arm = blocks.get(arm_at..arm_end)?;
        if !arm.iter().enumerate().all(|(offset, &node)| {
            saved_node(saved, node) == Some(WeaveNode::Original(first + offset))
        }) {
            return None;
        }
        let inactive_start = positions
            .iter()
            .enumerate()
            .filter(|&(event, _)| path.actors(event).is_some())
            .map(|(_, &position)| position + 1)
            .max()
            .unwrap_or(0);
        if arm_at < inactive_start {
            return None;
        }

        // Flattening has finished with this n-word stack. For the same fixed
        // path and cuts, discharge requires membership in at least one bound
        // body. Cache that necessary condition by every original literal ID.
        // SourceCutBodyPrefilter proves that a negative entry preserves the
        // exact pair decision; positive entries still use the original query.
        if !cut_bodies_ready {
            for (event, member) in stack.iter_mut().enumerate() {
                *member = usize::from(source_cut_body_member(path, cuts, event));
            }
            cut_bodies_ready = true;
        }

        // Accumulate required edges of the immutable source, with exactly the
        // supplied cuts already used by observed. Discharge each individual
        // pair before the union: one outside slot may have both a discharged
        // edge and an edge still required by another member of this arm.
        // SOURCE_ORDER is temporary; the helper preserves union bits 1 and 2.
        for relation in relations.iter_mut() {
            *relation &= PROTECTED;
        }
        for event in first..stop {
            path.mark_source_before(event, relations);
            for (before, relation) in relations.iter_mut().enumerate() {
                if *relation & SOURCE_ORDER != 0
                    && (stack[before] == 0 || !source_cut_discharges(path, cuts, before, event))
                {
                    *relation |= PREDECESSOR;
                }
            }
            for range in path.source_after(event, count) {
                for after in range {
                    if stack[event] == 0 || !source_cut_discharges(path, cuts, event, after) {
                        *relations.get_mut(after)? |= SUCCESSOR;
                    }
                }
            }
        }
        let mut lower = 0usize;
        let mut upper = arm_at;
        for (event, &position) in positions.iter().enumerate() {
            if first <= event && event < stop {
                continue;
            }
            if relations[event] & PREDECESSOR != 0 {
                lower = lower.max(position.checked_add(1)?);
            }
            if relations[event] & SUCCESSOR != 0 {
                upper = upper.min(position);
            }
        }
        if lower > upper || upper == arm_at {
            // Infeasible arms remain literal outside geometry for later moves.
            // A checked no-op supplies no additional coverage claim.
            continue;
        }
        blocks[upper..arm_end].rotate_right(arm_len);
        for (offset, &root) in blocks[upper..arm_end].iter().enumerate() {
            for index in leftmost(saved, root)?..=root {
                if let WeaveNode::Original(slot) = saved_node(saved, index)? {
                    *positions.get_mut(slot)? = upper.checked_add(offset)?;
                }
            }
        }
        moved = true;
    }
    if !moved {
        return Some((node_count, false));
    }
    let mut used = 0usize;
    let root = copy_blocks(saved, blocks, nodes, &mut used)??;
    (root == used.checked_sub(1)? && used == node_count).then_some((used, true))
}

fn restrict_saved_range(
    saved: &[usize],
    node_count: usize,
    range: [usize; 2],
    nodes: &mut [WeaveNode],
    results: &mut [usize],
    used: &mut usize,
) -> Option<Option<usize>> {
    for index in 0..node_count {
        let node = saved_node(saved, index)?;
        let root = match node {
            WeaveNode::Original(slot) => {
                if range[0] <= slot && slot < range[1] {
                    append_node(nodes, used, node)?
                } else {
                    usize::MAX
                }
            }
            WeaveNode::Sequence([first, second]) | WeaveNode::Parallel([first, second]) => {
                let first = *results.get(first)?;
                let second = *results.get(second)?;
                match (first, second) {
                    (usize::MAX, _) => second,
                    (_, usize::MAX) => first,
                    _ => append_node(
                        nodes,
                        used,
                        if matches!(node, WeaveNode::Parallel(_)) {
                            WeaveNode::Parallel([first, second])
                        } else {
                            WeaveNode::Sequence([first, second])
                        },
                    )?,
                }
            }
        };
        *results.get_mut(index)? = root;
    }
    let root = *results.get(node_count.checked_sub(1)?)?;
    Some((root != usize::MAX).then_some(root))
}

/// Save the valid adjusted tree, then restrict it to four disjoint literal
/// ranges. The overwritten base must be recomputed before the old fallback.
pub(in crate::protocol) fn restore_source_parallel(
    path: SourcePath<'_, '_, '_>,
    capture: Capture<'_>,
    [start, split, end]: [usize; 3],
    nodes: &mut [WeaveNode],
    workspace: &mut [usize],
) -> Option<usize> {
    let source = path.unfolding();
    let count = source.event_count();
    let node_count = count.checked_mul(2)?.checked_sub(1)?;
    if start >= split
        || split >= end
        || end > count
        || nodes.len() < node_count
        || source.indexed_parts([start, end], path.index) != Some((NodeKind::Parallel, split))
    {
        return None;
    }
    let required = workspace_len(path, capture)?;
    let (observed, saved) = workspace
        .get_mut(..required)?
        .split_at_mut(observed_workspace_len(path, capture)?);
    let two_count = count.checked_mul(2)?;
    let results = observed.get_mut(two_count..two_count.checked_mul(2)?)?;
    results[..node_count].fill(0);
    for (index, &node) in nodes[..node_count].iter().enumerate() {
        let row = match node {
            WeaveNode::Original(slot) if slot < count => [0, slot, 0],
            WeaveNode::Sequence([first, second]) | WeaveNode::Parallel([first, second])
                if first < index && second < index =>
            {
                for child in [first, second] {
                    let parents = results.get_mut(child)?;
                    if *parents != 0 {
                        return None;
                    }
                    *parents = 1;
                }
                [
                    if matches!(node, WeaveNode::Parallel(_)) {
                        2
                    } else {
                        1
                    },
                    first,
                    second,
                ]
            }
            _ => return None,
        };
        let offset = index.checked_mul(3)?;
        saved
            .get_mut(offset..offset.checked_add(3)?)?
            .copy_from_slice(&row);
    }
    if results[..node_count - 1]
        .iter()
        .any(|&parents| parents != 1)
        || results[node_count - 1] != 0
    {
        return None;
    }
    results[..count].fill(0);
    for index in 0..node_count {
        if let WeaveNode::Original(slot) = saved_node(saved, index)? {
            let present = results.get_mut(slot)?;
            if *present != 0 {
                return None;
            }
            *present = 1;
        }
    }
    if results[..count].contains(&0) {
        return None;
    }
    let mut used = 0;
    let prefix = restrict_saved_range(saved, node_count, [0, start], nodes, results, &mut used)?;
    let left = restrict_saved_range(saved, node_count, [start, split], nodes, results, &mut used)??;
    let right = restrict_saved_range(saved, node_count, [split, end], nodes, results, &mut used)??;
    let mut root = append_node(nodes, &mut used, WeaveNode::Parallel([left, right]))?;
    if let Some(prefix) = prefix {
        root = append_node(nodes, &mut used, WeaveNode::Sequence([prefix, root]))?;
    }
    let suffix = restrict_saved_range(saved, node_count, [end, count], nodes, results, &mut used)?;
    if let Some(suffix) = suffix {
        root = append_node(nodes, &mut used, WeaveNode::Sequence([root, suffix]))?;
    }
    (used == node_count && root == used.checked_sub(1)?).then_some(used)
}

fn checked_preview_contexts(
    path: SourcePath<'_, '_, '_>,
    contexts: &[[usize; 2]],
) -> Option<usize> {
    let source = path.unfolding();
    let count = source.event_count();
    let binary_count = count.checked_sub(1)?;
    // The collector writes distinct checked Choice contexts as a packed prefix.
    // Reject partial sentinels, holes, duplicates and invalid source intervals.
    let mut protected = 0usize;
    let mut ended = false;
    for &context in contexts.iter() {
        if context == [usize::MAX; 2] {
            ended = true;
            continue;
        }
        if ended
            || context[0] >= context[1]
            || context[1] > count
            || contexts[..protected].contains(&context)
        {
            return None;
        }
        // indexed_parts assumes a real subtree; also recover its actual start.
        let Some((kind @ NodeKind::Choice(_, None), split)) =
            source.indexed_parts(context, path.index)
        else {
            return None;
        };
        if checked_source_span(path, split.checked_sub(1)?, kind)
            != Some([context[0], split, context[1]])
        {
            return None;
        }
        protected = protected.checked_add(1)?;
    }
    if protected > binary_count {
        return None;
    }

    Some(protected)
}

fn context_in_one_part([first, stop]: [usize; 2], [start, split, end]: [usize; 3]) -> bool {
    stop <= start
        || end <= first
        || (start <= first && stop <= split)
        || (split <= first && stop <= end)
}

fn parallel_part(slot: usize, [start, split, end]: [usize; 3]) -> u8 {
    if slot < start {
        0
    } else if slot < split {
        1
    } else if slot < end {
        2
    } else {
        3
    }
}

/// An absent input edge is forced precisely when the outermost Parallel
/// ancestor separating its two literals puts the first in an earlier part.
/// Rebuilds execute inner-to-outer, so read the cached chain in reverse and
/// stop at the FIRST separator. This includes later removal of a temporary
/// edge; rejecting each intermediate pass would impose a stronger condition.
fn chain_forces_absent_edge(
    path: SourcePath<'_, '_, '_>,
    boundaries: &[usize],
    starts: &[usize],
    first: usize,
    second: usize,
) -> Option<bool> {
    if boundaries.len() != starts.len() {
        return None;
    }
    for (&boundary, &start) in boundaries.iter().zip(starts).rev() {
        let (kind, split, end) = path.unfolding().indexed_branch(boundary, path.index)?;
        if !matches!(kind, NodeKind::Parallel) {
            continue;
        }
        let one = parallel_part(first, [start, split, end]);
        let two = parallel_part(second, [start, split, end]);
        if one != two {
            return Some(one == 0 || (one != 3 && two == 3));
        }
    }
    Some(false)
}

/// Close compatible targets under actual Parallel ancestry, then restore the
/// unique forest in source postorder. Preview contexts stay wholly in one part
/// at every pass. Test each complete target chain against the same actual input
/// and retain only chains adding no incoming edge to a protected context.
/// The unique, ordered union inherits this invariant (SourceParallelSafeForest).
/// Each pass uses the preceding output; any miss requires full observed reset.
pub(in crate::protocol) fn restore_source_parallel_forest(
    path: SourcePath<'_, '_, '_>,
    capture: Capture<'_>,
    nodes: &mut [WeaveNode],
    workspace: &mut [usize],
    forest_workspace: &mut [usize],
    geometry: &mut [usize],
) -> Option<(usize, usize)> {
    let source = path.unfolding();
    let count = source.event_count();
    let node_count = count.checked_mul(2)?.checked_sub(1)?;
    let binary_count = count.checked_sub(1)?;
    let required = workspace_len(path, capture)?;
    let (targets, closure, contexts) = forest_storage(count, forest_workspace)?;
    closure.fill(0);

    let protected = checked_preview_contexts(path, contexts)?;

    // Timing is dead after preview. Reuse first+last for bounded ancestry and
    // the third row for exact incoming marks. Geometry is the caller's existing
    // checker scratch; no workspace or candidate capacity bound is increased.
    // Do not mark ancestors until the whole target chain is safe.
    {
        let input = Weave::check(path, nodes.get(..node_count)?, geometry).ok()?;
        let observed = workspace
            .get_mut(..required)?
            .get_mut(..observed_workspace_len(path, capture)?)?;
        let (boundaries, rest) = observed.split_at_mut(count);
        let (starts, rest) = rest.split_at_mut(count);
        let (incoming, _) = rest.split_at_mut(count);
        for (target_boundary, selected) in targets.iter_mut().enumerate() {
            if *selected == 0 {
                continue;
            }
            if *selected != 1 || target_boundary >= binary_count {
                return None;
            }
            let target = checked_parallel_span(path, target_boundary)?;
            let (cached, _) = checked_parallel_chain(path, target, boundaries, Some(&mut *starts))?;
            let mut compatible = true;
            for index in 0..cached {
                let boundary = *boundaries.get(index)?;
                let start = *starts.get(index)?;
                let (kind, split, end) = source.indexed_branch(boundary, path.index)?;
                if matches!(kind, NodeKind::Parallel)
                    && !contexts[..protected]
                        .iter()
                        .all(|&context| context_in_one_part(context, [start, split, end]))
                {
                    compatible = false;
                    break;
                }
            }
            if !compatible {
                *selected = 0;
                continue;
            }
            'contexts: for &[first, stop] in &contexts[..protected] {
                for target in first..stop {
                    input.mark_original_before(target, incoming)?;
                    for (before, &present) in incoming.iter().enumerate() {
                        if present == 0
                            && chain_forces_absent_edge(
                                path,
                                &boundaries[..cached],
                                &starts[..cached],
                                before,
                                target,
                            )?
                        {
                            compatible = false;
                            break 'contexts;
                        }
                    }
                }
            }
            if !compatible {
                *selected = 0;
                continue;
            }
            for &boundary in &boundaries[..cached] {
                if matches!(
                    source.indexed_branch(boundary, path.index)?,
                    (NodeKind::Parallel, _, _)
                ) {
                    *closure.get_mut(boundary)? = 1;
                }
            }
        }
    }

    // Cache checked starts/ends by immutable binary boundary. The complete
    // closure is known now, so ancestry scratch can be replaced by these maps.
    let included = {
        let observed = workspace
            .get_mut(..required)?
            .get_mut(..observed_workspace_len(path, capture)?)?;
        let (starts, rest) = observed.split_at_mut(count);
        let (ends, _) = rest.split_at_mut(count);
        starts.fill(usize::MAX);
        ends.fill(usize::MAX);
        for (boundary, &marked) in closure.iter().enumerate() {
            if marked == 0 {
                continue;
            }
            if marked != 1 || boundary >= binary_count {
                return None;
            }
            let [start, _, end] = checked_parallel_span(path, boundary)?;
            *starts.get_mut(boundary)? = start;
            *ends.get_mut(boundary)? = end;
        }
        let mut included = 0usize;
        for boundary in 0..binary_count {
            if closure[boundary] != 0 {
                // included <= boundary: compaction never overwrites an unread flag.
                *closure.get_mut(included)? = boundary;
                included = included.checked_add(1)?;
            }
        }
        if included == 0 {
            return Some((node_count, 0));
        }
        // On the checked source, descendants end earlier, or share an end and
        // have a larger split boundary. Disjoint spans are compatible either way.
        // Only previously validated IDs index these immutable start/end caches.
        closure[..included].sort_unstable_by(|&first, &second| {
            ends[first].cmp(&ends[second]).then(second.cmp(&first))
        });
        included
    };
    for index in 0..included {
        let boundary = *closure.get(index)?;
        let start = *workspace.get(boundary)?;
        let end = *workspace.get(count.checked_add(boundary)?)?;
        let (NodeKind::Parallel, split, actual_end) =
            source.indexed_branch(boundary, path.index)?
        else {
            return None;
        };
        if end != actual_end
            || restore_source_parallel(path, capture, [start, split, end], nodes, workspace)?
                != node_count
        {
            return None;
        }
    }
    Some((node_count, included))
}

// Restore byte-for-byte node values before the original observed proposal.
// Saved triples and its first-poll preferences are never changed by previews.
pub(in crate::protocol) fn restore_observed(
    path: SourcePath<'_, '_, '_>,
    capture: Capture<'_>,
    nodes: &mut [WeaveNode],
    workspace: &[usize],
) -> Option<usize> {
    let required = workspace_len(path, capture)?;
    let saved = workspace.get(observed_workspace_len(path, capture)?..required)?;
    let count = path
        .unfolding()
        .event_count()
        .checked_mul(2)?
        .checked_sub(1)?;
    for index in 0..count {
        *nodes.get_mut(index)? = saved_node(saved, index)?;
    }
    Some(count)
}

/// Additional finite proposal for one actual unavailable audit and one
/// original selected wire head. This does not turn that query into an action
/// or acceptance. The entire source/Binding/cut/capture checker runs afterward.
///
/// NullableResolverProposal proves the exact factor used here: from
/// `prefix ; through ; head ; suffix` to `prefix ; (head | through) ; suffix`.
/// All old Parallel blocks, static padding and original slots survive; no
/// dependency is added to the continuing actual word. Removed prefix-to-head
/// edges are still rejected unless an original nullable invocation permits it.
pub(in crate::protocol) fn separate_query_head(
    path: SourcePath<'_, '_, '_>,
    capture: Capture<'_>,
    session: u32,
    query: usize,
    head: usize,
    nodes: &mut [WeaveNode],
    workspace: &mut [usize],
) -> Option<usize> {
    let row = *capture.records().get(query)?;
    if row.id() != tap::RESOLVER_AUDIT || row.arg0() != session || row.causal_key() as u8 != 254 {
        return None;
    }
    let source = path.unfolding();
    let count = source.event_count();
    let node_count = count.checked_mul(2)?.checked_sub(1)?;
    let required = workspace_len(path, capture)?;
    if workspace.len() < required || nodes.len() < node_count {
        return None;
    }
    let (observed, saved) =
        workspace[..required].split_at_mut(observed_workspace_len(path, capture)?);
    let (first, rest) = observed.split_at_mut(count);
    let (_, rest) = rest.split_at_mut(count);
    let (blocks, rest) = rest.split_at_mut(count);
    let (stack, _) = rest.split_at_mut(count);
    let actor = (row.causal_key() >> 8) as u8;
    if path.actors(head)?[0] != actor || *first.get(head)? < row.ts() as usize {
        return None;
    }
    let scope = (row.arg1() >> 16) as u16;
    let (span, _) = path.route_at(head, scope)?;
    let protocol = source.protocol();
    let layout = Layout::checked(protocol);
    let original = protocol.records[layout.sources.start + usize::from(path.origin(head)?)];
    if original.causal_key() >> 8 != 0
        || (span[0]..span[1]).any(|event| {
            event != head && path.actors(event).is_some() && !source.before(head, event)
        })
    {
        return None;
    }

    // Flatten only the top sequential spine. An existing parallel block is
    // indivisible here, so its internal legal concurrency is not linearized.
    let mut pending = 1;
    stack[0] = node_count - 1;
    let mut block_count = 0;
    while pending != 0 {
        pending -= 1;
        let node = stack[pending];
        match saved_node(saved, node)? {
            WeaveNode::Sequence([first, second]) => {
                *stack.get_mut(pending)? = second;
                *stack.get_mut(pending.checked_add(1)?)? = first;
                pending = pending.checked_add(2)?;
            }
            WeaveNode::Original(_) | WeaveNode::Parallel(_) => {
                *blocks.get_mut(block_count)? = node;
                block_count += 1;
            }
        }
    }
    let blocks = &blocks[..block_count];
    let head_at = blocks
        .iter()
        .position(|&node| saved_node(saved, node) == Some(WeaveNode::Original(head)))?;
    let mut start = 0;
    for (at, &block) in blocks[..head_at].iter().enumerate() {
        let begin = leftmost(saved, block)?;
        let already_observed = (begin..=block).any(|index| {
            matches!(saved_node(saved, index), Some(WeaveNode::Original(event))
                if first[event] < row.ts() as usize)
        });
        if already_observed {
            start = at + 1;
        }
    }
    if start == head_at {
        return None;
    }
    let mut used = 0;
    let prior = copy_blocks(saved, &blocks[..start], nodes, &mut used)?;
    let head_node = copy_block(saved, blocks[head_at], nodes, &mut used)?;
    let through = copy_blocks(saved, &blocks[start..head_at], nodes, &mut used)??;
    let mut root = append_node(nodes, &mut used, WeaveNode::Parallel([head_node, through]))?;
    if let Some(prior) = prior {
        root = append_node(nodes, &mut used, WeaveNode::Sequence([prior, root]))?;
    }
    if let Some(after) = copy_blocks(saved, &blocks[head_at + 1..], nodes, &mut used)? {
        root = append_node(nodes, &mut used, WeaveNode::Sequence([root, after]))?;
    }
    (root == used.checked_sub(1)? && used == node_count).then_some(used)
}
