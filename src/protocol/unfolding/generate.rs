//! Enumerate source-typed finite derivations in caller-owned storage.
//!
//! Every child occupies a contiguous postorder interval. Shared derivations
//! have an equivalent tree, so this covers the unfolding grammar without
//! enumerating arbitrary DAG references or unrelated source constructors.
use super::{Head, InsertPart, Layout, Protocol, Region, Unfold, get, insertion_part, put};
use crate::Capture;
use hibana::runtime::tap;

/// Prefer one source body per observed visit. Arrival order supplies reset hints
/// for the candidate only. Independent actors may have crossed a cut at different
/// times, so the complete execution still needs checking.
pub(crate) fn observed_seed<'r>(
    protocol: Protocol<'_>,
    (captures, records): (
        &[Capture<'r>],
        impl ExactSizeIterator<Item = &'r tap::TapEvent> + Clone,
    ),
    session: u32,
    pooled_only: bool,
    steps: &mut [Unfold],
    workspace: &mut [usize],
    sizes: &mut [usize],
) -> Option<usize> {
    observed_seed_with_prefix_overlap(
        protocol,
        (captures, records),
        session,
        (pooled_only, false),
        steps,
        workspace,
        sizes,
    )
}

/// An additional single-producer prefix proposal. The observed body count is
/// unchanged. A continuation with no later commit need not precede every
/// retained visit; the complete path/execution checker still decides.
pub(crate) fn prefix_overlap_seed<'r>(
    protocol: Protocol<'_>,
    evidence: (
        &[Capture<'r>],
        impl ExactSizeIterator<Item = &'r tap::TapEvent> + Clone,
    ),
    session: u32,
    steps: &mut [Unfold],
    workspace: &mut [usize],
    sizes: &mut [usize],
) -> Option<usize> {
    observed_seed_with_prefix_overlap(
        protocol,
        evidence,
        session,
        (true, true),
        steps,
        workspace,
        sizes,
    )
}

fn observed_seed_with_prefix_overlap<'r>(
    protocol: Protocol<'_>,
    (captures, records): (
        &[Capture<'r>],
        impl ExactSizeIterator<Item = &'r tap::TapEvent> + Clone,
    ),
    session: u32,
    (pooled_only, prefix_overlap): (bool, bool),
    steps: &mut [Unfold],
    workspace: &mut [usize],
    sizes: &mut [usize],
) -> Option<usize> {
    if pooled_only && captures.len() != 1
        || steps.is_empty()
        || !records.clone().any(|event| {
            event.id() == tap::SCOPE_REENTRY && event.arg0() == session && event.arg1() >> 29 == 1
        })
    {
        return None;
    }
    let layout = Layout::checked(protocol);
    let capacity = steps.len();
    let (frames, rest) = workspace.split_at_mut(5 * capacity);
    let (first, rest) = rest.split_at_mut(capacity);
    let (starts, rest) = rest.split_at_mut(capacity);
    let (ends, cut_counts) = rest.split_at_mut(capacity);
    put(
        frames,
        0,
        Region {
            start: 0,
            end: layout.sources.len(),
            first: 0,
            last: layout.scopes.len(),
            rolled: false,
        },
    );
    frames[4] = 0;
    starts[0] = 0;
    ends[0] = records.len();
    let mut depth = 0;
    let mut output = 0;
    let mut returned = None;
    loop {
        let region = layout.canonical(protocol, get(frames, depth));
        let head = layout.head(protocol, region)?;
        let phase = frames[5 * depth + 4];
        let start = starts[depth];
        let end = ends[depth];
        let compact = phase == 0
            && protocol.records
                [layout.scopes.start + region.first..layout.scopes.start + region.last]
                .iter()
                .all(|marker| marker.causal_key() >> 13 != 1);
        let append = |step, output: &mut usize, steps: &mut [Unfold], sizes: &mut [usize]| {
            let size = match step {
                Unfold::Source | Unfold::Dormant => region.end - region.start,
                Unfold::Once(body)
                | Unfold::Between {
                    earlier: body,
                    resume: None,
                    ..
                } => sizes[body],
                Unfold::Sequence([a, b])
                | Unfold::Parallel([a, b])
                | Unfold::Choice([a, b])
                | Unfold::More([a, b])
                | Unfold::After {
                    earlier: a,
                    next: b,
                    ..
                }
                | Unfold::Before {
                    earlier: a,
                    next: b,
                    ..
                }
                | Unfold::Between {
                    earlier: a,
                    resume: Some((_, b)),
                    ..
                }
                | Unfold::Alongside {
                    earlier: a,
                    next: b,
                    ..
                } => sizes[a].checked_add(sizes[b])?,
                _ => unreachable!("observed source constructor"),
            };
            let at = *output;
            *steps.get_mut(at)? = step;
            sizes[at] = size;
            *output += 1;
            Some(at)
        };
        let mut descend = None;
        returned = match (phase, head) {
            (0, _) if compact => Some(append(Unfold::Source, &mut output, steps, sizes)?),
            (0, Head::Message) => Some(append(Unfold::Source, &mut output, steps, sizes)?),
            (
                0 | 1,
                Head::Sequence(children) | Head::Parallel(children) | Head::Choice(_, children),
            ) => {
                if phase == 1 {
                    first[depth] = returned.take()?;
                }
                // A late roll visit can refer to the complete continuation.
                // Emit sequence continuations before building their left roll.
                let child = if matches!(head, Head::Sequence(_)) {
                    children[1 - phase]
                } else {
                    children[phase]
                };
                descend = Some((child, start, end));
                None
            }
            // A repeated left child can already include the repeated right
            // child when one actor entered their visits in interleaved order.
            (2, Head::Sequence([left, _]))
                if matches!(
                    layout.head(protocol, layout.canonical(protocol, left)),
                    Some(Head::Roll(_))
                ) && matches!(
                    steps[returned?],
                    Unfold::Before { .. } | Unfold::After { .. }
                ) =>
            {
                returned.take()
            }
            (2, Head::Sequence(_) | Head::Parallel(_) | Head::Choice(_, _)) => {
                let mut children = [first[depth], returned.take()?];
                if matches!(head, Head::Sequence(_)) {
                    children.swap(0, 1);
                }
                let step = match head {
                    Head::Sequence([left, right]) => {
                        let left = layout.canonical(protocol, left);
                        let [last, continuation] = children;
                        let cut = if !cut_counts.is_empty()
                            && let Unfold::More([prefix, body_step]) = steps[last]
                            && let Some(Head::Roll(body)) = layout.head(protocol, left)
                        {
                            let retained =
                                protocol.records[layout.scopes.start + body.first - 1].causal_key();
                            let visit = more_visit(steps, last);
                            let scope = [0, sizes[continuation]];
                            normalize_parallel_cut(
                                (protocol, right, continuation, scope),
                                (
                                    records.clone().skip(start).take(end - start),
                                    session,
                                    retained,
                                    visit,
                                    captures.len() == 1,
                                    pooled_only,
                                ),
                                (steps, sizes, &mut output, Some(last)),
                                (cut_counts, &mut frames[5 * (depth + 1)..]),
                            )
                            .map(|(right, placement)| {
                                (retained, prefix, body_step, right, placement)
                            })
                        } else {
                            None
                        };
                        let split = if cut.is_none()
                            && matches!(steps[children[0]], Unfold::More(_))
                            && let Some(Head::Roll(body)) = layout.head(protocol, left)
                        {
                            let key =
                                protocol.records[layout.scopes.start + body.first - 1].causal_key();
                            resumed_visits(
                                records.clone().skip(start).take(end - start),
                                session,
                                key,
                                body,
                                right,
                                prefix_overlap,
                            )
                            .map(|placement| (key, placement))
                        } else {
                            None
                        };
                        if let Some((retained, prefix, body_step, right, (branches, through))) = cut
                        {
                            let sequence = Unfold::Sequence([prefix, right]);
                            let earlier = if right == continuation {
                                steps[last] = sequence;
                                sizes[last] = sizes[prefix].checked_add(sizes[right])?;
                                last
                            } else {
                                append(sequence, &mut output, steps, sizes)?
                            };
                            let next = append(Unfold::Once(body_step), &mut output, steps, sizes)?;
                            let position = |event| sizes[prefix] + event;
                            Unfold::Between {
                                earlier,
                                resume: Some((retained, next)),
                                branches: branches.map(position),
                                through: through.map(position),
                            }
                        } else if let Some((retained, ResumedVisits::After(visits))) = split {
                            // The continuation was emitted first. Use the extra More nodes
                            // for the sequence and preceding After steps in postorder.
                            let [mut visit, continuation] = children;
                            let Unfold::More([_, last_body]) = steps[visit] else {
                                return None;
                            };
                            let last_visit = visit;
                            for index in 0..visits {
                                let Unfold::More([prior, _]) = steps[visit] else {
                                    return None;
                                };
                                sizes[visit] = sizes[prior].checked_add(sizes[continuation])?;
                                steps[visit] = if index + 1 == visits {
                                    Unfold::Sequence([prior, continuation])
                                } else {
                                    let Unfold::More([_, previous_body]) = steps[prior] else {
                                        return None;
                                    };
                                    Unfold::After {
                                        retained,
                                        earlier: prior,
                                        next: previous_body,
                                    }
                                };
                                visit = prior;
                            }
                            Unfold::After {
                                retained,
                                earlier: last_visit,
                                next: last_body,
                            }
                        } else if let Some((retained, ResumedVisits::Alongside(visits))) = split {
                            // Split the existing roll chain at the observed crossing.
                            // Both halves retain the actual nested bodies for their visits.
                            let [suffix, continuation] = children;
                            let mut first_late = suffix;
                            for _ in 1..visits {
                                let Unfold::More([prior, _]) = steps[first_late] else {
                                    return None;
                                };
                                first_late = prior;
                            }
                            let Unfold::More([prefix, body]) = steps[first_late] else {
                                return None;
                            };
                            steps[first_late] = Unfold::Once(body);
                            let mut visit = suffix;
                            loop {
                                sizes[visit] -= sizes[prefix];
                                if visit == first_late {
                                    break;
                                }
                                let Unfold::More([prior, _]) = steps[visit] else {
                                    unreachable!()
                                };
                                visit = prior;
                            }
                            let earlier = append(
                                Unfold::Sequence([prefix, continuation]),
                                &mut output,
                                steps,
                                sizes,
                            )?;
                            Unfold::Alongside {
                                retained,
                                earlier,
                                next: suffix,
                                focus: [sizes[prefix], sizes[earlier]],
                            }
                        } else {
                            Unfold::Sequence(children)
                        }
                    }
                    Head::Parallel(_) => Unfold::Parallel(children),
                    Head::Choice(_, _) => Unfold::Choice(children),
                    _ => unreachable!(),
                };
                Some(append(step, &mut output, steps, sizes)?)
            }
            (phase, Head::Roll(body)) => {
                // Head::Roll is a real source marker in this traversal. The
                // candidate does not introduce synthetically rolled regions.
                let key = protocol.records[layout.scopes.start + body.first - 1].causal_key();
                let is_reset = |event: &tap::TapEvent| {
                    event.id() == tap::SCOPE_REENTRY
                        && event.arg0() == session
                        && event.arg1() >> 16 == u32::from(key)
                };
                if phase == 0 {
                    first[depth] = usize::MAX;
                    let cut = records
                        .clone()
                        .skip(start)
                        .take(end - start)
                        .position(is_reset)
                        .map_or(end, |offset| start + offset);
                    descend = Some((body, start, cut));
                    None
                } else {
                    let body_step = returned.take()?;
                    let earlier = first[depth];
                    let sibling = || {
                        let parent = depth.checked_sub(1)?;
                        if earlier == usize::MAX || frames[5 * parent + 4] != 2 {
                            return None;
                        }
                        let parent_region = layout.canonical(protocol, get(frames, parent));
                        let Head::Sequence([_, right]) = layout.head(protocol, parent_region)?
                        else {
                            return None;
                        };
                        let right = layout.canonical(protocol, right);
                        let Head::Roll(right_body) = layout.head(protocol, right)? else {
                            return None;
                        };
                        let continuation = first[parent];
                        if !matches!(steps[continuation], Unfold::More(_)) {
                            return None;
                        }
                        let scope = protocol.records[layout.scopes.start + right_body.first - 1]
                            .causal_key();
                        let focus = following_roll_visit(
                            records.clone().skip(start).take(end - start),
                            session,
                            starts[depth + 1] - start,
                            (scope, right_body),
                            (continuation, steps, sizes),
                        )?;
                        Some((continuation, focus))
                    };
                    let step = if earlier == usize::MAX {
                        Unfold::Once(body_step)
                    } else if let Some((right, focus)) = sibling() {
                        let prior = if matches!(steps[earlier], Unfold::More(_) | Unfold::Once(_)) {
                            append(
                                Unfold::Sequence([earlier, right]),
                                &mut output,
                                steps,
                                sizes,
                            )?
                        } else {
                            earlier
                        };
                        if let Some(span) = focus {
                            let left_width = sizes[prior] - sizes[right];
                            let next = append(Unfold::Once(body_step), &mut output, steps, sizes)?;
                            Unfold::Before {
                                retained: key,
                                earlier: prior,
                                next,
                                focus: span.map(|x| left_width + x),
                            }
                        } else {
                            Unfold::After {
                                retained: key,
                                earlier: prior,
                                next: body_step,
                            }
                        }
                    } else {
                        Unfold::More([earlier, body_step])
                    };
                    let roll = append(step, &mut output, steps, sizes)?;
                    let next = ends[depth + 1];
                    if next == end {
                        Some(roll)
                    } else {
                        first[depth] = roll;
                        let actor = records.clone().nth(next)?.causal_key() >> 8;
                        let cut = records
                            .clone()
                            .skip(next + 1)
                            .take(end - next - 1)
                            .position(|event| is_reset(event) && event.causal_key() >> 8 == actor)
                            .map_or(end, |offset| next + 1 + offset);
                        descend = Some((body, next, cut));
                        None
                    }
                }
            }
            _ => unreachable!("source traversal phase"),
        };
        if let Some((child, start, end)) = descend {
            frames[5 * depth + 4] += 1;
            depth += 1;
            if depth == capacity {
                return None;
            }
            put(frames, depth, child);
            frames[5 * depth + 4] = 0;
            starts[depth] = start;
            ends[depth] = end;
        } else if depth == 0 {
            // A retained roll may be inside the left operand of a sequence.
            // Its enclosing continuation is available only after the root is built.
            return Some(retained_seed(
                protocol,
                captures,
                session,
                pooled_only,
                (steps, output, workspace),
                sizes,
            ));
        } else {
            depth -= 1;
        }
    }
}

// The positions come from checked expanded subtrees. A repeated source
// operation contributes one place per visit, even when its source ID is
// unchanged. Observations nominate a cut; the final checker establishes
// its actor bindings, route choices and execution.
type ParallelPlacement = ([usize; 3], [usize; 2]);

pub(in crate::protocol) const CUT_WORDS_PER_SOURCE: usize = 6;

fn normalize_parallel_cut<'r>(
    (protocol, region, root, scope): (Protocol<'_>, Region, usize, [usize; 2]),
    evidence: (
        impl Iterator<Item = &'r tap::TapEvent> + Clone,
        u32,
        u16,
        usize,
        bool,
        bool,
    ),
    (steps, sizes, output, spare): (&mut [Unfold], &mut [usize], &mut usize, Option<usize>),
    (counts, scratch): (&mut [usize], &mut [usize]),
) -> Option<(usize, ParallelPlacement)> {
    let previous = spare.map(|index| (index, steps[index], sizes[index]));
    let original_output = *output;
    let mut unused = spare;
    let mut at = root;
    let mut best: Option<(usize, usize, ParallelPlacement)> = None;
    while let Some((proof, stack)) =
        scratch.split_at_mut_checked(Protocol::unfolding_workspace_len(&steps[..=at]))
    {
        let Ok(expanded) = protocol.unfolding_region(region, &steps[..=at], proof) else {
            break;
        };
        let placement = observed_parallel_cut(
            expanded,
            scope,
            (
                evidence.0.clone(),
                evidence.1,
                evidence.2,
                evidence.3,
                evidence.4,
                evidence.5,
            ),
            counts,
            stack,
        );
        let mut width = 0;
        if let Some((branches, through)) = placement {
            width = branches[2] - branches[0];
            if best.is_none_or(|(_, _, (previous, _))| width > previous[2] - previous[0]) {
                best = Some((at, *output, (branches, through)));
            }
        }
        if width == scope[1] - scope[0] || steps.len().saturating_sub(*output) <= 3 {
            break;
        }
        let lift = observed_enclosing_choice(
            expanded,
            scope,
            at,
            width,
            evidence.5,
            (evidence.0.clone(), evidence.1, evidence.2),
            stack,
        );
        let Some(step) = lift.or({
            placement.map(|(branches, through)| Unfold::Between {
                earlier: at,
                resume: None,
                branches,
                through,
            })
        }) else {
            break;
        };
        // A cut exposes a sequence boundary for an enclosing parallel cut.
        // Lifting a choice lets the same arm enclose both parts of that cut.
        let slot = if let Some(slot) = unused.take() {
            slot
        } else {
            let slot = *output;
            *output += 1;
            slot
        };
        steps[slot] = step;
        sizes[slot] = sizes[at];
        at = slot;
    }
    *output = best.map_or(original_output, |(_, used, _)| used);
    if best.is_none_or(|(candidate, _, _)| candidate == root)
        && let Some((slot, step, count)) = previous
    {
        steps[slot] = step;
        sizes[slot] = count;
    }
    best.map(|(candidate, _, placement)| (candidate, placement))
}

fn observed_enclosing_choice<'r>(
    expanded: super::Unfolded<'_, '_>,
    span: [usize; 2],
    earlier: usize,
    minimum_width: usize,
    pooled_only: bool,
    (records, session, retained): (impl Iterator<Item = &'r tap::TapEvent> + Clone, u32, u16),
    stack: &mut [usize],
) -> Option<Unfold> {
    let mut pending = 2;
    stack.get_mut(..pending)?.copy_from_slice(&span);
    while pending != 0 {
        pending -= 2;
        let [start, end] = [stack[pending], stack[pending + 1]];
        if end - start <= minimum_width {
            continue;
        }
        let (kind, split) = expanded.parts([start, end])?;
        if matches!(kind, super::NodeKind::Parallel | super::NodeKind::Sequence) {
            for (choice_on_right, branch) in [(false, [start, split]), (true, [split, end])] {
                let Some((super::NodeKind::Choice(scope, fixed), choice_split)) =
                    expanded.parts(branch)
                else {
                    continue;
                };
                let bounds = expanded.protocol().scope(scope)?;
                let source_split = bounds.split?;
                let mut selected = 0;
                let mut before = false;
                let mut after = false;
                let mut reset = false;
                for row in records.clone().filter(|row| row.arg0() == session) {
                    if row.id() == tap::SCOPE_REENTRY && row.arg1() >> 16 == u32::from(retained) {
                        reset |= before;
                    }
                    if row.arg1() >> 16 == u32::from(scope) && row.id() == tap::ROUTE_ARM_SELECTION
                    {
                        selected |= 1 << (row.arg1() & 1);
                    }
                    let origin = u32::from(row.arg1() as u16);
                    if matches!(
                        row.id(),
                        tap::ENDPOINT_SEND | tap::ENDPOINT_RECV | tap::ENDPOINT_SESSION
                    ) && (bounds.start..bounds.end).contains(&origin)
                    {
                        // A committed operation also identifies its original
                        // arm when that choice emitted no selection record.
                        selected |= 1 << usize::from(origin >= source_split);
                        if reset {
                            after = true;
                        } else {
                            before = true;
                        }
                    }
                }
                let right = match selected {
                    1 => false,
                    2 => true,
                    _ => continue,
                };
                if before && after && fixed.is_none_or(|arm| arm == right) {
                    // The independent LiftChoice checker rejects a sibling
                    // containing another visit of this same source choice.
                    // Skip that unusable proposal and keep searching for a
                    // separated choice in the pooled candidate.
                    let sibling = if choice_on_right {
                        start..split
                    } else {
                        split..end
                    };
                    if pooled_only
                        && sibling.into_iter().any(|event| {
                            expanded.origin(event).is_some_and(|origin| {
                                (bounds.start..bounds.end).contains(&u32::from(origin))
                            })
                        })
                    {
                        continue;
                    }
                    return Some(Unfold::LiftChoice {
                        earlier,
                        parent: [start, split, end],
                        choice_split,
                        scope,
                        choice_on_right,
                        right,
                    });
                }
            }
        }
        if kind != super::NodeKind::Message {
            stack
                .get_mut(pending..pending + 4)?
                .copy_from_slice(&[split, end, start, split]);
            pending += 4;
        }
    }
    None
}

fn observed_parallel_cut<'r>(
    expanded: super::Unfolded<'_, '_>,
    scope: [usize; 2],
    (records, session, retained, visit, single_producer, pooled_only): (
        impl Iterator<Item = &'r tap::TapEvent> + Clone,
        u32,
        u16,
        usize,
        bool,
        bool,
    ),
    counts: &mut [usize],
    stack: &mut [usize],
) -> Option<ParallelPlacement> {
    let reset = |row: &&tap::TapEvent| {
        row.arg0() == session
            && row.id() == tap::SCOPE_REENTRY
            && row.arg1() >> 16 == u32::from(retained)
    };
    let rank = visit.checked_sub(1)?;
    let mut tested = [0u64; 4];
    let mut widest: Option<ParallelPlacement> = None;
    // Reentry ranks are local to each actor. Within a single producer's
    // stream, operations by its other actors can also nominate the cut.
    // Across producers, arrival order alone cannot merge their counts.
    for row in records.clone().filter(reset) {
        let actor = row.causal_key() >> 8;
        let word = &mut tested[usize::from(actor / 64)];
        let bit = 1u64 << (actor % 64);
        if *word & bit != 0 {
            continue;
        }
        *word |= bit;
        let Some(position) = records
            .clone()
            .enumerate()
            .filter_map(|(position, row)| {
                (reset(&row) && row.causal_key() >> 8 == actor).then_some(position)
            })
            .nth(rank)
        else {
            continue;
        };
        let pooled = if single_producer {
            parallel_cut_at_reset(
                expanded,
                scope,
                (records.clone(), session, None, position),
                counts,
                stack,
            )
        } else {
            None
        };
        if let Some(placement @ (branches, _)) = pooled.or_else(|| {
            // Keep the pooled proposal's complete prefix/suffix demands.
            // The original seed still tries the actor-local fallback.
            if pooled_only {
                return None;
            }
            parallel_cut_at_reset(
                expanded,
                scope,
                (records.clone(), session, Some(actor), position),
                counts,
                stack,
            )
        }) {
            let width = branches[2] - branches[0];
            if widest.is_none_or(|(prior, _)| prior[2] - prior[0] < width) {
                widest = Some(placement);
            }
            if width == scope[1] - scope[0] {
                break;
            }
        }
    }
    widest
}

fn parallel_cut_at_reset<'r>(
    expanded: super::Unfolded<'_, '_>,
    scope: [usize; 2],
    (records, session, actor, cut): (
        impl Iterator<Item = &'r tap::TapEvent> + Clone,
        u32,
        Option<u16>,
        usize,
    ),
    counts: &mut [usize],
    stack: &mut [usize],
) -> Option<ParallelPlacement> {
    let origins = Layout::checked(expanded.protocol()).sources.len();
    let (minimum_prefix, rest) = counts
        .get_mut(..CUT_WORDS_PER_SOURCE * origins)?
        .split_at_mut(origins);
    let (minimum_suffix, rest) = rest.split_at_mut(origins);
    let (local_prefix, rest) = rest.split_at_mut(origins);
    let (local_suffix, rest) = rest.split_at_mut(origins);
    let (prefixes, total) = rest.split_at_mut(origins);
    minimum_prefix.fill(0);
    minimum_suffix.fill(0);
    // A visit supplies one position for each direction. The same position
    // can account for both a send and a receive at the observing actor.
    // The strongest bound per origin is therefore the maximum over kinds.
    for direction in [
        tap::ENDPOINT_SEND,
        tap::ENDPOINT_RECV,
        tap::ENDPOINT_SESSION,
    ] {
        prefixes.fill(0);
        total.fill(0);
        for (position, row) in records.clone().enumerate() {
            if row.arg0() == session
                && row.id() == direction
                && actor.is_none_or(|actor| row.causal_key() >> 8 == actor)
            {
                let side = if position < cut {
                    &mut *prefixes
                } else {
                    &mut *total
                };
                if let Some(count) = side.get_mut(usize::from(row.arg1() as u16)) {
                    *count += 1;
                }
            }
        }
        for origin in 0..origins {
            minimum_prefix[origin] = minimum_prefix[origin].max(prefixes[origin]);
            let observed = if actor.is_none() {
                prefixes[origin] + total[origin]
            } else {
                total[origin]
            };
            minimum_suffix[origin] = minimum_suffix[origin].max(observed);
        }
    }
    if actor.is_none() {
        // A send and its receive can straddle the cut. Count the whole
        // occurrence once, assigning the already observed part to the prefix.
        for (suffix, prefix) in minimum_suffix.iter_mut().zip(minimum_prefix.iter()) {
            *suffix -= prefix;
        }
    }
    let mut pending = 2;
    stack.get_mut(..pending)?.copy_from_slice(&scope);
    while pending != 0 {
        pending -= 2;
        let [start, end] = [stack[pending], stack[pending + 1]];
        let (kind, split) = expanded.parts([start, end])?;
        if kind == super::NodeKind::Parallel {
            local_prefix.fill(0);
            local_suffix.fill(0);
            total.fill(0);
            for place in 0..start {
                local_prefix[usize::from(expanded.origin(place)?)] += 1;
            }
            for place in start..end {
                total[usize::from(expanded.origin(place)?)] += 1;
            }
            for place in end..expanded.event_count() {
                local_suffix[usize::from(expanded.origin(place)?)] += 1;
            }
            // Restrict the first and last observed occurrence ranks to
            // this subtree. Other copies can already supply earlier or
            // later observations of the same compiled operation.
            for (origin, &available) in total.iter().enumerate() {
                local_prefix[origin] = minimum_prefix[origin]
                    .saturating_sub(local_prefix[origin])
                    .min(available);
                local_suffix[origin] = minimum_suffix[origin]
                    .saturating_sub(local_suffix[origin])
                    .min(available);
            }
            let mut early = false;
            let mut late = false;
            let fits = total.iter().enumerate().all(|(origin, &count)| {
                if count == 0 {
                    return true;
                }
                let before = local_prefix[origin];
                let after = local_suffix[origin];
                early |= before != 0;
                late |= after != 0;
                before <= count && after <= count - before
            });
            if fits && early && late {
                let arm_cuts = |a, b| {
                    core::iter::successors(Some(a), move |&previous| {
                        (previous < b).then(|| {
                            expanded
                                .sequence_boundary_after([a, b], previous)
                                .unwrap_or(b)
                        })
                    })
                };
                for left in arm_cuts(start, split) {
                    for right in arm_cuts(split, end) {
                        if (left == start && right == split) || (left == split && right == end) {
                            continue;
                        }
                        prefixes.fill(0);
                        for place in (start..left).chain(split..right) {
                            prefixes[usize::from(expanded.origin(place)?)] += 1;
                        }
                        if total.iter().enumerate().all(|(origin, &count)| {
                            count == 0
                                || (local_prefix[origin] <= prefixes[origin]
                                    && local_suffix[origin] <= count - prefixes[origin])
                        }) && cut_choice_capacity(
                            expanded,
                            ([start, split, end], [left, right]),
                            [local_prefix, local_suffix],
                            &mut stack[pending..],
                        )? {
                            return Some(([start, split, end], [left, right]));
                        }
                    }
                }
            }
        }
        if kind != super::NodeKind::Message {
            stack
                .get_mut(pending..pending + 4)?
                .copy_from_slice(&[split, end, start, split]);
            pending += 4;
        }
    }
    None
}

// Read one actor's observations within this parent visit. The position is
// measured in the original right expansion, including each visit's own body.
/// A cut cannot spend the two arms of one visit on two observed operations.
fn cut_choice_capacity(
    expanded: super::Unfolded<'_, '_>,
    ([start, split, end], [left, right]): ParallelPlacement,
    required: [&[usize]; 2],
    stack: &mut [usize],
) -> Option<bool> {
    let protocol = expanded.protocol();
    let layout = Layout::checked(protocol);
    for choice in &protocol.records[layout.choices] {
        let key = choice.causal_key();
        let scope = protocol.scope(key)?;
        let middle = scope.split? as usize;
        let bounds = [scope.start as usize, middle, scope.end as usize];
        let needs = required.map(|phase| {
            [
                phase[bounds[0]..bounds[1]].iter(),
                phase[bounds[1]..bounds[2]].iter(),
            ]
            .map(|arm| arm.copied().max().unwrap_or(0))
        });
        if !needs.iter().any(|&[left, right]| left != 0 && right != 0)
            || protocol.records[scope.first..scope.last]
                .iter()
                .any(|marker| marker.causal_key() >> 13 == 1)
        {
            continue;
        }
        // Without an inner roll, an operation in either arm occurs at
        // most once per visit of this choice. A selected visit contributes
        // only to its own arm. An open visit can cover either deficit once.
        let mut visits = [[0usize; 3]; 2];
        for (root, cut) in [([start, split], left), ([split, end], right)] {
            let mut pending = 2;
            stack.get_mut(..pending)?.copy_from_slice(&root);
            while pending != 0 {
                pending -= 2;
                let span = [stack[pending], stack[pending + 1]];
                let (kind, split) = expanded.parts(span)?;
                if kind == super::NodeKind::Message {
                    continue;
                }
                if let super::NodeKind::Choice(scope, fixed) = kind {
                    if scope == key {
                        if span[0] < cut && cut < span[1] {
                            return Some(false);
                        }
                        let phase = usize::from(span[0] >= cut);
                        visits[phase][fixed.map_or(0, |right| 1 + usize::from(right))] += 1;
                    }
                    if fixed != Some(true) {
                        stack
                            .get_mut(pending..pending + 2)?
                            .copy_from_slice(&[span[0], split]);
                        pending += 2;
                    }
                    if fixed != Some(false) {
                        stack
                            .get_mut(pending..pending + 2)?
                            .copy_from_slice(&[split, span[1]]);
                        pending += 2;
                    }
                } else {
                    stack
                        .get_mut(pending..pending + 4)?
                        .copy_from_slice(&[span[0], split, split, span[1]]);
                    pending += 4;
                }
            }
        }
        if visits.iter().flatten().any(|&n| n != 0) {
            for ([required_left, required_right], [open, left, right]) in
                needs.into_iter().zip(visits)
            {
                let left = required_left.saturating_sub(left);
                let right = required_right.saturating_sub(right);
                if left > open || right > open - left {
                    return Some(false);
                }
            }
        }
    }
    Some(true)
}

fn following_roll_visit<'r>(
    records: impl Iterator<Item = &'r tap::TapEvent> + Clone,
    session: u32,
    cut: usize,
    (scope, body): (u16, Region),
    (mut right, steps, sizes): (usize, &[Unfold], &[usize]),
) -> Option<Option<[usize; 2]>> {
    let actor = records.clone().nth(cut)?.causal_key() >> 8;
    let same_actor = |row: &tap::TapEvent| row.arg0() == session && row.causal_key() >> 8 == actor;
    let reset = |row: &&tap::TapEvent| {
        same_actor(row) && row.id() == tap::SCOPE_REENTRY && row.arg1() >> 16 == u32::from(scope)
    };
    let prefix = records.clone().take(cut);
    if !prefix.clone().any(|row| {
        same_actor(row)
            && matches!(row.id(), tap::ENDPOINT_SEND | tap::ENDPOINT_RECV)
            && (body.start..body.end).contains(&usize::from(row.arg1() as u16))
    }) {
        return None;
    }
    let last = more_visit(steps, right);
    if records.filter(reset).count() != last {
        return None;
    }
    let next_rank = 1 + prefix.filter(reset).count();
    if next_rank > last {
        return Some(None);
    }
    for rank in (next_rank..=last).rev() {
        let Unfold::More([prior, _]) = steps[right] else {
            return None;
        };
        if rank == next_rank {
            return Some(Some([sizes[prior], sizes[right]]));
        }
        right = prior;
    }
    unreachable!()
}

enum ResumedVisits {
    Alongside(usize),
    After(usize),
}

// The first resetting actor's observations suggest a placement. The final
// execution check establishes legality.
fn resumed_visits<'r>(
    records: impl Iterator<Item = &'r tap::TapEvent> + Clone,
    session: u32,
    key: u16,
    body: Region,
    continuation: Region,
    prefix_overlap: bool,
) -> Option<ResumedVisits> {
    let reset =
        |row: &tap::TapEvent| row.id() == tap::SCOPE_REENTRY && row.arg1() >> 16 == u32::from(key);
    let first = records
        .clone()
        .find(|row| row.arg0() == session && reset(row))?;
    let actor = first.causal_key() >> 8;
    let committed_in = |row: &tap::TapEvent, region: Region| {
        row.arg0() == session
            && super::super::execution::committed(*row)
            && (region.start..region.end).contains(&usize::from(row.arg1() as u16))
    };
    let mut crossed = false;
    let mut first_resume = None;
    let mut last_continuation = None;
    let mut visits = 0;
    for (position, row) in records.clone().enumerate() {
        if committed_in(row, continuation) {
            last_continuation = Some(position);
            crossed |= row.causal_key() >> 8 == actor;
        } else if crossed && row.arg0() == session && row.causal_key() >> 8 == actor && reset(row) {
            first_resume.get_or_insert(position);
            visits += 1;
        }
    }
    if crossed {
        // The original seed keeps all earlier observed continuation work
        // before the resumed visits. A later prefix proposal may instead leave
        // the same continuation beside them. The unchanged source/path checker
        // rejects overlapping resource uses and the execution checker still
        // requires every recorded operation to have its exact occurrence.
        return Some(if last_continuation? < first_resume? && !prefix_overlap {
            ResumedVisits::After(visits)
        } else {
            ResumedVisits::Alongside(visits)
        });
    }

    // A different participant can start the continuation using its earlier
    // visit while this actor independently revisits the body. Place surplus
    // visits after that continuation in the source witness. Actual operation
    // order is still checked against each actor's prefix.
    let at = records
        .clone()
        .position(|row| committed_in(row, continuation))?;
    let peer = records.clone().nth(at)?.causal_key() >> 8;
    if !records
        .clone()
        .take(at)
        .any(|row| row.causal_key() >> 8 == peer && committed_in(row, body))
    {
        return None;
    }
    let reset_by = |who| {
        move |row: &&tap::TapEvent| {
            row.arg0() == session && row.causal_key() >> 8 == who && reset(row)
        }
    };
    let prior_peer = records.clone().take(at).filter(reset_by(peer)).count();
    let later = records
        .filter(reset_by(actor))
        .count()
        .saturating_sub(prior_peer);
    (later != 0).then_some(ResumedVisits::After(later))
}

/// A cheap first candidate for common, uniformly repeated bodies. Counts only
/// guide construction: they never establish a visit or bypass checking. The
/// exhaustive source-typed search still follows if this candidate fails.
pub(crate) fn seed(
    protocol: Protocol<'_>,
    captures: &[Capture<'_>],
    session: u32,
    steps: &mut [Unfold],
    workspace: &mut [usize],
) -> Option<usize> {
    let size = source_count_seed(protocol, captures, session, steps, workspace)?;
    let capacity = steps.len();
    Some(retained_seed(
        protocol,
        captures,
        session,
        false,
        (steps, size, &mut workspace[..8 * capacity]),
        &mut [],
    ))
}

/// Preserve the original source constructors while proposing visit counts from
/// genuine send publications and receives. Nullable weaving needs this form as
/// well as the existing retained-insertion preference. No poll creates a visit,
/// and this is only a proposal to the unchanged independent full checker.
pub(crate) fn source_count_seed(
    protocol: Protocol<'_>,
    captures: &[Capture<'_>],
    session: u32,
    steps: &mut [Unfold],
    workspace: &mut [usize],
) -> Option<usize> {
    source_count_seed_inner(protocol, captures, session, false, steps, workspace)
}

/// A separate preference for source-typed hypothetical query visits. The
/// original publication/receive seed remains first. No unavailable audit is
/// added to actual demand, turned into a publication, or used as visit credit.
pub(crate) fn refusal_count_seed(
    protocol: Protocol<'_>,
    captures: &[Capture<'_>],
    session: u32,
    steps: &mut [Unfold],
    workspace: &mut [usize],
) -> Option<usize> {
    if !super::super::prospective::has_unavailable(captures) {
        return None;
    }
    source_count_seed_inner(protocol, captures, session, true, steps, workspace)
}

// A producer's actual query may need an uncommitted original roll copy after
// the last visit known to that same actor. Repeated refusals propose the same
// copy. Only the full source/capture checker can establish its invocation.
fn query_visit_preference(
    layout: &Layout,
    protocol: Protocol<'_>,
    body: Region,
    captures: &[Capture<'_>],
    session: u32,
) -> Option<usize> {
    let marker = body.first.checked_sub(1)?;
    let roll = protocol
        .records
        .get(layout.scopes.start + marker)?
        .causal_key();
    if roll >> 13 != 1 {
        return None;
    }
    let mut preferred = 0;
    for capture in captures {
        for (at, query) in capture.records().iter().enumerate() {
            if query.id() != tap::RESOLVER_AUDIT
                || query.arg0() != session
                || query.causal_key() as u8 != 254
            {
                continue;
            }
            let Some(guard) = protocol.scope((query.arg1() >> 16) as u16) else {
                continue;
            };
            if (guard.start as usize) < body.start || guard.end as usize > body.end {
                continue;
            }
            let same_actor = |row: &tap::TapEvent| {
                row.arg0() == session && row.causal_key() >> 8 == query.causal_key() >> 8
            };
            let prior = &capture.records()[..at];
            let known = prior.iter().any(|row| {
                same_actor(row)
                    && super::super::execution::committed(*row)
                    && (body.start..body.end).contains(&usize::from(row.arg1() as u16))
            });
            let visits = if known {
                prior
                    .iter()
                    .filter(|row| {
                        same_actor(row)
                            && row.id() == tap::SCOPE_REENTRY
                            && row.arg1() >> 16 == u32::from(roll)
                    })
                    .count()
                    .checked_add(2)?
            } else {
                1
            };
            preferred = preferred.max(visits);
        }
    }
    Some(preferred)
}

fn source_count_seed_inner(
    protocol: Protocol<'_>,
    captures: &[Capture<'_>],
    session: u32,
    query_preference: bool,
    steps: &mut [Unfold],
    workspace: &mut [usize],
) -> Option<usize> {
    if steps.is_empty() {
        return None;
    }
    let layout = Layout::checked(protocol);
    let capacity = steps.len();
    let (frames, rest) = workspace.split_at_mut(5 * capacity);
    let (factors, rest) = rest.split_at_mut(capacity);
    let (first, rest) = rest.split_at_mut(capacity);
    // This seed may need both observed demand and demand outside nested
    // rolls. Reuse the derivation-rank row, which the seed otherwise leaves
    // untouched. Short temporary storage only declines this preference; the
    // complete derivation enumeration is unchanged.
    let (direct, rest) = rest.split_at_mut(capacity);
    let direct = direct.get_mut(..layout.sources.len())?;
    let (counts, receives) = rest.split_at_mut(layout.sources.len());
    counts.fill(0);
    receives.fill(0);
    for row in captures.iter().flat_map(|c| c.records()) {
        let source = row.arg1() as u16 as usize;
        if row.arg0() == session && source < counts.len() {
            match row.id() {
                tap::ENDPOINT_SEND => counts[source] += 1,
                tap::ENDPOINT_RECV => receives[source] += 1,
                _ => {}
            }
        }
    }
    for (count, received) in counts.iter_mut().zip(receives.iter()) {
        *count = (*count).max(*received);
    }
    let root = Region {
        start: 0,
        end: layout.sources.len(),
        first: 0,
        last: layout.scopes.len(),
        rolled: false,
    };
    put(frames, 0, root);
    frames[4] = 0;
    factors[0] = 1;
    let mut depth = 0;
    let mut output = 0;
    let mut returned = None;
    loop {
        let region = layout.canonical(protocol, get(frames, depth));
        let head = layout.head(protocol, region)?;
        let phase = frames[5 * depth + 4];
        let mut factor = factors[depth];
        if phase == 0 && depth != 0 {
            let parent = layout.canonical(protocol, get(frames, depth - 1));
            if matches!(layout.head(protocol, parent), Some(Head::Choice(_, _))) {
                // An arm may occur in only some enclosing visits. Its
                // nonnested observations guide that arm's divisor; dividing
                // an inner retry by every enclosing visit loses repetitions.
                let (_, anchors) = visits(&layout, protocol, region, counts, 1, receives, direct);
                if anchors != 0 {
                    factor = factor.min(anchors);
                    factors[depth] = factor;
                }
            }
        }
        let append = |step, output: &mut usize, steps: &mut [Unfold]| {
            let slot = *output;
            *steps.get_mut(slot)? = step;
            *output += 1;
            Some(slot)
        };
        let query_visits = if query_preference && phase == 0 {
            match head {
                Head::Roll(body) => {
                    query_visit_preference(&layout, protocol, body, captures, session)?
                        .div_ceil(factor)
                }
                _ => 0,
            }
        } else {
            0
        };
        let compact = phase == 0
            && counts[region.start..region.end]
                .iter()
                .all(|&n| n <= factor)
            && (region.first..region.last).all(|marker| {
                protocol.records[layout.scopes.start + marker].causal_key() >> 13 != 1
            });
        let result = match (phase, head) {
            (0, _) if compact => Some(append(Unfold::Source, &mut output, steps)?),
            (0, Head::Message) => Some(append(Unfold::Source, &mut output, steps)?),
            (
                0,
                Head::Sequence(children) | Head::Parallel(children) | Head::Choice(_, children),
            ) => {
                frames[5 * depth + 4] = 1;
                let child = depth + 1;
                if child >= capacity {
                    return None;
                }
                put(frames, child, layout.canonical(protocol, children[0]));
                frames[5 * child + 4] = 0;
                factors[child] = factor;
                depth = child;
                continue;
            }
            (
                1,
                Head::Sequence(children) | Head::Parallel(children) | Head::Choice(_, children),
            ) => {
                first[depth] = returned.take()?;
                frames[5 * depth + 4] = 2;
                let child = depth + 1;
                if child >= capacity {
                    return None;
                }
                put(frames, child, layout.canonical(protocol, children[1]));
                frames[5 * child + 4] = 0;
                factors[child] = factor;
                depth = child;
                continue;
            }
            (2, Head::Sequence(_) | Head::Parallel(_) | Head::Choice(_, _)) => {
                let children = [first[depth], returned.take()?];
                Some(append(
                    match head {
                        Head::Sequence(_) => Unfold::Sequence(children),
                        Head::Parallel(_) => Unfold::Parallel(children),
                        Head::Choice(_, _) => Unfold::Choice(children),
                        Head::Message | Head::Roll(_) => unreachable!(),
                    },
                    &mut output,
                    steps,
                )?)
            }
            (0, Head::Roll(body))
                if !region.rolled
                    && protocol.records[layout.scopes.start + body.first - 1].arg1() == 8
                    && query_visits == 0
                    && counts[body.start..body.end].iter().all(|&count| count == 0) =>
            {
                // A zero-demand preference is only a candidate. The complete
                // capture checker still rejects any accepted/published/received
                // operation or admission query attributed to this padding.
                // Source remains available in the independent enumeration.
                Some(append(Unfold::Dormant, &mut output, steps)?)
            }
            (0, Head::Roll(body)) => {
                frames[5 * depth + 4] = 1;
                let child = depth + 1;
                if child >= capacity {
                    return None;
                }
                let (visits, _) = visits(&layout, protocol, body, counts, factor, receives, direct);
                let visits = visits.max(query_visits);
                first[depth] = visits;
                put(frames, child, layout.canonical(protocol, body));
                frames[5 * child + 4] = 0;
                factors[child] = factor.checked_mul(visits)?;
                depth = child;
                continue;
            }
            (1, Head::Roll(_)) => {
                let body = returned.take()?;
                let mut earlier = append(Unfold::Once(body), &mut output, steps)?;
                for _ in 1..first[depth] {
                    earlier = append(Unfold::More([earlier, body]), &mut output, steps)?;
                }
                Some(earlier)
            }
            _ => unreachable!("source traversal phase"),
        };
        returned = result;
        if depth == 0 {
            return Some(output);
        }
        depth -= 1;
    }
}

// A producer can observe one actor in a roll, then in its continuation, then
// in the roll again. Counts alone put every visit before the continuation.
// Prefer checked grafts for its later visits in that case. This only constructs
// a candidate: source placement, selected ownership and every record are still
// checked by the same independent path/execution checks as every other tree.
fn retained_seed(
    protocol: Protocol<'_>,
    captures: &[Capture<'_>],
    session: u32,
    pooled_only: bool,
    (steps, size, workspace): (&mut [Unfold], usize, &mut [usize]),
    proof: &mut [usize],
) -> usize {
    let capacity = steps.len();
    let layout = Layout::checked(protocol);
    let (rows, rest) = workspace.split_at_mut(5 * capacity);
    let (mapped, rest) = rest.split_at_mut(capacity);
    let (counts, rest) = rest.split_at_mut(capacity);
    let (targets, cut_counts) = rest.split_at_mut(capacity);
    let (targets, cut_stack) = targets.split_at_mut(size);
    targets.fill(usize::MAX);
    {
        let Ok(source) = protocol.unfolding(&steps[..size], rows) else {
            return size;
        };
        for parent in 0..size {
            let Unfold::Sequence([left, _]) = steps[parent] else {
                continue;
            };
            let Some(Head::Sequence([region, tail])) =
                layout.head(protocol, get(source.rows, parent))
            else {
                continue;
            };
            let retained = |at: usize| {
                let (key, node, _) = retained_visit(protocol, steps, source.rows, at)?;
                if layout.retained(protocol, region, key)? != node {
                    return None;
                }
                if (at + 1..=left).any(|later| {
                    retained_visit(protocol, steps, source.rows, later)
                        .is_some_and(|(_, later, _)| later == node)
                }) {
                    return None;
                }
                Some((key, node))
            };
            if !(0..=left).filter_map(retained).any(|(_, body)| {
                captures.iter().any(|capture| {
                    // Actor IDs are u8, so each set is exactly 256 bits.
                    let mut inside = [0u64; 4];
                    let mut crossed = [0u64; 4];
                    for record in capture.records() {
                        if record.arg0() != session
                            || !matches!(record.id(), tap::ENDPOINT_SEND | tap::ENDPOINT_RECV)
                        {
                            continue;
                        }
                        let actor = usize::from(record.causal_key() >> 8);
                        let (word, bit) = (actor / 64, 1u64 << (actor % 64));
                        let origin = usize::from(record.arg1() as u16);
                        if body.start <= origin && origin < body.end {
                            if crossed[word] & bit != 0 {
                                return true;
                            }
                            inside[word] |= bit;
                        } else if tail.start <= origin
                            && origin < tail.end
                            && inside[word] & bit != 0
                            && record.id() == tap::ENDPOINT_SEND
                        {
                            // A late incoming continuation can use completion
                            // of an earlier copy. Only an outgoing continuation
                            // followed by new body commits suggests a retained
                            // insertion instead of ordinary repeated copies.
                            crossed[word] |= bit;
                        }
                    }
                    false
                })
            }) {
                continue;
            }
            for (at, target) in targets[..=left].iter_mut().enumerate() {
                if retained(at).is_some() {
                    *target = parent;
                }
            }
        }
    }
    if targets[..size].iter().all(|&parent| parent == usize::MAX) {
        return size;
    }
    // A later crossing does not move earlier visits that the same actors
    // entered before the continuation. This also preserves an existing
    // insertion whose focus was measured after those earlier visits.
    for at in (0..size).rev() {
        let parent = targets[at];
        if parent == usize::MAX {
            continue;
        }
        let (earlier, _) = retained_children(steps, at).expect("identified retained visit");
        let Unfold::Sequence([_, right]) = steps[parent] else {
            unreachable!();
        };
        let (key, body, visit) =
            retained_visit(protocol, steps, rows, at).expect("identified retained visit");
        let tail = get(rows, right);
        if observed_before(
            captures,
            session,
            (key, visit, [body.start, body.end]),
            (key, 0, [tail.start, tail.end]),
        ) == Some(true)
        {
            targets[at] = usize::MAX;
        }
        if retained_visit(protocol, steps, rows, earlier)
            .is_some_and(|(_, region, _)| region == body)
        {
            targets[earlier] = parent;
        }
    }
    // Keep the original candidate intact until its replacement fits. The same
    // caller storage holds the new postorder tree and the remapping; no source
    // AST, task state or additional permission representation is introduced.
    let append = |step, count, output: &mut usize, steps: &mut [Unfold], counts: &mut [usize]| {
        let at = *output;
        *steps.get_mut(at)? = step;
        counts[at] = count;
        *output += 1;
        Some(at)
    };
    let mut output = size;
    for at in 0..size {
        if targets[at] != usize::MAX {
            let (earlier, _) = retained_children(steps, at).expect("identified retained visit");
            mapped[at] = mapped[earlier];
            continue;
        }
        let mut step = steps[at];
        let has_focus = matches!(
            step,
            Unfold::Before { .. } | Unfold::Alongside { .. } | Unfold::Between { .. }
        );
        let count = match &mut step {
            Unfold::Source | Unfold::Dormant => rows[5 * at + 4],
            Unfold::Once(body) => {
                *body = mapped[*body];
                counts[*body]
            }
            Unfold::Sequence([a, b])
            | Unfold::Parallel([a, b])
            | Unfold::Choice([a, b])
            | Unfold::More([a, b])
            | Unfold::Independent([a, b])
            | Unfold::After {
                earlier: a,
                next: b,
                ..
            }
            | Unfold::Before {
                earlier: a,
                next: b,
                ..
            }
            | Unfold::Between {
                earlier: a,
                resume: Some((_, b)),
                ..
            }
            | Unfold::Alongside {
                earlier: a,
                next: b,
                ..
            } => {
                // Focus coordinates refer to the earlier expansion. Keep the
                // original candidate if moving a visit changes its extent.
                if has_focus && counts[mapped[*a]] != rows[5 * *a + 4] {
                    return size;
                }
                *a = mapped[*a];
                *b = mapped[*b];
                let Some(count) = counts[*a].checked_add(counts[*b]) else {
                    return size;
                };
                count
            }
            Unfold::Between {
                earlier,
                resume: None,
                ..
            }
            | Unfold::LiftChoice { earlier, .. } => {
                if counts[mapped[*earlier]] != rows[5 * *earlier + 4] {
                    return size;
                }
                *earlier = mapped[*earlier];
                counts[*earlier]
            }
        };
        let Some(node) = append(step, count, &mut output, steps, counts) else {
            return size;
        };
        mapped[at] = node;
        let Unfold::Sequence([_, right]) = steps[at] else {
            continue;
        };
        let continuation = get(rows, right);
        while let Some(retained) = (0..at)
            .filter(|&index| targets[index] == at)
            .min_by(|&a, &b| {
                let visit = |index| {
                    let (key, region, visit) = retained_visit(protocol, steps, rows, index)
                        .expect("identified retained visit");
                    (key, visit, [region.start, region.end])
                };
                observed_before(captures, session, visit(a), visit(b))
                    .map(|before| {
                        if before {
                            core::cmp::Ordering::Less
                        } else {
                            core::cmp::Ordering::Greater
                        }
                    })
                    .unwrap_or_else(|| a.cmp(&b))
            })
        {
            targets[retained] = usize::MAX;
            let (_, body) = retained_children(steps, retained).expect("identified retained visit");
            let (key, region, visit) =
                retained_visit(protocol, steps, rows, retained).expect("identified retained visit");
            let count = counts[mapped[body]];
            let normalized = if !cut_counts.is_empty() && (mapped[at] == node || pooled_only) {
                // Previous grafts stay inside this continuation. Keep its
                // unchanged left boundary but include every already inserted
                // body when proposing the next cut in the pooled candidate.
                let current = mapped[at];
                let scope = [counts[node] - counts[mapped[right]], counts[current]];
                captures.iter().find_map(|capture| {
                    normalize_parallel_cut(
                        (protocol, get(rows, at), current, scope),
                        (
                            capture.records().iter(),
                            session,
                            key,
                            visit,
                            true,
                            pooled_only,
                        ),
                        (steps, counts, &mut output, None),
                        (cut_counts, proof),
                    )
                })
            } else {
                None
            };
            let relocate = |mut event: usize| {
                event += counts[node] - counts[mapped[right]];
                for &graft in &steps[node + 1..mapped[at] + 1] {
                    match graft {
                        Unfold::Alongside { next, focus, .. }
                        | Unfold::Before { next, focus, .. }
                            if event >= focus[0] =>
                        {
                            event += counts[next]
                        }
                        Unfold::Between {
                            resume,
                            branches,
                            through,
                            ..
                        } => {
                            event = super::ParallelCut {
                                branches,
                                through,
                                added: resume.map_or(0, |(_, next)| counts[next]),
                            }
                            .relocate(event);
                        }
                        Unfold::LiftChoice {
                            parent,
                            choice_split,
                            choice_on_right,
                            right,
                            ..
                        } => {
                            event = super::LiftedChoice::new(
                                parent,
                                choice_split,
                                choice_on_right,
                                right,
                            )
                            .relocate(event);
                        }
                        _ => (),
                    }
                }
                event
            };
            let cut = normalized.or_else(|| {
                (counts[mapped[right]] == rows[5 * right + 4])
                    .then(|| super::Unfolded {
                        protocol,
                        steps: &steps[..=right],
                        rows: &rows[..5 * (right + 1)],
                    })
                    .and_then(|expanded| {
                        captures.iter().find_map(|capture| {
                            let (branches, through) = observed_parallel_cut(
                                expanded,
                                [0, expanded.event_count()],
                                (
                                    capture.records().iter(),
                                    session,
                                    key,
                                    visit,
                                    true,
                                    pooled_only,
                                ),
                                cut_counts,
                                cut_stack,
                            )?;
                            let [start, _, end] = branches;
                            let placed = relocate(start);
                            // A prior graft may have split this very subtree. Its old
                            // coordinates then cannot name a whole parallel subtree.
                            (start..end)
                                .all(|event| relocate(event) == placed + (event - start))
                                .then(|| {
                                    let coordinate = |event| placed + (event - start);
                                    (
                                        mapped[at],
                                        (branches.map(coordinate), through.map(coordinate)),
                                    )
                                })
                        })
                    })
            });
            let mut focus = None;
            for pivot in (0..=right).filter(|_| cut.is_none()) {
                let Unfold::More([mut prior, body]) = steps[pivot] else {
                    continue;
                };
                let node = get(rows, pivot);
                if node.rolled {
                    continue;
                }
                let Some(marker) = protocol.records.get(layout.scopes.start + node.first) else {
                    continue;
                };
                if layout.retained(protocol, continuation, marker.causal_key()) != Some(node) {
                    continue;
                }
                // The old More chain identifies the source visit. Find its
                // body in the new tree: a preceding graft can have moved it
                // out of that chain. Shared body proofs need only count the
                // earlier uses of that same proof when locating the body.
                let body = mapped[body];
                let mut rank = 1;
                let mut occurrence = 0;
                while let Unfold::More([previous, earlier_body]) = steps[prior] {
                    rank += 1;
                    occurrence += usize::from(mapped[earlier_body] == body);
                    prior = previous;
                }
                let initial = match steps[prior] {
                    Unfold::Once(initial) => mapped[initial],
                    _ => mapped[prior],
                };
                occurrence += usize::from(initial == body);
                let visits = [(0, initial, 0), (rank, body, occurrence)];
                for &(rank, body, occurrence) in &visits[usize::from(rank != 1)..] {
                    let observed = observed_before(
                        captures,
                        session,
                        (key, visit, [region.start, region.end]),
                        (marker.causal_key(), rank, [node.start, node.end]),
                    );
                    // A same-actor observation takes precedence over a guessed
                    // alignment in an earlier sibling with unrelated actors.
                    if observed.unwrap_or(rank == visit)
                        && let Some(span) =
                            visit_range((steps, counts), (mapped[at], body), occurrence)
                    {
                        let candidate = (observed.is_none(), span);
                        if focus.is_none_or(|current| candidate < current) {
                            focus = Some(candidate);
                        }
                    }
                }
            }
            let mut overlap = None;
            if cut.is_none()
                && focus.is_none()
                && counts[mapped[right]] == continuation.end - continuation.start
            {
                let tail = continuation.start..continuation.end;
                let span = |origin| {
                    let leaf = relocate(origin - continuation.start);
                    [leaf, leaf + 1]
                };
                overlap =
                    overlapping_delivery(captures, session, (key, visit), tail.clone()).map(span);
                if overlap.is_none() {
                    focus = resumed_before_send(captures, session, (key, visit), tail)
                        .map(|origin| (false, span(origin)));
                }
            }
            let step = if let Some((earlier, (branches, through))) = cut {
                let Some(next) = append(
                    Unfold::Once(mapped[body]),
                    count,
                    &mut output,
                    steps,
                    counts,
                ) else {
                    return size;
                };
                Unfold::Between {
                    earlier,
                    resume: Some((key, next)),
                    branches,
                    through,
                }
            } else if let Some((_, focus)) = focus {
                let Some(next) = append(
                    Unfold::Once(mapped[body]),
                    count,
                    &mut output,
                    steps,
                    counts,
                ) else {
                    return size;
                };
                Unfold::Before {
                    retained: key,
                    earlier: mapped[at],
                    next,
                    focus,
                }
            } else if overlap.is_some()
                || observed_before(
                    captures,
                    session,
                    (key, visit, [region.start, region.end]),
                    (key, 0, [continuation.start, continuation.end]),
                ) == Some(true)
            {
                // If one delivery straddles reentry, overlap that message only.
                // Earlier work in the continuation can use the same resource
                // as the repeated body and must retain its source order.
                let Some(focus) = overlap
                    .or_else(|| visit_range((steps, counts), (mapped[at], mapped[right]), 0))
                else {
                    return size;
                };
                let Some(next) = append(
                    Unfold::Once(mapped[body]),
                    count,
                    &mut output,
                    steps,
                    counts,
                ) else {
                    return size;
                };
                Unfold::Alongside {
                    retained: key,
                    earlier: mapped[at],
                    next,
                    focus,
                }
            } else {
                Unfold::After {
                    retained: key,
                    earlier: mapped[at],
                    next: mapped[body],
                }
            };
            let Some(total) = counts[mapped[at]].checked_add(count) else {
                return size;
            };
            let Some(node) = append(step, total, &mut output, steps, counts) else {
                return size;
            };
            mapped[at] = node;
        }
    }
    // Moving a Before may leave its old Once wrapper unused. Retain exactly
    // the new root's proof, reusing the old-to-new map after construction.
    let reachable = &mut mapped[..output - size];
    reachable.fill(usize::MAX);
    reachable[output - size - 1] = 0;
    for index in (size..output).rev() {
        if reachable[index - size] != usize::MAX {
            for_each_child(&mut steps[index], |child| reachable[*child - size] = 0);
        }
    }
    let mut used = 0;
    for index in size..output {
        if reachable[index - size] != usize::MAX {
            let mut step = steps[index];
            for_each_child(&mut step, |child| *child = reachable[*child - size]);
            steps[used] = step;
            reachable[index - size] = used;
            used += 1;
        }
    }
    used
}

pub(super) fn for_each_child(step: &mut Unfold, mut visit: impl FnMut(&mut usize)) {
    match step {
        Unfold::Source | Unfold::Dormant => (),
        Unfold::Once(child)
        | Unfold::LiftChoice { earlier: child, .. }
        | Unfold::Between {
            earlier: child,
            resume: None,
            ..
        } => visit(child),
        Unfold::Sequence([left, right])
        | Unfold::Parallel([left, right])
        | Unfold::Choice([left, right])
        | Unfold::More([left, right])
        | Unfold::Independent([left, right])
        | Unfold::After {
            earlier: left,
            next: right,
            ..
        }
        | Unfold::Alongside {
            earlier: left,
            next: right,
            ..
        }
        | Unfold::Before {
            earlier: left,
            next: right,
            ..
        }
        | Unfold::Between {
            earlier: left,
            resume: Some((_, right)),
            ..
        } => {
            visit(left);
            visit(right);
        }
    }
}

fn retained_children(steps: &[Unfold], at: usize) -> Option<(usize, usize)> {
    match steps[at] {
        Unfold::More([earlier, body])
        | Unfold::After {
            earlier,
            next: body,
            ..
        } => Some((earlier, body)),
        Unfold::Before { earlier, next, .. } => match steps[next] {
            Unfold::Once(body) => Some((earlier, body)),
            _ => None,
        },
        _ => None,
    }
}

// A sibling continuation can already contain a resumed visit. If the actor
// progressed in an enclosing continuation before that visit, its body must
// still be eligible for placement there. Count the original roll visits and
// the earlier grafts in its existing proof chain, without counting any events
// belonging to the intervening sibling.
fn retained_visit(
    protocol: Protocol<'_>,
    steps: &[Unfold],
    rows: &[usize],
    at: usize,
) -> Option<(u16, Region, usize)> {
    let layout = Layout::checked(protocol);
    let node = get(rows, at);
    match steps[at] {
        Unfold::More(_) if !node.rolled => {
            let key = protocol
                .records
                .get(layout.scopes.start + node.first)?
                .causal_key();
            Some((key, node, more_visit(steps, at)))
        }
        Unfold::After { retained, .. } | Unfold::Before { retained, .. } => {
            let (mut earlier, _) = retained_children(steps, at)?;
            let roll = layout.retained(protocol, node, retained)?;
            let mut visit = 1;
            loop {
                match steps[earlier] {
                    Unfold::After {
                        retained: key,
                        earlier: prior,
                        ..
                    }
                    | Unfold::Before {
                        retained: key,
                        earlier: prior,
                        ..
                    }
                    | Unfold::Alongside {
                        retained: key,
                        earlier: prior,
                        ..
                    } if key == retained => {
                        visit += 1;
                        earlier = prior;
                    }
                    Unfold::Sequence([left, _]) if get(rows, left) == roll => {
                        if matches!(steps[left], Unfold::More(_)) {
                            visit += more_visit(steps, left);
                        }
                        return Some((retained, roll, visit));
                    }
                    _ => return None,
                }
            }
        }
        _ => None,
    }
}

// A participant can start the continuation on one view and resume a retained
// roll on another view before that view sends in the continuation. Ordinals
// establish this order only within the same producer and actor.
fn resumed_before_send(
    captures: &[Capture<'_>],
    session: u32,
    (scope, visit): (u16, usize),
    continuation: core::ops::Range<usize>,
) -> Option<usize> {
    let previous_visits = visit.checked_sub(1)?;
    let mut selected = None;
    for capture in captures {
        let records = capture.records();
        let tail_send = |record: &tap::TapEvent| {
            record.arg0() == session
                && record.id() == tap::ENDPOINT_SEND
                && continuation.contains(&usize::from(record.arg1() as u16))
        };
        for send in records.iter().filter(|record| tail_send(record)) {
            let actor = send.causal_key() >> 8;
            let view = send.arg1() >> 24;
            let Some((index, reset)) = records
                .iter()
                .enumerate()
                .filter(|(_, record)| {
                    record.arg0() == session
                        && record.id() == tap::SCOPE_REENTRY
                        && record.arg1() >> 16 == u32::from(scope)
                        && record.causal_key() >> 8 == actor
                })
                .nth(previous_visits)
            else {
                continue;
            };
            if reset.ts() >= send.ts()
                || u32::from(reset.causal_key() as u8) != view
                || !records[..index]
                    .iter()
                    .any(|record| record.causal_key() >> 8 == actor && tail_send(record))
            {
                continue;
            }
            let mut commits = records[index + 1..].iter().filter(|record| {
                record.arg0() == session
                    && record.causal_key() >> 8 == actor
                    && record.arg1() >> 24 == view
                    && matches!(record.id(), tap::ENDPOINT_SEND | tap::ENDPOINT_RECV)
            });
            let Some(first) = commits.next() else {
                continue;
            };
            if first.id() != tap::ENDPOINT_SEND
                || continuation.contains(&usize::from(first.arg1() as u16))
                || commits
                    .find(|record| tail_send(record))
                    .map(|record| record.ts())
                    != Some(send.ts())
            {
                continue;
            }
            let origin = usize::from(send.arg1() as u16);
            if selected.is_some_and(|previous| previous != origin) {
                return None;
            }
            selected = Some(origin);
        }
    }
    selected
}

// A repeated body can start after a continuation send at its sender but
// before that delivery at its receiver. Compare ordinals only within one
// producer and actor. The candidate still has to pass the execution checker.
fn overlapping_delivery(
    captures: &[Capture<'_>],
    session: u32,
    roll: (u16, usize),
    continuation: core::ops::Range<usize>,
) -> Option<usize> {
    let reset = |capture: &Capture<'_>, actor| {
        capture
            .records()
            .iter()
            .filter(|record| {
                record.arg0() == session
                    && record.id() == tap::SCOPE_REENTRY
                    && record.arg1() >> 16 == u32::from(roll.0)
                    && record.causal_key() >> 8 == actor
            })
            .nth(roll.1 - 1)
            .map(|r| r.ts())
    };
    let mut overlap = None;
    for capture in captures {
        for recv in capture.records().iter().filter(|record| {
            record.arg0() == session
                && record.id() == tap::ENDPOINT_RECV
                && continuation.contains(&usize::from(record.arg1() as u16))
        }) {
            let origin = recv.arg1() as u16;
            if reset(capture, recv.causal_key() >> 8).is_none_or(|at| at >= recv.ts()) {
                continue;
            }
            if captures.iter().any(|producer| {
                producer.records().iter().any(|send| {
                    send.arg0() == session
                        && send.id() == tap::ENDPOINT_SEND
                        && send.arg1() as u16 == origin
                        && reset(producer, send.causal_key() >> 8).is_some_and(|at| send.ts() < at)
                })
            }) {
                if overlap.is_some_and(|previous| previous != usize::from(origin)) {
                    return None;
                }
                overlap = Some(usize::from(origin));
            }
        }
    }
    overlap
}

fn more_visit(steps: &[Unfold], index: usize) -> usize {
    let Unfold::More([mut earlier, _]) = steps[index] else {
        unreachable!("a retained visit is a More node");
    };
    let mut visit = 1;
    while let Unfold::More([previous, _]) = steps[earlier] {
        visit += 1;
        earlier = previous;
    }
    visit
}

// Only compare visits witnessed by the same actor. Different senders can enter
// in one order while a shared receiver consumes their frames in the other.
// Producer ordinals never order different streams. Conflicting or missing
// hints leave the source preference intact; the independent checker still
// decides every proposal.
fn observed_before(
    captures: &[Capture<'_>],
    session: u32,
    prior: (u16, usize, [usize; 2]),
    next: (u16, usize, [usize; 2]),
) -> Option<bool> {
    let mut preference = None;
    for capture in captures {
        let inside = |record: &tap::TapEvent, range: [usize; 2]| {
            let origin = usize::from(record.arg1() as u16);
            record.arg0() == session
                && range[0] <= origin
                && origin < range[1]
                && (record.id() == tap::SEND_POLL || super::super::execution::committed(*record))
        };
        let mut actors = [0u64; 4];
        for record in capture
            .records()
            .iter()
            .filter(|record| inside(record, prior.2))
        {
            let actor = usize::from(record.causal_key() >> 8);
            actors[actor / 64] |= 1 << (actor % 64);
        }
        for record in capture
            .records()
            .iter()
            .filter(|record| inside(record, next.2))
        {
            let actor = record.causal_key() >> 8;
            let word = usize::from(actor / 64);
            let bit = 1 << (actor % 64);
            if actors[word] & bit == 0 {
                continue;
            }
            actors[word] &= !bit;
            let entry = |(key, visit, range): (u16, usize, [usize; 2])| {
                if visit == 0 {
                    capture
                        .records()
                        .iter()
                        .find(|record| inside(record, range) && record.causal_key() >> 8 == actor)
                } else {
                    capture
                        .records()
                        .iter()
                        .filter(|record| {
                            record.arg0() == session
                                && record.id() == tap::SCOPE_REENTRY
                                && record.arg1() >> 16 == u32::from(key)
                                && record.causal_key() >> 8 == actor
                        })
                        .nth(visit - 1)
                }
            };
            if let (Some(a), Some(b)) = (entry(prior), entry(next)) {
                let observed = a.ts() < b.ts();
                if preference.is_some_and(|previous| previous != observed) {
                    return None;
                }
                preference = Some(observed);
            }
        }
    }
    preference
}

// Locate an invocation of an immutable body in the candidate just constructed.
// Whole-body grafts keep that body's leaves contiguous. Walk its existing
// proof coordinates without recursion, another source tree or a task cursor.
fn visit_range(
    (steps, counts): (&[Unfold], &[usize]),
    (root, body): (usize, usize),
    mut visit: usize,
) -> Option<[usize; 2]> {
    let mut event = 0;
    while event < counts[root] {
        let (mut at, mut local) = (root, event);
        loop {
            if at == body {
                let start = event.checked_sub(local)?;
                let finish = start + counts[body];
                if visit == 0 {
                    return Some([start, finish]);
                }
                visit -= 1;
                event = finish;
                break;
            }
            match steps[at] {
                Unfold::Source | Unfold::Dormant => {
                    event += 1;
                    break;
                }
                Unfold::Once(child) => at = child,
                Unfold::LiftChoice {
                    earlier,
                    parent,
                    choice_split,
                    choice_on_right,
                    right,
                    ..
                } => {
                    local = super::LiftedChoice::new(parent, choice_split, choice_on_right, right)
                        .original(local);
                    at = earlier;
                }
                Unfold::Sequence([a, b])
                | Unfold::Parallel([a, b])
                | Unfold::Choice([a, b])
                | Unfold::More([a, b])
                | Unfold::Independent([a, b])
                | Unfold::After {
                    earlier: a,
                    next: b,
                    ..
                } => {
                    if local < counts[a] {
                        at = a;
                    } else {
                        local -= counts[a];
                        at = b;
                    }
                }
                Unfold::Alongside {
                    earlier,
                    next,
                    focus,
                    ..
                }
                | Unfold::Before {
                    earlier,
                    next,
                    focus,
                    ..
                } => match insertion_part(local, focus[0], counts[next]) {
                    InsertPart::Earlier(position) => {
                        local = position;
                        at = earlier;
                    }
                    InsertPart::Resumed(position) => {
                        local = position;
                        at = next;
                    }
                },
                Unfold::Between {
                    earlier,
                    resume,
                    branches,
                    through,
                    ..
                } => {
                    match (super::ParallelCut {
                        branches,
                        through,
                        added: resume.map_or(0, |(_, next)| counts[next]),
                    })
                    .part(local)
                    {
                        InsertPart::Earlier(position) => {
                            local = position;
                            at = earlier;
                        }
                        InsertPart::Resumed(position) => {
                            local = position;
                            at = resume.unwrap().1;
                        }
                    }
                }
            }
        }
    }
    None
}

fn visits(
    layout: &Layout,
    protocol: Protocol<'_>,
    body: Region,
    counts: &[usize],
    factor: usize,
    scratch: &mut [usize],
    direct: &mut [usize],
) -> (usize, usize) {
    // Collapse completed source subtrees in marker order. A sequence or par
    // shares visits; opposite route arms need separate visits. A nested roll
    // can account for its own repetitions within one enclosing visit. The
    // second summary excludes those repetitions and retains only observations
    // outside nested rolls, for the selective-arm factor above.
    scratch[body.start..body.end].copy_from_slice(&counts[body.start..body.end]);
    direct[body.start..body.end].copy_from_slice(&counts[body.start..body.end]);
    for marker in body.first..body.last {
        let index = layout.scopes.start + marker;
        let row = protocol.records[index];
        let scope = protocol.scope(row.causal_key()).unwrap();
        if scope.last != index
            || scope.first < layout.scopes.start + body.first
            || (scope.start as usize) < body.start
            || scope.end as usize > body.end
        {
            continue;
        }
        let start = scope.start as usize;
        let end = scope.end as usize;
        let (value, anchors) = match row.causal_key() >> 13 {
            0 => {
                let split = scope.split.unwrap() as usize;
                (
                    scratch[start..split].iter().max().copied().unwrap_or(0)
                        + scratch[split..end].iter().max().copied().unwrap_or(0),
                    direct[start..split].iter().max().copied().unwrap_or(0)
                        + direct[split..end].iter().max().copied().unwrap_or(0),
                )
            }
            1 => (usize::from(scratch[start..end].iter().any(|&n| n != 0)), 0),
            _ => (
                scratch[start..end].iter().max().copied().unwrap_or(0),
                direct[start..end].iter().max().copied().unwrap_or(0),
            ),
        };
        scratch[start..end].fill(0);
        scratch[start] = value;
        direct[start..end].fill(0);
        direct[start] = anchors;
    }
    (
        scratch[body.start..body.end]
            .iter()
            .max()
            .copied()
            .unwrap_or(0)
            .div_ceil(factor)
            .max(1),
        direct[body.start..body.end]
            .iter()
            .max()
            .copied()
            .unwrap_or(0),
    )
}

pub(crate) struct Derivations<'p, 'w> {
    protocol: Protocol<'p>,
    pub(crate) steps: &'w mut [Unfold],
    rows: &'w mut [usize],
    digits: &'w mut [usize],
    size: usize,
}

impl<'p, 'w> Derivations<'p, 'w> {
    pub(crate) fn new(
        protocol: Protocol<'p>,
        steps: &'w mut [Unfold],
        workspace: &'w mut [usize],
    ) -> Self {
        let (rows, digits) = workspace.split_at_mut(5 * steps.len());
        Self {
            protocol,
            steps,
            rows,
            digits,
            size: 0,
        }
    }

    pub(crate) fn next(&mut self) -> Option<usize> {
        let layout = Layout::checked(self.protocol);
        let root = Region {
            start: 0,
            end: layout.sources.len(),
            first: 0,
            last: layout.scopes.len(),
            rolled: false,
        };
        let mut index = 0;
        loop {
            if self.size == 0 || index == self.size {
                self.size += 1;
                if self.size > self.steps.len() {
                    return None;
                }
                index = self.size - 1;
                self.digits[..self.size].fill(0);
                put(self.rows, index, root);
                self.rows[5 * index + 4] = 0;
            }
            let begin = self.rows[5 * index + 4];
            let region = layout.canonical(self.protocol, get(self.rows, index));
            let head = layout.head(self.protocol, region)?;
            let candidate = configuration(
                &layout,
                self.protocol,
                region,
                head,
                begin,
                index,
                self.digits[index],
            );
            let Some((step, children)) = candidate else {
                index += 1;
                continue;
            };
            self.digits[index] += 1;
            self.steps[index] = step;
            self.digits[..index].fill(0);
            for (child, start, source) in children.into_iter().flatten() {
                put(self.rows, child, layout.canonical(self.protocol, source));
                self.rows[5 * child + 4] = start;
            }
            if index == 0 {
                return Some(self.size);
            }
            index -= 1;
        }
    }
}

type Children = [Option<(usize, usize, Region)>; 3];

fn binary(begin: usize, end: usize, left: usize, sources: [Region; 2]) -> ([usize; 2], Children) {
    let split = begin + left;
    (
        [split - 1, end - 1],
        [
            Some((split - 1, begin, sources[0])),
            Some((end - 1, split, sources[1])),
            None,
        ],
    )
}

fn configuration(
    layout: &Layout,
    protocol: Protocol<'_>,
    region: Region,
    head: Head,
    begin: usize,
    end: usize,
    mut rank: usize,
) -> Option<(Unfold, Children)> {
    let size = end - begin + 1;
    if size == 1 {
        return match rank {
            0 => Some((Unfold::Source, [None; 3])),
            1 if !region.rolled
                && matches!(head, Head::Roll(body)
                    if protocol.records[layout.scopes.start + body.first - 1].arg1() == 8) =>
            {
                Some((Unfold::Dormant, [None; 3]))
            }
            _ => None,
        };
    }
    let partitions = size.saturating_sub(2);
    match head {
        Head::Message => None,
        Head::Roll(body) => {
            if rank == 0 {
                return Some((
                    Unfold::Once(end - 1),
                    [Some((end - 1, begin, body)), None, None],
                ));
            }
            rank -= 1;
            if rank < partitions {
                let (children, rows) = binary(begin, end, rank + 1, [region, body]);
                return Some((Unfold::More(children), rows));
            }
            rank -= partitions;
            if let Some(Head::Parallel(mut sources)) = layout.head(protocol, body)
                && rank < partitions
            {
                for source in &mut sources {
                    source.rolled = true;
                }
                let (children, rows) = binary(begin, end, rank + 1, sources);
                return Some((Unfold::Independent(children), rows));
            }
            None
        }
        Head::Parallel(sources) | Head::Choice(_, sources) => {
            if rank >= partitions {
                return None;
            }
            let (children, rows) = binary(begin, end, rank + 1, sources);
            Some((
                if matches!(head, Head::Parallel(_)) {
                    Unfold::Parallel(children)
                } else {
                    Unfold::Choice(children)
                },
                rows,
            ))
        }
        Head::Sequence([left, right]) => {
            if rank < partitions {
                let (children, rows) = binary(begin, end, rank + 1, [left, right]);
                return Some((Unfold::Sequence(children), rows));
            }
            rank -= partitions;
            for marker in left.first..left.last {
                let row = protocol.records[layout.scopes.start + marker];
                if row.arg1() & 3 != 0 {
                    continue;
                }
                let retained = row.causal_key();
                let Some(source) = layout.retained(protocol, left, retained) else {
                    continue;
                };
                let Head::Roll(body) = layout.head(protocol, source)? else {
                    continue;
                };
                if rank < partitions {
                    let ([earlier, next], rows) = binary(begin, end, rank + 1, [region, body]);
                    return Some((
                        Unfold::After {
                            retained,
                            earlier,
                            next,
                        },
                        rows,
                    ));
                }
                rank -= partitions;
                for earlier_size in 1..size - 1 {
                    let bound = earlier_size.checked_mul(layout.sources.len())?;
                    let intervals = bound.checked_mul(bound.checked_add(1)?)? / 2;
                    for before in [false, true] {
                        if rank >= intervals {
                            rank -= intervals;
                            continue;
                        }
                        let mut start = 0;
                        while rank >= bound - start {
                            rank -= bound - start;
                            start += 1;
                        }
                        let focus = [start, start + 1 + rank];
                        let ([earlier, next], rows) =
                            binary(begin, end, earlier_size, [region, source]);
                        return Some((
                            if before {
                                Unfold::Before {
                                    retained,
                                    earlier,
                                    next,
                                    focus,
                                }
                            } else {
                                Unfold::Alongside {
                                    retained,
                                    earlier,
                                    next,
                                    focus,
                                }
                            },
                            rows,
                        ));
                    }
                }
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use hibana::{g, runtime::program::project};
    use std::vec;

    #[test]
    fn a_tail_completed_before_reentry_stays_before_the_new_visit() {
        let roll = 0x2001;
        let body = Region {
            start: 0,
            end: 2,
            first: 0,
            last: 0,
            rolled: false,
        };
        let continuation = Region {
            start: 2,
            end: 4,
            ..body
        };
        for completes_before_reentry in [true, false] {
            let (last_tail, reentry) = if completes_before_reentry {
                (2, 3)
            } else {
                (3, 2)
            };
            let mut records = [
                observation(0, tap::ENDPOINT_SEND, 8 << 8, 0),
                observation(1, tap::ENDPOINT_SEND, 8 << 8, 2),
                observation(last_tail, tap::ENDPOINT_RECV, 4 << 8, 3),
                observation(reentry, tap::SCOPE_REENTRY, 8 << 8, u32::from(roll) << 16),
                observation(4, tap::ENDPOINT_SEND, 8 << 8, 0),
            ];
            records.sort_unstable_by_key(|row| row.ts());
            let placement = resumed_visits(records.iter(), 1, roll, body, continuation, false);
            assert!(if completes_before_reentry {
                matches!(placement, Some(ResumedVisits::After(1)))
            } else {
                matches!(placement, Some(ResumedVisits::Alongside(1)))
            });
        }
    }

    #[test]
    fn shared_receiver_order_guides_visits_independently_of_sender_entry_order() {
        for receiver_first in [0, 1] {
            let fields = [
                (tap::ENDPOINT_SEND, 0, 0),
                (tap::ENDPOINT_SEND, 1, 1),
                (tap::ENDPOINT_RECV, 2, 0),
                (tap::ENDPOINT_RECV, 2, 1),
                (tap::SCOPE_REENTRY, 0, 20 << 16),
                (tap::SEND_POLL, 0, 0),
                (tap::SCOPE_REENTRY, 1, 21 << 16 | 1),
                (tap::SEND_POLL, 1, 1),
                (
                    tap::SCOPE_REENTRY,
                    2,
                    (20 + receiver_first) << 16 | receiver_first,
                ),
                (tap::ENDPOINT_RECV, 2, receiver_first),
                (
                    tap::SCOPE_REENTRY,
                    2,
                    (21 - receiver_first) << 16 | (1 - receiver_first),
                ),
                (tap::ENDPOINT_RECV, 2, 1 - receiver_first),
            ];
            let rows: std::vec::Vec<_> = fields
                .into_iter()
                .enumerate()
                .map(|(ordinal, (kind, actor, detail))| {
                    let mut bytes = [0; 16];
                    bytes[..4].copy_from_slice(&(ordinal as u32).to_be_bytes());
                    bytes[4..6].copy_from_slice(&kind.to_be_bytes());
                    bytes[6..8].copy_from_slice(&((actor as u16) << 8).to_be_bytes());
                    bytes[8..12].copy_from_slice(&1u32.to_be_bytes());
                    bytes[12..].copy_from_slice(&(detail as u32).to_be_bytes());
                    tap::TapEvent::from(bytes)
                })
                .collect();
            let captures = [Capture::new(&rows, Some(rows.len() as u32)).unwrap()];
            assert_eq!(
                observed_before(&captures, 1, (20, 0, [0, 1]), (21, 0, [1, 2])),
                Some(true)
            );
            assert_eq!(
                observed_before(&captures, 1, (20, 1, [0, 1]), (21, 1, [1, 2])),
                Some(receiver_first == 0)
            );
            // A missing visit supplies no order constraint.
            assert_eq!(
                observed_before(&captures, 1, (20, 2, [0, 1]), (21, 1, [1, 2])),
                None
            );
            // Neither another session nor independent producer counters order these visits.
            assert_eq!(
                observed_before(&captures, 2, (20, 1, [0, 1]), (21, 1, [1, 2])),
                None
            );
            let split: std::vec::Vec<_> = [0, 1]
                .into_iter()
                .map(|origin| {
                    let row = rows[origin];
                    let mut bytes: [u8; 16] = row.into();
                    bytes[..4].copy_from_slice(&0u32.to_be_bytes());
                    [tap::TapEvent::from(bytes)]
                })
                .collect();
            let separate: std::vec::Vec<_> = split
                .iter()
                .map(|records| Capture::new(records, Some(1)).unwrap())
                .collect();
            assert_eq!(
                observed_before(&separate, 1, (20, 0, [0, 1]), (21, 0, [1, 2])),
                None
            );
        }
    }

    #[test]
    fn a_resumed_view_can_send_before_its_return_and_after_a_siblings_return() {
        let scope = 0x2001u16;
        let actor = 4u16;
        let retained_view = 2u8;
        let sibling_view = 3u8;
        let send = |ordinal, view: u8, event: u32| {
            observation(
                ordinal,
                tap::ENDPOINT_SEND,
                actor << 8,
                u32::from(view) << 24 | event,
            )
        };
        let mut records = [
            send(0, sibling_view, 7),
            observation(
                1,
                tap::SCOPE_REENTRY,
                actor << 8 | u16::from(retained_view),
                u32::from(scope) << 16 | 2,
            ),
            send(2, retained_view, 2),
            send(3, sibling_view, 8),
            send(4, retained_view, 6),
            send(5, retained_view, 9),
        ];
        let capture = Capture::new(&records, Some(6)).unwrap();
        assert_eq!(
            resumed_before_send(&[capture], 1, (scope, 1), 6..10),
            Some(6)
        );
        assert_eq!(resumed_before_send(&[capture], 1, (scope, 2), 6..10), None);
        let mut other = capture.records()[0];
        let mut bytes: [u8; 16] = other.into();
        bytes[6..8].copy_from_slice(&(5u16 << 8).to_be_bytes());
        other = tap::TapEvent::from(bytes);
        records[0] = other;
        let distinct_actor = Capture::new(&records, Some(6)).unwrap();
        assert_eq!(
            resumed_before_send(&[distinct_actor], 1, (scope, 1), 6..10),
            None
        );
    }

    #[test]
    fn delivery_across_reentry_compares_each_endpoint_to_its_own_visit() {
        let scope = 20;
        let sender = [
            observation(0, tap::ENDPOINT_SEND, 0, 6),
            observation(1, tap::ENDPOINT_SEND, 0, 7),
            observation(2, tap::SCOPE_REENTRY, 0, u32::from(scope) << 16),
        ];
        let receiver = [
            observation(0, tap::ENDPOINT_RECV, 1 << 8, 6),
            observation(1, tap::SCOPE_REENTRY, 1 << 8, u32::from(scope) << 16),
            observation(2, tap::ENDPOINT_RECV, 1 << 8, 7),
        ];
        let captures = [
            Capture::new(&receiver, Some(3)).unwrap(),
            Capture::new(&sender, Some(3)).unwrap(),
        ];
        assert_eq!(
            overlapping_delivery(&captures, 1, (scope, 1), 6..8),
            Some(7)
        );
        assert_eq!(overlapping_delivery(&captures, 1, (scope, 1), 6..7), None);
        assert_eq!(overlapping_delivery(&captures, 1, (scope, 2), 6..8), None);
        assert_eq!(overlapping_delivery(&captures, 2, (scope, 1), 6..8), None);
        let receiver = [
            observation(0, tap::SCOPE_REENTRY, 1 << 8, u32::from(scope) << 16),
            observation(1, tap::ENDPOINT_RECV, 1 << 8, 6),
            observation(2, tap::ENDPOINT_RECV, 1 << 8, 7),
        ];
        let ambiguous = [captures[1], Capture::new(&receiver, Some(3)).unwrap()];
        assert_eq!(overlapping_delivery(&ambiguous, 1, (scope, 1), 6..8), None);
    }

    #[test]
    fn a_shared_actors_observed_visit_takes_precedence_over_a_siblings_guessed_rank() {
        let global = g::seq(
            g::seq(
                g::send::<1, 0, g::Msg<1, ()>>(),
                g::send::<0, 1, g::Msg<2, ()>>(),
            )
            .roll(),
            g::par(
                g::seq(
                    g::send::<3, 4, g::Msg<3, ()>>(),
                    g::send::<4, 3, g::Msg<4, ()>>(),
                )
                .roll(),
                g::seq(
                    g::send::<2, 0, g::Msg<5, ()>>(),
                    g::send::<0, 2, g::Msg<6, ()>>(),
                )
                .roll(),
            ),
        );
        let snapshot: std::vec::Vec<_> = tap::projected(&project::<0>(&global)).collect();
        let origin = |label| {
            snapshot
                .iter()
                .find(|row| row.id() == tap::PROJECTED_SOURCE && row.arg0() as u8 == label)
                .unwrap()
        };
        let mut records = vec![];
        for (label, revisit) in [
            (1, false),
            (3, false),
            (5, false),
            (3, true),
            (5, true),
            (1, true),
            (5, true),
        ] {
            if revisit {
                let first = origin(label);
                let scope = snapshot
                    .iter()
                    .find(|row| {
                        row.id() == tap::PROJECTED_SCOPE
                            && row.causal_key() >> 13 == 1
                            && row.arg1() & 3 == 0
                            && row.arg0() == first.ts()
                    })
                    .unwrap();
                for actor in [
                    (first.arg0() >> 24) as u16,
                    (first.arg0() >> 16) as u8 as u16,
                ] {
                    records.push(observation(
                        records.len(),
                        tap::SCOPE_REENTRY,
                        actor << 8 | actor,
                        u32::from(scope.causal_key()) << 16 | first.ts(),
                    ));
                }
            }
            for row in [origin(label), origin(label + 1)] {
                let sender = (row.arg0() >> 24) as u16;
                let receiver = (row.arg0() >> 16) as u8 as u16;
                for (id, actor) in [(tap::ENDPOINT_SEND, sender), (tap::ENDPOINT_RECV, receiver)] {
                    records.push(observation(records.len(), id, actor << 8, row.ts()));
                }
            }
        }
        let captures = [Capture::new(&records, Some(records.len() as u32)).unwrap()];
        let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
        let mut steps = vec![Unfold::Source; 2 * records.len() + 1];
        let mut scratch = vec![
            0;
            8 * steps.len()
                + CUT_WORDS_PER_SOURCE * Layout::checked(protocol).sources.len()
        ];
        let size = seed(protocol, &captures, 1, &mut steps, &mut scratch).unwrap();
        let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps[..size])];
        let source = protocol.unfolding(&steps[..size], &mut proof).unwrap();
        let visit = |label, rank| {
            (0..source.event_count())
                .filter(|&event| source.origin(event) == Some(origin(label).ts() as u16))
                .nth(rank)
                .unwrap()
        };
        assert!(visit(5, 1) < visit(1, 1));
        assert!(visit(1, 1) < visit(5, 2));
    }

    #[test]
    fn a_retained_visit_can_precede_the_third_visit_in_one_route_arm() {
        let global = g::seq(
            g::seq(
                g::send::<1, 0, g::Msg<1, ()>>(),
                g::send::<0, 1, g::Msg<2, ()>>(),
            )
            .roll(),
            g::route(
                g::seq(
                    g::send::<2, 0, g::Msg<3, ()>>(),
                    g::send::<0, 2, g::Msg<4, ()>>(),
                )
                .roll(),
                g::send::<2, 0, g::Msg<5, ()>>(),
            ),
        );
        let snapshot = tap::projected(&project::<0>(&global)).collect::<std::vec::Vec<_>>();
        let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
        let roll = |origin| {
            snapshot
                .iter()
                .find(|row| {
                    row.id() == tap::PROJECTED_SCOPE
                        && row.causal_key() >> 13 == 1
                        && row.arg1() & 3 == 0
                        && row.arg0() == origin
                })
                .unwrap()
                .causal_key()
        };
        let mut records = vec![];
        for (origin, revisit) in [(0, false), (2, false), (2, true), (0, true), (2, true)] {
            if revisit {
                records.push(observation(
                    records.len(),
                    tap::SCOPE_REENTRY,
                    0,
                    u32::from(roll(origin)) << 16 | origin,
                ));
            }
            for (direction, event) in [
                (tap::ENDPOINT_RECV, origin),
                (tap::ENDPOINT_SEND, origin + 1),
            ] {
                records.push(observation(records.len(), direction, 0, event));
            }
        }
        let captures = [Capture::new(&records, Some(records.len() as u32)).unwrap()];
        // Every visit uses a separately emitted proof of its body, as it may
        // have a different nested unfolding. Their source regions are equal.
        let initial = [
            Unfold::Source,
            Unfold::Once(0),
            Unfold::Source,
            Unfold::More([1, 2]),
            Unfold::Source,
            Unfold::Once(4),
            Unfold::Source,
            Unfold::More([5, 6]),
            Unfold::Source,
            Unfold::More([7, 8]),
            Unfold::Source,
            Unfold::Choice([9, 10]),
            Unfold::Sequence([3, 11]),
        ];
        let mut steps = [Unfold::Source; 40];
        steps[..initial.len()].copy_from_slice(&initial);
        let mut scratch = [0; 8 * 40];
        let mut proof = [0; 5 * 40];
        let count = retained_seed(
            protocol,
            &captures,
            1,
            false,
            (&mut steps, initial.len(), &mut scratch),
            &mut proof,
        );
        let source = protocol.unfolding(&steps[..count], &mut proof).unwrap();
        let origins = (0..source.event_count())
            .map(|event| source.origin(event).unwrap())
            .collect::<std::vec::Vec<_>>();
        assert_eq!(origins, [0, 1, 2, 3, 2, 3, 0, 1, 2, 3, 4]);
        let route = snapshot
            .iter()
            .find(|row| row.id() == tap::PROJECTED_CHOICE)
            .unwrap()
            .causal_key();
        let span = [2, 11];
        let mut workspace = vec![0; source.path_workspace_len().unwrap()];
        let path = source
            .select(&[crate::RouteChoice { span, right: false }], &mut workspace)
            .unwrap();
        assert_eq!(path.route_at(4, route), Some((span, false)));
        assert_eq!(path.route_at(6, route), None);
        assert_eq!(path.route_at(8, route), Some((span, false)));
        assert_eq!(path.route_at(10, route), Some((span, true)));
    }

    #[test]
    fn nested_retained_seed_preserves_a_receive_between_two_parallel_body_halves() {
        use crate::SourcePoint;
        let body = g::seq(
            g::send::<1, 0, g::Msg<1, ()>>(),
            g::seq(
                g::send::<0, 1, g::Msg<2, ()>>(),
                g::par(
                    g::seq(
                        g::send::<0, 2, g::Msg<3, ()>>(),
                        g::send::<2, 0, g::Msg<4, ()>>(),
                    ),
                    g::send::<0, 1, g::Msg<16, ()>>(),
                ),
            ),
        );
        let approved = || {
            g::seq(
                g::send::<1, 0, g::Msg<5, ()>>(),
                g::seq(
                    g::send::<0, 2, g::Msg<6, ()>>(),
                    g::send::<0, 1, g::Msg<7, ()>>(),
                ),
            )
        };
        let global = g::route(approved(), g::seq(body.roll(), approved())).roll();
        let snapshot: std::vec::Vec<_> = tap::projected(&project::<0>(&global)).collect();
        let origin = |label| {
            snapshot
                .iter()
                .rfind(|row| row.id() == tap::PROJECTED_SOURCE && row.arg0() as u8 == label)
                .unwrap()
        };
        let reset = snapshot
            .iter()
            .find(|row| {
                row.id() == tap::PROJECTED_SCOPE
                    && row.causal_key() >> 13 == 1
                    && row.arg1() & 3 == 0
                    && row.arg0() == origin(1).ts()
            })
            .unwrap()
            .causal_key();
        let mut records = vec![];
        let labels = [1, 2, 3, 16, 4, 0, 1, 2, 3, 16, 5, 4, 6, 7];
        for label in labels {
            if label == 0 {
                for actor in [0u16, 1] {
                    records.push(observation(
                        records.len(),
                        tap::SCOPE_REENTRY,
                        actor << 8 | actor,
                        u32::from(reset) << 16 | origin(1).ts(),
                    ));
                }
                continue;
            }
            let row = origin(label);
            let sender = (row.arg0() >> 24) as u8;
            let receiver = (row.arg0() >> 16) as u8;
            let lane = (row.arg0() >> 8) as u8;
            for (kind, actor, direction) in [
                (tap::ENDPOINT_SEND, sender, 1),
                (tap::ENDPOINT_RECV, receiver, 2),
            ] {
                records.push(observation(
                    records.len(),
                    kind,
                    u16::from(actor) << 8 | direction,
                    u32::from(actor) << 24 | u32::from(lane) << 16 | row.ts(),
                ));
            }
        }
        // These commit/reset hints guide the seed. Capture provenance and
        // transport-call completeness are separate from this source-word test.
        let captures = [Capture::new(&records, Some(records.len() as u32)).unwrap()];
        let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
        let mut steps = vec![Unfold::Source; 2 * records.len() + 1];
        let mut scratch = vec![
            0;
            8 * steps.len()
                + CUT_WORDS_PER_SOURCE * Layout::checked(protocol).sources.len()
        ];
        let size = seed(protocol, &captures, 1, &mut steps, &mut scratch).unwrap();
        let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps[..size])];
        let source = protocol.unfolding(&steps[..size], &mut proof).unwrap();
        let mut storage = vec![0; source.path_workspace_len().unwrap()];
        let (actors, rest) = storage.split_at_mut(2 * source.event_count());
        let (parts, scratch) =
            rest.split_at_mut(Layout::path_index_words(source.event_count()).unwrap());
        source.index_source(parts, actors, scratch).unwrap();
        let path = source
            .select_by(
                |_, _, _| Ok(true),
                |_, _| true,
                actors,
                parts,
                scratch,
                None,
            )
            .unwrap();
        let mut counts = vec![[0usize; 2]; Layout::checked(protocol).sources.len()];
        let mut word = vec![];
        for row in &records {
            let side = match row.id() {
                tap::ENDPOINT_SEND => 0,
                tap::ENDPOINT_RECV => 1,
                _ => continue,
            };
            let origin = row.arg1() as u16;
            let event = (0..source.event_count())
                .filter(|&event| {
                    source.origin(event) == Some(origin) && path.actors(event).is_some()
                })
                .nth(counts[usize::from(origin)][side])
                .unwrap();
            counts[usize::from(origin)][side] += 1;
            if side == 0 {
                word.extend([SourcePoint::Accepted(event), SourcePoint::Sent(event)]);
            } else {
                word.push(SourcePoint::Received(event));
            }
        }
        path.check_word(&word).unwrap();
        let source_point = |point| {
            source
                .origin(match point {
                    SourcePoint::Accepted(event)
                    | SourcePoint::Sent(event)
                    | SourcePoint::Received(event)
                    | SourcePoint::Local(event) => event,
                })
                .unwrap()
        };
        let final_start = word
            .iter()
            .position(|&point| {
                matches!(point, SourcePoint::Accepted(_))
                    && source_point(point) == origin(6).ts() as u16
            })
            .unwrap();
        let second_reply = word
            .iter()
            .rposition(|&point| {
                matches!(point, SourcePoint::Received(_))
                    && source_point(point) == origin(4).ts() as u16
            })
            .unwrap();
        let final_message: std::vec::Vec<_> = word.drain(final_start..final_start + 3).collect();
        word.splice(second_reply..second_reply, final_message);
        assert!(
            path.check_word(&word).is_err(),
            "the outgoing continuation still needs the current reply"
        );
    }

    fn observation(ordinal: usize, kind: u16, key: u16, arg1: u32) -> tap::TapEvent {
        let mut bytes = [0; 16];
        bytes[..4].copy_from_slice(&(ordinal as u32).to_be_bytes());
        bytes[4..6].copy_from_slice(&kind.to_be_bytes());
        bytes[6..8].copy_from_slice(&key.to_be_bytes());
        bytes[8..12].copy_from_slice(&1u32.to_be_bytes());
        bytes[12..].copy_from_slice(&arg1.to_be_bytes());
        bytes.into()
    }

    #[test]
    fn a_single_producer_cut_can_include_the_send_of_a_later_receipt() {
        let global = g::par(
            g::seq(
                g::send::<0, 1, g::Msg<1, ()>>(),
                g::send::<0, 1, g::Msg<2, ()>>(),
            ),
            g::seq(
                g::send::<2, 3, g::Msg<3, ()>>(),
                g::send::<2, 3, g::Msg<4, ()>>(),
            ),
        );
        let snapshot = tap::projected(&project::<0>(&global)).collect::<std::vec::Vec<_>>();
        let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
        let mut proof = [0; 5];
        let expanded = protocol.unfolding(&[Unfold::Source], &mut proof).unwrap();
        let send = tap::ENDPOINT_SEND;
        let recv = tap::ENDPOINT_RECV;
        let records = [
            (send, 0, 0),
            (send, 2, 2),
            (recv, 3, 2),
            (recv, 1, 0),
            (send, 0, 1),
            (recv, 1, 1),
            (send, 2, 3),
            (recv, 3, 3),
        ]
        .into_iter()
        .enumerate()
        .map(|(ordinal, (kind, actor, origin))| observation(ordinal, kind, actor << 8, origin))
        .collect::<std::vec::Vec<_>>();
        let cut = parallel_cut_at_reset(
            expanded,
            [0, 4],
            (records.iter(), 1, None, 3),
            &mut [0; CUT_WORDS_PER_SOURCE * 4],
            &mut [0; 12],
        );
        assert_eq!(cut, Some(([0, 2, 4], [1, 3])));
    }

    #[test]
    fn a_cut_counts_each_visit_of_a_mixed_choice_once() {
        let global = g::par(
            g::route(
                g::send::<7, 7, g::Msg<1, ()>>(),
                g::send::<7, 7, g::Msg<2, ()>>(),
            )
            .roll(),
            g::seq(
                g::send::<7, 7, g::Msg<3, ()>>(),
                g::send::<7, 7, g::Msg<4, ()>>(),
            ),
        );
        let snapshot = tap::projected(&project::<7>(&global)).collect::<std::vec::Vec<_>>();
        let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
        let steps = [
            Unfold::Source,
            Unfold::Once(0),
            Unfold::More([1, 0]),
            Unfold::More([2, 0]),
            Unfold::More([3, 0]),
            Unfold::Source,
            Unfold::Parallel([4, 5]),
        ];
        let mut proof = [0; 35];
        let expanded = protocol.unfolding(&steps, &mut proof).unwrap();
        let records = [0, 1, 1, 2, 0, 3]
            .into_iter()
            .enumerate()
            .map(|(ordinal, origin)| observation(ordinal, tap::ENDPOINT_SESSION, 7 << 8, origin))
            .collect::<std::vec::Vec<_>>();
        let cut = parallel_cut_at_reset(
            expanded,
            [0, 10],
            (records.iter(), 1, None, 4),
            &mut [0; CUT_WORDS_PER_SOURCE * 4],
            &mut [0; 24],
        );
        assert_eq!(cut, Some(([0, 8, 10], [6, 9])));
    }

    #[test]
    fn a_cut_in_a_later_visit_keeps_only_that_subtree_occurrence_ranks() {
        let global = g::par(
            g::seq(
                g::send::<7, 7, g::Msg<1, ()>>(),
                g::send::<7, 7, g::Msg<2, ()>>(),
            ),
            g::seq(
                g::send::<7, 7, g::Msg<3, ()>>(),
                g::send::<7, 7, g::Msg<4, ()>>(),
            ),
        )
        .roll();
        let snapshot = tap::projected(&project::<7>(&global)).collect::<std::vec::Vec<_>>();
        let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
        let steps = [Unfold::Source, Unfold::Once(0), Unfold::More([1, 0])];
        let mut proof = [0; 15];
        let expanded = protocol.unfolding(&steps, &mut proof).unwrap();
        let records = [0, 1, 2, 3, 0, 2, 1, 3]
            .into_iter()
            .enumerate()
            .map(|(ordinal, origin)| observation(ordinal, tap::ENDPOINT_SESSION, 7 << 8, origin))
            .collect::<std::vec::Vec<_>>();
        let placement = parallel_cut_at_reset(
            expanded,
            [4, 8],
            (records.iter(), 1, Some(7), 6),
            &mut [0; CUT_WORDS_PER_SOURCE * 4],
            &mut [0; 16],
        );
        assert_eq!(placement, Some(([4, 6, 8], [5, 7])));
    }

    #[test]
    fn observed_seed_cuts_the_committed_route_across_a_sequence_and_parallel_sibling() {
        let global = g::seq(
            g::send::<7, 7, g::Msg<1, ()>>().roll(),
            g::par(
                g::seq(
                    g::send::<7, 7, g::Msg<2, ()>>(),
                    g::par(
                        g::seq(
                            g::send::<7, 7, g::Msg<3, ()>>(),
                            g::send::<7, 7, g::Msg<4, ()>>(),
                        ),
                        g::route(
                            g::seq(
                                g::send::<7, 7, g::Msg<5, ()>>(),
                                g::send::<7, 7, g::Msg<6, ()>>(),
                            ),
                            g::send::<7, 7, g::Msg<7, ()>>(),
                        ),
                    ),
                ),
                g::seq(
                    g::send::<7, 7, g::Msg<8, ()>>(),
                    g::send::<7, 7, g::Msg<9, ()>>(),
                ),
            ),
        );
        let snapshot = tap::projected(&project::<7>(&global)).collect::<std::vec::Vec<_>>();
        let retained = snapshot
            .iter()
            .find(|row| row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1)
            .unwrap()
            .causal_key();
        let records = [
            observation(0, tap::ENDPOINT_SESSION, 7 << 8, 0),
            observation(1, tap::ENDPOINT_SESSION, 7 << 8, 1),
            observation(2, tap::ENDPOINT_SESSION, 7 << 8, 2),
            observation(3, tap::ENDPOINT_SESSION, 7 << 8, 4),
            observation(4, tap::ENDPOINT_SESSION, 7 << 8, 7),
            observation(5, tap::SCOPE_REENTRY, 7 << 8, u32::from(retained) << 16),
            observation(6, tap::ENDPOINT_SESSION, 7 << 8, 0),
            observation(7, tap::ENDPOINT_SESSION, 7 << 8, 3),
            observation(8, tap::ENDPOINT_SESSION, 7 << 8, 5),
            observation(9, tap::ENDPOINT_SESSION, 7 << 8, 8),
        ];
        let captures = [Capture::new(&records, Some(10)).unwrap()];
        let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
        let mut steps = [Unfold::Source; 24];
        let mut workspace = [0; 8 * 24 + CUT_WORDS_PER_SOURCE * 9];
        let mut sizes = [0; 24];
        let size = observed_seed(
            protocol,
            (&captures, records.iter()),
            1,
            false,
            &mut steps,
            &mut workspace,
            &mut sizes,
        )
        .unwrap();
        let expanded = protocol.unfolding(&steps[..size], &mut workspace).unwrap();
        let origins = (0..expanded.event_count())
            .map(|event| expanded.origin(event).unwrap())
            .collect::<std::vec::Vec<_>>();
        assert_eq!(origins, [0, 1, 2, 4, 7, 0, 3, 5, 8, 6]);
        assert!(expanded.before(4, 5));
        assert!(expanded.before(5, 6));
        assert!(expanded.before(1, 2));
        assert!(!expanded.before(2, 4));
    }

    #[test]
    fn a_selective_outer_arm_keeps_both_of_its_inner_visits() {
        let global = g::seq(
            g::route(
                g::send::<7, 7, g::Msg<1, ()>>(),
                g::seq(
                    g::send::<7, 7, g::Msg<2, ()>>().roll(),
                    g::send::<7, 7, g::Msg<3, ()>>(),
                ),
            ),
            g::send::<7, 7, g::Msg<4, ()>>(),
        )
        .roll();
        let snapshot = tap::projected(&project::<7>(&global)).collect::<std::vec::Vec<_>>();
        let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
        let expected = [1u16, 1, 2, 3, 0, 3];
        let records = expected
            .iter()
            .enumerate()
            .map(|(ordinal, &origin)| {
                let lane = (snapshot[2 + usize::from(origin)].arg0() >> 8) as u8;
                let mut bytes = [0; 16];
                bytes[..4].copy_from_slice(&(ordinal as u32).to_be_bytes());
                bytes[4..6].copy_from_slice(&tap::ENDPOINT_SEND.to_be_bytes());
                bytes[6..8].copy_from_slice(&(7u16 << 8 | 1).to_be_bytes());
                bytes[8..12].copy_from_slice(&1u32.to_be_bytes());
                bytes[12..].copy_from_slice(
                    &(7u32 << 24 | u32::from(lane) << 16 | u32::from(origin)).to_be_bytes(),
                );
                tap::TapEvent::from(bytes)
            })
            .collect::<std::vec::Vec<_>>();
        let captures = [Capture::new(&records, Some(6)).unwrap()];
        let mut steps = [Unfold::Source; 16];
        let mut scratch = vec![0; 8 * steps.len() + 4 * 4];
        let count = seed(protocol, &captures, 1, &mut steps, &mut scratch).unwrap();
        let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps[..count])];
        let source = protocol.unfolding(&steps[..count], &mut proof).unwrap();
        let mut workspace = vec![0; source.path_workspace_len().unwrap()];
        let (actors, rest) = workspace.split_at_mut(2 * source.event_count());
        let (parts, scratch) =
            rest.split_at_mut(Layout::path_index_words(source.event_count()).unwrap());
        source.index_source(parts, actors, scratch).unwrap();
        let mut arms = [true, false].into_iter();
        let path = source
            .select_by(
                |_, _, _| Ok(arms.next().unwrap()),
                |_, _| true,
                actors,
                parts,
                scratch,
                None,
            )
            .unwrap();
        let selected = (0..source.event_count())
            .filter(|&event| path.actors(event).is_some())
            .map(|event| source.origin(event).unwrap())
            .collect::<std::vec::Vec<_>>();
        assert_eq!(selected, expected);
    }

    #[test]
    fn branch_demands_add_while_sequence_parallel_and_nested_roll_share_visits() {
        let global = g::par(
            g::route(
                g::seq(
                    g::send::<7, 7, g::Msg<1, ()>>(),
                    g::send::<7, 7, g::Msg<2, ()>>(),
                ),
                g::seq(
                    g::send::<7, 7, g::Msg<3, ()>>(),
                    g::send::<7, 7, g::Msg<4, ()>>(),
                ),
            ),
            g::send::<7, 7, g::Msg<5, ()>>().roll(),
        )
        .roll();
        let snapshot = tap::projected(&project::<7>(&global)).collect::<std::vec::Vec<_>>();
        let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
        let layout = Layout::checked(protocol);
        let root = Region {
            start: 0,
            end: 5,
            first: 0,
            last: layout.scopes.len(),
            rolled: false,
        };
        let Head::Roll(body) = layout.head(protocol, root).unwrap() else {
            panic!("outer roll");
        };
        let mut scratch = [0; 5];
        let mut direct = [0; 5];
        assert_eq!(
            visits(
                &layout,
                protocol,
                body,
                &[3, 3, 2, 2, 100],
                1,
                &mut scratch,
                &mut direct
            ),
            (5, 5)
        );
        assert_eq!(
            visits(
                &layout,
                protocol,
                body,
                &[3, 3, 2, 2, 100],
                2,
                &mut scratch,
                &mut direct
            ),
            (3, 5)
        );
    }
}
