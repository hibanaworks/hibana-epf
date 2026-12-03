//! Construct source, route and execution witnesses from the compiled protocol.
use super::{
    ExecutionStorage, ExecutionWitness, InterpretationError, Layout, Protocol, RouteChoice,
    SourcePath, Unfold, Unfolded,
    interpret::for_each_observation,
    unfolding::{NodeKind, generate::Derivations},
};
use crate::Capture;
use hibana::runtime::tap;

/// Caller-owned witness outputs. No application state or authority is stored.
pub struct AuditStorage<'a> {
    /// Maximum number of source-derivation nodes to search.
    pub unfolding: &'a mut [Unfold],
    /// Complete capture ordering, occurrence and acceptance outputs.
    pub execution: ExecutionStorage<'a>,
}

/// A checked interpretation, borrowing its source and all evidence outputs.
///
/// It can only be constructed by the checker, rather than by pairing a valid
/// path with an unchecked proposed execution.
///
/// ```compile_fail
/// use hibana_epf::{Audit, ExecutionWitness, SourcePath};
/// fn forge<'p, 'a>(path: SourcePath<'p, 'a, 'a>, execution: ExecutionWitness<'a>)
///     -> Audit<'p, 'a>
/// {
///     Audit { path, execution }
/// }
/// ```
pub struct Audit<'p, 'a> {
    path: SourcePath<'p, 'a, 'a>,
    execution: ExecutionWitness<'a>,
}

impl<'p, 'a> Audit<'p, 'a> {
    /// Source-derived path, including each selected dynamic route occurrence.
    pub fn path(&self) -> &SourcePath<'p, 'a, 'a> {
        &self.path
    }

    /// Checked producer order, source attribution and acceptance intervals.
    pub fn execution(&self) -> &ExecutionWitness<'a> {
        &self.execution
    }
}

/// Failure to construct a certificate; exhaustion never means an illegal global.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditError {
    /// Temporary and retained caller storage is too short.
    Workspace { required: usize, actual: usize },
    /// Invalid capture evidence or insufficient execution output storage.
    Evidence(InterpretationError),
    /// No derivation within the caller's capacity yielded a checked execution.
    Exhausted { derivation_capacity: usize },
    /// Required arithmetic cannot be represented on this target.
    Overflow,
}

impl<'p> Protocol<'p> {
    fn audit_event_capacity(&self, derivation_capacity: usize) -> Result<usize, AuditError> {
        Layout::checked(*self)
            .sources
            .len()
            .checked_mul(derivation_capacity)
            .ok_or(AuditError::Overflow)
    }

    /// Eight search words and five retained words per derivation node, one
    /// actor word and three immutable locators per possible message, three per
    /// binary source boundary, four per route interval plus its count, and
    /// reusable checking workspace and three words per possible route choice.
    /// The search reuses checking workspace for its DFS stack, child boundaries
    /// and one visit counter per source scope marker. Route candidates are temporary.
    /// All capacities derive from the supplied source, captures and proof size.
    pub fn audit_workspace_len(
        &self,
        captures: &[Capture<'_>],
        derivation_capacity: usize,
    ) -> Result<usize, AuditError> {
        let layout = Layout::checked(*self);
        let events = self.audit_event_capacity(derivation_capacity)?;
        let parts = Layout::path_index_words(events).ok_or(AuditError::Overflow)?;
        let query = layout.query_words(events).ok_or(AuditError::Overflow)?;
        // Also ensure every insertion interval's enumeration is representable.
        events
            .checked_mul(events.checked_add(1).ok_or(AuditError::Overflow)?)
            .ok_or(AuditError::Overflow)?;
        let records = captures
            .iter()
            .try_fold(0usize, |n, c| n.checked_add(c.records().len()))
            .ok_or(AuditError::Overflow)?;
        let execution = records
            .checked_mul(9)
            .and_then(|n| n.checked_add(captures.len().checked_mul(2)?))
            .and_then(|n| n.checked_add(self.custody_words(captures)?))
            .and_then(|n| n.checked_add(events))
            .and_then(|n| n.checked_add(query))
            .ok_or(AuditError::Overflow)?;
        let search_stack = events
            .checked_mul(2)
            .and_then(|n| n.checked_add(events.saturating_sub(1).checked_mul(2)?))
            .and_then(|n| n.checked_add(self.scope_index.len()))
            .ok_or(AuditError::Overflow)?;
        derivation_capacity
            .checked_mul(13)
            .and_then(|n| n.checked_add(layout.sources.len().checked_mul(2)?))
            .and_then(|n| n.checked_add(events))
            .and_then(|n| n.checked_add(parts))
            .and_then(|n| n.checked_add(events.checked_mul(3)?))
            .and_then(|n| n.checked_add(execution.max(search_stack)))
            .ok_or(AuditError::Overflow)
    }

    /// Construct a finite dynamic interpretation without a handwritten audit
    /// global, unfolding, route selection, record order or occurrence mapping.
    ///
    /// Enumerates source-typed trees in increasing proof size. Every source
    /// constructor and retained-roll insertion is included; there is no fixed
    /// depth, visit or step limit. Caller capacity bounds the finite search.
    /// Search may be exponential. Exhaustion or missing evidence returns no
    /// certificate, rather than authorizing an operation or rejecting a global.
    ///
    /// A successful candidate passes the independent execution checker. This
    /// certifies compatibility with a source execution, not a recovered clock,
    /// session termination, authenticated transport or application effects.
    pub fn audit<'a>(
        &self,
        captures: &[Capture<'_>],
        storage: AuditStorage<'a>,
        workspace: &'a mut [usize],
    ) -> Result<Audit<'p, 'a>, AuditError> {
        let AuditStorage {
            unfolding,
            execution,
        } = storage;
        let capacity = unfolding.len();
        let events = self.audit_event_capacity(capacity)?;
        let required = self.audit_workspace_len(captures, capacity)?;
        if workspace.len() < required {
            return Err(AuditError::Workspace {
                required,
                actual: workspace.len(),
            });
        }
        let layout = Layout::checked(*self);
        let (search, rest) =
            workspace[..required].split_at_mut(8 * capacity + 2 * layout.sources.len());
        let (proof, rest) = rest.split_at_mut(5 * capacity);
        let (actors, scratch) = rest.split_at_mut(events);
        let (parts, scratch) = scratch.split_at_mut(Layout::path_index_words(events).unwrap());
        let (choices, scratch) = scratch.split_at_mut(3 * events);
        let ExecutionStorage {
            session,
            observed_producers,
            order,
            occurrences,
            acceptances,
        } = execution;
        let count = captures.iter().map(|capture| capture.records().len()).sum();
        if order.len() != count {
            return Err(AuditError::Evidence(InterpretationError::Order {
                required: count,
                actual: order.len(),
            }));
        }
        // Reuse the witness's eventual order buffer for this initial guess.
        // The independent checker still decides which interleaving is valid.
        for_each_observation(
            captures,
            observed_producers,
            &mut scratch[..captures.len()],
            |index, id| order[index] = id,
        )
        .map_err(AuditError::Evidence)?;
        let (size, selected, accepted) = 'search: {
            for observed in [true, false] {
                let mut seed = if observed {
                    let records = order
                        .iter()
                        .map(|id| &captures[id.producer].records()[id.ordinal]);
                    super::unfolding::generate::observed_seed(
                        *self,
                        (captures, records),
                        session,
                        &mut *unfolding,
                        search,
                        proof,
                    )
                } else {
                    super::unfolding::generate::seed(
                        *self,
                        captures,
                        session,
                        &mut *unfolding,
                        search,
                    )
                };
                // Seeding is finished. Its per-origin words are free until the
                // next seed, and the derivation enumerator uses only node rows.
                let (nodes, counts) = search.split_at_mut(8 * capacity);
                let mut derivations = Derivations::new(*self, &mut *unfolding, nodes);
                while let Some(size) = seed
                    .take()
                    .or_else(|| if observed { None } else { derivations.next() })
                {
                    let Ok(source) = self.unfolding(&derivations.steps[..size], proof) else {
                        continue;
                    };
                    if source.event_count() > events {
                        continue;
                    }
                    if !enough_occurrences(
                        captures,
                        (session, layout.sources.len()),
                        (0..source.event_count()).map(|event| source.origin(event).unwrap()),
                        counts,
                    ) {
                        continue;
                    }
                    // The unfolding is immutable across every route candidate.
                    // Build its existing locators once, including for route
                    // preferences, rather than reparsing each earlier subtree.
                    if source.index_source(parts, actors, scratch).is_err() {
                        continue;
                    }
                    let mut retained = 0;
                    loop {
                        let slack = &mut actors[..layout.sources.len()];
                        for (slot, &[send, recv]) in slack.iter_mut().zip(counts.as_chunks::<2>().0)
                        {
                            *slot = send.min(recv);
                        }
                        let candidate = route_choices(
                            source,
                            parts,
                            choices,
                            retained,
                            (captures, session),
                            scratch,
                            slack,
                        );
                        // route_choices and select_by both visit active branches in
                        // source order. Consume the candidate once, checking each
                        // span as the independent ownership traversal reaches it.
                        let mut chosen = 0;
                        if let Ok(selected) = candidate
                            && let Ok(path) = source.select_by(
                                |span, _, _| {
                                    let row = choices[..3 * selected]
                                        .as_chunks::<3>()
                                        .0
                                        .get(chosen)
                                        .filter(|row| row[..2] == span)
                                        .ok_or(super::PathError::Choice { index: chosen })?;
                                    chosen += 1;
                                    Ok(row[2] & 1 != 0)
                                },
                                |_, _| true,
                                actors,
                                parts,
                                scratch,
                            )
                            && chosen == selected
                        {
                            match path.interpret(
                                captures,
                                ExecutionStorage {
                                    session,
                                    observed_producers,
                                    order: &mut *order,
                                    occurrences: &mut *occurrences,
                                    acceptances: &mut *acceptances,
                                },
                                scratch,
                            ) {
                                Ok(witness) => {
                                    break 'search (size, selected, witness.acceptances.len());
                                }
                                Err(InterpretationError::NoInterpretation) => {}
                                Err(error) => return Err(AuditError::Evidence(error)),
                            }
                        }
                        if observed {
                            break;
                        }
                        let selected = candidate.unwrap_or_else(|failed_prefix| failed_prefix);
                        let Some(index) = choices[..3 * selected]
                            .as_chunks::<3>()
                            .0
                            .iter()
                            .rposition(|row| row[2] & 1 == row[2] >> 1)
                        else {
                            break;
                        };
                        choices[3 * index + 2] ^= 1;
                        retained = index + 1;
                    }
                }
            }
            return Err(AuditError::Exhausted {
                derivation_capacity: capacity,
            });
        };
        // Publish only immutable witnesses reconstructed from the winning
        // outputs, and check the exact returned combination once more.
        let source = self
            .unfolding(&unfolding[..size], proof)
            .expect("checked derivation");
        let path = source
            .select_in(
                read_choices(&choices[..3 * selected]),
                actors,
                parts,
                scratch,
            )
            .expect("checked selections");
        let execution = ExecutionWitness {
            session,
            order,
            occurrences,
            acceptances: &acceptances[..accepted],
        };
        path.check_execution(captures, &execution, scratch)
            .map_err(|e| AuditError::Evidence(InterpretationError::Evidence(e)))?;
        Ok(Audit { path, execution })
    }
}

fn enough_occurrences(
    captures: &[Capture<'_>],
    (session, origins): (u32, usize),
    available: impl Iterator<Item = u16>,
    scratch: &mut [usize],
) -> bool {
    // Every commit needs a distinct source point in the checked path.
    // Each available occurrence supplies at most one commit per direction.
    let counts = &mut scratch[..2 * origins];
    counts.fill(0);
    for origin in available.map(usize::from) {
        counts[2 * origin] += 1;
        counts[2 * origin + 1] += 1;
    }
    for row in captures.iter().flat_map(|capture| capture.records()) {
        if row.arg0() != session {
            continue;
        }
        let side = match row.id() {
            tap::ENDPOINT_SEND => 0,
            tap::ENDPOINT_RECV => 1,
            _ => continue,
        };
        // Unknown origins are diagnosed by the independent history checker,
        // just as before this necessary-count filter was indexed.
        if let Some(count) = counts.get_mut(2 * usize::from(row.arg1() as u16) + side) {
            let Some(remaining) = count.checked_sub(1) else {
                return false;
            };
            *count = remaining;
        }
    }
    true
}

fn read_choices(words: &[usize]) -> impl ExactSizeIterator<Item = RouteChoice> + Clone {
    words.as_chunks::<3>().0.iter().map(|row| RouteChoice {
        span: [row[0], row[1]],
        right: row[2] & 1 != 0,
    })
}

fn route_choices(
    source: Unfolded<'_, '_>,
    parts: &[usize],
    choices: &mut [usize],
    retained: usize,
    (captures, session): (&[Capture<'_>], u32),
    stack: &mut [usize],
    slack: &mut [usize],
) -> Result<usize, usize> {
    let events = source.event_count();
    if events <= 1 {
        return Ok(0);
    }
    let (boundaries, rest) = parts.split_at(Layout::binary_words(events).unwrap());
    let origins = &rest[..events];
    let protocol = source.protocol();
    let (stack, tail) = stack.split_at_mut(2 * events);
    let (visits, tail) = tail.split_at_mut(protocol.scope_index.len());
    let children = &mut tail[..2 * (events - 1)];
    // Nodes are numbered by their inorder split. Each non-leaf child has a
    // single parent; leaf children need no entry in the traversal.
    let mut root = None;
    for (node, &[parent, _, _]) in boundaries.as_chunks::<3>().0.iter().enumerate() {
        if parent == usize::MAX {
            root = Some(node);
        } else {
            children[2 * parent + usize::from(node > parent)] = node;
        }
    }
    visits.fill(0);
    let mut depth = 2;
    stack[..2].copy_from_slice(&[0, root.expect("checked binary source")]);
    let mut count = 0;
    while depth != 0 {
        depth -= 2;
        let start = stack[depth];
        let node = stack[depth + 1];
        let (kind, split, end) = source
            .indexed_branch(node, boundaries)
            .expect("checked boundary");
        let (take_left, take_right) = match kind {
            NodeKind::Message => unreachable!("binary boundary"),
            NodeKind::Choice(key) => {
                let group = protocol
                    .scope_index
                    .partition_point(|&i| protocol.records[i].causal_key() < key);
                let visit = visits[group];
                visits[group] += 1;
                // A retained choice has the same prefix as when its preference
                // was recorded. Backtracking flips only its selected arm (bit 0).
                let arms = if count < retained {
                    choices[3 * count + 2]
                } else {
                    let preferred =
                        usize::from(route_preference(protocol, group, visit, captures, session));
                    preferred << 1 | preferred
                };
                let right = arms & 1 != 0;
                choices[3 * count..3 * count + 3].copy_from_slice(&[start, end, arms]);
                count += 1;
                // This sibling is inactive in every completion of the prefix.
                // A copy in a different visit still supplies its own budget.
                let discarded = if right { start..split } else { split..end };
                for &origin in &origins[discarded] {
                    let Some(left) = slack[origin].checked_sub(1) else {
                        return Err(count);
                    };
                    slack[origin] = left;
                }
                (!right, right)
            }
            NodeKind::Sequence | NodeKind::Parallel => (true, true),
        };
        if take_right && end - split > 1 {
            stack[depth..depth + 2].copy_from_slice(&[split, children[2 * node + 1]]);
            depth += 2;
        }
        if take_left && split - start > 1 {
            stack[depth..depth + 2].copy_from_slice(&[start, children[2 * node]]);
            depth += 2;
        }
    }
    Ok(count)
}

// Search the observed arm first. This is a preference, not a reconstructed
// distributed visit number: the opposite arm remains in the exhaustive search
// and every completed candidate still passes check_execution. Use one
// producer's actor stream rather than treating producer ordinals as a clock.
// Typed operations can establish an arm before an offer records it. Count
// those operations once per observed enclosing reset, rather than counting
// each message or treating a later offer as the first visit.
fn route_preference(
    protocol: Protocol<'_>,
    group: usize,
    visit: usize,
    captures: &[Capture<'_>],
    session: u32,
) -> bool {
    let key = protocol.records[protocol.scope_index[group]].causal_key();
    let bounds = super::scope(protocol.records, protocol.scope_index, group);
    let matches = |record: &&tap::TapEvent| {
        record.arg0() == session
            && record.id() != tap::SEND_POLL
            && super::routes::selected(**record, key, &bounds).is_some()
    };
    for capture in captures {
        let Some(first) = capture.records().iter().find(matches) else {
            continue;
        };
        let actor = first.causal_key() >> 8;
        let mut number = 0;
        let mut seen = false;
        for record in capture
            .records()
            .iter()
            .filter(|record| record.arg0() == session && record.causal_key() >> 8 == actor)
        {
            if record.id() == tap::SCOPE_REENTRY
                && protocol
                    .scope((record.arg1() >> 16) as u16)
                    .is_some_and(|outer| outer.first <= bounds.first && bounds.last <= outer.last)
                && seen
            {
                number += 1;
                seen = false;
            }
            if record.id() != tap::SEND_POLL
                && let Some(arm) = super::routes::selected(*record, key, &bounds)
            {
                if number == visit {
                    return arm == 1;
                }
                seen = true;
            }
        }
        return false;
    }
    false
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use hibana::{g, runtime::program::project};
    use std::vec;

    #[test]
    fn occurrence_counts_match_the_direct_rule_for_every_small_commit_multiset() {
        let global = g::par(
            g::route(
                g::send::<0, 0, g::Msg<1, ()>>(),
                g::send::<0, 0, g::Msg<2, ()>>(),
            ),
            g::send::<0, 0, g::Msg<3, ()>>(),
        )
        .roll();
        let snapshot = tap::projected(&project::<0>(&global)).collect::<std::vec::Vec<_>>();
        let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
        let steps = [Unfold::Source, Unfold::Once(0), Unfold::More([1, 0])];
        let mut proof = [0; 15];
        let mut scratch = [usize::MAX; 6];
        let record = |ordinal: usize, kind: u16, session: u32, origin: u32| {
            let words = [ordinal as u32, u32::from(kind) << 16, session, origin];
            let mut bytes = [0; 16];
            for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
                chunk.copy_from_slice(&word.to_be_bytes());
            }
            tap::TapEvent::from(bytes)
        };
        for size in [1, 3] {
            let source = protocol.unfolding(&steps[..size], &mut proof).unwrap();
            // Each of the three origins has independent send/receive counts
            // in 0..=2, crossing the one-visit budget and reaching two visits.
            for mut counts in 0..3usize.pow(6) {
                let mut records = vec![];
                for origin in 0..3u32 {
                    for kind in [tap::ENDPOINT_SEND, tap::ENDPOINT_RECV] {
                        for _ in 0..counts % 3 {
                            records.push(record(records.len(), kind, 1, origin));
                        }
                        counts /= 3;
                    }
                }
                // A commit from another session spends no budget.
                records.push(record(records.len(), tap::ENDPOINT_SEND, 2, 0));
                let captures = [Capture::new(&records, Some(records.len() as u32)).unwrap()];
                let direct = (0..3u16).all(|origin| {
                    let copies = (0..source.event_count())
                        .filter(|&event| source.origin(event) == Some(origin))
                        .count();
                    [tap::ENDPOINT_SEND, tap::ENDPOINT_RECV]
                        .into_iter()
                        .all(|kind| {
                            records
                                .iter()
                                .filter(|r| {
                                    r.id() == kind && r.arg0() == 1 && r.arg1() as u16 == origin
                                })
                                .count()
                                <= copies
                        })
                });
                assert_eq!(
                    enough_occurrences(
                        &captures,
                        (1, 3),
                        (0..source.event_count()).map(|event| source.origin(event).unwrap()),
                        &mut scratch,
                    ),
                    direct
                );
            }
        }
    }

    #[test]
    fn typed_operations_seed_distinct_branch_visits_before_later_offer_evidence() {
        let global = g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        )
        .roll();
        let snapshot = tap::projected(&project::<7>(&global)).collect::<std::vec::Vec<_>>();
        let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
        let reset = snapshot
            .iter()
            .find(|r| r.id() == tap::PROJECTED_SCOPE && r.causal_key() >> 13 == 1)
            .unwrap()
            .causal_key();
        let choice = snapshot
            .iter()
            .find(|r| r.id() == tap::PROJECTED_CHOICE)
            .unwrap()
            .causal_key();
        let record = |ordinal: u32, kind: u16, key: u16, detail: u32| {
            let mut bytes = [0; 16];
            bytes[..4].copy_from_slice(&ordinal.to_be_bytes());
            bytes[4..6].copy_from_slice(&kind.to_be_bytes());
            bytes[6..8].copy_from_slice(&key.to_be_bytes());
            bytes[8..12].copy_from_slice(&1u32.to_be_bytes());
            bytes[12..].copy_from_slice(&detail.to_be_bytes());
            tap::TapEvent::from(bytes)
        };
        let rows = [
            record(0, tap::ENDPOINT_SEND, 0x0701, 7 << 24 | 1),
            record(1, tap::SCOPE_REENTRY, 0x0707, u32::from(reset) << 16),
            record(2, tap::ROUTE_ARM_SELECTION, 0x0703, u32::from(choice) << 16),
            record(3, tap::ENDPOINT_SEND, 0x0701, 7 << 24),
        ];
        let captures = [Capture::new(&rows, Some(4)).unwrap()];
        let mut steps = [Unfold::Source; 3];
        let mut search = [0; 28];
        let count = super::super::unfolding::generate::seed(
            protocol,
            &captures,
            1,
            &mut steps,
            &mut search,
        )
        .unwrap();
        let mut proof = [0; 15];
        let source = protocol.unfolding(&steps[..count], &mut proof).unwrap();
        assert_eq!(source.event_count(), 4);
        let mut parts = vec![0; Layout::path_index_words(source.event_count()).unwrap()];
        let mut actors = vec![0; source.event_count()];
        source
            .index_source(&mut parts, &mut actors, &mut search)
            .unwrap();
        let mut choices = [0; 12];
        assert_eq!(
            route_choices(
                source,
                &parts,
                &mut choices,
                0,
                (&captures, 1),
                &mut search,
                &mut [usize::MAX; 2]
            ),
            Ok(2)
        );
        assert!(read_choices(&choices).next().unwrap().right);
        assert!(!read_choices(&choices).nth(1).unwrap().right);
    }

    #[test]
    fn pruned_prefixes_match_all_completions_of_two_visits() {
        let global = g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        )
        .roll();
        let snapshot = tap::projected(&project::<7>(&global)).collect::<std::vec::Vec<_>>();
        let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
        let steps = [Unfold::Source, Unfold::Once(0), Unfold::More([1, 0])];
        let mut proof = [0; 15];
        let source = protocol.unfolding(&steps, &mut proof).unwrap();
        let mut parts = vec![0; Layout::path_index_words(4).unwrap()];
        let mut actors = [0; 4];
        let mut stack = vec![0; 4 * source.event_count() - 2 + protocol.scope_index.len()];
        source
            .index_source(&mut parts, &mut actors, &mut stack)
            .unwrap();
        for left in 0..=2 {
            for right in 0..=2 {
                for first in 0..=1 {
                    for second in 0..=1 {
                        let mut choices = [0, 0, first, 0, 0, second];
                        let result = route_choices(
                            source,
                            &parts,
                            &mut choices,
                            2,
                            (&[], 1),
                            &mut stack,
                            &mut [2 - left, 2 - right],
                        );
                        let supplies = |a, b| {
                            let right_visits = a + b;
                            left <= 2 - right_visits && right <= right_visits
                        };
                        assert_eq!(result.is_ok(), supplies(first, second));
                        if result == Err(1) {
                            assert!(!(0..=1).any(|other| supplies(first, other)));
                        }
                        if left == 2 && first == 1 {
                            assert_eq!(result, Err(1));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn an_observed_arm_changes_search_order_without_removing_the_opposite_arm() {
        let global = g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        );
        let snapshot = tap::projected(&project::<7>(&global)).collect::<std::vec::Vec<_>>();
        let key = snapshot
            .iter()
            .find(|r| r.id() == tap::PROJECTED_CHOICE)
            .unwrap()
            .causal_key();
        let mut source_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut source_storage).unwrap();
        let steps = [Unfold::Source];
        let mut proof = [0; 5];
        let source = protocol.unfolding(&steps, &mut proof).unwrap();
        let mut bytes = [0; 16];
        bytes[4..6].copy_from_slice(&tap::ROUTE_ARM_SELECTION.to_be_bytes());
        bytes[6..8].copy_from_slice(&0x0707u16.to_be_bytes());
        bytes[8..12].copy_from_slice(&1u32.to_be_bytes());
        bytes[12..].copy_from_slice(&(u32::from(key) << 16 | 1).to_be_bytes());
        let records = [bytes.into()];
        let captures = [Capture::new(&records, Some(1)).unwrap()];
        let mut choices = [0; 6];
        let mut stack = vec![0; 4 * source.event_count() - 2 + protocol.scope_index.len()];
        let mut parts = vec![0; Layout::path_index_words(source.event_count()).unwrap()];
        let mut actors = vec![0; source.event_count()];
        source
            .index_source(&mut parts, &mut actors, &mut stack)
            .unwrap();
        assert_eq!(
            route_choices(
                source,
                &parts,
                &mut choices,
                0,
                (&captures, 1),
                &mut stack,
                &mut [usize::MAX; 2]
            ),
            Ok(1)
        );
        let first = read_choices(&choices).next().unwrap();
        assert!(first.right);
        assert_eq!(
            choices[2] >> 1,
            u32::from_be_bytes(bytes[12..].try_into().unwrap()) as usize & 1
        );
        choices[2] ^= 1;
        assert_eq!(
            route_choices(
                source,
                &parts,
                &mut choices,
                1,
                (&captures, 1),
                &mut stack,
                &mut [usize::MAX; 2]
            ),
            Ok(1)
        );
        let first = read_choices(&choices).next().unwrap();
        assert!(!first.right);
        assert_eq!(
            choices[2] >> 1,
            1,
            "the observed preference survives backtracking"
        );
    }
}
