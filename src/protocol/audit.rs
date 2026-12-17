//! Construct source, route and execution witnesses from the compiled protocol.
use super::{
    ExecutionStorage, ExecutionWitness, InterpretationError, Layout, PathError, Protocol,
    RouteChoice, SourcePath, Unfold, Unfolded,
    interpret::{CheckedInterpretation, for_each_observation},
    unfolding::{NodeKind, generate::Derivations},
    weave::{WeaveAuditError, WeaveSearchStorage, WeaveStorage, WeaveWitness, try_observed_weave},
};
use crate::Capture;
use hibana::runtime::tap;

/// Caller-owned witness outputs. No application state or authority is stored.
pub struct AuditStorage<'a, 'q> {
    /// Maximum number of source-derivation nodes to search.
    pub unfolding: &'a mut [Unfold],
    /// Complete capture ordering, occurrence and acceptance outputs.
    pub execution: ExecutionStorage<'a, 'q>,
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
    pub(super) fn check(
        path: SourcePath<'p, 'a, 'a>,
        captures: &[Capture<'_>],
        execution: ExecutionWitness<'a>,
        prospective: &mut [Unfold],
        workspace: &mut [usize],
    ) -> Result<Self, super::ExecutionError> {
        path.check_execution(captures, &execution, prospective, workspace)?;
        Ok(Self { path, execution })
    }

    /// Consume only the exact tuple accepted by an interpreter final replay.
    /// There are no replacement path, capture or execution arguments.
    pub(super) fn from_checked_interpretation(
        checked: CheckedInterpretation<'p, 'a, 'a, 'a, '_, '_>,
    ) -> Self {
        let (path, execution) = checked.into_parts();
        Self { path, execution }
    }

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
    /// A checked nullable candidate needs more original-layout slots than
    /// the caller supplied. This is not exhaustion or a protocol verdict.
    ExpandedCapacity { required: usize, actual: usize },
    /// Invalid capture evidence or insufficient execution output storage.
    Evidence(InterpretationError),
    /// A retained nullable candidate failed its independent final replay.
    Weave(WeaveAuditError),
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

    fn audit_route_slots(&self, layout: &Layout) -> usize {
        self.records[layout.choices.clone()]
            .iter()
            .map(|choice| usize::from(choice.causal_key()) + 1)
            .max()
            .unwrap_or(0)
    }

    // These keys are the unique route scopes checked by Protocol::new.
    // An unfolded choice can only refer to one of them, including on reentry.
    fn index_audit_routes(&self, layout: &Layout, routes: &mut [[usize; 2]]) {
        for choice in &self.records[layout.choices.clone()] {
            let key = choice.causal_key();
            let group = self
                .scope_index
                .partition_point(|&index| self.records[index].causal_key() < key);
            routes[usize::from(key)] = [group, usize::MAX];
        }
    }

    // A finite route cannot give an actor an opposite positive query after
    // that actor committed in its other arm. Earlier callbacks and polls do
    // not fix an arm. Decline every overlapping original roll, including a
    // positive roll or one nested inside an arm, before using this condition.
    fn finite_resolver_history_conflict(&self, captures: &[Capture<'_>], session: u32) -> bool {
        let layout = Layout::checked(*self);
        for capture in captures {
            for (position, &current) in capture.records().iter().enumerate() {
                if current.id() != tap::RESOLVER_AUDIT
                    || current.arg0() != session
                    || !matches!(current.causal_key() as u8, 0 | 1)
                {
                    continue;
                }
                let key = (current.arg1() >> 16) as u16;
                if key >> 13 != 0
                    || !self.records[layout.choices.clone()].iter().any(|choice| {
                        choice.causal_key() == key
                            && choice.arg1() == u32::from(current.arg1() as u16) + 1
                    })
                {
                    continue;
                }
                let Some(bounds) = self.scope(key) else {
                    continue;
                };
                let Some(split) = bounds.split else {
                    continue;
                };
                if self.records[bounds.first].arg1() & 4 != 0
                    || self.records[layout.scopes.clone()].iter().any(|marker| {
                        marker.causal_key() >> 13 == 1
                            && marker.arg1() & 3 == 0
                            && self.scope(marker.causal_key()).is_none_or(|roll| {
                                roll.start < bounds.end && bounds.start < roll.end
                            })
                    })
                {
                    continue;
                }
                // Capture::new checked these producer ordinals. Every full
                // custody order preserves them; no other producer's arrival
                // position or clock is compared here. The raw source origin
                // is bounded by interval comparison, never used as an index.
                if capture.records()[..position].iter().any(|prior| {
                    let origin = u32::from(prior.arg1() as u16);
                    matches!(
                        prior.id(),
                        tap::ENDPOINT_SEND | tap::ENDPOINT_RECV | tap::ENDPOINT_SESSION
                    ) && prior.arg0() == session
                        && prior.causal_key() >> 8 == current.causal_key() >> 8
                        && bounds.start <= origin
                        && origin < bounds.end
                        && u8::from(origin >= split) != current.causal_key() as u8
                }) {
                    return true;
                }
            }
        }
        false
    }

    /// Eight search words and five retained words per derivation node, one
    /// actor word, retained-choice word and three immutable locators per possible message, three per
    /// binary source boundary, four per route interval plus its count, and
    /// reusable checking workspace, three words per possible route choice and
    /// the marker group and first observed arm preference indexed by route key.
    /// Cut search uses six count words and the fixed commit demand uses one
    /// word per compiled source event.
    /// The binary child index belongs to the unfolding and survives backtracking.
    /// The search reuses checking workspace for its DFS stack and visit counters.
    /// All capacities derive from the supplied source, captures and proof size.
    pub fn audit_workspace_len(
        &self,
        captures: &[Capture<'_>],
        derivation_capacity: usize,
    ) -> Result<usize, AuditError> {
        let events = self.audit_event_capacity(derivation_capacity)?;
        self.audit_workspace_for_events(captures, derivation_capacity, events)
    }

    // Ordinary positive audit retains its previous bound. Nullable proposal
    // callers independently bound the actual expanded layout, without first
    // allocating source_events * derivation_capacity event arrays.
    pub(super) fn audit_workspace_for_events(
        &self,
        captures: &[Capture<'_>],
        derivation_capacity: usize,
        events: usize,
    ) -> Result<usize, AuditError> {
        let layout = Layout::checked(*self);
        let parts = Layout::path_index_words(events).ok_or(AuditError::Overflow)?;
        // Also ensure every insertion interval's enumeration is representable.
        events
            .checked_mul(events.checked_add(1).ok_or(AuditError::Overflow)?)
            .ok_or(AuditError::Overflow)?;
        let records = captures
            .iter()
            .try_fold(0usize, |n, c| n.checked_add(c.records().len()))
            .ok_or(AuditError::Overflow)?;
        let query = layout
            .control_query_words(
                events,
                derivation_capacity,
                records,
                super::prospective::has_unavailable(captures),
            )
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
            .and_then(|n| n.checked_add(self.scope_index.len()))
            .ok_or(AuditError::Overflow)?;
        derivation_capacity
            .checked_mul(13)
            .and_then(|n| {
                n.checked_add(
                    layout
                        .sources
                        .len()
                        .checked_mul(super::unfolding::generate::CUT_WORDS_PER_SOURCE)?,
                )
            })
            .and_then(|n| n.checked_add(layout.sources.len()))
            .and_then(|n| n.checked_add(events.checked_mul(2)?))
            .and_then(|n| n.checked_add(parts))
            .and_then(|n| n.checked_add(events.checked_mul(3)?))
            .and_then(|n| n.checked_add(events.saturating_sub(1).checked_mul(2)?))
            .and_then(|n| n.checked_add(2 * self.audit_route_slots(&layout)))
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
        storage: AuditStorage<'a, '_>,
        workspace: &'a mut [usize],
    ) -> Result<Audit<'p, 'a>, AuditError>
    where
        'p: 'a,
    {
        self.audit_search(captures, storage, workspace, None, &mut [])
    }

    /// Extend the existing finite source search with nullable order proposals
    /// derived from the original source and genuine captured operations.
    /// Every proposal passes the same full source, ownership and execution
    /// checks as an explicitly supplied witness. Exhaustion is not rejection
    /// of the protocol, and this heuristic claims no complete SP enumeration.
    pub fn audit_with_weaves<'a>(
        &self,
        captures: &[Capture<'_>],
        storage: AuditStorage<'a, '_>,
        weaves: WeaveSearchStorage<'a>,
        workspace: &'a mut [usize],
    ) -> Result<Audit<'p, 'a>, AuditError>
    where
        'p: 'a,
    {
        if !self.has_nullable() {
            return self.audit(captures, storage, workspace);
        }
        let capacity = storage.unfolding.len();
        let events = weaves.event_capacity;
        weaves.check_capacity(self.weave_storage_capacity(events)?)?;
        let required = self.weave_audit_workspace_len(captures, capacity, events)?;
        if workspace.len() < required {
            return Err(AuditError::Workspace {
                required,
                actual: workspace.len(),
            });
        }
        let ordinary = self.audit_workspace_for_events(captures, capacity, events)?;
        let (workspace, extra) = workspace[..required].split_at_mut(ordinary);
        self.audit_search(captures, storage, workspace, Some(weaves), extra)
    }

    fn audit_search<'a>(
        &self,
        captures: &[Capture<'_>],
        storage: AuditStorage<'a, '_>,
        workspace: &'a mut [usize],
        mut weaves: Option<WeaveSearchStorage<'a>>,
        extra: &mut [usize],
    ) -> Result<Audit<'p, 'a>, AuditError>
    where
        'p: 'a,
    {
        let AuditStorage {
            unfolding,
            execution,
        } = storage;
        let capacity = unfolding.len();
        let events = match &weaves {
            Some(storage) => storage.event_capacity,
            None => self.audit_event_capacity(capacity)?,
        };
        let required = self.audit_workspace_for_events(captures, capacity, events)?;
        if workspace.len() < required {
            return Err(AuditError::Workspace {
                required,
                actual: workspace.len(),
            });
        }
        let layout = Layout::checked(*self);
        let (search, rest) = workspace[..required].split_at_mut(
            8 * capacity + super::unfolding::generate::CUT_WORDS_PER_SOURCE * layout.sources.len(),
        );
        let (demand, rest) = rest.split_at_mut(layout.sources.len());
        let (proof, rest) = rest.split_at_mut(5 * capacity);
        let (actors, scratch) = rest.split_at_mut(2 * events);
        let (parts, scratch) = scratch.split_at_mut(Layout::path_index_words(events).unwrap());
        let (choices, scratch) = scratch.split_at_mut(3 * events);
        let (children, scratch) = scratch.split_at_mut(2 * events.saturating_sub(1));
        // The first preference depends only on the compiled scope and capture.
        // Reuse it even when backtracking reaches that scope under a new prefix.
        let (routes, scratch) = scratch.split_at_mut(2 * self.audit_route_slots(&layout));
        let routes = routes.as_chunks_mut::<2>().0;
        self.index_audit_routes(&layout, routes);
        let ExecutionStorage {
            session,
            observed_producers,
            order,
            occurrences,
            acceptances,
            prospective_unfolding,
        } = execution;
        if super::prospective::has_unavailable(captures) {
            let required = self.prospective_unfolding_capacity(capacity)?;
            if prospective_unfolding.len() < required {
                return Err(AuditError::Evidence(InterpretationError::Evidence(
                    super::ExecutionError::ProspectiveUnfolding {
                        required,
                        actual: prospective_unfolding.len(),
                    },
                )));
            }
        }
        let count = captures.iter().map(|capture| capture.records().len()).sum();
        if order.len() != count {
            return Err(AuditError::Evidence(InterpretationError::Order {
                required: count,
                actual: order.len(),
            }));
        }
        if self.finite_resolver_history_conflict(captures, session) {
            return Err(AuditError::Exhausted {
                derivation_capacity: capacity,
            });
        }
        required_commits(captures, session, demand, search);
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Seed {
            SourceCounts,
            RefusalCounts,
            PooledParallelCuts,
            ParallelCuts,
            Observations,
            PrefixOverlap,
            Counts,
        }
        let (size, selected, accepted, woven) = 'search: {
            for kind in [
                Seed::SourceCounts,
                Seed::RefusalCounts,
                Seed::PooledParallelCuts,
                Seed::ParallelCuts,
                Seed::Observations,
                Seed::PrefixOverlap,
                Seed::Counts,
            ] {
                // This additional nullable proposal preserves the original
                // counted source before the old retained-insertion seed.
                // Ordinary positive audit keeps its exact original ordering.
                if matches!(kind, Seed::SourceCounts | Seed::RefusalCounts) && weaves.is_none() {
                    continue;
                }
                // A complete single producer can propose one cut respecting
                // all its actors. A rejected proposal leaves every original
                // seed and the independent execution checker unchanged.
                if matches!(kind, Seed::PooledParallelCuts | Seed::PrefixOverlap)
                    && captures.len() != 1
                {
                    continue;
                }
                let observed = !matches!(
                    kind,
                    Seed::SourceCounts | Seed::RefusalCounts | Seed::Counts
                );
                let mut seed = if observed {
                    // Interpretation can rewrite the order buffer. Reconstruct
                    // the original producer arrivals before the next proposal.
                    for_each_observation(
                        captures,
                        observed_producers,
                        &mut scratch[..captures.len()],
                        |index, id| order[index] = id,
                    )
                    .map_err(AuditError::Evidence)?;
                    let records = order
                        .iter()
                        .map(|id| &captures[id.producer].records()[id.ordinal]);
                    let storage = if matches!(
                        kind,
                        Seed::PooledParallelCuts | Seed::ParallelCuts | Seed::PrefixOverlap
                    ) {
                        &mut *search
                    } else {
                        &mut search[..8 * capacity]
                    };
                    if kind == Seed::PrefixOverlap {
                        // Preserve the three original observed seeds first.
                        // This proposal adds no capture record or body visit.
                        super::unfolding::generate::prefix_overlap_seed(
                            *self,
                            (captures, records),
                            session,
                            &mut *unfolding,
                            storage,
                            proof,
                        )
                    } else {
                        super::unfolding::generate::observed_seed(
                            *self,
                            (captures, records),
                            session,
                            kind == Seed::PooledParallelCuts,
                            &mut *unfolding,
                            storage,
                            proof,
                        )
                    }
                } else if kind == Seed::SourceCounts {
                    super::unfolding::generate::source_count_seed(
                        *self,
                        captures,
                        session,
                        &mut *unfolding,
                        search,
                    )
                } else if kind == Seed::RefusalCounts {
                    super::unfolding::generate::refusal_count_seed(
                        *self,
                        captures,
                        session,
                        &mut *unfolding,
                        search,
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
                while let Some(size) = seed.take().or_else(|| {
                    if kind == Seed::Counts {
                        derivations.next()
                    } else {
                        None
                    }
                }) {
                    let Ok(source) = self.unfolding(&derivations.steps[..size], proof) else {
                        continue;
                    };
                    if source.event_count() > events {
                        if weaves.is_some() {
                            return Err(AuditError::ExpandedCapacity {
                                required: source.event_count(),
                                actual: events,
                            });
                        }
                        continue;
                    }
                    let slack = &mut counts[..layout.sources.len()];
                    if !occurrence_slack(
                        demand,
                        (0..source.event_count())
                            .filter(|&event| !source.dormant(event))
                            .map(|event| source.origin(event).unwrap()),
                        slack,
                    ) {
                        continue;
                    }
                    // The unfolding is immutable across every route candidate.
                    // Build its existing locators once, including for route
                    // preferences, rather than reparsing each earlier subtree.
                    if source.index_source(parts, actors, scratch).is_err() {
                        continue;
                    }
                    let binary = Layout::binary_words(source.event_count()).unwrap();
                    let root = route_child_index(&parts[..binary], children);
                    let origins = &parts[binary..binary + source.event_count()];
                    let mut retained = 0;
                    loop {
                        let candidate = route_choices(
                            source,
                            (parts, children, root),
                            choices,
                            (retained, retained.saturating_sub(1)),
                            (captures, session, routes),
                            scratch,
                            slack,
                        );
                        // route_choices and select_by both visit active branches in
                        // source order. Consume the candidate once, checking each
                        // span as the independent ownership traversal reaches it.
                        let selected = match candidate {
                            Err(prefix) => prefix,
                            Ok(selected) => {
                                let mut chosen = 0;
                                let path = source.select_by(
                                    |span, _, _| {
                                        let row = choices[..3 * selected]
                                            .as_chunks::<3>()
                                            .0
                                            .get(chosen)
                                            .filter(|row| row[..2] == span)
                                            .ok_or(PathError::Choice { index: chosen })?;
                                        chosen += 1;
                                        Ok(row[2] & 1 != 0)
                                    },
                                    |_, _| true,
                                    actors,
                                    parts,
                                    scratch,
                                    None,
                                );
                                match path {
                                    Ok(path) if chosen == selected => {
                                        match path.interpret(
                                            captures,
                                            ExecutionStorage {
                                                session,
                                                observed_producers,
                                                order: &mut *order,
                                                occurrences: &mut *occurrences,
                                                acceptances: &mut *acceptances,
                                                prospective_unfolding: &mut *prospective_unfolding,
                                            },
                                            scratch,
                                        ) {
                                            Ok(witness) => {
                                                break 'search (
                                                    size,
                                                    selected,
                                                    witness.acceptances.len(),
                                                    None,
                                                );
                                            }
                                            Err(InterpretationError::NoInterpretation) => {}
                                            Err(error) => return Err(AuditError::Evidence(error)),
                                        }
                                        if let Some(weaves) = weaves.as_mut()
                                            && let Some((nodes, cuts, accepted)) =
                                                try_observed_weave(
                                                    path,
                                                    captures,
                                                    weaves,
                                                    ExecutionStorage {
                                                        session,
                                                        observed_producers,
                                                        order: &mut *order,
                                                        occurrences: &mut *occurrences,
                                                        acceptances: &mut *acceptances,
                                                        prospective_unfolding:
                                                            &mut *prospective_unfolding,
                                                    },
                                                    extra,
                                                )
                                                .map_err(AuditError::Evidence)?
                                        {
                                            break 'search (
                                                size,
                                                selected,
                                                accepted,
                                                Some((nodes, cuts)),
                                            );
                                        }
                                        selected
                                    }
                                    // Traversal has already resolved the failing row from
                                    // these choices and the transfers preceding it.
                                    Err(PathError::Binding { .. } | PathError::Owner { .. }) => {
                                        chosen
                                    }
                                    // These two active leaves use the same resource and their
                                    // structural order is fixed by the unfolding. Later choices
                                    // can neither deactivate them nor order them.
                                    Err(PathError::ParallelResource { second, .. }) => choices
                                        [..3 * selected]
                                        .as_chunks::<3>()
                                        .0
                                        .partition_point(|row| row[0] <= second),
                                    _ => selected,
                                }
                            }
                        };
                        if kind != Seed::Counts {
                            break;
                        }
                        let Some(index) = choices[..3 * selected]
                            .as_chunks::<3>()
                            .0
                            .iter()
                            .rposition(|row| row[2] & 1 == row[2] >> 1)
                        else {
                            break;
                        };
                        // The selected prefix used for backtracking may be
                        // shorter than the decisions already applied. Refund
                        // all of the applied suffix, including the flipped arm.
                        let applied = candidate.unwrap_or_else(|failed| failed - 1);
                        for &[start, end, arms] in
                            choices[3 * index..3 * applied].as_chunks::<3>().0
                        {
                            let (_, split) = source
                                .indexed_parts([start, end], parts)
                                .expect("checked boundary");
                            let discarded = if arms & 1 != 0 {
                                start..split
                            } else {
                                split..end
                            };
                            for event in discarded {
                                if !source.dormant(event) {
                                    slack[origins[event]] += 1;
                                }
                            }
                        }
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
        if let Some((nodes, cuts)) = woven {
            let weaves = weaves.expect("a woven winner retains its caller-owned outputs");
            path.check_weave(
                captures,
                WeaveWitness {
                    nodes: &weaves.nodes[..nodes],
                    cuts: &weaves.cuts[..cuts],
                },
                WeaveStorage {
                    geometry: weaves.geometry,
                    cuts: &mut weaves.evidence[..cuts],
                },
                execution,
                prospective_unfolding,
                extra,
            )
            .map_err(AuditError::Weave)
        } else {
            Audit::check(path, captures, execution, prospective_unfolding, scratch)
                .map_err(|e| AuditError::Evidence(InterpretationError::Evidence(e)))
        }
    }
}

fn required_commits(
    captures: &[Capture<'_>],
    session: u32,
    required: &mut [usize],
    scratch: &mut [usize],
) {
    let counts = scratch[..2 * required.len()].as_chunks_mut::<2>().0;
    counts.fill([0; 2]);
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
        if let Some(pair) = counts.get_mut(usize::from(row.arg1() as u16)) {
            pair[side] += 1;
        }
    }
    for (minimum, &[sent, received]) in required.iter_mut().zip(counts.iter()) {
        // One copy can supply one send and one receive for this origin.
        *minimum = sent.max(received);
    }
}

fn occurrence_slack(
    required: &[usize],
    available: impl Iterator<Item = u16>,
    slack: &mut [usize],
) -> bool {
    slack.fill(0);
    for origin in available.map(usize::from) {
        slack[origin] += 1;
    }
    for (remaining, &minimum) in slack.iter_mut().zip(required) {
        let Some(extra) = remaining.checked_sub(minimum) else {
            return false;
        };
        *remaining = extra;
    }
    true
}

fn read_choices(words: &[usize]) -> impl ExactSizeIterator<Item = RouteChoice> + Clone {
    words.as_chunks::<3>().0.iter().map(|row| RouteChoice {
        span: [row[0], row[1]],
        right: row[2] & 1 != 0,
    })
}

fn route_child_index(boundaries: &[usize], children: &mut [usize]) -> Option<usize> {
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
    root
}

fn route_choices(
    source: Unfolded<'_, '_>,
    (parts, children, root): (&[usize], &[usize], Option<usize>),
    choices: &mut [usize],
    (retained, applied): (usize, usize),
    (captures, session, routes): (&[Capture<'_>], u32, &mut [[usize; 2]]),
    stack: &mut [usize],
    slack: &mut [usize],
) -> Result<usize, usize> {
    let Some(root) = root else {
        return Ok(0);
    };
    let events = source.event_count();
    let (boundaries, rest) = parts.split_at(Layout::binary_words(events).unwrap());
    let origins = &rest[..events];
    let protocol = source.protocol();
    let (stack, tail) = stack.split_at_mut(2 * events);
    let visits = &mut tail[..protocol.scope_index.len()];
    visits.fill(0);
    let mut depth = 2;
    stack[..2].copy_from_slice(&[0, root]);
    let mut count = 0;
    while depth != 0 {
        depth -= 2;
        let start = stack[depth];
        let node = stack[depth + 1];
        let (kind, split, end) = source
            .indexed_branch(node, boundaries)
            .expect("checked boundary");
        // Only one actual Dormant body supplies no internal choices. A route
        // ABOVE separately dormant children still needs its own source arm.
        if source.dormant_span([start, end]) {
            continue;
        }
        let (take_left, take_right) = match kind {
            NodeKind::Message => unreachable!("binary boundary"),
            NodeKind::Choice(key, fixed) => {
                let [group, first_preference] = &mut routes[usize::from(key)];
                let group = *group;
                let visit = visits[group];
                visits[group] += 1;
                // A retained choice has the same prefix as when its preference
                // was recorded. Backtracking flips only its selected arm (bit 0).
                let arms = if let Some(right) = fixed {
                    // Non-binary encoding prevents backtracking into an arm
                    // whose original sibling is outside this representation.
                    4 | usize::from(right)
                } else if count < retained {
                    choices[3 * count + 2]
                } else {
                    let preferred = if visit == 0 {
                        if *first_preference == usize::MAX {
                            *first_preference = usize::from(route_preference(
                                protocol, group, visit, captures, session,
                            ));
                        }
                        *first_preference
                    } else {
                        usize::from(route_preference(protocol, group, visit, captures, session))
                    };
                    preferred << 1 | preferred
                };
                let right = arms & 1 != 0;
                choices[3 * count..3 * count + 3].copy_from_slice(&[start, end, arms]);
                count += 1;
                // This sibling is inactive in every completion of the prefix.
                // A copy in a different visit still supplies its own budget.
                if count > applied {
                    let discarded = if right { start..split } else { split..end };
                    for event in discarded.clone() {
                        if source.dormant(event) {
                            continue;
                        }
                        let origin = origins[event];
                        let Some(left) = slack[origin].checked_sub(1) else {
                            // Only the completed decisions affect the next
                            // candidate. This decision spent a partial prefix.
                            for restored in discarded.start..event {
                                if !source.dormant(restored) {
                                    slack[origins[restored]] += 1;
                                }
                            }
                            return Err(count);
                        };
                        slack[origin] = left;
                    }
                }
                (!right, right)
            }
            NodeKind::Sequence | NodeKind::Parallel | NodeKind::LayoutCut => (true, true),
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
// and every completed candidate still passes check_execution. Number visits
// within one producer's actor stream. An actor that stops observing this
// choice cannot supply a preference for a later visit seen by another actor.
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
        let mut tried = [0u64; (u8::MAX as usize + 1) / u64::BITS as usize];
        for first in capture.records().iter().filter(matches) {
            let actor = first.causal_key() >> 8;
            let word = &mut tried[usize::from(actor) / u64::BITS as usize];
            let bit = 1u64 << (u32::from(actor) % u64::BITS);
            if *word & bit != 0 {
                continue;
            }
            *word |= bit;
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
                        .is_some_and(|outer| {
                            outer.first <= bounds.first && bounds.last <= outer.last
                        })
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
        }
    }
    false
}

#[cfg(test)]
mod nullable_tests;

#[cfg(test)]
mod finite_resolver_history_tests;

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
        let mut demand = [usize::MAX; 3];
        let mut slack = [usize::MAX; 3];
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
                let spare = [0u16, 1, 2].map(|origin| {
                    let copies = (0..source.event_count())
                        .filter(|&event| source.origin(event) == Some(origin))
                        .count();
                    let [send, receive] = [tap::ENDPOINT_SEND, tap::ENDPOINT_RECV].map(|kind| {
                        copies.checked_sub(
                            records
                                .iter()
                                .filter(|r| {
                                    r.id() == kind && r.arg0() == 1 && r.arg1() as u16 == origin
                                })
                                .count(),
                        )
                    });
                    Some(send?.min(receive?))
                });
                let direct = spare.iter().all(Option::is_some);
                required_commits(&captures, 1, &mut demand, &mut scratch);
                assert_eq!(
                    occurrence_slack(
                        &demand,
                        (0..source.event_count()).map(|event| source.origin(event).unwrap()),
                        &mut slack,
                    ),
                    direct
                );
                if direct {
                    assert_eq!(slack, spare.map(Option::unwrap));
                }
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
        let mut children = vec![0; 2 * source.event_count().saturating_sub(1)];
        let binary = Layout::binary_words(source.event_count()).unwrap();
        let root = route_child_index(&parts[..binary], &mut children);
        let layout = Layout::checked(protocol);
        let mut routes = vec![[0; 2]; protocol.audit_route_slots(&layout)];
        protocol.index_audit_routes(&layout, &mut routes);
        let mut choices = [0; 12];
        assert_eq!(
            route_choices(
                source,
                (&parts, &children, root),
                &mut choices,
                (0, 0),
                (&captures, 1, &mut routes),
                &mut search,
                &mut [usize::MAX; 2]
            ),
            Ok(2)
        );
        assert!(read_choices(&choices).next().unwrap().right);
        assert!(!read_choices(&choices).nth(1).unwrap().right);

        // The first witness leaves after visit zero. The other witness has
        // its own entry for both visits, regardless of the capture layout.
        for separate in [false, true] {
            let start = u32::from(!separate);
            let initial = [record(
                0,
                tap::ROUTE_ARM_SELECTION,
                0x0803,
                u32::from(choice) << 16,
            )];
            let continued = [
                record(start, tap::ENDPOINT_SEND, 0x0701, 7 << 24),
                record(
                    start + 1,
                    tap::SCOPE_REENTRY,
                    0x0707,
                    u32::from(reset) << 16 | 1,
                ),
                record(start + 2, tap::ENDPOINT_SEND, 0x0701, 7 << 24 | 1),
            ];
            let combined = [initial[0], continued[0], continued[1], continued[2]];
            let captures = if separate {
                vec![
                    Capture::new(&initial, Some(1)).unwrap(),
                    Capture::new(&continued, Some(3)).unwrap(),
                ]
            } else {
                vec![Capture::new(&combined, Some(4)).unwrap()]
            };
            let group = protocol
                .scope_index
                .iter()
                .position(|&index| protocol.records[index].causal_key() == choice)
                .unwrap();
            assert!(!route_preference(protocol, group, 0, &captures, 1));
            assert!(route_preference(protocol, group, 1, &captures, 1));
        }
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
        let mut children = vec![0; 2 * source.event_count().saturating_sub(1)];
        let binary = Layout::binary_words(source.event_count()).unwrap();
        let root = route_child_index(&parts[..binary], &mut children);
        let layout = Layout::checked(protocol);
        let mut routes = vec![[0; 2]; protocol.audit_route_slots(&layout)];
        protocol.index_audit_routes(&layout, &mut routes);
        for left in 0..=2 {
            for right in 0..=2 {
                for first in 0..=1 {
                    for second in 0..=1 {
                        let mut choices = [0, 0, first, 0, 0, second];
                        let result = route_choices(
                            source,
                            (&parts, &children, root),
                            &mut choices,
                            (2, 0),
                            (&[], 1, &mut routes),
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
    fn a_rejected_arm_refunds_its_partially_spent_occurrences() {
        let global = g::route(
            g::seq(
                g::send::<7, 7, g::Msg<1, ()>>(),
                g::send::<7, 7, g::Msg<2, ()>>(),
            ),
            g::send::<7, 7, g::Msg<3, ()>>(),
        );
        let snapshot = tap::projected(&project::<7>(&global)).collect::<std::vec::Vec<_>>();
        let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
        let mut proof = [0; 5];
        let source = protocol.unfolding(&[Unfold::Source], &mut proof).unwrap();
        let events = source.event_count();
        let mut parts = vec![0; Layout::path_index_words(events).unwrap()];
        let mut actors = vec![0; events];
        let mut stack = vec![0; 2 * events + protocol.scope_index.len()];
        source
            .index_source(&mut parts, &mut actors, &mut stack)
            .unwrap();
        let mut children = vec![0; 2 * (events - 1)];
        let root = route_child_index(
            &parts[..Layout::binary_words(events).unwrap()],
            &mut children,
        );
        let layout = Layout::checked(protocol);
        let mut routes = vec![[0; 2]; protocol.audit_route_slots(&layout)];
        protocol.index_audit_routes(&layout, &mut routes);
        let mut choices = [0, 0, 1];
        let mut slack = [1, 0, 1];
        assert_eq!(
            route_choices(
                source,
                (&parts, &children, root),
                &mut choices,
                (1, 0),
                (&[], 1, &mut routes),
                &mut stack,
                &mut slack
            ),
            Err(1)
        );
        assert_eq!(slack, [1, 0, 1]);

        choices[2] ^= 1;
        assert_eq!(
            route_choices(
                source,
                (&parts, &children, root),
                &mut choices,
                (1, 0),
                (&[], 1, &mut routes),
                &mut stack,
                &mut slack
            ),
            Ok(1)
        );
        assert_eq!(slack, [1, 0, 0]);
    }

    #[test]
    fn an_observed_arm_changes_search_order_without_removing_the_opposite_arm() {
        let global = g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        );
        let mut snapshot = tap::projected(&project::<7>(&global)).collect::<std::vec::Vec<_>>();
        // A validated sparse route key need not be its row or marker ordinal.
        let key = 31u16;
        for row in &mut snapshot {
            if matches!(row.id(), tap::PROJECTED_SCOPE | tap::PROJECTED_CHOICE) {
                let mut bytes = <[u8; 16]>::from(*row);
                bytes[6..8].copy_from_slice(&key.to_be_bytes());
                *row = bytes.into();
            }
        }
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
        let mut children = vec![0; 2 * source.event_count().saturating_sub(1)];
        let binary = Layout::binary_words(source.event_count()).unwrap();
        let root = route_child_index(&parts[..binary], &mut children);
        let layout = Layout::checked(protocol);
        let mut routes = vec![[0; 2]; protocol.audit_route_slots(&layout)];
        protocol.index_audit_routes(&layout, &mut routes);
        assert_eq!(
            route_choices(
                source,
                (&parts, &children, root),
                &mut choices,
                (0, 0),
                (&captures, 1, &mut routes),
                &mut stack,
                &mut [usize::MAX; 2]
            ),
            Ok(1)
        );
        assert_eq!(routes[usize::from(key)][1], 1);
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
                (&parts, &children, root),
                &mut choices,
                (1, 0),
                (&captures, 1, &mut routes),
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
