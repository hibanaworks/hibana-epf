//! Public retrospective nullable witnesses. Geometry alone yields no Audit.
use super::{
    Audit, AuditError, ExecutionError, ExecutionStorage, ExecutionWitness, InterpretationError,
    Layout, Protocol, SourcePath, Unfold,
    unfolding::weave::{self, Weave},
};
use crate::Capture;

pub(super) mod search;

pub use weave::{
    Cut as WeaveCut, CutEvidence as WeaveCutEvidence, Error as WeaveError, Node as WeaveNode,
};

/// Proposed finite order and source-bound cut locators. The checker derives
/// every original binding and invocation again; these values are not grants.
#[derive(Clone, Copy)]
pub struct WeaveWitness<'a> {
    pub nodes: &'a [WeaveNode],
    pub cuts: &'a [WeaveCut],
}

impl WeaveWitness<'_> {
    /// Retained geometry words, separate from execution/search scratch.
    pub fn workspace_len(&self, slots: usize) -> Result<usize, WeaveError> {
        Weave::workspace_len(self.nodes.len(), slots).ok_or(WeaveError::Overflow)
    }
}

/// Caller-owned retained evidence. Every slot used by the result is overwritten
/// by checking. This contains no Endpoint, live workflow state or authority.
pub struct WeaveStorage<'a> {
    pub geometry: &'a mut [usize],
    pub cuts: &'a mut [WeaveCutEvidence],
}

/// Retained outputs for source/capture-derived finite weave proposals.
/// Expanded slots and derivation nodes have independent caller-owned bounds.
/// A larger checked candidate returns AuditError::ExpandedCapacity.
pub struct WeaveSearchStorage<'a> {
    pub event_capacity: usize,
    pub nodes: &'a mut [WeaveNode],
    pub cuts: &'a mut [WeaveCut],
    pub evidence: &'a mut [WeaveCutEvidence],
    pub geometry: &'a mut [usize],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WeaveCapacity {
    pub nodes: usize,
    pub cuts: usize,
    pub geometry: usize,
}

impl WeaveSearchStorage<'_> {
    pub(super) fn check_capacity(&self, expected: WeaveCapacity) -> Result<(), AuditError> {
        for (required, actual) in [
            (expected.nodes, self.nodes.len()),
            (expected.cuts, self.cuts.len()),
            (expected.cuts, self.evidence.len()),
            (expected.geometry, self.geometry.len()),
        ] {
            if actual < required {
                return Err(AuditError::Workspace { required, actual });
            }
        }
        Ok(())
    }
}

impl Protocol<'_> {
    pub(super) fn has_nullable(&self) -> bool {
        let layout = Layout::checked(*self);
        self.records[layout.scopes]
            .iter()
            .any(|row| row.causal_key() >> 13 == 1 && row.arg1() == 8)
    }

    /// Retained proposal/evidence storage for a caller's expanded-slot bound.
    /// This bound is independent of the number of derivation nodes searched.
    pub fn weave_storage_capacity(&self, slots: usize) -> Result<WeaveCapacity, AuditError> {
        if !self.has_nullable() {
            return Ok(WeaveCapacity {
                nodes: 0,
                cuts: 0,
                geometry: 0,
            });
        }
        let layout = Layout::checked(*self);
        let scopes = self.records[layout.scopes]
            .iter()
            .filter(|row| row.causal_key() >> 13 == 1 && row.arg1() == 8)
            .count();
        let nodes = slots
            .checked_mul(2)
            .ok_or(AuditError::Overflow)?
            .saturating_sub(1);
        let cuts = slots.checked_mul(scopes).ok_or(AuditError::Overflow)?;
        let geometry = Weave::workspace_len(nodes, slots).ok_or(AuditError::Overflow)?;
        Ok(WeaveCapacity {
            nodes,
            cuts,
            geometry,
        })
    }

    /// Additional source/capture proposal scratch and complete replay space.
    /// The ordinary audit workspace and behavior remain unchanged.
    pub fn weave_audit_workspace_len(
        &self,
        captures: &[Capture<'_>],
        derivation_capacity: usize,
        slots: usize,
    ) -> Result<usize, AuditError> {
        if !self.has_nullable() {
            return self.audit_workspace_len(captures, derivation_capacity);
        }
        let ordinary = self.audit_workspace_for_events(captures, derivation_capacity, slots)?;
        let layout = Layout::checked(*self);
        let records = captures
            .iter()
            .try_fold(0usize, |sum, capture| {
                sum.checked_add(capture.records().len())
            })
            .ok_or(AuditError::Overflow)?;
        // Four observed-order rows plus at most six words per actual slot
        // for a literal postorder copy used by one-head refusal proposals.
        let proposal = slots
            .checked_mul(10)
            .and_then(|n| n.checked_add(layout.sources.len()))
            .and_then(|n| n.checked_add(layout.initial.len()))
            .and_then(|n| n.checked_add(self.call_words(records)?))
            .ok_or(AuditError::Overflow)?;
        let catalogue = slots
            .checked_mul(4)
            .and_then(|n| n.checked_add(layout.sources.len().max(layout.initial.len())))
            .ok_or(AuditError::Overflow)?;
        ordinary
            .checked_mul(2)
            .and_then(|n| n.checked_add(proposal))
            .and_then(|n| n.checked_add(catalogue))
            .ok_or(AuditError::Overflow)
    }
}

pub(super) fn try_observed_weave(
    path: SourcePath<'_, '_, '_>,
    captures: &[Capture<'_>],
    storage: &mut WeaveSearchStorage<'_>,
    execution: ExecutionStorage<'_, '_>,
    workspace: &mut [usize],
) -> Result<Option<(usize, usize, usize)>, InterpretationError> {
    if captures.len() != 1 {
        return Ok(None);
    }
    let Ok(cut_count) = weave::source_cut_locators(path, storage.cuts) else {
        return Ok(None);
    };
    if cut_count == 0 || storage.evidence.len() < cut_count {
        return Ok(None);
    }
    let required = search::workspace_len(path, captures[0]).ok_or(InterpretationError::Overflow)?;
    if workspace.len() < required {
        return Err(InterpretationError::Workspace {
            required,
            actual: workspace.len(),
        });
    }
    // Proposal metadata is retained separately from interpreter scratch.
    // Every alternative starts from the same original observed proposal;
    // interpreting an earlier alternative cannot mutate its saved geometry.
    let (proposal_space, replay_space) = workspace.split_at_mut(required);
    let ExecutionStorage {
        session,
        observed_producers,
        order,
        occurrences,
        acceptances,
        prospective_unfolding,
    } = execution;
    let Some(node_count) = search::observed(
        path,
        captures[0],
        session,
        &storage.cuts[..cut_count],
        storage.nodes,
        proposal_space,
    ) else {
        return Ok(None);
    };
    // Refine the preview before source-wide reconstruction can add incoming
    // edges to its prospective query arms. PreviewRefinementCandidate composes
    // the complete all-literal rounds: absent preview edges stay absent and
    // existing guarded edges survive. Readiness and history still require the
    // same independent full checker. A zero-change proposal adds no search.
    if search::preview_inactive_route_arms(
        path,
        captures[0],
        session,
        storage.nodes,
        proposal_space,
    ) == Some(node_count)
        && search::refine_prepared_proposal(
            path,
            captures[0],
            &storage.cuts[..cut_count],
            storage.nodes,
            proposal_space,
        )
        .is_some_and(|steps| steps != 0)
        && let Some(accepted) = try_checked_proposal(
            path,
            captures,
            storage,
            (node_count, cut_count),
            ExecutionStorage {
                session,
                observed_producers,
                order: &mut *order,
                occurrences: &mut *occurrences,
                acceptances: &mut *acceptances,
                prospective_unfolding: &mut *prospective_unfolding,
            },
            replay_space,
        )?
    {
        return Ok(Some((node_count, cut_count, accepted)));
    }
    // Refinement replaces the saved triples too. Recompute both nodes and
    // proposal scratch before the existing alternatives; restoring that
    // overwritten snapshot would not restore the original observed proposal.
    if search::observed(
        path,
        captures[0],
        session,
        &storage.cuts[..cut_count],
        storage.nodes,
        proposal_space,
    ) != Some(node_count)
    {
        return Ok(None);
    }
    // Enumerate checked source Parallel candidates independently of timing.
    // Temporary forest metadata uses existing replay space before checking.
    // Keep each actually moved Choice context together during restoration.
    if let Some(targets) = search::source_parallel_forest(path, replay_space) {
        let adjusted = match search::preview_inactive_route_arms_for_forest(
            path,
            captures[0],
            session,
            storage.nodes,
            proposal_space,
            replay_space,
        ) {
            Some(nodes) => nodes == node_count,
            None => {
                search::restore_observed(path, captures[0], storage.nodes, proposal_space)
                    == Some(node_count)
            }
        };
        let completed = if adjusted {
            search::complete_inactive_source_frontiers(
                path,
                captures[0],
                &storage.cuts[..cut_count],
                storage.nodes,
                proposal_space,
                replay_space,
            )
        } else {
            None
        };
        let constructed = completed.and_then(|(nodes, moved)| {
            if nodes != node_count {
                return None;
            }
            let (nodes, passes) = if targets == 0 {
                (nodes, 0)
            } else {
                search::restore_source_parallel_forest(
                    path,
                    captures[0],
                    storage.nodes,
                    proposal_space,
                    replay_space,
                    storage.geometry,
                )?
            };
            if nodes != node_count {
                return None;
            }
            // Prepare the old complete geometry first. This final pass only
            // removes pairs, so later reconstruction cannot restore a wait
            // it removed or change preview/frontier block granularity.
            let refined = search::refine_prepared_proposal(
                path,
                captures[0],
                &storage.cuts[..cut_count],
                storage.nodes,
                proposal_space,
            )?;
            Some((nodes, refined != 0 || moved || passes != 0))
        });
        if let Some((nodes, true)) = constructed
            && let Some(accepted) = try_checked_proposal(
                path,
                captures,
                storage,
                (nodes, cut_count),
                ExecutionStorage {
                    session,
                    observed_producers,
                    order: &mut *order,
                    occurrences: &mut *occurrences,
                    acceptances: &mut *acceptances,
                    prospective_unfolding: &mut *prospective_unfolding,
                },
                replay_space,
            )?
        {
            return Ok(Some((nodes, cut_count, accepted)));
        }
    } else if search::refine_prepared_proposal(
        path,
        captures[0],
        &storage.cuts[..cut_count],
        storage.nodes,
        proposal_space,
    )
    .is_some_and(|steps| steps != 0)
        && let Some(accepted) = try_checked_proposal(
            path,
            captures,
            storage,
            (node_count, cut_count),
            ExecutionStorage {
                session,
                observed_producers,
                order: &mut *order,
                occurrences: &mut *occurrences,
                acceptances: &mut *acceptances,
                prospective_unfolding: &mut *prospective_unfolding,
            },
            replay_space,
        )?
    {
        return Ok(Some((node_count, cut_count, accepted)));
    }
    // Frontier/forest/final refinement may replace the original snapshot.
    // Recompute every coarse node and preference before old fallback, also
    // when the source Parallel selector could not prepare a forest.
    if search::observed(
        path,
        captures[0],
        session,
        &storage.cuts[..cut_count],
        storage.nodes,
        proposal_space,
    ) != Some(node_count)
    {
        return Ok(None);
    }
    // Resolver previews can prefer a full inactive arm before later real
    // observations. They grant no admission: run the same complete checker
    // first, and propagate its real errors exactly as for every proposal.
    if let Some(nodes) = search::preview_inactive_route_arms(
        path,
        captures[0],
        session,
        storage.nodes,
        proposal_space,
    ) && let Some(accepted) = try_checked_proposal(
        path,
        captures,
        storage,
        (nodes, cut_count),
        ExecutionStorage {
            session,
            observed_producers,
            order: &mut *order,
            occurrences: &mut *occurrences,
            acceptances: &mut *acceptances,
            prospective_unfolding: &mut *prospective_unfolding,
        },
        replay_space,
    )? {
        return Ok(Some((nodes, cut_count, accepted)));
    }
    if search::restore_observed(path, captures[0], storage.nodes, proposal_space)
        != Some(node_count)
    {
        return Ok(None);
    }
    if let Some(accepted) = try_checked_proposal(
        path,
        captures,
        storage,
        (node_count, cut_count),
        ExecutionStorage {
            session,
            observed_producers,
            order: &mut *order,
            occurrences: &mut *occurrences,
            acceptances: &mut *acceptances,
            prospective_unfolding: &mut *prospective_unfolding,
        },
        replay_space,
    )? {
        return Ok(Some((node_count, cut_count, accepted)));
    }
    // A refusal is an observed query, never a publication or visit credit.
    // Try a bounded original-source head factor; the ordinary interpreter
    // still attributes and checks every record, including that refusal.
    for (query, row) in captures[0].records().iter().enumerate() {
        if row.id() != hibana::runtime::tap::RESOLVER_AUDIT
            || row.arg0() != session
            || row.causal_key() as u8 != 254
        {
            continue;
        }
        for head in 0..path.unfolding().event_count() {
            let Some(nodes) = search::separate_query_head(
                path,
                captures[0],
                session,
                query,
                head,
                storage.nodes,
                proposal_space,
            ) else {
                continue;
            };
            if let Some(accepted) = try_checked_proposal(
                path,
                captures,
                storage,
                (nodes, cut_count),
                ExecutionStorage {
                    session,
                    observed_producers,
                    order: &mut *order,
                    occurrences: &mut *occurrences,
                    acceptances: &mut *acceptances,
                    prospective_unfolding: &mut *prospective_unfolding,
                },
                replay_space,
            )? {
                return Ok(Some((nodes, cut_count, accepted)));
            }
        }
    }
    Ok(None)
}

fn try_checked_proposal(
    path: SourcePath<'_, '_, '_>,
    captures: &[Capture<'_>],
    storage: &mut WeaveSearchStorage<'_>,
    (node_count, cut_count): (usize, usize),
    execution: ExecutionStorage<'_, '_>,
    workspace: &mut [usize],
) -> Result<Option<usize>, InterpretationError> {
    let proposal = WeaveWitness {
        nodes: &storage.nodes[..node_count],
        cuts: &storage.cuts[..cut_count],
    };
    let result = path.interpret_weave(
        captures,
        proposal,
        WeaveStorage {
            geometry: &mut *storage.geometry,
            cuts: &mut storage.evidence[..cut_count],
        },
        execution,
        workspace,
    );
    match result {
        Ok(audit) => Ok(Some(audit.execution().acceptances.len())),
        Err(
            WeaveAuditError::Geometry(_)
            | WeaveAuditError::Interpretation(InterpretationError::NoInterpretation),
        ) => Ok(None),
        Err(WeaveAuditError::Interpretation(error)) => Err(error),
        Err(WeaveAuditError::Execution(error)) => Err(InterpretationError::Evidence(error)),
    }
}

/// Read-only finite evidence from an already checked Audit. Encoding this view
/// must also retain its original unfolding, choices and complete execution.
#[derive(Clone, Copy)]
pub struct WeaveView<'a> {
    nodes: &'a [WeaveNode],
    cuts: &'a [WeaveCutEvidence],
}

impl WeaveView<'_> {
    pub fn nodes(&self) -> &[WeaveNode] {
        self.nodes
    }

    pub fn cuts(&self) -> impl ExactSizeIterator<Item = WeaveCut> + '_ {
        self.cuts.iter().map(WeaveCutEvidence::locator)
    }
}

impl Audit<'_, '_> {
    pub fn weave(&self) -> Option<WeaveView<'_>> {
        let (nodes, cuts) = self.path().order.as_ref()?.evidence();
        Some(WeaveView { nodes, cuts })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WeaveAuditError {
    Geometry(WeaveError),
    Interpretation(InterpretationError),
    Execution(ExecutionError),
}

impl SourcePath<'_, '_, '_> {
    fn weave_catalogue_words(&self) -> Option<usize> {
        let source = self.unfolding();
        let layout = Layout::checked(source.protocol());
        source
            .event_count()
            .checked_mul(4)?
            .checked_add(layout.sources.len().max(layout.initial.len()))
    }

    /// A checked source-size bound for interpretation and original catalogues.
    /// No record-only or fixed visit-depth assumption is made.
    pub fn weave_interpretation_workspace_len(
        &self,
        captures: &[Capture<'_>],
    ) -> Result<usize, InterpretationError> {
        self.interpretation_workspace_len(captures)?
            .checked_add(
                self.weave_catalogue_words()
                    .ok_or(InterpretationError::Overflow)?,
            )
            .ok_or(InterpretationError::Overflow)
    }

    pub fn weave_execution_workspace_len(
        &self,
        captures: &[Capture<'_>],
        execution: &ExecutionWitness<'_>,
    ) -> Result<usize, ExecutionError> {
        self.execution_workspace_len(captures, execution)?
            .checked_add(
                self.weave_catalogue_words()
                    .ok_or(ExecutionError::Overflow)?,
            )
            .ok_or(ExecutionError::Overflow)
    }
}

impl<'p, 'a> SourcePath<'p, 'a, 'a> {
    /// Check a supplied retrospective witness without substituting another
    /// unfolding, occurrence attribution or capture. The only public result
    /// is Audit, after the complete execution checker has passed.
    pub fn check_weave(
        self,
        captures: &[Capture<'_>],
        proposal: WeaveWitness<'a>,
        storage: WeaveStorage<'a>,
        execution: ExecutionWitness<'a>,
        prospective: &mut [Unfold],
        workspace: &mut [usize],
    ) -> Result<Audit<'p, 'a>, WeaveAuditError>
    where
        'p: 'a,
    {
        let weave = Weave::check(self, proposal.nodes, storage.geometry)
            .map_err(WeaveAuditError::Geometry)?;
        let path = weave
            .checked_order_many(proposal.cuts, storage.cuts, workspace)
            .map_err(WeaveAuditError::Geometry)?;
        Audit::check(path, captures, execution, prospective, workspace)
            .map_err(WeaveAuditError::Execution)
    }

    /// Infer occurrence/acceptance evidence for this checked finite proposal
    /// and retain the exact tuple accepted by its complete independent replay.
    /// Search failure or storage exhaustion yields no certificate.
    pub fn interpret_weave(
        self,
        captures: &[Capture<'_>],
        proposal: WeaveWitness<'a>,
        storage: WeaveStorage<'a>,
        execution: ExecutionStorage<'a, '_>,
        workspace: &mut [usize],
    ) -> Result<Audit<'p, 'a>, WeaveAuditError>
    where
        'p: 'a,
    {
        let weave = Weave::check(self, proposal.nodes, storage.geometry)
            .map_err(WeaveAuditError::Geometry)?;
        let path = weave
            .checked_order_many(proposal.cuts, storage.cuts, workspace)
            .map_err(WeaveAuditError::Geometry)?;
        let checked = path
            .interpret_checked(captures, execution, workspace)
            .map_err(WeaveAuditError::Interpretation)?;
        Ok(Audit::from_checked_interpretation(checked))
    }
}

#[cfg(test)]
mod tests;
