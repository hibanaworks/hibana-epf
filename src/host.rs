//! Host storage of untrusted proposed execution evidence.
//!
//! Decoding does not establish an audit. CLI and experiment consumers use the
//! same reconstruction and allocation-free full checker on the exact original
//! compiled protocol and complete captures, with independent checkpoints.

mod codec;
pub use codec::ExecutionEvidence;

use crate::{
    Capture, ExecutionWitness, Protocol, Unfold, Unfolded, WeaveCutEvidence, WeaveStorage,
    WeaveWitness,
};

/// Allocate exactly the caller's bounded storage request. Allocation failure
/// is an explicit host error, never a successful audit or source verdict.
pub fn try_filled<T: Clone>(count: usize, value: T) -> Result<Vec<T>, String> {
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(count)
        .map_err(|error| format!("caller storage ({count} entries): {error}"))?;
    entries.resize(count, value);
    Ok(entries)
}

impl ExecutionEvidence {
    /// Reconstruct the original source, choices and finite order, then check
    /// all capture records. This grants no Endpoint or execution authority.
    pub fn check(&self, protocol: Protocol<'_>, captures: &[Capture<'_>]) -> Result<(), String> {
        self.with_checked(protocol, captures, |_, _| Ok(()))
    }

    /// Use a reconstructed witness only after the same complete checker used
    /// by the public CLI succeeds. Borrowed scratch cannot escape this call.
    pub fn with_checked<T>(
        &self,
        protocol: Protocol<'_>,
        captures: &[Capture<'_>],
        after: impl FnOnce(Unfolded<'_, '_>, &ExecutionWitness<'_>) -> Result<T, String>,
    ) -> Result<T, String> {
        let candidate = self;
        let mut proof = vec![0; Protocol::unfolding_workspace_len(&candidate.unfolding)];
        let source = protocol
            .unfolding(&candidate.unfolding, &mut proof)
            .map_err(|e| format!("unfolding: {e:?}"))?;
        let mut path_storage = vec![
            0;
            source
                .path_workspace_len()
                .map_err(|e| format!("path: {e:?}"))?
        ];
        let path = source
            .select(&candidate.choices, &mut path_storage)
            .map_err(|e| format!("path: {e:?}"))?;
        let execution = ExecutionWitness {
            session: candidate.session,
            order: &candidate.order,
            occurrences: &candidate.occurrences,
            acceptances: &candidate.acceptances,
        };
        let mut prospective = vec![
            Unfold::Source;
            path.prospective_unfolding_capacity()
                .map_err(|e| format!("query proof storage: {e:?}"))?
        ];
        if candidate.nodes.is_empty() {
            if !candidate.cuts.is_empty() {
                return Err("incomplete finite-order witness".into());
            }
            let mut workspace = vec![
                0;
                path.execution_workspace_len(captures, &execution)
                    .map_err(|e| format!("execution: {e:?}"))?
            ];
            path.check_execution(captures, &execution, &mut prospective, &mut workspace)
                .map_err(|e| format!("execution: {e:?}"))?;
            after(source, &execution)
        } else {
            let proposal = WeaveWitness {
                nodes: &candidate.nodes,
                cuts: &candidate.cuts,
            };
            let mut geometry = vec![
                0;
                proposal
                    .workspace_len(source.event_count())
                    .map_err(|e| format!("finite order: {e:?}"))?
            ];
            let mut evidence = vec![WeaveCutEvidence::new(); candidate.cuts.len()];
            let mut workspace = vec![
                0;
                path.weave_execution_workspace_len(captures, &execution)
                    .map_err(|e| format!("execution: {e:?}"))?
            ];
            let audit = path
                .check_weave(
                    captures,
                    proposal,
                    WeaveStorage {
                        geometry: &mut geometry,
                        cuts: &mut evidence,
                    },
                    execution,
                    &mut prospective,
                    &mut workspace,
                )
                .map_err(|e| format!("woven execution: {e:?}"))?;
            after(audit.path().unfolding(), audit.execution())
        }
    }
}
