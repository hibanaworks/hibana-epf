//! Private bridge from checked finite order to original occurrence identities.
//!
//! The original SourcePath index, routes and invocation contexts keep their
//! coordinates. Only the proved finite order is mapped. No function in this
//! module currently exposes this private view as a public SourcePath or an
//! execution certificate. Complete capture replay and the original as-of-cut
//! owner/ingress certificate must both pass before such a result is publishable.
#[cfg(test)]
use super::BoundCut;
use super::{Cut, CutEvidence, Error, Node, Weave, roll_invocation};
#[cfg(test)]
use crate::{Capture, ExecutionError, ExecutionWitness};
use crate::{SourcePath, Unfold};
use hibana::runtime::tap::TapEvent;

mod cut;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod actual;

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CaptureError {
    Geometry(Error),
    Execution(ExecutionError),
}

#[derive(Clone, Copy)]
enum CutSet<'w> {
    #[cfg(test)]
    One(CutEvidence),
    Many(&'w [CutEvidence]),
}

impl CutSet<'_> {
    fn as_slice(&self) -> &[CutEvidence] {
        match self {
            #[cfg(test)]
            Self::One(cut) => core::slice::from_ref(cut),
            Self::Many(cuts) => cuts,
        }
    }
}

/// Geometry, original metadata identity, cut context and selected ownership
/// have been checked. This is not a runtime admission certificate.
#[derive(Clone, Copy)]
pub(in crate::protocol) struct CheckedOrder<'w> {
    nodes: &'w [Node],
    counts: &'w [usize],
    forward: &'w [usize],
    inverse: &'w [usize],
    records: &'w [TapEvent],
    steps: &'w [Unfold],
    rows: &'w [usize],
    cuts: CutSet<'w>,
}

impl CheckedOrder<'_> {
    pub(in crate::protocol) fn mark_impossible_target_edges(
        &self,
        prior: SourcePath<'_, '_, '_>,
        target: usize,
        domains: &mut [usize],
    ) {
        let source = prior.unfolding();
        let protocol = source.protocol();
        let original = prior.original_order();
        let outside_all_bodies = |event| {
            prior.origin(event).is_some_and(|origin| {
                self.cuts.as_slice().iter().all(|cut| {
                    protocol.scope(cut.locator.scope).is_some_and(|body| {
                        u32::from(origin) < body.start || u32::from(origin) >= body.end
                    })
                })
            })
        };
        let target_outside = outside_all_bodies(target);
        for (event, domain) in domains.iter_mut().enumerate() {
            *domain &= !super::IMPOSSIBLE_TARGET_EDGE;
            // Dormant padding is neutral in necessary source propagation.
            // The range guard is immutable even when a retained invocation's
            // selected anchor or enclosing context changes in an alternative.
            // Both order queries use original expanded slots, not literal IDs.
            if !source.dormant(event)
                && ((original.before(event, target)
                    && !self.before(event, target)
                    && outside_all_bodies(event))
                    || (target_outside
                        && original.before(target, event)
                        && !self.before(target, event)))
            {
                *domain |= super::IMPOSSIBLE_TARGET_EDGE;
            }
        }
    }

    pub(in crate::protocol) fn mark_impossible_owners(
        &self,
        prior: SourcePath<'_, '_, '_>,
        domains: &mut [usize],
        coverage: &mut [usize],
        storage: &mut [usize],
    ) {
        // Called only by this checked path's private alternative query.
        Weave {
            prior,
            nodes: self.nodes,
            counts: self.counts,
            forward: self.forward,
            inverse: self.inverse,
        }
        .mark_impossible_owners(domains, coverage, storage);
    }

    pub(in crate::protocol) fn evidence(&self) -> (&[Node], &[CutEvidence]) {
        (self.nodes, self.cuts.as_slice())
    }

    /// Arguments and result remain in the original occurrence coordinates.
    pub(in crate::protocol) fn before(&self, first: usize, second: usize) -> bool {
        let (Some(&mut_first), Some(&mut_second)) =
            (self.forward.get(first), self.forward.get(second))
        else {
            return false;
        };
        let (mut first, mut second) = (mut_first, mut_second);
        if first >= second {
            return false;
        }
        let mut at = self.nodes.len() - 1;
        loop {
            let (sequence, [left, right]) = match self.nodes[at] {
                Node::Original(_) => return false,
                Node::Sequence(children) => (true, children),
                Node::Parallel(children) => (false, children),
            };
            let split = self.counts[left];
            if second < split {
                at = left;
            } else if first >= split {
                first -= split;
                second -= split;
                at = right;
            } else {
                return sequence;
            }
        }
    }
}

impl<'w> CheckedOrder<'w> {
    /// Query alternatives cannot inherit an unchecked weave. The same actual
    /// metadata/context is required, and newly selected leaves must pass all
    /// source-edge, full-Binding and original-issuance checks again.
    pub(in crate::protocol) fn reselect<'p, 'u, 'a>(
        &self,
        mut candidate: SourcePath<'p, 'u, 'a>,
        scratch: &mut [usize],
        rejected_prefix: &mut Option<usize>,
    ) -> Option<SourcePath<'p, 'u, 'a>>
    where
        'w: 'a,
    {
        *rejected_prefix = None;
        let source = candidate.unfolding();
        if candidate.order.is_some()
            || !core::ptr::eq(source.protocol.records, self.records)
            || !core::ptr::eq(source.steps, self.steps)
            || !core::ptr::eq(source.rows, self.rows)
        {
            return None;
        }
        let weave = Weave {
            prior: candidate,
            nodes: self.nodes,
            counts: self.counts,
            forward: self.forward,
            inverse: self.inverse,
        };
        if let Err(error) = weave.check_ownership(scratch) {
            *rejected_prefix = weave.rejected_choice_prefix(error);
            return None;
        }
        let cuts = match self.cuts {
            #[cfg(test)]
            CutSet::One(evidence) => {
                let anchor = (0..source.event_count()).find(|&event| {
                    candidate.actors(event).is_some()
                        && roll_invocation(candidate, evidence.locator.scope, event)
                            == Some(evidence.invocation)
                })?;
                let cut = weave.bind_cut(evidence.locator.scope, anchor).ok()?;
                weave.check_source_edges(&cut).ok()?;
                let zero_catalogues = cut::zero_catalogues(candidate, &cut, scratch).ok()?;
                CutSet::One(CutEvidence {
                    locator: Cut {
                        scope: cut.scope,
                        anchor,
                    },
                    invocation: cut.invocation,
                    zero_catalogues,
                })
            }
            CutSet::Many(evidence) => {
                weave.check_source_edges_many(evidence).ok()?;
                for prior in evidence {
                    let anchor = (0..source.event_count()).find(|&event| {
                        candidate.actors(event).is_some()
                            && roll_invocation(candidate, prior.locator.scope, event)
                                == Some(prior.invocation)
                    })?;
                    let cut = weave.bind_cut(prior.locator.scope, anchor).ok()?;
                    // Revalidation never inherits a certificate for a different
                    // selected binding/owner. A changed catalogue is rejected
                    // here; the outer finite search may choose that path afresh.
                    if cut::zero_catalogues(candidate, &cut, scratch).ok()? != prior.zero_catalogues
                    {
                        return None;
                    }
                }
                CutSet::Many(evidence)
            }
        };
        candidate.order = Some(Self { cuts, ..*self });
        Some(candidate)
    }
}

impl<'p, 'u, 'w> Weave<'p, 'u, 'w> {
    /// Retrospective check only: original occurrence identities, producer
    /// checkpoints, custody, FIFO, route records, every admission and actual
    /// acceptance/commit are handled by the existing complete interpreter.
    /// Neither the private path nor an unchecked execution witness escapes.
    #[cfg(test)]
    pub(super) fn check_captures(
        &self,
        cut: &BoundCut<'_, '_, '_>,
        captures: &[Capture<'_>],
        witness: &ExecutionWitness<'_>,
        prospective: &mut [Unfold],
        catalogue: &mut [usize],
        workspace: &mut [usize],
    ) -> Result<(), CaptureError> {
        let path = self
            .checked_order_view(cut, catalogue)
            .map_err(CaptureError::Geometry)?;
        path.check_execution(captures, witness, prospective, workspace)
            .map_err(CaptureError::Execution)
    }

    /// Internal replay view only. Its ordinary public constructors are
    /// unchanged, and this function is not exported from the private module.
    #[cfg(test)]
    fn checked_order_view(
        &self,
        cut: &BoundCut<'_, '_, '_>,
        scratch: &mut [usize],
    ) -> Result<SourcePath<'_, '_, '_>, Error> {
        self.check_source_edges(cut)?;
        self.check_ownership(scratch)?;
        let zero_catalogues = cut::zero_catalogues(self.prior, cut, scratch)?;
        let source = self.prior.unfolding();
        let order = CheckedOrder {
            nodes: self.nodes,
            counts: self.counts,
            forward: self.forward,
            inverse: self.inverse,
            records: source.protocol.records,
            steps: source.steps,
            rows: source.rows,
            cuts: CutSet::One(CutEvidence {
                locator: Cut {
                    scope: cut.scope,
                    anchor: cut.anchor,
                },
                invocation: cut.invocation,
                zero_catalogues,
            }),
        };
        let mut path = self.prior;
        path.order = Some(order);
        Ok(path)
    }

    /// Internal view only. The public wrapper returns an Audit only after the
    /// unchanged complete interpreter and independent execution replay pass.
    pub(in crate::protocol) fn checked_order_many(
        self,
        proposals: &[Cut],
        evidence: &'w mut [CutEvidence],
        scratch: &mut [usize],
    ) -> Result<SourcePath<'p, 'u, 'w>, Error>
    where
        'p: 'w,
        'u: 'w,
    {
        if proposals.is_empty() {
            return Err(Error::NoCuts);
        }
        if evidence.len() < proposals.len() {
            return Err(Error::CutStorage {
                required: proposals.len(),
                actual: evidence.len(),
            });
        }
        let evidence = &mut evidence[..proposals.len()];
        for (&locator, out) in proposals.iter().zip(evidence.iter_mut()) {
            let cut = self.bind_cut(locator.scope, locator.anchor)?;
            *out = CutEvidence {
                locator,
                invocation: cut.invocation,
                zero_catalogues: cut::zero_catalogues(self.prior, &cut, scratch)?,
            };
        }
        self.check_source_edges_many(evidence)?;
        self.check_ownership(scratch)?;
        let source = self.prior.unfolding();
        let mut path = self.prior;
        path.order = Some(CheckedOrder {
            nodes: self.nodes,
            counts: self.counts,
            forward: self.forward,
            inverse: self.inverse,
            records: source.protocol.records,
            steps: source.steps,
            rows: source.rows,
            cuts: CutSet::Many(evidence),
        });
        Ok(path)
    }
}
