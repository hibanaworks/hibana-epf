//! Readiness of an uncommitted attempt against the committed source prefix.
use super::{
    Layout, PathError, RootedMemo, SourcePath, SourcePoint,
    unfolding::{
        NodeKind,
        weave::{IMPOSSIBLE_OWNER, IMPOSSIBLE_TARGET_EDGE},
    },
    word::SOURCE_ORDER,
};

impl SourcePath<'_, '_, '_> {
    pub(super) fn query_workspace_len(&self) -> Option<usize> {
        let source = self.unfolding();
        let layout = Layout::checked(source.protocol());
        let ordinary = layout.query_words(source.event_count())?;
        if self.order.is_none() {
            return Some(ordinary);
        }
        // Domains, search choices, actors, retained arms and one commit-link
        // array precede scratch.
        // The original owner-path catalogue is bounded by immutable source
        // size, independently of the number of selected or captured rows.
        let catalogue = source
            .event_count()
            .checked_mul(5)?
            .checked_add(layout.sources.len().max(layout.initial.len()))?;
        Some(ordinary.max(catalogue))
    }

    // A selected sequence's earlier child cannot be empty. An unavoidable
    // fixed-actor operation there remains necessary even when other actors
    // also participate. If every leaf belongs to this actor, nonemptiness
    // additionally covers alternatives without one shared mandatory leaf.
    // Mandatory right children of a sequence/par remain necessary too.
    // This is only a necessary condition: uncertified spans and conditional
    // ownership still use full readiness.
    // The returned end bounds the remaining ordered suffix, initially that
    // sequence's right child and any later sequential children. Every later
    // query in this span has the same missing mandatory predecessor; do not
    // retry each leaf or later visit of the same impossible sequence.
    pub(super) fn fixed_prefix_blocked_until(
        &self,
        point: SourcePoint,
        actor: u8,
        prefix: &[usize],
    ) -> Option<usize> {
        // This optional pruning proves a contiguous positive-source suffix.
        // A checked nonmonotone order instead uses the full predicate below.
        if self.order.is_some() {
            return None;
        }
        let count = self.unfolding().event_count();
        let event = point.event();
        let source = self.unfolding();
        if (matches!(point, SourcePoint::Sent(_))
            || matches!(point, SourcePoint::Received(_)) && source.has_earlier_visits()
            || matches!(point, SourcePoint::Accepted(_)) && source.has_suffix_resumptions())
            || count < 2
            || event >= count
        {
            return None;
        }
        let mut node = if event > 0 && self.index[3 * (event - 1) + 1] == event + 1 {
            event - 1
        } else {
            event
        };
        loop {
            // Binary boundaries are their split minus one; tag zero is seq.
            if node < event && self.index[3 * node + 2] == 0 {
                let mut ancestor = node;
                let mut start = 0;
                loop {
                    let parent = self.index[3 * ancestor];
                    if parent == usize::MAX {
                        break;
                    }
                    if ancestor > parent {
                        start = parent + 1;
                        break;
                    }
                    ancestor = parent;
                }
                let mut span = [start, node + 1];
                // These earlier siblings on the query's ancestor path are
                // disjoint. A mandatory missing leaf certifies the entire
                // right child, rather than retrying every later occurrence
                // merely because this earlier child also uses another actor.
                let missing = (span[0]..span[1]).any(|prior| {
                    prefix[prior] & 56 == 0
                        && self
                            .actors(prior)
                            .is_some_and(|actors| actors.contains(&actor))
                        && [
                            SourcePoint::Local(prior),
                            SourcePoint::Sent(prior),
                            SourcePoint::Received(prior),
                        ]
                        .into_iter()
                        .any(|point| {
                            self.point_binding(point)
                                .is_some_and(|(_, binding)| binding == u32::from(actor))
                        })
                        && self.unavoidable_before(prior, event, |span| {
                            prefix[span[0]..span[1]]
                                .iter()
                                .any(|points| points & 56 != 0)
                        })
                });
                let last_commit = prefix[start..span[1]]
                    .iter()
                    .rposition(|points| points & 56 != 0)
                    .map(|offset| start + offset);
                let mut different = None;
                loop {
                    // These sibling subtrees on the query's ancestor path
                    // are disjoint. During right descent, reuse the last
                    // commit and the first nonmatching leaf, so overlapping
                    // suffixes do not rescan the same prefix or binding rows.
                    if missing
                        || last_commit.is_none_or(|at| at < span[0])
                            && different.is_none_or(|at| at < span[0])
                    {
                        if !missing {
                            different = (span[0]..span[1]).find(|&event| {
                                ![
                                    SourcePoint::Local(event),
                                    SourcePoint::Sent(event),
                                    SourcePoint::Received(event),
                                ]
                                .into_iter()
                                .any(|prior| {
                                    self.point_binding(prior)
                                        .is_some_and(|(_, binding)| binding == u32::from(actor))
                                })
                            });
                        }
                        if missing || different.is_none() {
                            let mut blocked = node;
                            loop {
                                let parent = self.index[3 * blocked];
                                if parent == usize::MAX {
                                    break;
                                }
                                let kind = self.index[3 * parent + 2];
                                if kind >= 2 || kind == 1 && blocked < parent {
                                    break;
                                }
                                // A later sequence child also needs this
                                // missing operation. A right parallel child
                                // has the same end and preserves that fact.
                                // Stop at choices and before independent
                                // right parallel siblings: those can omit or
                                // run independently of the missing operation.
                                blocked = parent;
                            }
                            return Some(self.index[3 * blocked + 1]);
                        }
                    }
                    match self.unfolding().indexed_parts(span, self.index) {
                        Some((
                            NodeKind::Sequence | NodeKind::Parallel | NodeKind::LayoutCut,
                            split,
                        )) => {
                            span[0] = split;
                        }
                        _ => break,
                    }
                }
            }
            node = self.index[3 * node];
            if node == usize::MAX {
                return None;
            }
        }
    }

    /// A query may select an uncommitted arm, but cannot change the actors,
    /// presence or prerequisites of any operation that already committed.
    /// Search only constructs retrospective evidence; it never drives a view.
    pub(super) fn query_ready(
        &self,
        (history, prefix): (impl Clone + Iterator<Item = SourcePoint>, &[usize]),
        (point, actor): (SourcePoint, u8),
        workspace: &mut [usize],
        memo: &mut RootedMemo<'_>,
    ) -> bool {
        let Some((side, binding)) = self.point_binding(point) else {
            return false;
        };
        if binding < 256 && binding != u32::from(actor) {
            return false;
        }
        // A different choice cannot undo publication or repeat a committed
        // point of this same unfolding. Acceptance alone is not publication.
        let contains = |prior: SourcePoint| {
            prefix
                .get(prior.event())
                .is_some_and(|points| points & prior.bit() != 0)
        };
        let preserved_bits = if self.order.is_some() { 60 } else { 56 };
        if !point.query_preconditions(contains) {
            return false;
        }
        let mandatory = |prior: SourcePoint, prefix: Option<&[usize]>| {
            !matches!(point, SourcePoint::Sent(_))
                && self
                    .point_binding(prior)
                    .is_some_and(|(_, binding)| binding == u32::from(actor))
                && !self.may_use_earlier_visit(prior, point)
                && self.unavoidable_before(prior.event(), point.event(), |span| {
                    prefix.is_some_and(|prefix| {
                        prefix[span[0]..span[1]]
                            .iter()
                            .any(|points| points & preserved_bits != 0)
                    })
                })
        };
        // A request/reply pair in an unselected arm has no current actor row
        // yet. Its fixed-actor request is still mandatory for that reply in
        // every selection containing it. Test this adjacent source leaf
        // before scanning the full prefix or propagating source boundaries.
        if let Some(event) = point.event().checked_sub(1)
            && [
                SourcePoint::Local(event),
                SourcePoint::Sent(event),
                SourcePoint::Received(event),
            ]
            .into_iter()
            .any(|prior| !contains(prior) && mandatory(prior, None))
        {
            return false;
        }
        // Check the current selection directly before allocating scratch for
        // alternatives. This is the same readiness predicate used below;
        // a selected row introduces no new actor or operation into the prefix.
        // In particular, a publication needs only its checked acceptance.
        if self.point_actor(point) == Some(actor)
            && self.missing(history.clone(), point, contains).is_none()
            && self
                .cut_failure(history.clone(), point, &contains, memo)
                .is_none()
        {
            return true;
        }
        // This pruning reads committed-point bits only. Copying the complete
        // prefix and computing source-order bits cannot change its result.
        if self
            .fixed_prefix_blocked_until(point, actor, prefix)
            .is_some()
        {
            return false;
        }
        let source = self.unfolding();
        let count = source.event_count();
        assert_eq!(prefix.len(), count, "checked source word index length");
        let (domains, storage) = workspace.split_at_mut(count);
        let (choices, storage) = storage.split_at_mut(count);
        let (actors, scratch) = storage.split_at_mut(2 * count);
        // Prefix membership remains in its immutable index. Scratch holds
        // choice masks and one reusable source-order bit, not another history.
        let bit = SourcePoint::bit;
        // Selecting an inactive fixed-actor leaf also introduces its
        // publication/receipt. It cannot become a new prerequisite of an
        // already committed local/receive point. Reuse the prefix-indexing
        // pass for the same `newly_required` contradiction checked below,
        // before walking unrelated source arms. Conditional actors still
        // require the full selection check.
        let introduced = match point {
            SourcePoint::Accepted(event) => SourcePoint::Sent(event),
            other => other,
        };
        let introduced = (binding == u32::from(actor)
            && self.point_actor(introduced) != Some(actor))
        .then_some(introduced);
        // Borrow exact prefix membership from the interpreter/checker. Only
        // candidate domains and source-order bits belong in query scratch;
        // copying the entire observation index into every query is redundant.
        if let Some(introduced) = introduced {
            let contradicts = |event, ordered| {
                [SourcePoint::Local(event), SourcePoint::Received(event)]
                    .into_iter()
                    .any(|prior| {
                        contains(prior)
                            && self.point_actor(prior) == Some(actor)
                            && !self.may_use_earlier_visit(introduced, prior)
                            && self.prerequisite_ordered(history.clone(), prior, contains)(
                                introduced, actor, ordered,
                            )
                    })
            };
            // A colocated wire receive can depend on its own occurrence's
            // publication. Other contradictions need a source-order edge.
            if contradicts(introduced.event(), false)
                || self
                    .source_after(introduced.event(), prefix.len())
                    .any(|mut range| range.any(|event| contradicts(event, true)))
            {
                return false;
            }
        }
        self.mark_source_before(point.event(), domains);
        let exact = self.prerequisite_ordered(history.clone(), point, contains);
        // A different uncommitted arm can remove a missing actor-local row
        // from the old visit. Pruning cannot assume its completion credit is
        // unchanged; the candidate's final readiness rechecks that credit.
        let required = |prior, actor, ordered| {
            exact(prior, actor, ordered) && !self.may_use_earlier_visit(prior, point)
        };
        if self.point_actor(point) == Some(actor) {
            let missing = self.missing_with(point, contains, |prior, actor| {
                exact(prior, actor, domains[prior.event()] & SOURCE_ORDER != 0)
            });
            // No compatible alternative can remove this fixed-actor source
            // predecessor: every intervening choice is either absent or
            // forced by a commit in that arm. Acceptance alone does not
            // force an arm. Conditional actors and resumption-only
            // prerequisites still use the full selection checks below.
            if let Some(prior) = missing {
                if mandatory(prior, Some(prefix)) {
                    return false;
                }
            } else if self
                .cut_failure(history.clone(), point, &contains, memo)
                .is_none()
            {
                return true;
            }
        }

        if let Some(order) = self.order {
            // Start this query with every arm open, independently of poisoned
            // scratch. Later rounds only intersect these two low bits.
            for domain in domains.iter_mut() {
                *domain |= 3;
            }
            // Every successful alternative selects the query target. An
            // immutable edge veto therefore rules out only its other endpoint.
            // Geometry and cut bounds stay fixed throughout all later rounds.
            order.mark_impossible_target_edges(*self, point.event(), domains);
        }
        loop {
            if let Some(order) = self.order {
                // These actor/owner windows are still dead scratch. The same
                // fixed weave can rule out literal leaves before complete path
                // enumeration; ordinary source queries do not consume this bit.
                order.mark_impossible_owners(*self, domains, &mut actors[..count], scratch);
            }

            // Propagate necessary conditions through the same immutable source
            // index before enumerating alternatives. A fixed-actor predecessor
            // absent from history forbids its leaf; committed points and the query
            // force their containing arms. Sequence/par need both children, while
            // a choice needs one viable child. Conditional holders are left to
            // full selection and execution checking below.
            // Only removed Choice arm bits request another round. Owner flags and
            // seq/par bookkeeping are outside this finite, decreasing measure.
            let mut changed = false;
            let mut viable = false;
            {
                // Reuse the future choice/actor arrays and selection scratch as a
                // depth-bounded traversal stack; only `domains` survives this pass.
                let (states, rest) = scratch.split_at_mut(count);
                let (demands, rest) = rest.split_at_mut(count);
                let (left, rest) = rest.split_at_mut(count);
                let right = &mut rest[..count];
                // Each binary boundary already names its parent. Inverting those
                // edges once gives direct child navigation; looking up every span
                // from its first leaf would repeatedly climb a skewed seq tree.
                left.fill(usize::MAX);
                right.fill(usize::MAX);
                let mut root = usize::MAX;
                for node in 0..count - 1 {
                    let parent = self.index[3 * node];
                    if parent == usize::MAX {
                        root = node;
                    } else if node < parent {
                        left[parent] = node;
                    } else {
                        right[parent] = node;
                    }
                }
                let mut total = 0;
                for (event, before) in demands.iter_mut().enumerate() {
                    *before = total;
                    total +=
                        usize::from(event == point.event() || prefix[event] & preserved_bits != 0);
                }
                choices[0] = 0;
                actors[0] = root;
                states[0] = 0;
                let mut depth = 1;
                while depth != 0 {
                    let frame = depth - 1;
                    let node = actors[frame];
                    let (kind, split, end) = if node == usize::MAX {
                        (NodeKind::Message, choices[frame] + 1, choices[frame] + 1)
                    } else {
                        source
                            .indexed_branch(node, self.index)
                            .expect("checked path contains every source boundary")
                    };
                    let span = [choices[frame], end];
                    let end_demands = if end == count { total } else { demands[end] };
                    if self.order.is_none()
                        && states[frame] == 0
                        && span[0] > point.event()
                        && end_demands == demands[span[0]]
                    {
                        // Every leaf here is after the query, and no committed
                        // point forces either arm. The ordinary traversal would
                        // mark every leaf viable and every internal domain 3.
                        // Binary boundaries fill exactly this contiguous range;
                        // Source-order bits remain independent of choice masks.
                        for domain in &mut domains[span[0]..end - 1] {
                            *domain |= 3;
                        }
                        viable = true;
                        depth -= 1;
                        continue;
                    }
                    if kind == NodeKind::Message {
                        viable = (self.order.is_none()
                            || domains[span[0]] & (IMPOSSIBLE_OWNER | IMPOSSIBLE_TARGET_EDGE) == 0)
                            && (self.order.is_none() && span[0] > point.event()
                                || ![
                                    SourcePoint::Local(span[0]),
                                    SourcePoint::Sent(span[0]),
                                    SourcePoint::Received(span[0]),
                                ]
                                .into_iter()
                                .any(|prior| {
                                    self.point_binding(prior).is_some_and(|(_, binding)| {
                                        binding == u32::from(actor)
                                            && prefix[prior.event()] & bit(prior) == 0
                                            && required(
                                                prior,
                                                actor,
                                                domains[prior.event()] & SOURCE_ORDER != 0,
                                            )
                                    })
                                }));
                        depth -= 1;
                    } else if states[frame] == 0 {
                        let mut mask = 3;
                        if let NodeKind::Choice(_, fixed) = kind {
                            if self.order.is_some() {
                                mask = domains[split - 1] & 3;
                            }
                            if let Some(right) = fixed {
                                mask &= 1 << usize::from(right);
                            }
                            let end = if span[1] == count {
                                total
                            } else {
                                demands[span[1]]
                            };
                            if demands[split] != demands[span[0]] {
                                mask &= 1;
                            }
                            if end != demands[split] {
                                mask &= 2;
                            }
                        }
                        if mask == 0 {
                            if self.order.is_some() && matches!(kind, NodeKind::Choice(..)) {
                                changed |= domains[split - 1] & 3 != 0;
                            }
                            domains[split - 1] &= !3;
                            viable = false;
                            depth -= 1;
                        } else {
                            // Low two bits: traversal phase. Next two bits:
                            // permitted arms. Bit four: left child's result.
                            states[frame] = (mask << 2) | 1;
                            viable = false;
                            if mask & 1 != 0 {
                                choices[depth] = span[0];
                                actors[depth] = left[node];
                                states[depth] = 0;
                                depth += 1;
                            }
                        }
                    } else if states[frame] & 3 == 1 {
                        if !matches!(kind, NodeKind::Choice(..)) && !viable {
                            // An impossible sequence/par child makes its sibling
                            // irrelevant. No domain from that sibling is consumed.
                            domains[split - 1] &= !3;
                            depth -= 1;
                        } else {
                            let mask = (states[frame] >> 2) & 3;
                            states[frame] = (mask << 2) | 2 | (usize::from(viable) << 4);
                            viable = false;
                            if mask & 2 != 0 {
                                choices[depth] = split;
                                actors[depth] = right[node];
                                states[depth] = 0;
                                depth += 1;
                            }
                        }
                    } else {
                        let left = states[frame] & 16 != 0;
                        let mut mask = if matches!(kind, NodeKind::Choice(..)) {
                            usize::from(left) | (usize::from(viable) << 1)
                        } else if left && viable {
                            3
                        } else {
                            0
                        };
                        if self.order.is_some() && matches!(kind, NodeKind::Choice(..)) {
                            let old = domains[split - 1] & 3;
                            mask &= old;
                            changed |= mask != old;
                        }
                        domains[split - 1] = (domains[split - 1] & !3) | mask;
                        viable = mask != 0;
                        depth -= 1;
                    }
                }
            }
            if !viable {
                return false;
            }
            if self.order.is_none() || !changed {
                break;
            }
            // Every continuing round removes an arm from the immutable source
            // boundary set. Rebuild all traversal scratch on the next round;
            // the ownership scan has overwritten the previous stack's prefix.
        }
        // Index every observed local/receive commit by actor and decreasing
        // source event. This reuses the propagation stack after that pass;
        // it neither discards a commit nor adds mutable execution state.
        let (previous, scratch) = scratch.split_at_mut(count);
        let mut committed = [usize::MAX; u8::MAX as usize + 1];
        for (event, points) in prefix.iter().enumerate() {
            let point = if points & 32 != 0 {
                SourcePoint::Local(event)
            } else if points & 16 != 0 {
                SourcePoint::Received(event)
            } else {
                continue;
            };
            let actor = self
                .point_actor(point)
                .expect("checked history only contains selected source points");
            previous[event] = committed[usize::from(actor)];
            committed[usize::from(actor)] = event;
        }
        let newly_required = |prior: SourcePoint, actor: u8| {
            let mut event = committed[usize::from(actor)];
            while event != usize::MAX && (self.order.is_some() || event >= prior.event()) {
                let point = if prefix[event] & 32 != 0 {
                    SourcePoint::Local(event)
                } else {
                    SourcePoint::Received(event)
                };
                if !self.may_use_earlier_visit(prior, point)
                    && self.prerequisite(history.clone(), point, contains)(prior, actor)
                {
                    return true;
                }
                event = previous[event];
            }
            false
        };
        let available = |path: &SourcePath<'_, '_, '_>, memo: &mut RootedMemo<'_>| {
            let required = path.prerequisite_ordered(history.clone(), point, contains);
            path.point_actor(point) == Some(actor)
                && path
                    .cut_failure(history.clone(), point, &contains, memo)
                    .is_none()
                && path
                    .missing_with(point, contains, |prior, actor| {
                        required(prior, actor, domains[prior.event()] & SOURCE_ORDER != 0)
                    })
                    .is_none()
        };
        choices.fill(0);
        loop {
            let mut used = 0;
            let mut rejected_prefix = None;
            let candidate = source.select_by(
                |span, _, split| {
                    let slot = &mut choices[used];
                    used += 1;
                    match domains[split - 1] & 3 {
                        1 | 2 => {
                            let right = domains[split - 1] & 3 == 2;
                            // Forced choices are not alternatives when backtracking.
                            *slot = 2 + usize::from(right);
                            Ok(right)
                        }
                        3 => {
                            let preferred = self.selection(span).unwrap_or(false);
                            Ok(if *slot == 1 { !preferred } else { preferred })
                        }
                        _ => Err(PathError::Choice { index: used - 1 }),
                    }
                },
                |event, actual| {
                    if event == point.event() && actual[side] != actor {
                        return false;
                    }
                    if self.order.is_some()
                        && prefix[event] & 4 != 0
                        && self.actors(event) != Some(actual)
                    {
                        return false;
                    }
                    // These are necessary conditions of the unchanged final
                    // compatibility/readiness checks. Reject a determined
                    // contradiction before enumerating suffix choices that
                    // cannot change this earlier row.
                    for prior in [
                        SourcePoint::Local(event),
                        SourcePoint::Sent(event),
                        SourcePoint::Received(event),
                    ] {
                        let Some((side, _)) = self.point_binding(prior) else {
                            continue;
                        };
                        if prefix[event] & bit(prior) != 0 {
                            if self.point_actor(prior) != Some(actual[side]) {
                                return false;
                            }
                        } else if (actual[side] == actor
                            && (self.order.is_some() || event <= point.event())
                            && required(prior, actor, domains[prior.event()] & SOURCE_ORDER != 0))
                            || (self.point_actor(prior) != Some(actual[side])
                                && newly_required(prior, actual[side]))
                        {
                            // A newly present predecessor cannot be inserted
                            // before an already committed action. Existing
                            // predecessors were checked in the original path.
                            return false;
                        }
                    }
                    true
                },
                actors,
                self.index,
                scratch,
                Some(&mut rejected_prefix),
            );
            let candidate = candidate.ok().and_then(|path| match self.order {
                Some(order) => order.reselect(path, scratch, &mut rejected_prefix),
                None => Some(path),
            });
            if let Some(retained) = rejected_prefix {
                // Only a proved empty-addition or ownership rejection supplies
                // this bound. The omitted suffix cannot repair that witness;
                // all surviving alternatives retain complete revalidation.
                used = used.min(retained);
            }
            if let Some(path) = candidate
                && available(&path, memo)
            {
                // Forced domains retain the checked prefix's committed
                // leaves. The row predicate retains their actors and rejects
                // newly required predecessors in ordinary source order.
                // An alternative can introduce an actor-local operation in
                // an earlier visit that supplied completion credit. Preserve
                // the actual prefix at every incoming receipt; retaining the
                // old actors alone would not preserve that credit.
                if self.order.is_none() && !source.has_earlier_visits() {
                    return true;
                }
                // The candidate no longer borrows the selection scratch.
                // Set each bit after checking the point, so membership at
                // index i describes exactly history[..i], even at a receipt.
                let seen = &mut scratch[..count];
                seen.fill(0);
                if history.clone().enumerate().all(|(index, committed)| {
                    let contains = |prior: SourcePoint| seen[prior.event()] & prior.bit() != 0;
                    let invalid = if self.order.is_some() {
                        path.check_next(
                            history.clone().take(index),
                            (committed, index),
                            contains,
                            memo,
                        )
                        .is_err()
                    } else {
                        matches!(
                            committed,
                            SourcePoint::Received(_) | SourcePoint::Accepted(_)
                        ) && path
                            .missing(history.clone().take(index), committed, contains)
                            .is_some()
                    };
                    if invalid {
                        return false;
                    }
                    seen[committed.event()] |= committed.bit();
                    true
                }) {
                    return true;
                }
            }
            let Some(index) = choices[..used].iter().rposition(|&choice| choice == 0) else {
                return false;
            };
            choices[index] = 1;
            choices[index + 1..].fill(0);
        }
    }
}

#[cfg(test)]
mod tests;
