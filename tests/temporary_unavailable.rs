//! Actual ordinary-Wire resolver refusals and mutations of their full captures.
use core::{
    cell::Cell,
    future::Future,
    task::{Context, Poll, Waker},
};
use hibana::{
    g::{self, Msg},
    runtime::{
        SessionKitStorage,
        ids::SessionId,
        program::project,
        resolver::{DecisionArm, ResolverError, ResolverRef},
        tap::{self, TapEvent},
        transport::{Outgoing, PortOpen, ReceivedFrame, Transport, TransportError},
    },
};
use hibana_epf::{
    Acceptance, Audit, AuditError, AuditStorage, Capture, Epf, EpfStorage, ExecutionError,
    ExecutionStorage, ExecutionWitness, Protocol, RecordId, RouteHistoryError, Unfold,
};

struct AcceptedWire<'a> {
    polls: &'a Cell<usize>,
    ready: Option<&'a Cell<bool>>,
}

impl Transport for AcceptedWire<'_> {
    type Tx<'a>
        = ()
    where
        Self: 'a;
    type Rx<'a>
        = ()
    where
        Self: 'a;

    fn open(&self, _: PortOpen) -> ((), ()) {
        ((), ())
    }

    fn poll_send(
        &self,
        _: &mut (),
        _: Outgoing<'_>,
        _: &mut Context<'_>,
    ) -> Poll<Result<(), TransportError>> {
        self.polls.set(self.polls.get() + 1);
        if self.ready.is_some_and(|ready| !ready.get()) {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn cancel_send(&self, _: &mut ()) {}

    fn poll_recv<'a>(
        &'a self,
        _: &'a mut (),
        _: &mut Context<'_>,
    ) -> Poll<Result<ReceivedFrame<'a>, TransportError>> {
        Poll::Pending
    }

    fn requeue(&self, _: &mut ()) -> Result<(), TransportError> {
        panic!("this finite sender capture has received no frame")
    }
}

struct ActualCapture {
    snapshot: Vec<TapEvent>,
    records: Vec<TapEvent>,
    checkpoint: u32,
    refused_checkpoint: u32,
}

// The source is compiled by the measured Endpoint. It is not an audit model.
// Receipts are deliberately outside this complete sender-prefix capture;
// each observed publication is supported by the real Ready transport call.
fn actual_wire_visits() -> ActualCapture {
    let rows = Cell::new(Vec::new());
    let recorder = |event| {
        let mut captured = rows.take();
        captured.push(event);
        rows.set(captured);
    };
    let decision = Cell::new(None);
    let polls = Cell::new(0);
    let global = g::route(
        g::seq(g::send::<7, 8, Msg<1, ()>>(), g::send::<7, 8, Msg<3, ()>>()),
        g::seq(g::send::<7, 8, Msg<2, ()>>(), g::send::<7, 8, Msg<4, ()>>()),
    )
    .resolve::<77>()
    .roll();
    let program = project::<7>(&global);
    let snapshot = tap::projected(&program).collect();
    let mut epf_storage = EpfStorage::<1, 64>::new();
    let epf = Epf::new(&mut epf_storage);
    let mut slab = [0; 16384];
    let mut storage = SessionKitStorage::uninit();
    let kit = storage
        .init()
        .rendezvous(
            &mut slab,
            AcceptedWire {
                polls: &polls,
                ready: None,
            },
        )
        .unwrap();
    kit.observe(&recorder);
    kit.set_resolver(
        &program,
        epf.resolver::<77>(ResolverRef::decision_state(
            &decision,
            |decision| match decision.get() {
                None => Err(ResolverError::unavailable()),
                Some(false) => Ok(DecisionArm::Left),
                Some(true) => Ok(DecisionArm::Right),
            },
        ))
        .unwrap(),
    )
    .unwrap();
    let mut endpoint = kit.enter(SessionId::new(1), &program).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..2 {
        let attempt = core::pin::pin!(endpoint.send::<Msg<1, ()>>(&()));
        assert!(matches!(
            attempt.poll(&mut cx),
            Poll::Ready(Err(error)) if error.is_unavailable()
        ));
    }
    assert_eq!(polls.get(), 0);
    let refused_checkpoint = kit.tap().checkpoint().unwrap();
    decision.set(Some(false));
    {
        let first = core::pin::pin!(endpoint.send::<Msg<1, ()>>(&()));
        assert!(matches!(first.poll(&mut cx), Poll::Ready(Ok(()))));
    }
    // This live visit already has a real committed arm. The existing known-
    // branch path must not reconsult a callback just because its data changed.
    decision.set(None);
    {
        let tail = core::pin::pin!(endpoint.send::<Msg<3, ()>>(&()));
        assert!(matches!(tail.poll(&mut cx), Poll::Ready(Ok(()))));
    }
    {
        let next = core::pin::pin!(endpoint.send::<Msg<2, ()>>(&()));
        assert!(matches!(
            next.poll(&mut cx),
            Poll::Ready(Err(error)) if error.is_unavailable()
        ));
    }
    assert_eq!(polls.get(), 2);
    decision.set(Some(true));
    {
        let next = core::pin::pin!(endpoint.send::<Msg<2, ()>>(&()));
        assert!(matches!(next.poll(&mut cx), Poll::Ready(Ok(()))));
    }
    decision.set(None);
    {
        let tail = core::pin::pin!(endpoint.send::<Msg<4, ()>>(&()));
        assert!(matches!(tail.poll(&mut cx), Poll::Ready(Ok(()))));
    }
    assert_eq!(polls.get(), 4);
    let checkpoint = kit.tap().checkpoint().unwrap();
    let records = rows.take();
    assert!(!records.iter().any(|row| row.id() == tap::ENDPOINT_RECV));
    let audits: Vec<_> = records
        .iter()
        .filter(|row| row.id() == tap::RESOLVER_AUDIT)
        .map(|row| row.causal_key() as u8)
        .collect();
    assert_eq!(audits, [254, 254, 0, 254, 1]);
    assert!(!records[..refused_checkpoint as usize].iter().any(|row| {
        matches!(
            row.id(),
            tap::SEND_POLL
                | tap::ENDPOINT_SEND
                | tap::ENDPOINT_RECV
                | tap::ROUTE_ARM_SELECTION
                | tap::SCOPE_REENTRY
        )
    }));
    ActualCapture {
        snapshot,
        records,
        checkpoint,
        refused_checkpoint,
    }
}

fn audit(
    snapshot: &[TapEvent],
    records: &[TapEvent],
    checkpoint: u32,
) -> Result<(usize, usize), AuditError> {
    inspect_audit(snapshot, records, checkpoint, |checked| {
        (
            checked.path().unfolding().event_count(),
            checked.execution().acceptances.len(),
        )
    })
}

fn inspect_audit<R>(
    snapshot: &[TapEvent],
    records: &[TapEvent],
    checkpoint: u32,
    inspect: impl FnOnce(&Audit<'_, '_>) -> R,
) -> Result<R, AuditError> {
    let captures = [Capture::new(records, Some(checkpoint)).unwrap()];
    let mut source_storage = vec![0; Protocol::workspace_len(snapshot).unwrap()];
    let protocol = Protocol::new(snapshot, &mut source_storage).unwrap();
    let capacity = 2 * records.len() + 1;
    let mut unfolding = vec![Unfold::Source; capacity];
    let mut order = vec![
        RecordId {
            producer: 0,
            ordinal: 0
        };
        records.len()
    ];
    let mut occurrences = vec![None; records.len()];
    let mut acceptances = vec![
        Acceptance {
            first_poll: RecordId {
                producer: 0,
                ordinal: 0
            },
            before: 0
        };
        records.len()
    ];
    let mut workspace = vec![0; protocol.audit_workspace_len(&captures, capacity).unwrap()];
    let producers = vec![0; records.len()];
    let checked = protocol.audit(
        &captures,
        AuditStorage {
            unfolding: &mut unfolding,
            execution: ExecutionStorage {
                prospective_unfolding: &mut vec![
                    Unfold::Source;
                    protocol
                        .prospective_unfolding_capacity(capacity)
                        .unwrap()
                ],
                session: 1,
                observed_producers: &producers,
                order: &mut order,
                occurrences: &mut occurrences,
                acceptances: &mut acceptances,
            },
        },
        &mut workspace,
    )?;
    let mut independent = vec![
        0;
        checked
            .path()
            .execution_workspace_len(&captures, checked.execution())
            .unwrap()
    ];
    checked
        .path()
        .check_execution(
            &captures,
            checked.execution(),
            &mut vec![Unfold::Source; checked.path().prospective_unfolding_capacity().unwrap()],
            &mut independent,
        )
        .unwrap();
    Ok(inspect(&checked))
}

// Mutation checks keep the finite source unfolding and route choices returned
// by the normal audit of the actual Endpoint capture. They check that specific
// witness, rather than claiming exhaustive search of other rolled paths.
fn recheck(
    checked: &Audit<'_, '_>,
    records: &[TapEvent],
    order: &[RecordId],
    occurrences: &[Option<usize>],
    acceptances: &[Acceptance],
) -> Result<(), ExecutionError> {
    let captures = [Capture::new(records, Some(records.len() as u32)).unwrap()];
    let witness = ExecutionWitness {
        session: checked.execution().session,
        order,
        occurrences,
        acceptances,
    };
    let mut workspace = vec![
        0;
        checked
            .path()
            .execution_workspace_len(&captures, &witness)
            .unwrap()
    ];
    checked.path().check_execution(
        &captures,
        &witness,
        &mut vec![Unfold::Source; checked.path().prospective_unfolding_capacity().unwrap()],
        &mut workspace,
    )
}

fn renumber(records: &mut [TapEvent]) {
    for (ordinal, row) in records.iter_mut().enumerate() {
        let mut bytes: [u8; 16] = (*row).into();
        bytes[..4].copy_from_slice(&(ordinal as u32).to_be_bytes());
        *row = bytes.into();
    }
}

// A genuine noncommitting nested-guard query after another arm completed.
// Every transport call and producer checkpoint comes from the measured kit.
fn actual_abandoned_prospective_visit(select_next: bool) -> ActualCapture {
    let rows = Cell::new(Vec::new());
    let recorder = |event| {
        let mut captured = rows.take();
        captured.push(event);
        rows.set(captured);
    };
    let decision = Cell::new(None);
    let polls = Cell::new(0);
    let global = g::seq(
        g::route(
            g::seq(g::send::<7, 8, Msg<1, ()>>(), g::send::<7, 8, Msg<2, ()>>()),
            g::route(g::send::<7, 8, Msg<3, ()>>(), g::send::<7, 8, Msg<4, ()>>()).resolve::<77>(),
        )
        .roll(),
        g::send::<7, 8, Msg<5, ()>>(),
    );
    let program = project::<7>(&global);
    let snapshot = tap::projected(&program).collect();
    let mut epf_storage = EpfStorage::<1, 64>::new();
    let epf = Epf::new(&mut epf_storage);
    let mut slab = [0; 16384];
    let mut storage = SessionKitStorage::uninit();
    let kit = storage
        .init()
        .rendezvous(
            &mut slab,
            AcceptedWire {
                polls: &polls,
                ready: None,
            },
        )
        .unwrap();
    kit.observe(&recorder);
    kit.set_resolver(
        &program,
        epf.resolver::<77>(ResolverRef::decision_state(
            &decision,
            |decision| match decision.get() {
                None => Err(ResolverError::unavailable()),
                Some(false) => Ok(DecisionArm::Left),
                Some(true) => Ok(DecisionArm::Right),
            },
        ))
        .unwrap(),
    )
    .unwrap();
    let mut endpoint = kit.enter(SessionId::new(1), &program).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    {
        let query = core::pin::pin!(endpoint.send::<Msg<3, ()>>(&()));
        assert!(matches!(query.poll(&mut cx), Poll::Ready(Err(error)) if error.is_unavailable()));
    }
    let refused_checkpoint = kit.tap().checkpoint().unwrap();
    assert_eq!(polls.get(), 0);
    {
        let first = core::pin::pin!(endpoint.send::<Msg<1, ()>>(&()));
        assert!(matches!(first.poll(&mut cx), Poll::Ready(Ok(()))));
    }
    let incomplete = kit.tap().checkpoint().unwrap();
    {
        let too_early = core::pin::pin!(endpoint.send::<Msg<3, ()>>(&()));
        let result = too_early.poll(&mut cx);
        assert!(
            matches!(result, Poll::Ready(Err(error)) if error.is_unavailable()),
            "actual incomplete-prefix result: {result:?}"
        );
    }
    assert_eq!(kit.tap().checkpoint().unwrap(), incomplete);
    assert_eq!(polls.get(), 1);
    {
        let tail = core::pin::pin!(endpoint.send::<Msg<2, ()>>(&()));
        assert!(matches!(tail.poll(&mut cx), Poll::Ready(Ok(()))));
    }
    let before_refusal = kit.tap().checkpoint().unwrap();
    {
        let query = core::pin::pin!(endpoint.send::<Msg<3, ()>>(&()));
        assert!(matches!(query.poll(&mut cx), Poll::Ready(Err(error)) if error.is_unavailable()));
    }
    let after_refusal = kit.tap().checkpoint().unwrap();
    assert_eq!(polls.get(), 2);
    if select_next {
        decision.set(Some(false));
        let query = core::pin::pin!(endpoint.send::<Msg<3, ()>>(&()));
        assert!(matches!(query.poll(&mut cx), Poll::Ready(Ok(()))));
    }
    {
        let eof = core::pin::pin!(endpoint.send::<Msg<5, ()>>(&()));
        assert!(matches!(eof.poll(&mut cx), Poll::Ready(Ok(()))));
    }
    let checkpoint = kit.tap().checkpoint().unwrap();
    let records = rows.take();
    assert_eq!(after_refusal - before_refusal, 1);
    assert_eq!(records[before_refusal as usize].id(), tap::RESOLVER_AUDIT);
    assert_eq!(records[before_refusal as usize].causal_key() as u8, 254);
    assert!(!records.iter().any(|row| row.id() == tap::ENDPOINT_RECV));
    assert_eq!(polls.get(), if select_next { 4 } else { 3 });
    ActualCapture {
        snapshot,
        records,
        checkpoint,
        refused_checkpoint,
    }
}

#[test]
fn a_prospective_refusal_preserves_real_eof_and_rejects_an_incomplete_old_visit() {
    let actual = actual_abandoned_prospective_visit(false);
    assert!(
        !actual
            .records
            .iter()
            .any(|row| row.id() == tap::SCOPE_REENTRY)
    );
    inspect_audit(
        &actual.snapshot,
        &actual.records,
        actual.checkpoint,
        |checked| {
            assert_eq!(checked.path().unfolding().event_count(), 5);
            assert_eq!(checked.execution().acceptances.len(), 3);
            let witness = checked.execution();
            let refusal = actual
                .records
                .iter()
                .rposition(|row| row.id() == tap::RESOLVER_AUDIT && row.causal_key() as u8 == 254)
                .unwrap();
            let insertion = actual
                .records
                .iter()
                .position(|row| row.id() == tap::ENDPOINT_SEND)
                .unwrap()
                + 1;
            assert!(insertion < refusal);
            let mut permutation: Vec<_> = (0..actual.records.len()).collect();
            permutation.remove(refusal);
            permutation.insert(insertion, refusal);
            let mut changed: Vec<_> = permutation.iter().map(|&at| actual.records[at]).collect();
            renumber(&mut changed);
            let order: Vec<_> = (0..changed.len())
                .map(|ordinal| RecordId {
                    producer: 0,
                    ordinal,
                })
                .collect();
            let occurrences: Vec<_> = permutation
                .iter()
                .map(|&at| witness.occurrences[at])
                .collect();
            let acceptances: Vec<_> = witness
                .acceptances
                .iter()
                .map(|acceptance| Acceptance {
                    first_poll: RecordId {
                        producer: 0,
                        ordinal: permutation
                            .iter()
                            .position(|&at| at == acceptance.first_poll.ordinal)
                            .unwrap(),
                    },
                    before: if acceptance.before == permutation.len() {
                        permutation.len()
                    } else {
                        permutation
                            .iter()
                            .position(|&at| at == acceptance.before)
                            .unwrap()
                    },
                })
                .collect();
            // Keep every actual operation and acceptance; only the refusal moves
            // before the old actor's required tail publication. An opaque control
            // confirms the remapping before the real unavailable audit is restored.
            let mut control = changed.clone();
            let mut bytes: [u8; 16] = control[insertion].into();
            bytes[4..6].copy_from_slice(&0x7fffu16.to_be_bytes());
            control[insertion] = bytes.into();
            let mut control_occurrences = occurrences.clone();
            control_occurrences[insertion] = None;
            recheck(
                checked,
                &control,
                &order,
                &control_occurrences,
                &acceptances,
            )
            .unwrap();
            assert_eq!(
                recheck(checked, &changed, &order, &occurrences, &acceptances),
                Err(ExecutionError::Record {
                    position: insertion
                })
            );
        },
    )
    .unwrap();
}

#[test]
fn a_refused_prospective_visit_allows_a_genuine_later_selected_reentry() {
    let actual = actual_abandoned_prospective_visit(true);
    assert!(
        actual
            .records
            .iter()
            .any(|row| row.id() == tap::SCOPE_REENTRY)
    );
    assert_eq!(
        audit(&actual.snapshot, &actual.records, actual.checkpoint).unwrap(),
        (9, 4)
    );
}

#[test]
fn a_pending_branch_preview_has_no_observed_selection_or_source_advance() {
    let rows = Cell::new(Vec::new());
    let recorder = |event| {
        let mut captured = rows.take();
        captured.push(event);
        rows.set(captured);
    };
    let polls = Cell::new(0);
    let ready = Cell::new(false);
    let global = g::route(g::send::<7, 8, Msg<1, ()>>(), g::send::<7, 8, Msg<2, ()>>())
        .resolve::<77>()
        .roll();
    let program = project::<7>(&global);
    let snapshot: Vec<_> = tap::projected(&program).collect();
    let mut epf_storage = EpfStorage::<1, 64>::new();
    let epf = Epf::new(&mut epf_storage);
    let mut slab = [0; 16384];
    let mut storage = SessionKitStorage::uninit();
    let kit = storage
        .init()
        .rendezvous(
            &mut slab,
            AcceptedWire {
                polls: &polls,
                ready: Some(&ready),
            },
        )
        .unwrap();
    kit.observe(&recorder);
    kit.set_resolver(
        &program,
        epf.resolver::<77>(ResolverRef::decision_state(&(), |_| Ok(DecisionArm::Left)))
            .unwrap(),
    )
    .unwrap();
    let mut endpoint = kit.enter(SessionId::new(1), &program).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    {
        let mut offer = core::pin::pin!(endpoint.offer());
        let Poll::Ready(Ok(branch)) = offer.as_mut().poll(&mut cx) else {
            panic!("actual materialized branch");
        };
        assert_eq!(branch.label(), 1);
        let pending = core::pin::pin!(branch.send::<Msg<1, ()>>(&()));
        assert!(pending.poll(&mut cx).is_pending());
    }
    let checkpoint = kit.tap().checkpoint().unwrap();
    let records = rows.take();
    assert_eq!(polls.get(), 1);
    assert!(records.iter().any(|row| row.id() == tap::SEND_POLL));
    assert!(
        records
            .iter()
            .any(|row| { row.id() == tap::RESOLVER_AUDIT && row.causal_key() as u8 == 0 })
    );
    // Materialization and the Pending branch send retain the actual Left
    // path, but the selection observation is emitted only on publication.
    assert!(
        !records
            .iter()
            .any(|row| row.id() == tap::ROUTE_ARM_SELECTION)
    );
    assert!(!records.iter().any(|row| matches!(
        row.id(),
        tap::ENDPOINT_SEND | tap::ENDPOINT_RECV | tap::ENDPOINT_SESSION
    )));
    inspect_audit(&snapshot, &records, checkpoint, |checked| {
        let witness = checked.execution();
        assert!(witness.acceptances.is_empty());
        let mut changed = records.clone();
        let decision = *records
            .iter()
            .find(|row| row.id() == tap::RESOLVER_AUDIT)
            .unwrap();
        changed.push(decision);
        renumber(&mut changed);
        let position = changed.len() - 1;
        let order: Vec<_> = (0..changed.len())
            .map(|ordinal| RecordId {
                producer: 0,
                ordinal,
            })
            .collect();
        let mut occurrences = witness.occurrences.to_vec();
        let event = records
            .iter()
            .position(|row| row.id() == tap::RESOLVER_AUDIT)
            .unwrap();
        occurrences.push(witness.occurrences[event]);
        // This complete capture has no operation-kind or live-lease record.
        // A same-arm current-visit refusal cannot be rejected merely by
        // assuming the BranchSend still exists. The separate production-path
        // unit regression checks preservation of selected arms in proposals.
        recheck(checked, &changed, &order, &occurrences, &[]).unwrap();
        let mut bytes: [u8; 16] = changed[position].into();
        bytes[7] = 254;
        changed[position] = bytes.into();
        recheck(checked, &changed, &order, &occurrences, &[]).unwrap();
    })
    .unwrap();
}

#[test]
fn temporary_refusals_have_no_transport_or_advance_and_a_later_visit_can_choose() {
    let actual = actual_wire_visits();
    let prefix = &actual.records[..actual.refused_checkpoint as usize];
    assert_eq!(
        audit(&actual.snapshot, prefix, actual.refused_checkpoint)
            .unwrap()
            .1,
        0
    );
    assert_eq!(
        audit(&actual.snapshot, &actual.records, actual.checkpoint).unwrap(),
        (8, 4)
    );
    if let Some(root) = std::env::var_os("EPF_TEMPORARY_EVIDENCE") {
        let root = std::path::PathBuf::from(root);
        std::fs::create_dir_all(&root).unwrap();
        for (name, rows) in [
            ("protocol.bin", &actual.snapshot),
            ("capture.bin", &actual.records),
        ] {
            let bytes: Vec<_> = rows.iter().flat_map(|row| <[u8; 16]>::from(*row)).collect();
            std::fs::write(root.join(name), bytes).unwrap();
        }
        std::fs::write(
            root.join("checkpoint.txt"),
            format!("{}\n", actual.checkpoint),
        )
        .unwrap();
        std::fs::write(
            root.join("refused-checkpoint.txt"),
            format!("{}\n", actual.refused_checkpoint),
        )
        .unwrap();
    }
}

#[test]
fn temporary_refusal_cannot_authorize_a_mode_two_selection() {
    let actual = actual_wire_visits();
    inspect_audit(
        &actual.snapshot,
        &actual.records,
        actual.checkpoint,
        |checked| {
            let witness = checked.execution();
            let mut records = actual.records.clone();
            let decision = records
                .iter_mut()
                .find(|row| row.id() == tap::RESOLVER_AUDIT && row.causal_key() as u8 == 0)
                .unwrap();
            let mut bytes: [u8; 16] = (*decision).into();
            bytes[7] = 254;
            *decision = bytes.into();
            let selection = records
                .iter()
                .position(|row| row.id() == tap::ROUTE_ARM_SELECTION && row.causal_key() as u8 == 2)
                .unwrap();
            assert_eq!(
                recheck(
                    checked,
                    &records,
                    witness.order,
                    witness.occurrences,
                    witness.acceptances,
                ),
                Err(ExecutionError::History(RouteHistoryError::Record {
                    record: RecordId {
                        producer: 0,
                        ordinal: selection,
                    },
                }))
            );
        },
    )
    .unwrap();
}

#[test]
fn temporary_refusal_cannot_authorize_a_fresh_poll_without_selection_metadata() {
    let actual = actual_wire_visits();
    inspect_audit(
        &actual.snapshot,
        &actual.records,
        actual.checkpoint,
        |checked| {
            let witness = checked.execution();
            assert!(
                witness
                    .order
                    .iter()
                    .enumerate()
                    .all(|(at, id)| { id.producer == 0 && id.ordinal == at })
            );
            let retained: Vec<_> = actual
                .records
                .iter()
                .enumerate()
                .filter(|(_, row)| {
                    !(row.id() == tap::ROUTE_ARM_SELECTION && row.causal_key() as u8 == 2)
                })
                .map(|(at, _)| at)
                .collect();
            let mut records: Vec<_> = retained.iter().map(|&at| actual.records[at]).collect();
            renumber(&mut records);
            let order: Vec<_> = (0..records.len())
                .map(|ordinal| RecordId {
                    producer: 0,
                    ordinal,
                })
                .collect();
            let occurrences: Vec<_> = retained.iter().map(|&at| witness.occurrences[at]).collect();
            let acceptances: Vec<_> = witness
                .acceptances
                .iter()
                .map(|acceptance| Acceptance {
                    first_poll: RecordId {
                        producer: 0,
                        ordinal: retained
                            .binary_search(&acceptance.first_poll.ordinal)
                            .unwrap(),
                    },
                    before: retained.partition_point(|&at| at < acceptance.before),
                })
                .collect();
            // Removing optional selection observations does not invalidate the
            // actual successful resolver decision or its finite source witness.
            recheck(checked, &records, &order, &occurrences, &acceptances).unwrap();
            let decision = records
                .iter_mut()
                .find(|row| row.id() == tap::RESOLVER_AUDIT && row.causal_key() as u8 == 0)
                .unwrap();
            let mut bytes: [u8; 16] = (*decision).into();
            bytes[7] = 254;
            *decision = bytes.into();
            let first_poll = records
                .iter()
                .position(|row| row.id() == tap::SEND_POLL)
                .unwrap();
            assert_eq!(
                recheck(checked, &records, &order, &occurrences, &acceptances),
                Err(ExecutionError::Record {
                    position: first_poll
                })
            );
        },
    )
    .unwrap();
}

#[test]
fn a_temporary_refusal_is_rejected_in_the_current_live_visit_of_the_actual_path() {
    let actual = actual_wire_visits();
    inspect_audit(
        &actual.snapshot,
        &actual.records,
        actual.checkpoint,
        |checked| {
            let witness = checked.execution();
            assert!(
                witness
                    .order
                    .iter()
                    .enumerate()
                    .all(|(at, id)| { id.producer == 0 && id.ordinal == at })
            );
            let mut records = actual.records.clone();
            let decision = *records
                .iter()
                .find(|row| row.id() == tap::RESOLVER_AUDIT && row.causal_key() as u8 == 0)
                .unwrap();
            let insertion = records
                .iter()
                .position(|row| row.id() == tap::ENDPOINT_SEND)
                .unwrap()
                + 1;
            let tail_poll = records[insertion..]
                .iter()
                .position(|row| row.id() == tap::SEND_POLL)
                .unwrap()
                + insertion;
            // Attribute the extra audit to the enabled tail of the same visit,
            // not to the head that has already committed.
            let tail_occurrence = witness.occurrences[tail_poll];
            assert!(tail_occurrence.is_some());
            records.insert(insertion, decision);
            renumber(&mut records);
            let order: Vec<_> = (0..records.len())
                .map(|ordinal| RecordId {
                    producer: 0,
                    ordinal,
                })
                .collect();
            let mut occurrences = witness.occurrences.to_vec();
            occurrences.insert(insertion, tail_occurrence);
            let acceptances: Vec<_> = witness
                .acceptances
                .iter()
                .map(|acceptance| Acceptance {
                    first_poll: RecordId {
                        producer: 0,
                        ordinal: acceptance.first_poll.ordinal
                            + usize::from(acceptance.first_poll.ordinal >= insertion),
                    },
                    before: acceptance.before + usize::from(acceptance.before > insertion),
                })
                .collect();
            // The same insertion, occurrence and acceptance remapping accepts a
            // consistent Left audit. Only its result byte changes below.
            recheck(checked, &records, &order, &occurrences, &acceptances).unwrap();
            let mut bytes: [u8; 16] = records[insertion].into();
            bytes[7] = 254;
            records[insertion] = bytes.into();
            assert_eq!(
                recheck(checked, &records, &order, &occurrences, &acceptances),
                Err(ExecutionError::Record {
                    position: insertion
                })
            );
        },
    )
    .unwrap();
}

#[test]
fn temporary_refusal_still_requires_the_compiled_scope_policy_and_actual_actor() {
    let actual = actual_wire_visits();
    inspect_audit(
        &actual.snapshot,
        &actual.records,
        actual.checkpoint,
        |checked| {
            let witness = checked.execution();
            for mutation in 0..4 {
                let mut records = actual.records.clone();
                let refusal = records
                    .iter_mut()
                    .find(|row| row.id() == tap::RESOLVER_AUDIT && row.causal_key() as u8 == 254)
                    .unwrap();
                let mut bytes: [u8; 16] = (*refusal).into();
                match mutation {
                    0 => bytes[6] = 9,
                    1 => bytes[14..16].copy_from_slice(&78u16.to_be_bytes()),
                    2 => bytes[12..14].copy_from_slice(&u16::MAX.to_be_bytes()),
                    3 => bytes[7] = 253,
                    _ => unreachable!(),
                }
                *refusal = bytes.into();
                assert!(
                    recheck(
                        checked,
                        &records,
                        witness.order,
                        witness.occurrences,
                        witness.acceptances,
                    )
                    .is_err(),
                    "mutation={mutation}"
                );
            }
        },
    )
    .unwrap();
}

#[test]
fn terminal_rejection_keeps_its_existing_nonselecting_capture_boundary() {
    let rows = Cell::new(Vec::new());
    let recorder = |event| {
        let mut captured = rows.take();
        captured.push(event);
        rows.set(captured);
    };
    let polls = Cell::new(0);
    let global =
        g::route(g::send::<7, 8, Msg<1, ()>>(), g::send::<7, 8, Msg<2, ()>>()).resolve::<77>();
    let program = project::<7>(&global);
    let mut slab = [0; 16384];
    let mut storage = SessionKitStorage::uninit();
    let kit = storage
        .init()
        .rendezvous(
            &mut slab,
            AcceptedWire {
                polls: &polls,
                ready: None,
            },
        )
        .unwrap();
    kit.observe(&recorder);
    kit.set_resolver(
        &program,
        ResolverRef::<77>::decision_state(&(), |_| Err(ResolverError::reject())),
    )
    .unwrap();
    let mut endpoint = kit.enter(SessionId::new(1), &program).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let attempt = core::pin::pin!(endpoint.send::<Msg<1, ()>>(&()));
    let result = attempt.poll(&mut cx);
    assert!(matches!(result, Poll::Ready(Err(_))));
    assert!(!matches!(
        result,
        Poll::Ready(Err(error)) if error.is_unavailable()
    ));
    assert_eq!(polls.get(), 0);
    let captured = rows.take();
    let audits: Vec<_> = captured
        .iter()
        .filter(|row| row.id() == tap::RESOLVER_AUDIT)
        .map(|row| row.causal_key() as u8)
        .collect();
    assert_eq!(audits, [255]);
    let snapshot: Vec<_> = tap::projected(&program).collect();
    assert_eq!(
        audit(&snapshot, &captured, kit.tap().checkpoint().unwrap())
            .unwrap()
            .1,
        0
    );
}
