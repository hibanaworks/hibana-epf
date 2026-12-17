extern crate std;

use super::*;
use hibana::{
    g,
    runtime::{
        program::project,
        tap::{self, TapEvent},
    },
};
use std::{vec, vec::Vec};

#[test]
fn pooled_seed_rechecks_each_retained_build_against_the_current_continuation() {
    use crate::{Acceptance, Capture, ExecutionStorage, RecordId};
    use core::{
        cell::Cell,
        future::Future,
        task::{Context, Poll, Waker},
    };
    use hibana::runtime::{
        SessionKitStorage,
        ids::SessionId,
        transport::{
            EndpointBinding, FrameHeader, Outgoing, PortOpen, ReceivedFrame, Transport,
            TransportError,
        },
        wire::Payload,
    };

    // One real resource binding and a single immediately delivered wire frame.
    // Bytes, headers and observation ordinals come from the real Endpoints.
    struct Inbox {
        frame: Cell<Option<(FrameHeader, Vec<u8>)>>,
        resource: EndpointBinding,
    }
    impl Transport for Inbox {
        type Tx<'a> = PortOpen;
        type Rx<'a> = (PortOpen, Option<(FrameHeader, Vec<u8>)>);
        fn initial_endpoint_binding(&self, _: SessionId, role: u8) -> Option<&EndpointBinding> {
            (role == 3).then_some(&self.resource)
        }
        fn open(&self, port: PortOpen) -> (Self::Tx<'_>, Self::Rx<'_>) {
            (port, (port, None))
        }
        fn poll_send(
            &self,
            port: &mut PortOpen,
            outgoing: Outgoing<'_>,
            _: &mut Context<'_>,
        ) -> Poll<Result<(), TransportError>> {
            assert!(self.frame.take().is_none());
            assert_eq!(outgoing.lane(), port.lane());
            let sid = port.session_id().raw().to_be_bytes();
            let label = outgoing.frame_label().raw().to_be_bytes();
            self.frame.set(Some((
                FrameHeader::from_bytes([
                    sid[0],
                    sid[1],
                    sid[2],
                    sid[3],
                    port.lane(),
                    port.local_role(),
                    outgoing.target_role(),
                    label[0],
                    label[1],
                ]),
                outgoing.payload().as_bytes().to_vec(),
            )));
            Poll::Ready(Ok(()))
        }
        fn cancel_send(&self, _: &mut PortOpen) {
            panic!("test sends complete immediately")
        }
        fn poll_recv<'a>(
            &'a self,
            rx: &'a mut Self::Rx<'_>,
            _: &mut Context<'_>,
        ) -> Poll<Result<ReceivedFrame<'a>, TransportError>> {
            let Some(frame) = self.frame.take() else {
                return Poll::Pending;
            };
            assert_eq!(frame.0.bytes()[6], rx.0.local_role());
            rx.1 = Some(frame);
            let (header, bytes) = rx.1.as_ref().unwrap();
            Poll::Ready(Ok(ReceivedFrame::framed(*header, Payload::new(bytes))))
        }
        fn requeue(&self, rx: &mut Self::Rx<'_>) -> Result<(), TransportError> {
            assert!(self.frame.take().is_none());
            self.frame.set(Some(rx.1.take().expect("previewed frame")));
            Ok(())
        }
    }
    type FrontLoan<'a> = g::Msg<1, hibana::Endpoint<'a, 3>>;
    type FrontUse = g::Msg<2, ()>;
    type FrontReturn<'a> = g::Msg<3, hibana::Endpoint<'a, 3>>;
    type FrontReport = g::Msg<4, ()>;
    type BackLoan<'a> = g::Msg<5, hibana::Endpoint<'a, 3>>;
    type BackUse = g::Msg<6, ()>;
    type BackReturn<'a> = g::Msg<7, hibana::Endpoint<'a, 3>>;
    type BackReport = g::Msg<8, ()>;
    type ReviseFront = g::Msg<9, ()>;
    type FrontRevised = g::Msg<10, ()>;
    type ReviseBack = g::Msg<11, ()>;
    type BackRevised = g::Msg<12, ()>;
    type Qa = g::Msg<13, ()>;
    type QaReport = g::Msg<14, ()>;
    type SkipQa = g::Msg<15, ()>;
    type Closed = g::Msg<16, ()>;
    type AlternateQaReport = g::Msg<17, ()>;
    type ChooseFront = g::Msg<18, ()>;
    type ChooseBack = g::Msg<19, ()>;
    let front = g::seq(
        g::send::<0, 1, FrontLoan>(),
        g::seq(
            g::send::<3, 1, FrontUse>(),
            g::seq(
                g::send::<1, 0, FrontReturn>(),
                g::send::<0, 2, FrontReport>(),
            ),
        ),
    );
    let back = g::seq(
        g::send::<0, 4, BackLoan>(),
        g::seq(
            g::send::<3, 4, BackUse>(),
            g::seq(g::send::<4, 0, BackReturn>(), g::send::<0, 2, BackReport>()),
        ),
    );
    let global = g::seq(
        // Both retained bodies occur inside the selected initial order. Their
        // later revisions cross the continuation of this enclosing choice.
        g::route(
            g::seq(
                g::send::<2, 0, ChooseFront>(),
                g::seq(front.roll(), back.roll()),
            ),
            g::seq(
                g::send::<2, 0, ChooseBack>(),
                g::seq(back.roll(), front.roll()),
            ),
        ),
        g::par(
            g::par(
                g::seq(
                    g::send::<2, 0, ReviseFront>(),
                    g::send::<0, 2, FrontRevised>(),
                ),
                g::seq(
                    g::send::<2, 0, ReviseBack>(),
                    g::send::<0, 2, BackRevised>(),
                ),
            ),
            g::par(
                g::route(
                    g::seq(
                        g::send::<2, 5, Qa>(),
                        // Distinct visits of this choice must not be lifted
                        // together when finding the later retained cut.
                        g::route(
                            g::send::<5, 2, QaReport>(),
                            g::send::<5, 2, AlternateQaReport>(),
                        ),
                    )
                    .roll(),
                    g::send::<2, 5, SkipQa>(),
                ),
                g::send::<2, 3, Closed>(),
            ),
        ),
    );
    let owner_program = project::<0>(&global);
    let front_program = project::<1>(&global);
    let master_program = project::<2>(&global);
    let resource_program = project::<3>(&global);
    let back_program = project::<4>(&global);
    let qa_program = project::<5>(&global);
    let snapshot = tap::projected(&owner_program).collect::<Vec<_>>();
    let recorded = Cell::new(Vec::new());
    let observer = |event| {
        let mut records = recorded.take();
        records.push(event);
        recorded.set(records);
    };
    let mut slab = [0; 65536];
    let mut storage = SessionKitStorage::uninit();
    let kit = storage
        .init()
        .rendezvous(
            &mut slab,
            Inbox {
                frame: Cell::new(None),
                // SAFETY: this isolated test has one physical resource and one issuer.
                resource: unsafe { EndpointBinding::new() },
            },
        )
        .unwrap();
    kit.observe(&observer);
    let session = SessionId::new(252);
    let mut owner = kit.enter(session, &owner_program).unwrap();
    let mut frontend = kit.enter(session, &front_program).unwrap();
    let mut master = kit.enter(session, &master_program).unwrap();
    let mut resource = kit.enter(session, &resource_program).unwrap();
    let mut backend = kit.enter(session, &back_program).unwrap();
    let mut qa = kit.enter(session, &qa_program).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let operation = core::pin::pin!(async {
        master.send::<ChooseFront>(&()).await?;
        owner.offer().await?.recv::<ChooseFront>().await?;
        for revision in [false, true] {
            if revision {
                master.send::<Qa>(&()).await?;
                qa.offer().await?.recv::<Qa>().await?;
                qa.send::<QaReport>(&()).await?;
                master.recv::<QaReport>().await?;
                master.send::<ReviseFront>(&()).await?;
                owner.recv::<ReviseFront>().await?;
            }
            owner.send::<FrontLoan>(resource).await?;
            let mut loan = frontend.recv::<FrontLoan>().await?;
            loan.send::<FrontUse>(&()).await?;
            frontend.recv::<FrontUse>().await?;
            frontend.send::<FrontReturn>(loan).await?;
            resource = owner.recv::<FrontReturn>().await?;
            owner.send::<FrontReport>(&()).await?;
            master.recv::<FrontReport>().await?;
            if revision {
                owner.send::<FrontRevised>(&()).await?;
                master.recv::<FrontRevised>().await?;
                master.send::<ReviseBack>(&()).await?;
                owner.recv::<ReviseBack>().await?;
            }
            owner.send::<BackLoan>(resource).await?;
            let mut loan = backend.recv::<BackLoan>().await?;
            loan.send::<BackUse>(&()).await?;
            backend.recv::<BackUse>().await?;
            backend.send::<BackReturn>(loan).await?;
            resource = owner.recv::<BackReturn>().await?;
            owner.send::<BackReport>(&()).await?;
            master.recv::<BackReport>().await?;
            if revision {
                owner.send::<BackRevised>(&()).await?;
                master.recv::<BackRevised>().await?;
            }
        }
        master.send::<Qa>(&()).await?;
        qa.offer().await?.recv::<Qa>().await?;
        qa.send::<QaReport>(&()).await?;
        master.recv::<QaReport>().await?;
        master.send::<Closed>(&()).await?;
        resource.recv::<Closed>().await?;
        Ok::<_, hibana::EndpointError>(())
    });
    let result = operation.poll(&mut cx);
    if !matches!(result, Poll::Ready(Ok(()))) {
        let rows = recorded.take();
        std::eprintln!("actual tail {:?}", &rows[rows.len().saturating_sub(30)..]);
        recorded.set(rows);
    }
    assert!(
        matches!(result, Poll::Ready(Ok(()))),
        "actual operations: {result:?}"
    );
    let records = recorded.take();
    let captures = [Capture::new(&records, kit.tap().checkpoint()).unwrap()];
    let mut workspace = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut workspace).unwrap();
    for pooled_only in [false, true] {
        let capacity = 256;
        let mut steps = vec![Unfold::Source; capacity];
        // The normal auditor also reuses this buffer as the checked unfolding
        // workspace during normalization: five words per derivation step.
        let mut sizes = vec![0; Protocol::unfolding_workspace_len(&steps)];
        let mut seed_workspace = vec![
            0;
            8 * capacity
                + generate::CUT_WORDS_PER_SOURCE
                    * Layout::checked(protocol).sources.len()
        ];
        let size = generate::observed_seed(
            protocol,
            (&captures, records.iter()),
            session.raw(),
            pooled_only,
            &mut steps,
            &mut seed_workspace,
            &mut sizes,
        )
        .unwrap();
        let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps[..size])];
        let source = protocol.unfolding(&steps[..size], &mut proof).unwrap();
        let mut path_workspace = vec![0; source.path_workspace_len().unwrap()];
        let (actors, rest) = path_workspace.split_at_mut(2 * source.event_count());
        let (parts, scratch) =
            rest.split_at_mut(Layout::path_index_words(source.event_count()).unwrap());
        source.index_source(parts, actors, scratch).unwrap();
        let selected = source.select_by(
            |_, _, _| Ok(false),
            |_, _| true,
            actors,
            parts,
            scratch,
            None,
        );
        if !pooled_only {
            // The preserved original proposal puts a resumed resource loan next
            // to the independent close. The independent path checker rejects it.
            let error = selected
                .err()
                .expect("legacy placement must expose the resource conflict");
            assert!(
                matches!(error, PathError::ParallelResource { role: 3, .. }),
                "{error:?}"
            );
            continue;
        }
        let path = selected.unwrap();
        let empty = RecordId {
            producer: 0,
            ordinal: 0,
        };
        let mut order = vec![empty; records.len()];
        let mut occurrences = vec![None; records.len()];
        let mut acceptances = vec![
            Acceptance {
                first_poll: empty,
                before: 0
            };
            records.len()
        ];
        let observed = vec![0; records.len()];
        let mut scratch = vec![0; path.interpretation_workspace_len(&captures).unwrap()];
        let witness = path
            .interpret(
                &captures,
                ExecutionStorage {
                    prospective_unfolding: &mut [],
                    session: session.raw(),
                    observed_producers: &observed,
                    order: &mut order,
                    occurrences: &mut occurrences,
                    acceptances: &mut acceptances,
                },
                &mut scratch,
            )
            .unwrap();
        path.check_execution(&captures, &witness, &mut [], &mut scratch)
            .unwrap();
        let close = (0..source.event_count())
            .find(|&event| source.origin(event) == Some(26))
            .unwrap();
        for origin in [1, 5] {
            let visits = (0..source.event_count())
                .filter(|&event| source.origin(event) == Some(origin))
                .collect::<Vec<_>>();
            assert_eq!(visits.len(), 2);
            assert!(source.before(visits[0], visits[1]));
            assert!(source.before(visits[1], close));
        }
    }
}

#[test]
fn pooled_seed_keeps_another_actors_initial_request_before_a_retained_revision() {
    use crate::{Acceptance, Capture, ExecutionStorage, RecordId};
    use core::{
        cell::Cell,
        future::Future,
        task::{Context, Poll, Waker},
    };
    use hibana::runtime::{
        SessionKitStorage,
        ids::SessionId,
        transport::{FrameHeader, Outgoing, PortOpen, ReceivedFrame, Transport, TransportError},
        wire::Payload,
    };

    // One physical unit-payload inbox. All three real Endpoints share one
    // observed runtime; no record or producer ordinal is manufactured.
    struct UnitInbox(Cell<Option<FrameHeader>>);
    impl Transport for UnitInbox {
        type Tx<'a> = PortOpen;
        type Rx<'a> = (PortOpen, Option<FrameHeader>);
        fn open(&self, port: PortOpen) -> (Self::Tx<'_>, Self::Rx<'_>) {
            (port, (port, None))
        }
        fn poll_send(
            &self,
            port: &mut PortOpen,
            outgoing: Outgoing<'_>,
            _: &mut Context<'_>,
        ) -> Poll<Result<(), TransportError>> {
            assert!(outgoing.payload().as_bytes().is_empty());
            assert_eq!(outgoing.lane(), port.lane());
            assert!(self.0.get().is_none());
            let sid = port.session_id().raw().to_be_bytes();
            let label = outgoing.frame_label().raw().to_be_bytes();
            self.0.set(Some(FrameHeader::from_bytes([
                sid[0],
                sid[1],
                sid[2],
                sid[3],
                port.lane(),
                port.local_role(),
                outgoing.target_role(),
                label[0],
                label[1],
            ])));
            Poll::Ready(Ok(()))
        }
        fn cancel_send(&self, _: &mut PortOpen) {
            panic!("all sends complete immediately")
        }
        fn poll_recv<'a>(
            &'a self,
            rx: &'a mut Self::Rx<'_>,
            _: &mut Context<'_>,
        ) -> Poll<Result<ReceivedFrame<'a>, TransportError>> {
            let Some(header) = self.0.take() else {
                return Poll::Pending;
            };
            assert_eq!(header.bytes()[6], rx.0.local_role());
            rx.1 = Some(header);
            Poll::Ready(Ok(ReceivedFrame::framed(header, Payload::new(&[]))))
        }
        fn requeue(&self, rx: &mut Self::Rx<'_>) -> Result<(), TransportError> {
            assert!(self.0.get().is_none());
            self.0.set(Some(rx.1.take().expect("received frame")));
            Ok(())
        }
    }
    type Build = g::Msg<1, ()>;
    type Revise = g::Msg<2, ()>;
    type Revised = g::Msg<3, ()>;
    type Qa = g::Msg<4, ()>;
    type Report = g::Msg<5, ()>;
    type Skip = g::Msg<6, ()>;
    // Actor 0 sees the revision and resumes its retained build, but never
    // handles QA. Actor 1 performs both requests, so moving its initial QA
    // behind the revision changes a real source-readiness obligation.
    let global = g::seq(
        g::send::<0, 0, Build>().roll(),
        g::par(
            g::seq(g::send::<1, 0, Revise>(), g::send::<0, 1, Revised>()),
            g::route(
                g::seq(g::send::<1, 2, Qa>(), g::send::<2, 1, Report>()).roll(),
                g::send::<1, 2, Skip>(),
            ),
        ),
    );
    let publisher_program = project::<0>(&global);
    let master_program = project::<1>(&global);
    let qa_program = project::<2>(&global);
    let snapshot = tap::projected(&publisher_program).collect::<Vec<_>>();
    let captured = Cell::new(Vec::new());
    let recorder = |event| {
        let mut rows = captured.take();
        rows.push(event);
        captured.set(rows);
    };
    let mut slab = [0; 32768];
    let mut storage = SessionKitStorage::uninit();
    let kit = storage
        .init()
        .rendezvous(&mut slab, UnitInbox(Cell::new(None)))
        .unwrap();
    kit.observe(&recorder);
    let session = SessionId::new(251);
    let mut publisher = kit.enter(session, &publisher_program).unwrap();
    let mut master = kit.enter(session, &master_program).unwrap();
    let mut qa = kit.enter(session, &qa_program).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let operation = core::pin::pin!(async {
        publisher.send::<Build>(&()).await?;
        master.send::<Qa>(&()).await?;
        qa.offer().await?.recv::<Qa>().await?;
        qa.send::<Report>(&()).await?;
        master.recv::<Report>().await?;
        master.send::<Revise>(&()).await?;
        publisher.recv::<Revise>().await?;
        publisher.send::<Build>(&()).await?;
        publisher.send::<Revised>(&()).await?;
        master.recv::<Revised>().await?;
        master.send::<Qa>(&()).await?;
        qa.offer().await?.recv::<Qa>().await?;
        qa.send::<Report>(&()).await?;
        master.recv::<Report>().await?;
        Ok::<_, hibana::EndpointError>(())
    });
    assert!(matches!(operation.poll(&mut cx), Poll::Ready(Ok(()))));
    let records = captured.take();
    assert_eq!(
        records
            .iter()
            .filter(|row| row.id() == tap::ENDPOINT_SEND)
            .map(|row| row.arg1() as u16)
            .collect::<Vec<_>>(),
        [0, 3, 4, 1, 0, 2, 3, 4],
    );
    let captures = [Capture::new(&records, kit.tap().checkpoint()).unwrap()];
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    for pooled_only in [false, true] {
        let mut steps = [Unfold::Source; 64];
        let mut sizes = [0; 64];
        let mut workspace = [0; 8 * 64 + generate::CUT_WORDS_PER_SOURCE * 6];
        let size = generate::observed_seed(
            protocol,
            (&captures, records.iter()),
            session.raw(),
            pooled_only,
            &mut steps,
            &mut workspace,
            &mut sizes,
        )
        .unwrap();
        let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps[..size])];
        let source = protocol.unfolding(&steps[..size], &mut proof).unwrap();
        let origins = (0..source.event_count())
            .map(|event| source.origin(event).unwrap())
            .collect::<Vec<_>>();
        let mut path_workspace = vec![0; source.path_workspace_len().unwrap()];
        let (actors, rest) = path_workspace.split_at_mut(2 * source.event_count());
        let (parts, scratch) =
            rest.split_at_mut(Layout::path_index_words(source.event_count()).unwrap());
        source.index_source(parts, actors, scratch).unwrap();
        let path = source
            .select_by(
                |_, _, _| Ok(false),
                |_, _| true,
                actors,
                parts,
                scratch,
                None,
            )
            .unwrap();
        let empty = RecordId {
            producer: 0,
            ordinal: 0,
        };
        let mut order = vec![empty; records.len()];
        let mut occurrences = vec![None; records.len()];
        let mut acceptances = vec![
            Acceptance {
                first_poll: empty,
                before: 0
            };
            records.len()
        ];
        let observed = vec![0; records.len()];
        let mut scratch = vec![0; path.interpretation_workspace_len(&captures).unwrap()];
        let checked = path.interpret(
            &captures,
            ExecutionStorage {
                prospective_unfolding: &mut [],
                session: session.raw(),
                observed_producers: &observed,
                order: &mut order,
                occurrences: &mut occurrences,
                acceptances: &mut acceptances,
            },
            &mut scratch,
        );
        if pooled_only {
            assert_eq!(origins, [0, 1, 3, 4, 0, 2, 3, 4, 5]);
            // Both actual prefixes precede the resumed build. The revision
            // and first QA remain parallel, as do their outgoing suffixes.
            assert!(source.before(1, 4) && source.before(2, 4));
            assert!(!source.before(1, 2) && !source.before(2, 1));
            assert!(source.before(4, 5) && source.before(4, 6));
            assert!(!source.before(5, 6) && !source.before(6, 5));
            let witness = checked.unwrap();
            path.check_execution(&captures, &witness, &mut [], &mut scratch)
                .unwrap();
        } else {
            // The unchanged legacy fallback is still a candidate, but its
            // actor-local cut omits the other actor's required QA prefix.
            assert_eq!(origins, [0, 1, 0, 2, 3, 4, 3, 4, 5]);
            assert!(matches!(
                checked,
                Err(crate::InterpretationError::NoInterpretation)
            ));
        }
    }
}

#[test]
fn observed_seed_gives_nested_rolls_their_own_visit_counts() {
    let global = g::seq(
        g::seq(
            g::send::<0, 0, g::Msg<1, ()>>().roll(),
            g::send::<0, 0, g::Msg<2, ()>>(),
        )
        .roll(),
        g::send::<0, 0, g::Msg<3, ()>>(),
    );
    let snapshot = tap::projected(&project::<0>(&global)).collect::<Vec<_>>();
    let rolls = snapshot
        .iter()
        .filter(|row| {
            row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1 && row.arg1() & 3 == 0
        })
        .map(|row| row.causal_key())
        .collect::<Vec<_>>();
    let &[outer, inner] = rolls.as_slice() else {
        panic!("expected the outer and nested rolls");
    };
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    for (resets, expected, separate_producers) in [
        ([inner, outer], [0, 0, 1, 0, 1, 2], false),
        ([outer, inner], [0, 1, 0, 0, 1, 2], false),
        ([inner, outer], [0, 0, 1, 0, 1, 2], true),
        ([outer, inner], [0, 1, 0, 0, 1, 2], true),
    ] {
        let observations = core::array::from_fn::<_, 2, _>(|i| {
            let mut bytes = [0; 16];
            let ordinal = if separate_producers { 0 } else { i as u32 };
            bytes[..4].copy_from_slice(&ordinal.to_be_bytes());
            bytes[4..6].copy_from_slice(&tap::SCOPE_REENTRY.to_be_bytes());
            bytes[8..12].copy_from_slice(&17u32.to_be_bytes());
            bytes[12..14].copy_from_slice(&resets[i].to_be_bytes());
            TapEvent::from(bytes)
        });
        let captures = if separate_producers {
            observations
                .each_ref()
                .map(|record| crate::Capture::new(core::slice::from_ref(record), Some(1)).unwrap())
                .to_vec()
        } else {
            vec![crate::Capture::new(&observations, Some(2)).unwrap()]
        };
        let mut steps = [Unfold::Source; 32];
        let mut workspace = [0; 8 * 32];
        let size = generate::observed_seed(
            protocol,
            (&captures, observations.iter()),
            17,
            false,
            &mut steps,
            &mut workspace,
            &mut [0; 32],
        )
        .expect("observed resets suggest a source unfolding");
        let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps[..size])];
        let unfolded = protocol.unfolding(&steps[..size], &mut proof).unwrap();
        let origins = (0..unfolded.event_count())
            .map(|event| unfolded.origin(event).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(origins, expected);
    }
}

#[test]
fn observed_roll_visits_cross_a_partly_completed_continuation() {
    use crate::{Acceptance, Capture, ExecutionStorage, RecordId};

    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>().roll(),
        g::seq(
            g::send::<7, 7, g::Msg<2, ()>>(),
            g::send::<7, 7, g::Msg<3, ()>>(),
        ),
    );
    let snapshot = tap::projected(&project::<7>(&global)).collect::<Vec<_>>();
    let roll = snapshot
        .iter()
        .find(|r| r.id() == tap::PROJECTED_SCOPE && r.causal_key() >> 13 == 1)
        .unwrap()
        .causal_key();
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    // Finish the first continuation operation, resume twice, then finish its sibling.
    let mut records = Vec::new();
    for (reset, origin) in [
        (false, 0),
        (true, 0),
        (false, 1),
        (true, 0),
        (true, 0),
        (false, 2),
    ] {
        for kind in [tap::SCOPE_REENTRY, tap::ENDPOINT_SEND] {
            if kind == tap::SCOPE_REENTRY && !reset {
                continue;
            }
            let (key, arg) = if kind == tap::SCOPE_REENTRY {
                (0x0707, u32::from(roll) << 16 | origin)
            } else {
                let lane = (snapshot[2 + origin as usize].arg0() >> 8) as u8;
                (0x0701, 7 << 24 | u32::from(lane) << 16 | origin)
            };
            let mut bytes = [0; 16];
            bytes[..4].copy_from_slice(&(records.len() as u32).to_be_bytes());
            bytes[4..8].copy_from_slice(&(u32::from(kind) << 16 | key).to_be_bytes());
            bytes[8..12].copy_from_slice(&1u32.to_be_bytes());
            bytes[12..].copy_from_slice(&arg.to_be_bytes());
            records.push(TapEvent::from(bytes));
        }
    }
    let captures = [Capture::new(&records, Some(records.len() as u32)).unwrap()];
    let mut steps = [Unfold::Source; 32];
    let mut proof = [0; 5 * 32];
    let size = generate::observed_seed(
        protocol,
        (&captures, captures[0].records().iter()),
        1,
        false,
        &mut steps,
        &mut [0; 8 * 32],
        &mut proof,
    )
    .unwrap();
    let source = protocol.unfolding(&steps[..size], &mut proof).unwrap();
    assert_eq!(source.event_count(), 6);
    let mut slots = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut slots).unwrap();
    let empty = RecordId {
        producer: 0,
        ordinal: 0,
    };
    let mut order = vec![empty; records.len()];
    let mut occurrences = vec![None; records.len()];
    let mut acceptances: [Acceptance; 0] = [];
    let mut scratch = vec![0; path.interpretation_workspace_len(&captures).unwrap()];
    let observed = vec![0; records.len()];
    let witness = path
        .interpret(
            &captures,
            ExecutionStorage {
                prospective_unfolding: &mut [],
                session: 1,
                observed_producers: &observed,
                order: &mut order,
                occurrences: &mut occurrences,
                acceptances: &mut acceptances,
            },
            &mut scratch,
        )
        .unwrap();
    path.check_execution(&captures, &witness, &mut [], &mut scratch)
        .unwrap();
}

fn local_commit(
    records: &mut Vec<TapEvent>,
    snapshot: &[TapEvent],
    actor: u8,
    origin: u16,
    reset: Option<u16>,
) {
    for kind in [tap::SCOPE_REENTRY, tap::ENDPOINT_SEND] {
        if kind == tap::SCOPE_REENTRY && reset.is_none() {
            continue;
        }
        let mut bytes = [0; 16];
        bytes[..4].copy_from_slice(&(records.len() as u32).to_be_bytes());
        bytes[4..6].copy_from_slice(&kind.to_be_bytes());
        bytes[6] = actor;
        bytes[7] = if kind == tap::SCOPE_REENTRY { actor } else { 1 };
        bytes[8..12].copy_from_slice(&1u32.to_be_bytes());
        if kind == tap::SCOPE_REENTRY {
            bytes[12..14].copy_from_slice(&reset.unwrap().to_be_bytes());
        } else {
            bytes[12] = actor;
            bytes[13] = (snapshot[2 + usize::from(origin)].arg0() >> 8) as u8;
        }
        bytes[14..].copy_from_slice(&origin.to_be_bytes());
        records.push(TapEvent::from(bytes));
    }
}

#[test]
fn the_same_actor_alternates_two_adjacent_rolls() {
    use crate::{Capture, SourcePoint::Local};

    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>().roll(),
        g::send::<7, 7, g::Msg<2, ()>>().roll(),
    );
    let snapshot = tap::projected(&project::<7>(&global)).collect::<Vec<_>>();
    let scopes = snapshot
        .iter()
        .filter(|row| {
            row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1 && row.arg1() & 3 == 0
        })
        .map(|row| row.causal_key())
        .collect::<Vec<_>>();
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();

    for visits in [&[0, 1, 0, 1, 0, 1, 0][..], &[0, 0, 1, 0, 0, 1, 1, 0, 0][..]] {
        let mut records = Vec::new();
        for (i, &origin) in visits.iter().enumerate() {
            let reset = visits[..i]
                .contains(&origin)
                .then_some(scopes[usize::from(origin)]);
            local_commit(&mut records, &snapshot, 7, origin, reset);
        }
        let captures = [Capture::new(&records, Some(records.len() as u32)).unwrap()];
        let mut steps = [Unfold::Source; 48];
        let mut proof = [0; 5 * 48];
        let count = generate::observed_seed(
            protocol,
            (&captures, captures[0].records().iter()),
            1,
            false,
            &mut steps,
            &mut [0; 8 * 48],
            &mut proof,
        )
        .unwrap();
        let source = protocol.unfolding(&steps[..count], &mut proof).unwrap();
        let origins = (0..source.event_count())
            .map(|event| source.origin(event).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(origins, visits);
        assert!((1..origins.len()).all(|event| source.before(event - 1, event)));
        let mut path_storage = vec![0; source.path_workspace_len().unwrap()];
        let path = source.select(&[], &mut path_storage).unwrap();
        path.check_word(&(0..origins.len()).map(Local).collect::<Vec<_>>())
            .unwrap();
    }
}

#[test]
fn earlier_visits_stay_before_an_already_resumed_continuation() {
    use crate::{Capture, SourcePoint::Local};

    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>().roll(),
        g::seq(
            g::send::<7, 7, g::Msg<2, ()>>().roll(),
            g::send::<7, 7, g::Msg<3, ()>>(),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let scopes: Vec<_> = snapshot
        .iter()
        .filter(|e| {
            e.id() == tap::PROJECTED_SCOPE && e.causal_key() >> 13 == 1 && e.arg1() & 3 == 0
        })
        .map(|e| e.causal_key())
        .collect();
    let [left, right] = scopes[..] else {
        panic!("expected two rolls")
    };
    let mut records = Vec::new();
    let visits = [
        (0, None),
        (0, Some(left)),
        (0, Some(left)),
        (1, None),
        (0, Some(left)),
        (0, Some(left)),
        (1, Some(right)),
        (2, None),
    ];
    for (origin, reset) in visits {
        local_commit(&mut records, &snapshot, 7, origin, reset);
    }
    let captures = [Capture::new(&records, Some(records.len() as u32)).unwrap()];
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    let mut steps = [Unfold::Source; 32];
    let mut proof = [0; 5 * 32];
    let size = generate::observed_seed(
        protocol,
        (&captures, captures[0].records().iter()),
        1,
        false,
        &mut steps,
        &mut [0; 8 * 32],
        &mut proof,
    )
    .unwrap();
    let source = protocol.unfolding(&steps[..size], &mut proof).unwrap();
    let mut slots = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut slots).unwrap();
    // Observe the actual interleaving even when the proof puts repeated
    // bodies alongside their continuation and gives them earlier indices.
    let mut used = vec![false; source.event_count()];
    let mut word = Vec::new();
    for (origin, _) in visits {
        let at = (0..used.len())
            .find(|&at| !used[at] && source.origin(at) == Some(origin))
            .unwrap();
        used[at] = true;
        word.push(Local(at));
    }
    assert!(used.iter().all(|used| *used));
    path.check_word(&word).unwrap();
}

#[test]
fn nested_left_roll_resumes_after_the_enclosing_continuation() {
    use crate::{Capture, SourcePoint::Local};

    let global = g::seq(
        g::par(
            g::send::<7, 7, g::Msg<1, ()>>().roll(),
            g::send::<8, 8, g::Msg<2, ()>>(),
        ),
        g::send::<7, 7, g::Msg<3, ()>>(),
    );
    let snapshot = tap::projected(&project::<7>(&global)).collect::<Vec<_>>();
    let roll = snapshot
        .iter()
        .find(|row| row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1)
        .unwrap()
        .causal_key();
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    let mut records = vec![];
    local_commit(&mut records, &snapshot, 7, 0, None);
    local_commit(&mut records, &snapshot, 8, 1, None);
    local_commit(&mut records, &snapshot, 7, 2, None);
    local_commit(&mut records, &snapshot, 7, 0, Some(roll));
    let captures = [Capture::new(&records, Some(records.len() as u32)).unwrap()];
    let mut steps = [Unfold::Source; 24];
    let mut proof = [0; 5 * 24];
    let size = generate::observed_seed(
        protocol,
        (&captures, captures[0].records().iter()),
        1,
        false,
        &mut steps,
        &mut [0; 8 * 24],
        &mut proof,
    )
    .unwrap();
    let source = protocol.unfolding(&steps[..size], &mut proof).unwrap();
    let origins: Vec<_> = (0..source.event_count())
        .map(|event| source.origin(event).unwrap())
        .collect();
    assert_eq!(origins, [0, 1, 2, 0]);
    let mut path_storage = vec![0; source.path_workspace_len().unwrap()];
    source
        .select(&[], &mut path_storage)
        .unwrap()
        .check_word(&[Local(0), Local(1), Local(2), Local(3)])
        .unwrap();
}

#[test]
fn one_actor_revisits_the_roll_while_its_peer_finishes_the_continuation() {
    use crate::{Capture, SourcePoint::Local};

    let global = g::seq(
        g::par(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<8, 8, g::Msg<2, ()>>(),
        )
        .roll(),
        g::send::<8, 8, g::Msg<3, ()>>(),
    );
    let snapshot = tap::projected(&project::<7>(&global)).collect::<Vec<_>>();
    let roll = snapshot
        .iter()
        .find(|row| row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1)
        .unwrap()
        .causal_key();
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    for continuation_first in [false, true] {
        let mut records = Vec::new();
        let mut commit = |actor, origin, reentry: bool| {
            local_commit(
                &mut records,
                &snapshot,
                actor,
                origin,
                reentry.then_some(roll),
            );
        };
        commit(7, 0, false);
        commit(8, 1, false);
        if continuation_first {
            commit(8, 2, false);
        }
        commit(7, 0, true);
        commit(7, 0, true);
        if !continuation_first {
            commit(8, 2, false);
        }
        let captures = [Capture::new(&records, Some(records.len() as u32)).unwrap()];
        let mut steps = [Unfold::Source; 32];
        let mut proof = [0; 5 * 32];
        let size = generate::observed_seed(
            protocol,
            (&captures, captures[0].records().iter()),
            1,
            false,
            &mut steps,
            &mut [0; 8 * 32],
            &mut proof,
        )
        .unwrap();
        let source = protocol.unfolding(&steps[..size], &mut proof).unwrap();
        let origins: Vec<_> = (0..source.event_count())
            .map(|i| source.origin(i).unwrap())
            .collect();
        assert_eq!(origins, [0, 1, 2, 0, 1, 0, 1]);
        let mut slots = vec![0; source.path_workspace_len().unwrap()];
        let path = source.select(&[], &mut slots).unwrap();
        let word = if continuation_first {
            [Local(0), Local(1), Local(2), Local(3), Local(5)]
        } else {
            [Local(0), Local(1), Local(3), Local(5), Local(2)]
        };
        path.check_word(&word).unwrap();
    }
}

fn compare(snapshot: &[TapEvent], steps: &[Unfold]) {
    let mut source_storage = vec![0; Protocol::workspace_len(snapshot).unwrap()];
    let protocol = Protocol::new(snapshot, &mut source_storage).unwrap();
    let mut scratch = std::vec![0; Protocol::unfolding_workspace_len(steps)];
    let source = protocol.unfolding(steps, &mut scratch).unwrap();
    // A checked More's earlier child unfolds a roll. A nonempty child must
    // contain a first copy, independently of whether a caller enumerates it.
    for step in steps {
        if let Unfold::More([earlier, _]) = *step {
            assert!(matches!(
                source.step(earlier),
                Unfold::Source | Unfold::Once(_) | Unfold::More(_) | Unfold::Independent(_)
            ));
            if source.count(earlier) != 0 {
                let span = source.copy_range(earlier, 0).unwrap();
                assert_eq!(span[0], 0);
                assert!(0 < span[1] && span[1] <= source.count(earlier));
            }
        }
    }
    for first in 0..=source.event_count() {
        let mut left = Vec::new();
        source.contexts(first, |proof, base, _| {
            left.push((proof, base));
            true
        });
        for second in 0..=source.event_count() {
            let mut right = Vec::new();
            source.contexts(second, |proof, base, _| {
                right.push((proof, base));
                true
            });
            let expected = left.iter().copied().rfind(|at| right.contains(at));
            assert_eq!(
                source.common_context(first, second),
                expected,
                "common context for {first}/{second}, steps {steps:?}"
            );
            let mut shared = expected.is_some();
            for at in &left {
                assert_eq!(
                    shared,
                    right.contains(at),
                    "shared invocations form one prefix"
                );
                if Some(*at) == expected {
                    shared = false;
                }
            }
        }
    }
    for target in 0..=source.event_count() {
        let mut witnessed = false;
        for prior in 0..source.event_count() {
            for entered in 0..source.event_count() {
                let related = source.same_resumption(prior, target, entered);
                assert!(!related || source.resumption_target(target));
                witnessed |= related;
            }
        }
        assert_eq!(source.resumption_target(target), witnessed);
    }
    let mut parts = vec![usize::MAX; Layout::path_index_words(source.event_count()).unwrap()];
    let mut parents = vec![0; source.event_count()];
    let mut stack = vec![0; 2 * source.event_count()];
    source
        .index_source(&mut parts, &mut parents, &mut stack)
        .unwrap();
    let start = Layout::binary_words(source.event_count()).unwrap() + source.event_count();
    let order = &parts[start..start + source.event_count()];
    for event in 0..source.event_count() {
        source.contexts(event, |proof, base, local| {
            assert_eq!(order[source.leaf_position(proof, base, local)], event);
            true
        });
    }
    let mut actors = vec![0; 2 * source.event_count()];
    let mut selection = vec![0; source.path_workspace_len().unwrap()];
    let path = source
        .select_by(
            |_, _, _| Ok(false),
            |_, _| true,
            &mut actors,
            &parts,
            &mut selection,
            None,
        )
        .unwrap();
    for origin in 0..=Layout::checked(protocol).sources.len() {
        let expected: Vec<_> = (0..source.event_count())
            .filter(|&event| source.origin(event) == Some(origin as u16))
            .collect();
        assert_eq!(path.origin_events(origin as u16), expected);
        for first in 0..=source.event_count() {
            assert_eq!(
                path.next_origin_event(origin as u16, first),
                expected.iter().copied().find(|&event| event >= first)
            );
        }
    }
    for prior in 0..=source.event_count() {
        let mut left = Vec::new();
        source.contexts(prior, |proof, base, local| {
            left.push((proof, base, local));
            true
        });
        for target in 0..=source.event_count() {
            let mut right = Vec::new();
            source.contexts(target, |proof, base, _| {
                right.push((proof, base));
                true
            });
            let shared = left
                .iter()
                .rfind(|&&(proof, base, _)| right.contains(&(proof, base)));
            let mut expected = Vec::new();
            if let Some(&(common, _, _)) = shared
                && matches!(source.step(common), Unfold::Sequence(_))
            {
                let region = get(source.rows, common);
                let target_origin = usize::from(source.origin(target).unwrap());
                for &(proof, base, local) in &left {
                    let (earlier, body, copies) = match source.step(proof) {
                        Unfold::More([earlier, _]) => {
                            (earlier, get(source.rows, proof), Some(earlier))
                        }
                        Unfold::After { earlier, next, .. } => {
                            (earlier, get(source.rows, next), None)
                        }
                        _ => continue,
                    };
                    if !right.contains(&(proof, base))
                        && source.count(earlier) != 0
                        && local >= source.count(earlier)
                        && region.start <= body.start
                        && body.end <= region.end
                        && body.end <= target_origin
                        && target_origin < region.end
                        && Layout::checked(protocol).source_before(
                            protocol,
                            region,
                            body.end - 1 - region.start,
                            target_origin - region.start,
                        )
                    {
                        expected.push((proof, base, copies));
                    }
                }
            }
            let mut indexed = Vec::new();
            assert!(!path.earlier_rolls(prior, target, |proof, base, earlier| {
                indexed.push((proof, base, earlier));
                false
            }));
            expected.sort_unstable();
            indexed.sort_unstable();
            assert_eq!(
                indexed, expected,
                "prior rolls for {prior}/{target}, steps {steps:?}"
            );
            assert_eq!(
                path.earlier_rolls(prior, target, |_, _, _| true),
                !expected.is_empty()
            );
        }
    }
    for first in 0..=source.event_count() {
        for last in 0..=source.event_count() + 1 {
            let span = [first, last];
            let reference = source.kind(span).and_then(|kind| {
                if kind == NodeKind::Message {
                    return Some((kind, last));
                }
                (first + 1..last)
                    .find(|&split| {
                        source.kind([first, split]).is_some()
                            && source.kind([split, last]).is_some()
                    })
                    .map(|split| (kind, split))
            });
            assert_eq!(
                source.parts(span),
                reference,
                "span {span:?}, steps {steps:?}"
            );
            if reference.is_some() {
                assert_eq!(
                    source.indexed_parts(span, &parts),
                    reference,
                    "indexed span {span:?}, steps {steps:?}"
                );
            }
        }
    }
}

#[test]
fn structural_splits_match_full_cut_enumeration_across_all_unfolding_constructors() {
    let global = g::seq(
        g::par(
            g::send::<0, 0, g::Msg<1, ()>>(),
            g::send::<0, 0, g::Msg<2, ()>>(),
        ),
        g::route(
            g::send::<0, 0, g::Msg<3, ()>>(),
            g::send::<0, 0, g::Msg<4, ()>>(),
        ),
    )
    .roll();
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    compare(&snapshot, &[Unfold::Source]);
    compare(
        &snapshot,
        &[
            Unfold::Source,
            Unfold::Source,
            Unfold::Parallel([0, 1]),
            Unfold::Source,
            Unfold::Source,
            Unfold::Choice([3, 4]),
            Unfold::Sequence([2, 5]),
            Unfold::Once(6),
            Unfold::More([7, 6]),
        ],
    );
    let global = g::par(
        g::send::<0, 1, g::Msg<1, ()>>(),
        g::send::<2, 3, g::Msg<2, ()>>(),
    )
    .roll();
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    compare(
        &snapshot,
        &[
            Unfold::Source,
            Unfold::Once(0),
            Unfold::More([1, 0]),
            Unfold::Source,
            Unfold::Once(3),
            Unfold::Independent([2, 4]),
        ],
    );
    let global = g::seq(
        g::send::<0, 0, g::Msg<1, ()>>().roll(),
        g::seq(
            g::send::<0, 0, g::Msg<2, ()>>().roll(),
            g::send::<0, 0, g::Msg<3, ()>>(),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let rolls: Vec<_> = snapshot
        .iter()
        .filter(|row| {
            row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1 && row.arg1() == 0
        })
        .map(|row| row.causal_key())
        .collect();
    compare(
        &snapshot,
        &[
            Unfold::Source,
            Unfold::Once(0),
            Unfold::More([1, 0]),
            Unfold::Source,
            Unfold::Once(3),
            Unfold::More([4, 3]),
            Unfold::Source,
            Unfold::Sequence([5, 6]),
            Unfold::Sequence([2, 7]),
        ],
    );
    for inner_before in [false, true] {
        for outer_before in [false, true] {
            let inner = if inner_before {
                Unfold::Before {
                    retained: rolls[1],
                    earlier: 5,
                    next: 3,
                    focus: [1, 2],
                }
            } else {
                Unfold::Alongside {
                    retained: rolls[1],
                    earlier: 5,
                    next: 3,
                    focus: [1, 2],
                }
            };
            let outer = if outer_before {
                Unfold::Before {
                    retained: rolls[0],
                    earlier: 7,
                    next: 1,
                    focus: [2, 4],
                }
            } else {
                Unfold::Alongside {
                    retained: rolls[0],
                    earlier: 7,
                    next: 1,
                    focus: [2, 4],
                }
            };
            compare(
                &snapshot,
                &[
                    Unfold::Source,
                    Unfold::Once(0),
                    Unfold::Source,
                    Unfold::Once(2),
                    Unfold::Source,
                    Unfold::Sequence([3, 4]),
                    inner,
                    Unfold::Sequence([1, 6]),
                    outer,
                ],
            );
        }
    }
    compare(
        &snapshot,
        &[
            Unfold::Source,
            Unfold::Once(0),
            Unfold::Source,
            Unfold::Sequence([1, 2]),
            Unfold::After {
                retained: rolls[0],
                earlier: 3,
                next: 0,
            },
        ],
    );
    let nested = g::seq(
        g::seq(
            g::send::<0, 0, g::Msg<1, ()>>().roll(),
            g::send::<0, 0, g::Msg<2, ()>>(),
        )
        .roll(),
        g::send::<0, 0, g::Msg<3, ()>>(),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&nested)).collect();
    compare(
        &snapshot,
        &[
            Unfold::Source,
            Unfold::Once(0),
            Unfold::More([1, 0]),
            Unfold::Source,
            Unfold::Sequence([2, 3]),
            Unfold::Once(4),
            Unfold::More([5, 4]),
            Unfold::Source,
            Unfold::Sequence([6, 7]),
        ],
    );
}

#[test]
fn original_scope_scan_matches_raw_order_for_all_literal_pairs() {
    let nested = g::seq(
        g::send::<0, 0, g::Msg<1, ()>>(),
        g::seq(
            g::par(
                g::route(
                    g::seq(
                        g::send::<0, 0, g::Msg<2, ()>>(),
                        g::send::<0, 0, g::Msg<3, ()>>(),
                    ),
                    g::send::<0, 0, g::Msg<4, ()>>(),
                )
                .roll()
                .allow_empty(),
                g::seq(
                    g::send::<0, 0, g::Msg<5, ()>>(),
                    g::par(
                        g::send::<0, 0, g::Msg<6, ()>>(),
                        g::send::<0, 0, g::Msg<7, ()>>(),
                    )
                    .roll(),
                ),
            ),
            g::send::<0, 0, g::Msg<8, ()>>(),
        ),
    )
    .roll();
    let sources: [Vec<_>; 3] = [
        tap::projected(&project::<0>(&g::send::<0, 0, g::Msg<9, ()>>())).collect(),
        tap::projected(&project::<0>(&g::seq(
            g::send::<0, 0, g::Msg<10, ()>>(),
            g::send::<0, 0, g::Msg<11, ()>>(),
        )))
        .collect(),
        tap::projected(&project::<0>(&nested)).collect(),
    ];
    for snapshot in sources {
        let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
        let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
        let layout = Layout::checked(protocol);
        let region = Region {
            start: 0,
            end: layout.sources.len(),
            first: 0,
            last: layout.scopes.len(),
            rolled: false,
        };
        // Include backward/equal queries and both sides of the range boundary.
        // The oracle is the unchanged recursive decoder used by Unfolded.
        let positions: Vec<_> = (0..=layout.sources.len() + 2).chain([usize::MAX]).collect();
        for &first in &positions {
            for &second in &positions {
                assert_eq!(
                    protocol.original_before(first, second),
                    layout.source_before(protocol, region, first, second),
                    "original source pair ({first}, {second})"
                );
            }
        }
    }
}
