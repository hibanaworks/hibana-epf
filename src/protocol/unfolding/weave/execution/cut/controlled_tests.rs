//! Pure source/prefix conformance, not Endpoint producer captures.
extern crate std;
use super::*;
use crate::{Protocol, Unfold};
use hibana::{
    Endpoint, g,
    runtime::{
        program::project,
        tap::{self, TapEvent},
    },
};
use std::{vec, vec::Vec};

type Loan<'r, const ROLE: u8> = g::Msg<47, Endpoint<'r, ROLE>>;
type Body = g::Seq<g::Send<10, 11, g::Msg<100, u32>>, g::Send<11, 12, g::Msg<101, u32>>>;
type Bootstrap = g::Seq<
    g::Send<20, 0, Loan<'static, 10>>,
    g::Seq<g::Send<21, 1, Loan<'static, 11>>, g::Send<22, 0, Loan<'static, 12>>>,
>;
type Returns = g::Par<g::Send<1, 21, Loan<'static, 11>>, g::Send<0, 22, Loan<'static, 12>>>;
type Stop = g::Send<0, 11, g::Msg<102, i32>>;
type HeadReturn = g::Send<0, 20, Loan<'static, 10>>;
type Steps = g::Seq<Bootstrap, g::Seq<g::Roll<Body>, g::Seq<HeadReturn, g::Seq<Stop, Returns>>>>;
type UncontrolledParallelSteps =
    g::Seq<Bootstrap, g::Seq<g::Roll<Body>, g::Seq<g::Par<HeadReturn, Stop>, Returns>>>;
type ParallelSignal = g::Send<0, 11, g::Msg<103, i32>>;
type ParallelSteps = g::Seq<
    Bootstrap,
    g::Seq<g::Roll<Body>, g::Seq<g::Par<HeadReturn, ParallelSignal>, g::Seq<Stop, Returns>>>,
>;

fn with_nullable_model(
    mut records: Vec<TapEvent>,
    check: impl FnOnce(SourcePath<'_, '_, '_>, u16),
) {
    let rewrite = |row: TapEvent, offset: usize, value: u32| {
        let mut bytes: [u8; 16] = row.into();
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        TapEvent::from(bytes)
    };
    records[0] = rewrite(records[0], 0, (records[0].ts() & 0x10000) | 2);
    let mut body = None;
    for row in &records {
        if row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1 && row.arg1() & 3 == 0 {
            assert!(body.replace(row.causal_key()).is_none());
        }
    }
    let body = body.unwrap();
    for row in &mut records {
        if row.id() == tap::PROJECTED_SCOPE && row.causal_key() == body {
            *row = rewrite(*row, 12, row.arg1() | 8);
        }
    }
    let mut protocol_space = vec![0; Protocol::workspace_len(&records).unwrap()];
    let protocol = Protocol::new(&records, &mut protocol_space).unwrap();
    let steps = [Unfold::Source];
    let mut proof_space = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof_space).unwrap();
    let mut path_space = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut path_space).unwrap();
    check(path, body);
}

fn original_source(parallel_retirement: bool) -> Vec<TapEvent> {
    let bootstrap = g::seq(
        g::send::<20, 0, Loan<10>>(),
        g::seq(g::send::<21, 1, Loan<11>>(), g::send::<22, 0, Loan<12>>()),
    );
    let body = g::seq(
        g::send::<10, 11, g::Msg<100, u32>>(),
        g::send::<11, 12, g::Msg<101, u32>>(),
    )
    .roll();
    let head = g::send::<0, 20, Loan<10>>();
    let stop = g::send::<0, 11, g::Msg<102, i32>>();
    let returns = g::par(g::send::<1, 21, Loan<11>>(), g::send::<0, 22, Loan<12>>());
    if parallel_retirement {
        let signal = g::send::<0, 11, g::Msg<103, i32>>();
        let source: g::Program<ParallelSteps> = g::seq(
            bootstrap,
            g::seq(body, g::seq(g::par(head, signal), g::seq(stop, returns))),
        );
        tap::projected(&project::<0>(&source)).collect()
    } else {
        let source: g::Program<Steps> =
            g::seq(bootstrap, g::seq(body, g::seq(head, g::seq(stop, returns))));
        tap::projected(&project::<0>(&source)).collect()
    }
}

fn uncontrolled_parallel_problem() -> Option<g::ProjectionDiagnostic> {
    let bootstrap = g::seq(
        g::send::<20, 0, Loan<10>>(),
        g::seq(g::send::<21, 1, Loan<11>>(), g::send::<22, 0, Loan<12>>()),
    );
    let body = g::seq(
        g::send::<10, 11, g::Msg<100, u32>>(),
        g::send::<11, 12, g::Msg<101, u32>>(),
    )
    .roll();
    let head = g::send::<0, 20, Loan<10>>();
    let stop = g::send::<0, 11, g::Msg<102, i32>>();
    let returns = g::par(g::send::<1, 21, Loan<11>>(), g::send::<0, 22, Loan<12>>());
    let source: g::Program<UncontrolledParallelSteps> =
        g::seq(bootstrap, g::seq(body, g::seq(g::par(head, stop), returns)));
    // Preserve the original constructor refusal; do not manufacture a
    // projection of the source that failed terminal-admission01.
    g::diagnose(&source)
}

#[test]
fn the_same_relay_needs_actual_head_departure_and_the_prior_sender_cut() {
    with_nullable_model(original_source(false), |path, body| {
        assert_eq!(
            geometry(path, body, 11, 7, 6),
            Ok(Some(Geometry {
                coordinator: 0,
                receiver: 1
            }))
        );
        assert_eq!(geometry(path, body, 12, 8, 6), Ok(None));
        // Explicit model predicates, never invented producer records.
        let absent = |_| false;
        let actual_head = |point| point == SourcePoint::Sent(5);
        assert_eq!(
            sender_failure(path, SourcePoint::Accepted(6), &absent, |_, _| true),
            Some(11)
        );
        assert_eq!(
            sender_failure(path, SourcePoint::Accepted(6), &actual_head, |_, _| false),
            Some(11)
        );
        assert_eq!(
            sender_failure(
                path,
                SourcePoint::Accepted(6),
                &actual_head,
                |scope, owner| { scope == body && owner == 0 }
            ),
            None
        );
        assert_eq!(
            sender_failure(path, SourcePoint::Sent(6), &absent, |_, _| false),
            None
        );
        assert!(!received(
            path,
            body,
            11,
            7,
            [SourcePoint::Accepted(6)].into_iter()
        ));
        assert!(!received(
            path,
            body,
            11,
            7,
            [SourcePoint::Sent(6)].into_iter()
        ));
        assert!(received(
            path,
            body,
            11,
            7,
            [SourcePoint::Received(6)].into_iter()
        ));
        assert!(!received(
            path,
            body,
            12,
            8,
            [SourcePoint::Received(6)].into_iter()
        ));
    });
}

#[test]
fn an_independent_parallel_wire_cannot_borrow_the_later_real_relay() {
    assert_eq!(
        uncontrolled_parallel_problem().map(|diagnostic| diagnostic.problem),
        Some(g::ProjectionProblem::ReentryResourceKnowledge)
    );
    with_nullable_model(original_source(true), |path, body| {
        assert!(!original::hard_edge(path, 5, 6));
        assert!(original::hard_edge(path, 5, 7));
        assert_eq!(geometry(path, body, 11, 8, 6), Ok(None));
        assert_eq!(
            geometry(path, body, 11, 8, 7),
            Ok(Some(Geometry {
                coordinator: 0,
                receiver: 1
            }))
        );
        assert!(!received(
            path,
            body,
            11,
            8,
            [SourcePoint::Received(6)].into_iter()
        ));
        assert!(received(
            path,
            body,
            11,
            8,
            [SourcePoint::Received(7)].into_iter()
        ));
    });
}
