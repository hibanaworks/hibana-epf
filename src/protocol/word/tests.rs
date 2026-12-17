extern crate std;
use super::*;
use crate::protocol::{Protocol, Unfold};
use hibana::{
    g,
    runtime::{program::project, tap},
};
use std::{vec, vec::Vec};

#[test]
fn a_before_graft_preserves_the_completed_receivers_incoming_continuation() {
    let global = g::seq(
        g::send::<0, 1, g::Msg<1, ()>>().roll(),
        g::seq(
            g::send::<2, 1, g::Msg<2, ()>>(),
            g::send::<1, 2, g::Msg<3, ()>>(),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<1>(&global)).collect();
    let retained = snapshot
        .iter()
        .find(|row| row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1)
        .unwrap()
        .causal_key();
    let mut protocol_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut protocol_storage).unwrap();
    let steps = [
        Unfold::Source,
        Unfold::Once(0),
        Unfold::Source,
        Unfold::Sequence([1, 2]),
        Unfold::Before {
            retained,
            earlier: 3,
            next: 1,
            focus: [1, 3],
        },
    ];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut storage = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut storage).unwrap();
    use SourcePoint::{Accepted as A, Received as R, Sent as S};
    // Actor 1 completed the retained visit. Actor 2 accepted and published
    // its continuation before actor 0 resumed that roll. The late receipt
    // keeps the completed visit, while a new outgoing reply still waits.
    let mut history = vec![A(0), S(0), R(0), A(2), S(2), A(1), S(1)];
    path.check_word(&history).unwrap();
    assert!(path.completed_incoming_visit(1, 2, 1, |point| history.contains(&point)));
    assert!(!path.completed_incoming_visit(1, 2, 255, |point| history.contains(&point)));
    assert!(!path.completed_incoming_visit(1, 2, 1, |point| {
        point != R(0) && history.contains(&point)
    }));
    let mut query = vec![0; path.query_workspace_len().unwrap()];
    assert!(path.query_from_word(history.iter().copied(), (R(2), 1), &mut query));
    history.push(R(2));
    path.check_word(&history).unwrap();
    assert!(!path.query_from_word(history.iter().copied(), (A(3), 1), &mut query));
    assert!(matches!(
        path.check_word(&[history.clone(), vec![A(3)]].concat()),
        Err(WordError::Predecessor { prior: R(1), .. })
    ));
    history.extend([R(1), A(3), S(3), R(3)]);
    path.check_word(&history).unwrap();
}

#[test]
fn graft_completion_cannot_borrow_another_enclosing_visits_receipts() {
    let global = g::seq(
        g::send::<0, 1, g::Msg<1, ()>>().roll(),
        g::seq(
            g::send::<2, 1, g::Msg<2, ()>>(),
            g::send::<1, 2, g::Msg<3, ()>>(),
        ),
    )
    .roll();
    let snapshot: Vec<_> = tap::projected(&project::<1>(&global)).collect();
    let mut protocol_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut protocol_storage).unwrap();
    let retained = snapshot
        .iter()
        .find(|row| {
            row.id() == tap::PROJECTED_SCOPE
                && row.causal_key() >> 13 == 1
                && protocol
                    .scope(row.causal_key())
                    .is_some_and(|scope| scope.end == 1)
        })
        .unwrap()
        .causal_key();
    let steps = [
        Unfold::Source,
        Unfold::Once(0),
        Unfold::Source,
        Unfold::Sequence([1, 2]),
        Unfold::Before {
            retained,
            earlier: 3,
            next: 1,
            focus: [1, 3],
        },
        Unfold::Once(3),
        Unfold::More([5, 4]),
    ];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut storage = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut storage).unwrap();
    use SourcePoint::{Accepted as A, Received as R, Sent as S};
    let mut history = vec![
        A(0),
        S(0),
        R(0),
        A(1),
        S(1),
        R(1),
        A(2),
        S(2),
        R(2),
        A(3),
        S(3),
        A(5),
        S(5),
        A(4),
        S(4),
    ];
    path.check_word(&history).unwrap();
    assert!(!path.completed_incoming_visit(4, 5, 1, |point| history.contains(&point)));
    assert!(matches!(
        path.check_word(&[history.clone(), vec![R(5)]].concat()),
        Err(WordError::Predecessor { prior: R(3), .. })
    ));
    history.push(R(3));
    assert!(path.completed_incoming_visit(4, 5, 1, |point| history.contains(&point)));
    history.extend([R(5), R(4), A(6), S(6), R(6)]);
    path.check_word(&history).unwrap();
}

#[test]
fn completed_roll_receipts_allow_a_late_incoming_continuation_but_not_a_new_send() {
    use SourcePoint::{Accepted as A, Received as R, Sent as S};
    type FileLoan<'a> = g::Msg<10, hibana::Endpoint<'a, 33>>;
    type ControlLoan<'a> = g::Msg<11, hibana::Endpoint<'a, 5>>;
    let global = g::seq(
        g::send::<0, 1, FileLoan>(),
        g::seq(
            g::seq(
                g::send::<5, 1, g::Msg<1, ()>>(),
                g::send::<1, 33, g::Msg<2, ()>>(),
            )
            .roll(),
            g::seq(
                g::send::<6, 2, ControlLoan>(),
                g::seq(
                    g::send::<2, 1, g::Msg<3, ()>>(),
                    g::send::<1, 2, g::Msg<4, ()>>(),
                ),
            ),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<1>(&global)).collect();
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    let steps = [
        Unfold::Source,
        Unfold::Source,
        Unfold::Once(1),
        Unfold::More([2, 1]),
        Unfold::Source,
        Unfold::Sequence([3, 4]),
        Unfold::Sequence([0, 5]),
    ];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut actors = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut actors).unwrap();
    let mut history = vec![
        A(0),
        S(0),
        R(0),
        A(1),
        S(1),
        R(1),
        A(2),
        S(2),
        R(2),
        A(3),
        S(3),
        A(5),
        S(5),
        R(5),
        A(6),
        S(6),
        R(3),
        A(4),
        S(4),
    ];
    path.check_word(&history).unwrap();
    let complete = |point| history.contains(&point);
    assert!(path.completed_incoming_visit(4, 6, 1, complete));
    for missing in [R(1), S(2), R(2)] {
        assert!(
            !path
                .completed_incoming_visit(4, 6, 1, |point| { point != missing && complete(point) }),
            "{missing:?} must have committed in the earlier visit"
        );
    }
    assert!(!path.completed_incoming_visit(4, 6, 255, complete));
    assert!(!path.completed_incoming_visit(2, 6, 1, complete));
    assert!(!path.completed_incoming_visit(3, 4, 1, complete));
    let mut query = vec![0; path.query_workspace_len().unwrap()];
    assert!(path.query_from_word(history.iter().copied(), (R(6), 1), &mut query));
    history.push(R(6));
    path.check_word(&history).unwrap();
    assert!(!path.query_from_word(history.iter().copied(), (A(7), 1), &mut query));
    assert!(matches!(
        path.check_word(&[history.clone(), vec![A(7)]].concat()),
        Err(WordError::Predecessor { prior: R(4), .. })
    ));
    history.extend([R(4), A(7), S(7), R(7)]);
    path.check_word(&history).unwrap();
}

#[test]
fn a_nested_after_visit_preserves_a_completed_actors_older_receipt() {
    let inner = g::seq(
        g::send::<0, 1, g::Msg<1, ()>>().roll(),
        g::send::<2, 3, g::Msg<2, ()>>(),
    )
    .roll();
    let global = g::seq(inner, g::send::<2, 1, g::Msg<3, ()>>());
    let snapshot: Vec<_> = tap::projected(&project::<1>(&global)).collect();
    let mut protocol_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut protocol_storage).unwrap();
    let retained = snapshot
        .iter()
        .find(|row| {
            row.id() == tap::PROJECTED_SCOPE
                && row.causal_key() >> 13 == 1
                && protocol
                    .scope(row.causal_key())
                    .is_some_and(|scope| scope.end == 1)
        })
        .unwrap()
        .causal_key();
    let steps = [
        Unfold::Source,
        Unfold::Source,
        Unfold::Sequence([0, 1]),
        Unfold::Source,
        Unfold::After {
            retained,
            earlier: 2,
            next: 3,
        },
        Unfold::Once(4),
        Unfold::Source,
        Unfold::Sequence([5, 6]),
    ];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    assert!(source.has_earlier_visits());
    let mut storage = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut storage).unwrap();
    use SourcePoint::{Accepted as A, Received as R, Sent as S};
    let mut history = vec![A(0), S(0), A(1), S(1), R(1), A(2), S(2), A(3), S(3)];
    assert!(!path.completed_incoming_visit(2, 3, 1, |point| history.contains(&point)));
    history.insert(2, R(0));
    assert!(!path.completed_incoming_visit(2, 3, 2, |point| history.contains(&point)));
    assert!(path.completed_incoming_visit(2, 3, 1, |point| history.contains(&point)));
    let mut query = vec![0; path.query_workspace_len().unwrap()];
    assert!(path.query_from_word(history.iter().copied(), (R(3), 1), &mut query));
    history.push(R(3));
    path.check_word(&history).unwrap();
}

#[test]
fn a_reply_uses_the_received_continuation_until_its_actor_reenters() {
    let body = g::seq(
        g::send::<0, 0, g::Msg<1, ()>>(),
        g::seq(
            g::send::<0, 1, g::Msg<2, ()>>(),
            g::send::<1, 0, g::Msg<3, ()>>(),
        ),
    );
    let inner = g::seq(body.roll(), g::send::<2, 2, g::Msg<4, ()>>()).roll();
    let global = g::seq(
        inner,
        g::seq(
            g::send::<2, 1, g::Msg<5, ()>>(),
            g::send::<1, 3, g::Msg<6, ()>>(),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<1>(&global)).collect();
    let mut source_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut source_storage).unwrap();
    let retained = snapshot
        .iter()
        .find(|row| {
            row.id() == tap::PROJECTED_SCOPE
                && row.causal_key() >> 13 == 1
                && protocol
                    .scope(row.causal_key())
                    .is_some_and(|scope| scope.end == 3)
        })
        .unwrap()
        .causal_key();
    let steps = [
        Unfold::Source,
        Unfold::Source,
        Unfold::Sequence([0, 1]),
        Unfold::Source,
        Unfold::After {
            retained,
            earlier: 2,
            next: 3,
        },
        Unfold::Once(4),
        Unfold::Source,
        Unfold::Sequence([5, 6]),
    ];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut workspace = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut workspace).unwrap();
    use SourcePoint::{Accepted as A, Local as L, Received as R, Sent as S};
    let before_close = [L(0), A(1), S(1), R(1), A(2), S(2), R(2), L(3), L(4)];
    let mut query = vec![0; path.query_workspace_len().unwrap()];
    for entering in [false, true] {
        let mut history = before_close.to_vec();
        if entering {
            history.extend([A(5), S(5), R(5)]);
        }
        history.extend([A(7), S(7)]);
        assert!(!path.query_from_word(history.iter().copied(), (A(8), 1), &mut query));
        history.push(R(7));
        path.check_word(&history).unwrap();
        assert_eq!(
            path.query_from_word(history.iter().copied(), (A(8), 1), &mut query),
            !entering,
        );
        if entering {
            history.push(A(8));
            assert!(matches!(
                path.check_word(&history),
                Err(WordError::Predecessor { prior: S(6), .. })
            ));
        } else {
            history.extend([A(8), S(8), R(8)]);
            path.check_word(&history).unwrap();
        }
    }
}

#[test]
fn completion_credit_cannot_cross_an_enclosing_visit() {
    let global = g::seq(
        g::send::<1, 0, g::Msg<1, ()>>().roll(),
        g::send::<1, 0, g::Msg<2, ()>>(),
    )
    .roll();
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    let steps = [
        Unfold::Source,
        Unfold::Once(0),
        Unfold::More([1, 0]),
        Unfold::Source,
        Unfold::Sequence([2, 3]),
        Unfold::Once(4),
        Unfold::More([5, 4]),
    ];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut storage = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut storage).unwrap();
    let old = |point| matches!(point, SourcePoint::Sent(0) | SourcePoint::Received(0));
    assert!(path.completed_incoming_visit(1, 2, 0, old));
    assert!(!path.completed_incoming_visit(1, 5, 0, old));
    assert!(!path.completed_incoming_visit(4, 5, 0, old));
    let current = |point| matches!(point, SourcePoint::Sent(3) | SourcePoint::Received(3));
    assert!(path.completed_incoming_visit(4, 5, 0, current));
}

#[test]
fn indexed_query_preconditions_match_direct_membership_for_every_small_word() {
    let global = g::seq(
        g::send::<0, 1, g::Msg<1, ()>>(),
        g::send::<0, 0, g::Msg<2, ()>>(),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&[Unfold::Source])];
    let source = protocol.unfolding(&[Unfold::Source], &mut proof).unwrap();
    let mut actors = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut actors).unwrap();
    let points: Vec<_> = (0..2)
        .flat_map(|event| {
            [
                SourcePoint::Accepted(event),
                SourcePoint::Sent(event),
                SourcePoint::Received(event),
                SourcePoint::Local(event),
            ]
        })
        .collect();
    for subset in 0..1usize << points.len() {
        let word: Vec<_> = points
            .iter()
            .enumerate()
            .filter_map(|(i, &point)| (subset & (1 << i) != 0).then_some(point))
            .collect();
        for history in [
            word.clone(),
            word.iter().rev().chain(&word).copied().collect(),
        ] {
            let mut prefix = [0usize; 3];
            for point in &history {
                prefix[point.event()] |= point.bit();
            }
            for event in 0..prefix.len() {
                for point in [
                    SourcePoint::Accepted(event),
                    SourcePoint::Sent(event),
                    SourcePoint::Received(event),
                    SourcePoint::Local(event),
                ] {
                    let finish = if matches!(point, SourcePoint::Accepted(_)) {
                        SourcePoint::Sent(event)
                    } else {
                        point
                    };
                    let reference = !history.contains(&finish)
                        && (!matches!(point, SourcePoint::Sent(_) | SourcePoint::Received(_))
                            || history.contains(&SourcePoint::Accepted(event)));
                    assert_eq!(
                        point.query_preconditions(|prior| history.contains(&prior)),
                        reference
                    );
                    assert_eq!(
                        point.query_preconditions(|prior| prefix[prior.event()] & prior.bit() != 0),
                        reference,
                        "query={point:?} history={history:?}"
                    );
                    assert_eq!(
                        path.check_next(
                            history.iter().copied(),
                            (point, history.len()),
                            |prior| prefix[prior.event()] & prior.bit() != 0,
                            &mut RootedMemo::new(path.unfolding().protocol()),
                        ),
                        path.check_next(
                            history.iter().copied(),
                            (point, history.len()),
                            |prior| history.contains(&prior),
                            &mut RootedMemo::new(path.unfolding().protocol()),
                        ),
                        "source word/error correspondence query={point:?} history={history:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn impossible_directions_and_fixed_actors_reject_before_choice_search() {
    let global = g::seq(
        g::send::<0, 1, g::Msg<1, ()>>(),
        g::seq(
            g::route(
                g::send::<0, 1, g::Msg<2, ()>>(),
                g::send::<0, 1, g::Msg<3, ()>>(),
            )
            .resolve::<77>(),
            g::send::<0, 0, g::Msg<4, ()>>(),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&[Unfold::Source])];
    let source = protocol.unfolding(&[Unfold::Source], &mut proof).unwrap();
    let mut actors = vec![0; source.path_workspace_len().unwrap()];
    let path = source
        .select(
            &[crate::RouteChoice {
                span: [1, 3],
                right: false,
            }],
            &mut actors,
        )
        .unwrap();
    for event in 0..4 {
        for point in [
            SourcePoint::Local(event),
            SourcePoint::Accepted(event),
            SourcePoint::Sent(event),
            SourcePoint::Received(event),
        ] {
            for actor in [0, 1, 255] {
                if path
                    .point_binding(point)
                    .is_none_or(|(_, fixed)| fixed != u32::from(actor))
                {
                    // An impossible direction or constant actor cannot be fixed
                    // by changing thousands of unrelated future route choices.
                    assert!(!path.query_from_word(core::iter::empty(), (point, actor), &mut []));
                }
            }
        }
    }
}

#[test]
fn completed_points_reject_without_searching_unrelated_choices() {
    let global = g::seq(
        g::send::<0, 1, g::Msg<1, ()>>(),
        g::seq(
            g::route(
                g::send::<0, 1, g::Msg<2, ()>>(),
                g::send::<0, 1, g::Msg<3, ()>>(),
            )
            .resolve::<77>(),
            g::send::<0, 0, g::Msg<4, ()>>(),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&[Unfold::Source])];
    let source = protocol.unfolding(&[Unfold::Source], &mut proof).unwrap();
    let mut actors = vec![0; source.path_workspace_len().unwrap()];
    let path = source
        .select(
            &[crate::RouteChoice {
                span: [1, 3],
                right: false,
            }],
            &mut actors,
        )
        .unwrap();
    let history = [
        SourcePoint::Sent(0),
        SourcePoint::Received(0),
        SourcePoint::Local(3),
    ];
    for point in [SourcePoint::Accepted(0), history[0], history[1], history[2]] {
        for actor in [0, 1, 255] {
            // A completed occurrence needs no alternate-path workspace,
            // even though this unfolding contains a different route.
            assert!(!path.query_from_word(history.into_iter(), (point, actor), &mut []));
        }
    }
}

// The unfactored prerequisite rule, kept only as a comparison for the optimized
// check. It deliberately evaluates resumption even for already present points.
#[cfg(not(miri))]
fn reference(
    path: SourcePath<'_, '_, '_>,
    history: &[SourcePoint],
    point: SourcePoint,
) -> Option<SourcePoint> {
    if let SourcePoint::Sent(e) | SourcePoint::Received(e) = point
        && !history.contains(&SourcePoint::Accepted(e))
    {
        return Some(SourcePoint::Accepted(e));
    }
    let source = path.unfolding();
    for event in 0..source.event_count() {
        for prior in [
            SourcePoint::Local(event),
            SourcePoint::Sent(event),
            SourcePoint::Received(event),
        ] {
            let Some(actor) = path.point_actor(prior) else {
                continue;
            };
            if Some(actor) != path.point_actor(point) {
                continue;
            }
            let ordered = match point {
                SourcePoint::Sent(_) => false,
                _ if event == point.event() => matches!(
                    (prior, point),
                    (SourcePoint::Sent(_), SourcePoint::Received(_))
                ),
                _ => source.before(event, point.event()),
            };
            let resumed = matches!(point, SourcePoint::Accepted(_))
                && history.iter().any(|entry| {
                    !matches!(entry, SourcePoint::Accepted(_))
                        && path.point_actor(*entry) == Some(actor)
                        && source.same_resumption(event, point.event(), entry.event())
                });
            // This comparison checks factoring of the prerequisite loop,
            // keeping completion as its separately tested semantic component.
            // Literal graft regressions above check its actor/visit boundary.
            let credited = matches!(point, SourcePoint::Received(_))
                && event != point.event()
                && path.completed_incoming_visit(event, point.event(), actor, |point| {
                    history.contains(&point)
                });
            if (ordered && !credited || resumed) && !history.contains(&prior) {
                return Some(prior);
            }
        }
    }
    None
}

#[cfg(not(miri))]
#[test]
fn prerequisite_factoring_matches_the_unfactored_rule_for_every_point_subset() {
    let global = g::seq(
        g::seq(
            g::send::<0, 1, g::Msg<1, ()>>(),
            g::send::<1, 0, g::Msg<2, ()>>(),
        )
        .roll(),
        g::send::<0, 1, g::Msg<3, ()>>(),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let retained = snapshot
        .iter()
        .find(|r| r.id() == tap::PROJECTED_SCOPE && r.causal_key() >> 13 == 1)
        .unwrap()
        .causal_key();
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    for insertion in [None, Some(false), Some(true)] {
        let mut steps = vec![Unfold::Source];
        if let Some(before) = insertion {
            steps = vec![
                Unfold::Source,
                Unfold::Once(0),
                Unfold::Source,
                Unfold::Sequence([1, 2]),
                if before {
                    Unfold::Before {
                        retained,
                        earlier: 3,
                        next: 1,
                        focus: [2, 3],
                    }
                } else {
                    Unfold::Alongside {
                        retained,
                        earlier: 3,
                        next: 1,
                        focus: [2, 3],
                    }
                },
            ];
        }
        let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
        let source = protocol.unfolding(&steps, &mut proof).unwrap();
        let mut actors = vec![0; source.path_workspace_len().unwrap()];
        let path = source.select(&[], &mut actors).unwrap();
        let points: Vec<_> = (0..source.event_count())
            .flat_map(|e| {
                [
                    SourcePoint::Accepted(e),
                    SourcePoint::Sent(e),
                    SourcePoint::Received(e),
                ]
            })
            .collect();
        // Either no initial visit or its complete request/reply. Enumerate
        // every subset of the remaining acceptance/publication/receipt points,
        // including an entered resumed sender with its return still missing.
        for initial in [false, true] {
            for bits in 0..1usize << (points.len() - 6) {
                let mut history = if initial {
                    points[..6].to_vec()
                } else {
                    Vec::new()
                };
                history.extend(
                    points[6..]
                        .iter()
                        .enumerate()
                        .filter_map(|(i, &p)| (bits & (1 << i) != 0).then_some(p)),
                );
                for &point in &points {
                    assert_eq!(
                        path.missing(history.iter().copied(), point, |prior| history
                            .contains(&prior)),
                        reference(path, &history, point),
                        "{insertion:?} {initial} {bits} {point:?}"
                    );
                }
            }
        }
    }
}
