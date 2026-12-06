use hibana::{
    Endpoint, g,
    runtime::{
        program::project,
        tap::{self, TapEvent},
    },
};
use hibana_epf::{Protocol, Unfold, UnfoldingError};

fn check(snapshot: &[TapEvent], steps: &[Unfold], expected: (&[u16], &[(usize, usize)])) {
    let mut source_storage = vec![0; Protocol::workspace_len(snapshot).unwrap()];
    let protocol = Protocol::new(snapshot, &mut source_storage).unwrap();
    let words = Protocol::unfolding_workspace_len(steps);
    let mut scratch = std::vec![0; words];
    assert!(
        matches!(protocol.unfolding(steps, &mut scratch[..words - 1]),
        Err(UnfoldingError::Workspace { required, .. }) if required == words)
    );
    let unfolded = protocol.unfolding(steps, &mut scratch).unwrap();
    assert_eq!(unfolded.event_count(), expected.0.len());
    assert_eq!(unfolded.protocol().records().as_ptr(), snapshot.as_ptr());
    for (event, &origin) in expected.0.iter().enumerate() {
        assert_eq!(unfolded.origin(event), Some(origin));
        for after in 0..expected.0.len() {
            assert_eq!(
                unfolded.before(event, after),
                expected.1.contains(&(event, after)),
                "{event} before {after}"
            );
        }
    }
    assert_eq!(unfolded.origin(expected.0.len()), None);
    assert!(!unfolded.before(usize::MAX, 0));
    assert!(!unfolded.before(0, usize::MAX));
}

#[test]
fn compiled_scope_nesting_preserves_sequence_parallel_and_choice() {
    type M = g::Msg<7, ()>;
    let global = g::seq(
        g::send::<0, 1, M>(),
        g::par(
            g::send::<0, 2, g::Msg<8, ()>>(),
            g::route(
                g::send::<0, 3, g::Msg<9, ()>>(),
                g::send::<0, 3, g::Msg<10, ()>>(),
            ),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    check(
        &snapshot,
        &[
            Unfold::Source,
            Unfold::Source,
            Unfold::Source,
            Unfold::Source,
            Unfold::Choice([2, 3]),
            Unfold::Parallel([1, 4]),
            Unfold::Sequence([0, 5]),
        ],
        (&[0, 1, 2, 3], &[(0, 1), (0, 2), (0, 3)]),
    );
}

#[test]
fn the_two_parallel_arms_keep_their_prefixes_before_a_resumed_visit() {
    use hibana_epf::SourcePoint::Local;

    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>().roll(),
        g::par(
            g::seq(
                g::send::<7, 7, g::Msg<2, ()>>(),
                g::send::<7, 7, g::Msg<3, ()>>(),
            ),
            g::seq(
                g::send::<7, 7, g::Msg<4, ()>>(),
                g::send::<7, 7, g::Msg<5, ()>>(),
            ),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let retained = snapshot
        .iter()
        .find(|row| row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1)
        .unwrap()
        .causal_key();
    let mut source_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut source_storage).unwrap();
    let mut steps = [
        Unfold::Source,
        Unfold::Source,
        Unfold::Once(1),
        Unfold::Between {
            earlier: 0,
            resume: Some((retained, 2)),
            branches: [1, 3, 5],
            through: [2, 4],
        },
    ];
    let expected = [0, 1, 3, 0, 2, 4];
    let edges = [
        (0, 1),
        (0, 2),
        (0, 3),
        (0, 4),
        (0, 5),
        (1, 3),
        (1, 4),
        (1, 5),
        (2, 3),
        (2, 4),
        (2, 5),
        (3, 4),
        (3, 5),
    ];
    check(&snapshot, &steps, (&expected, &edges));
    let mut proof = [0; 20];
    let unfolded = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut scratch = vec![0; unfolded.path_workspace_len().unwrap()];
    let path = unfolded.select(&[], &mut scratch).unwrap();
    for history in [[0, 1, 2, 3, 4, 5], [0, 2, 1, 3, 5, 4]] {
        path.check_word(&history.map(Local)).unwrap();
    }
    assert!(path.check_word(&[0, 1, 3, 2, 4, 5].map(Local)).is_err());
    assert!(path.check_word(&[0, 1, 2, 4, 3, 5].map(Local)).is_err());

    steps[3] = Unfold::Between {
        earlier: 0,
        resume: Some((retained, 2)),
        branches: [1, 2, 5],
        through: [2, 4],
    };
    assert!(matches!(
        protocol.unfolding(&steps, &mut proof),
        Err(UnfoldingError::Step { index: 3 })
    ));
}

#[test]
fn an_enclosing_cut_keeps_the_sequence_prefix_before_an_inner_cut() {
    use hibana_epf::SourcePoint::Local;

    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>().roll(),
        g::par(
            g::seq(
                g::send::<7, 7, g::Msg<2, ()>>(),
                g::par(
                    g::seq(
                        g::send::<7, 7, g::Msg<3, ()>>(),
                        g::send::<7, 7, g::Msg<4, ()>>(),
                    ),
                    g::seq(
                        g::send::<7, 7, g::Msg<5, ()>>(),
                        g::send::<7, 7, g::Msg<6, ()>>(),
                    ),
                ),
            ),
            g::seq(
                g::send::<7, 7, g::Msg<7, ()>>(),
                g::send::<7, 7, g::Msg<8, ()>>(),
            ),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let retained = snapshot
        .iter()
        .find(|row| row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1)
        .unwrap()
        .causal_key();
    let steps = [
        Unfold::Source,
        Unfold::Between {
            earlier: 0,
            resume: None,
            branches: [2, 4, 6],
            through: [3, 5],
        },
        Unfold::Source,
        Unfold::Once(2),
        Unfold::Between {
            earlier: 1,
            resume: Some((retained, 3)),
            branches: [1, 6, 8],
            through: [4, 7],
        },
    ];
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    let mut workspace = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let aligned = protocol.unfolding(&steps[..2], &mut workspace).unwrap();
    let mut selection = vec![0; aligned.path_workspace_len().unwrap()];
    let selected = aligned.select(&[], &mut selection).unwrap();
    assert!(aligned.before(2, 4));
    assert!(!aligned.before(3, 4));
    selected
        .check_word(&[0, 1, 2, 4, 3, 5, 6, 7].map(Local))
        .unwrap();
    assert!(
        selected
            .check_word(&[0, 1, 4, 2, 3, 5, 6, 7].map(Local))
            .is_err()
    );

    let source = protocol.unfolding(&steps, &mut workspace).unwrap();
    assert_eq!(
        (0..9)
            .map(|event| source.origin(event).unwrap())
            .collect::<Vec<_>>(),
        [0, 1, 2, 4, 6, 0, 3, 5, 7]
    );
    let mut selection = vec![0; source.path_workspace_len().unwrap()];
    let selected = source.select(&[], &mut selection).unwrap();
    selected
        .check_word(&[0, 1, 4, 3, 2, 5, 7, 6, 8].map(Local))
        .unwrap();
    assert!(
        selected
            .check_word(&[0, 2, 1, 3, 4, 5, 7, 6, 8].map(Local))
            .is_err()
    );
    assert!(
        selected
            .check_word(&[0, 1, 4, 3, 5, 2, 7, 6, 8].map(Local))
            .is_err()
    );
}

#[test]
fn selected_route_and_parallel_sibling_straddle_a_resumed_visit() {
    use hibana_epf::{PathError, RouteChoice, SourcePoint::Local};

    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>().roll(),
        g::par(
            g::seq(
                g::send::<7, 7, g::Msg<2, ()>>(),
                g::send::<7, 7, g::Msg<3, ()>>(),
            ),
            g::route(
                g::seq(
                    g::send::<7, 7, g::Msg<4, ()>>(),
                    g::send::<7, 7, g::Msg<5, ()>>(),
                ),
                g::send::<7, 7, g::Msg<6, ()>>(),
            ),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let scope = |kind| {
        snapshot
            .iter()
            .find(|row| row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == kind)
            .unwrap()
            .causal_key()
    };
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    let steps = [
        Unfold::Source,
        Unfold::LiftChoice {
            earlier: 0,
            parent: [1, 3, 6],
            choice_split: 5,
            scope: scope(0),
            choice_on_right: true,
            right: false,
        },
        Unfold::Source,
        Unfold::Once(2),
        Unfold::Between {
            earlier: 1,
            resume: Some((scope(1), 3)),
            branches: [1, 3, 5],
            through: [2, 4],
        },
    ];
    let mut workspace = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let unfolded = protocol.unfolding(&steps, &mut workspace).unwrap();
    assert_eq!(
        (0..7)
            .map(|event| unfolded.origin(event).unwrap())
            .collect::<Vec<_>>(),
        [0, 1, 3, 0, 2, 4, 5]
    );
    let mut selection = vec![0; unfolded.path_workspace_len().unwrap()];
    let mut choice = RouteChoice {
        span: [1, 7],
        right: false,
    };
    let path = unfolded.select(&[choice], &mut selection).unwrap();
    for events in [[0, 1, 2, 3, 4, 5], [0, 2, 1, 3, 5, 4]] {
        path.check_word(&events.map(Local)).unwrap();
    }
    assert!(path.check_word(&[0, 1, 3, 2, 4, 5].map(Local)).is_err());
    choice.right = true;
    assert!(matches!(
        unfolded.select(&[choice], &mut selection),
        Err(PathError::Choice { .. })
    ));

    let right = [
        Unfold::Source,
        Unfold::LiftChoice {
            earlier: 0,
            parent: [1, 3, 6],
            choice_split: 5,
            scope: scope(0),
            choice_on_right: true,
            right: true,
        },
    ];
    let lifted = protocol.unfolding(&right, &mut workspace).unwrap();
    assert_eq!(
        (0..6)
            .map(|event| lifted.origin(event).unwrap())
            .collect::<Vec<_>>(),
        [0, 3, 4, 1, 2, 5]
    );
    choice.span = [1, 6];
    let path = lifted.select(&[choice], &mut selection).unwrap();
    path.check_word(&[0, 3, 5, 4].map(Local)).unwrap();
    assert!(path.check_word(&[0, 4, 5, 3].map(Local)).is_err());
}

#[cfg(not(miri))]
#[test]
fn original_scope_identity_distinguishes_nested_rolls_with_equal_event_bounds() {
    type M = g::Msg<7, ()>;
    let global = g::send::<0, 0, M>()
        .roll()
        .roll()
        .roll()
        .roll()
        .roll()
        .roll()
        .roll()
        .roll();
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let mut steps = vec![Unfold::Source];
    let mut body = 0;
    for _ in 0..8 {
        let once = steps.len();
        steps.push(Unfold::Once(body));
        let twice = steps.len();
        steps.push(Unfold::More([once, body]));
        body = twice;
    }
    let mut source_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut source_storage).unwrap();
    let mut scratch = std::vec![0; Protocol::unfolding_workspace_len(&steps)];
    let unfolded = protocol.unfolding(&steps, &mut scratch).unwrap();
    assert_eq!(unfolded.event_count(), 256);
    for event in 0..256 {
        assert_eq!(unfolded.origin(event), Some(0));
        for after in 0..256 {
            assert_eq!(unfolded.before(event, after), event < after);
        }
    }
}

#[test]
fn nested_visits_can_have_different_lengths_without_a_catalogue_horizon() {
    type Tick = g::Msg<7, ()>;
    type Tail = g::Msg<8, ()>;
    let global = g::seq(g::send::<0, 0, Tick>().roll(), g::send::<0, 0, Tail>()).roll();
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    check(
        &snapshot,
        &[
            Unfold::Source,
            Unfold::Once(0),
            Unfold::More([1, 0]),
            Unfold::Source,
            Unfold::Sequence([2, 3]),
            Unfold::Sequence([1, 3]),
            Unfold::Once(4),
            Unfold::More([6, 5]),
        ],
        (
            &[0, 0, 1, 0, 1],
            &[
                (0, 1),
                (0, 2),
                (0, 3),
                (0, 4),
                (1, 2),
                (1, 3),
                (1, 4),
                (2, 3),
                (2, 4),
                (3, 4),
            ],
        ),
    );
}

#[test]
fn independent_parallel_visits_keep_both_branches_unordered() {
    type M = g::Msg<7, ()>;
    let global = g::par(g::send::<0, 1, M>(), g::send::<2, 3, M>()).roll();
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    check(
        &snapshot,
        &[
            Unfold::Source,
            Unfold::Once(0),
            Unfold::More([1, 0]),
            Unfold::Source,
            Unfold::Once(3),
            Unfold::Independent([2, 4]),
        ],
        (&[0, 0, 1], &[(0, 1)]),
    );
}

#[test]
fn retained_visits_can_follow_precede_or_overlap_the_continuation() {
    type M = g::Msg<7, ()>;
    let global = g::seq(
        g::send::<0, 0, M>().roll(),
        g::send::<0, 0, g::Msg<8, ()>>(),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let retained = snapshot
        .iter()
        .find(|row| row.id() == tap::PROJECTED_SCOPE)
        .unwrap()
        .causal_key();
    check(
        &snapshot,
        &[
            Unfold::Source,
            Unfold::Once(0),
            Unfold::Source,
            Unfold::Sequence([1, 2]),
            Unfold::After {
                retained,
                earlier: 3,
                next: 0,
            },
        ],
        (&[0, 1, 0], &[(0, 1), (0, 2), (1, 2)]),
    );
    check(
        &snapshot,
        &[
            Unfold::Source,
            Unfold::Once(0),
            Unfold::Source,
            Unfold::Sequence([1, 2]),
            Unfold::Alongside {
                retained,
                earlier: 3,
                next: 1,
                focus: [1, 2],
            },
        ],
        (&[0, 0, 1], &[(0, 1), (0, 2)]),
    );
    check(
        &snapshot,
        &[
            Unfold::Source,
            Unfold::Once(0),
            Unfold::Source,
            Unfold::Sequence([1, 2]),
            Unfold::Before {
                retained,
                earlier: 3,
                next: 1,
                focus: [1, 2],
            },
        ],
        (&[0, 0, 1], &[(0, 1), (0, 2), (1, 2)]),
    );
}

#[test]
fn a_resumption_cannot_be_inserted_into_its_original_predecessor() {
    let global = g::seq(
        g::send::<0, 0, g::Msg<1, ()>>().roll(),
        g::seq(
            g::send::<0, 0, g::Msg<2, ()>>(),
            g::send::<0, 0, g::Msg<3, ()>>(),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let retained = snapshot
        .iter()
        .find(|row| row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1)
        .unwrap()
        .causal_key();
    let mut source_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut source_storage).unwrap();
    let steps = [
        Unfold::Source,
        Unfold::Once(0),
        Unfold::Source,
        Unfold::Sequence([1, 2]),
        Unfold::Alongside {
            retained,
            earlier: 3,
            next: 1,
            focus: [0, 1],
        },
    ];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    assert!(matches!(
        protocol.unfolding(&steps, &mut proof),
        Err(UnfoldingError::Step { index: 4 })
    ));
}

#[test]
fn a_future_visit_cannot_anchor_an_earlier_insertion() {
    let global = g::seq(
        g::send::<0, 0, g::Msg<1, ()>>().roll(),
        g::seq(
            g::send::<0, 0, g::Msg<2, ()>>(),
            g::send::<0, 0, g::Msg<3, ()>>(),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let retained = snapshot
        .iter()
        .find(|row| row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1)
        .unwrap()
        .causal_key();
    let mut source_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut source_storage).unwrap();
    let steps = [
        Unfold::Source,
        Unfold::Once(0),
        Unfold::Source,
        Unfold::Sequence([1, 2]),
        Unfold::After {
            retained,
            earlier: 3,
            next: 0,
        },
        Unfold::Before {
            retained,
            earlier: 4,
            next: 1,
            focus: [2, 3],
        },
    ];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let unfolded = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut path = vec![0; unfolded.path_workspace_len().unwrap()];
    assert!(matches!(
        unfolded.select(&[], &mut path),
        Err(hibana_epf::PathError::Anchor { .. })
    ));
}

#[test]
fn an_inserted_subtree_remains_an_insertion_point_for_another_retained_roll() {
    type M = g::Msg<7, ()>;
    let global = g::seq(
        g::send::<0, 0, M>().roll(),
        g::seq(
            g::send::<0, 0, g::Msg<8, ()>>().roll(),
            g::send::<0, 0, g::Msg<9, ()>>(),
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
    check(
        &snapshot,
        &[
            Unfold::Source,
            Unfold::Once(0),
            Unfold::Source,
            Unfold::Once(2),
            Unfold::Source,
            Unfold::Sequence([3, 4]),
            Unfold::Alongside {
                retained: rolls[1],
                earlier: 5,
                next: 3,
                focus: [1, 2],
            },
            Unfold::Sequence([1, 6]),
            Unfold::Alongside {
                retained: rolls[0],
                earlier: 7,
                next: 1,
                focus: [2, 4],
            },
        ],
        (
            &[0, 1, 0, 1, 2],
            &[(0, 1), (0, 2), (0, 3), (0, 4), (1, 2), (1, 3), (1, 4)],
        ),
    );
}

#[test]
fn a_range_that_crosses_subtrees_cannot_remove_source_dependencies() {
    type M = g::Msg<7, ()>;
    let global = g::seq(
        g::send::<0, 0, M>().roll(),
        g::seq(
            g::send::<0, 0, g::Msg<8, ()>>(),
            g::par(
                g::send::<0, 0, g::Msg<9, ()>>(),
                g::send::<0, 0, g::Msg<10, ()>>(),
            ),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let retained = snapshot
        .iter()
        .find(|row| row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1)
        .unwrap()
        .causal_key();
    let mut source_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut source_storage).unwrap();
    let steps = [
        Unfold::Source,
        Unfold::Once(0),
        Unfold::Source,
        Unfold::Source,
        Unfold::Source,
        Unfold::Parallel([3, 4]),
        Unfold::Sequence([2, 5]),
        Unfold::Sequence([1, 6]),
        Unfold::Alongside {
            retained,
            earlier: 7,
            next: 1,
            focus: [1, 3],
        },
    ];
    let mut scratch = std::vec![0; Protocol::unfolding_workspace_len(&steps)];
    assert!(matches!(
        protocol.unfolding(&steps, &mut scratch),
        Err(UnfoldingError::Step { index: 8 })
    ));
}

#[test]
fn the_legal_four_inner_visit_resource_return_has_a_checked_source_witness() {
    type Loan = g::Msg<0, Endpoint<'static, 3>>;
    type Return = g::Msg<3, Endpoint<'static, 3>>;
    let global = g::seq(
        g::send::<0, 1, Loan>(),
        g::seq(
            g::par(
                g::send::<3, 2, g::Msg<1, ()>>(),
                g::send::<1, 0, g::Msg<2, ()>>().roll(),
            )
            .roll(),
            g::send::<1, 0, Return>(),
        ),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let edges: Vec<_> = (0..7)
        .flat_map(|first| {
            (first + 1..7).filter_map(move |after| {
                (first == 0 || after == 6 || (first >= 2 && after < 6)).then_some((first, after))
            })
        })
        .collect();
    check(
        &snapshot,
        &[
            Unfold::Source,
            Unfold::Source,
            Unfold::Source,
            Unfold::Once(2),
            Unfold::More([3, 2]),
            Unfold::More([4, 2]),
            Unfold::More([5, 2]),
            Unfold::Parallel([1, 6]),
            Unfold::Once(7),
            Unfold::Source,
            Unfold::Sequence([8, 9]),
            Unfold::Sequence([0, 10]),
        ],
        (&[0, 1, 2, 2, 2, 2, 3], &edges),
    );
}

#[test]
fn malformed_or_unreachable_proof_steps_never_publish_a_checked_unfolding() {
    let global = g::seq(
        g::send::<0, 0, g::Msg<1, ()>>(),
        g::send::<0, 0, g::Msg<2, ()>>(),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let mut source_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut source_storage).unwrap();
    let mut scratch = std::vec::Vec::<usize>::new();
    let cases: &[&[Unfold]] = &[
        &[],
        &[Unfold::Once(0)],
        &[Unfold::Source, Unfold::Source, Unfold::Parallel([0, 1])],
        &[Unfold::Source, Unfold::Source, Unfold::Sequence([0, 0])],
        &[Unfold::Source, Unfold::Source, Unfold::Sequence([0, 2])],
        &[
            Unfold::Source,
            Unfold::Source,
            Unfold::Sequence([0, usize::MAX]),
        ],
        &[
            Unfold::Source,
            Unfold::Source,
            Unfold::Source,
            Unfold::Sequence([0, 1]),
        ],
        &[Unfold::Once(0), Unfold::Source, Unfold::Sequence([0, 1])],
        &[
            Unfold::Source,
            Unfold::Source,
            Unfold::Sequence([0, 1]),
            Unfold::After {
                retained: u16::MAX,
                earlier: 2,
                next: 0,
            },
        ],
    ];
    for steps in cases {
        scratch.resize(Protocol::unfolding_workspace_len(steps), 0);
        assert!(matches!(
            protocol.unfolding(steps, &mut scratch),
            Err(UnfoldingError::Step { .. })
        ));
    }
}

#[cfg(not(miri))]
#[test]
fn a_compiled_subtree_matches_explicit_first_copies_without_copying_its_ast() {
    let global = g::seq(
        g::par(
            g::send::<0, 1, g::Msg<1, ()>>(),
            g::send::<2, 3, g::Msg<2, ()>>(),
        )
        .roll(),
        g::route(
            g::send::<0, 1, g::Msg<3, ()>>(),
            g::send::<0, 1, g::Msg<4, ()>>(),
        )
        .resolve::<7>(),
    )
    .roll();
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let mut source_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut source_storage).unwrap();
    let explicit = [
        Unfold::Source,
        Unfold::Source,
        Unfold::Parallel([0, 1]),
        Unfold::Once(2),
        Unfold::Source,
        Unfold::Source,
        Unfold::Choice([4, 5]),
        Unfold::Sequence([3, 6]),
        Unfold::Once(7),
    ];
    let compact = [Unfold::Source];
    let mut first = vec![0; Protocol::unfolding_workspace_len(&explicit)];
    let mut second = vec![0; Protocol::unfolding_workspace_len(&compact)];
    let explicit = protocol.unfolding(&explicit, &mut first).unwrap();
    let compact = protocol.unfolding(&compact, &mut second).unwrap();
    assert_eq!(compact.event_count(), 4);
    for event in 0..4 {
        assert_eq!(compact.origin(event), Some(event as u16));
        assert_eq!(compact.origin(event), explicit.origin(event));
        for other in 0..4 {
            assert_eq!(compact.before(event, other), explicit.before(event, other));
        }
    }
    use hibana_epf::{RouteChoice, SourcePoint};
    for right in [false, true] {
        let choices = [RouteChoice {
            span: [2, 4],
            right,
        }];
        let mut first = vec![0; explicit.path_workspace_len().unwrap()];
        let mut second = vec![0; compact.path_workspace_len().unwrap()];
        let explicit = explicit.select(&choices, &mut first).unwrap();
        let compact = compact.select(&choices, &mut second).unwrap();
        for length in 0..=3u32 {
            for mut code in 0..12usize.pow(length) {
                let mut word = Vec::new();
                for _ in 0..length {
                    let point = code % 12;
                    code /= 12;
                    word.push(match point % 3 {
                        0 => SourcePoint::Accepted(point / 3),
                        1 => SourcePoint::Sent(point / 3),
                        2 => SourcePoint::Received(point / 3),
                        _ => unreachable!(),
                    });
                }
                assert_eq!(
                    compact.check_word(&word),
                    explicit.check_word(&word),
                    "{word:?}"
                );
            }
        }
    }
}

#[test]
fn an_unchanged_subtree_supplies_the_retained_entry_for_a_later_resumption() {
    let global = g::seq(
        g::seq(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        )
        .roll(),
        g::send::<7, 7, g::Msg<3, ()>>(),
    );
    let snapshot: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let retained = snapshot
        .iter()
        .find(|row| row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1)
        .unwrap()
        .causal_key();
    let mut source_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut source_storage).unwrap();
    let steps = [
        Unfold::Source,
        Unfold::Source,
        Unfold::After {
            retained,
            earlier: 0,
            next: 1,
        },
    ];
    let mut rows = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut rows).unwrap();
    assert_eq!(
        (0..source.event_count())
            .map(|event| source.origin(event).unwrap())
            .collect::<Vec<_>>(),
        [0, 1, 2, 0, 1]
    );
    let mut rows = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut rows).unwrap();
    path.check_word(
        &(0..5)
            .map(hibana_epf::SourcePoint::Local)
            .collect::<Vec<_>>(),
    )
    .unwrap();
}
