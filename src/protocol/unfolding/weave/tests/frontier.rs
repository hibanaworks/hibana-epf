//! Real projected-source geometry fixtures, not fabricated Endpoint captures.
extern crate std;
use super::super::*;
use crate::{Capture, Protocol, RouteChoice, protocol::weave::search};
use hibana::{
    g,
    runtime::{
        program::project,
        tap::{self, TapEvent},
    },
};
use std::{vec, vec::Vec};

fn with_path(
    rows: &[TapEvent],
    steps: &[Unfold],
    choices: &[RouteChoice],
    run: impl FnOnce(SourcePath<'_, '_, '_>),
) {
    let mut protocol_words = vec![0; Protocol::workspace_len(rows).unwrap()];
    let protocol = Protocol::new(rows, &mut protocol_words).unwrap();
    let mut proof = vec![0; Protocol::unfolding_workspace_len(steps)];
    let source = protocol.unfolding(steps, &mut proof).unwrap();
    let mut words = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(choices, &mut words).unwrap();
    super::assert_original_order(path);
    // The unchanged discharge is an independent oracle on every literal,
    // including inactive and Dormant slots, for these real projected sources.
    assert_body_prefilter_matches_original_discharge(path, &[]);
    let cuts = actual_source_cuts(path);
    assert_body_prefilter_matches_original_discharge(path, &cuts);
    assert_cached_cut_matrix_matches_original(path, &[]);
    assert_cached_cut_matrix_matches_original(path, &cuts);
    run(path);
}

fn actual_source_cuts(path: SourcePath<'_, '_, '_>) -> Vec<Cut> {
    let mut cuts = Vec::new();
    loop {
        match source_cut_locators(path, &mut cuts) {
            Ok(count) => {
                cuts.truncate(count);
                return cuts;
            }
            Err(Error::CutStorage { required, .. }) => {
                assert!(required > cuts.len());
                // Nested nullable scopes need not be bounded by event count.
                cuts.resize(
                    required,
                    Cut {
                        scope: 0,
                        anchor: 0,
                    },
                );
            }
            Err(error) => panic!("actual source cut enumeration failed: {error:?}"),
        }
    }
}

fn assert_body_prefilter_matches_original_discharge(path: SourcePath<'_, '_, '_>, cuts: &[Cut]) {
    let count = path.unfolding().event_count();
    for before in 0..count {
        let body_member = source_cut_body_member(path, cuts, before);
        if cuts.is_empty() {
            assert!(!body_member, "empty cut catalogue contains {before}");
        }
        for after in 0..count {
            let original = source_cut_discharges(path, cuts, before, after);
            let filtered = body_member && source_cut_discharges(path, cuts, before, after);
            assert_eq!(
                filtered, original,
                "body prefilter changed original {before} -> {after}, cuts={cuts:?}"
            );
        }
    }
}

fn sequence(order: &[usize]) -> Vec<Node> {
    let mut nodes = vec![Node::Original(order[0])];
    let mut root = 0;
    for &slot in &order[1..] {
        let next = nodes.len();
        nodes.push(Node::Original(slot));
        nodes.push(Node::Sequence([root, next]));
        root = nodes.len() - 1;
    }
    nodes
}

fn preparation(path: SourcePath<'_, '_, '_>, nodes: &[Node]) -> (Vec<usize>, Vec<usize>) {
    let capture = Capture::new(&[], Some(0)).unwrap();
    let count = path.unfolding().event_count();
    let mut workspace = vec![0; search::workspace_len(path, capture).unwrap()];
    workspace[..count].fill(usize::MAX);
    let saved = workspace.len() - 3 * nodes.len();
    for (index, node) in nodes.iter().enumerate() {
        let row = match *node {
            Node::Original(slot) => [0, slot, 0],
            Node::Sequence([first, second]) => [1, first, second],
            Node::Parallel([first, second]) => [2, first, second],
        };
        workspace[saved + 3 * index..saved + 3 * index + 3].copy_from_slice(&row);
    }
    let mut forest = vec![0; 4 * count];
    // Candidate geometry comes from the checked source, without fabricating
    // timing, a captured operation or an accepted execution.
    search::source_parallel_forest(path, &mut forest).unwrap();
    assert!(forest[count..2 * count].iter().all(|&word| word == 0));
    assert!(forest[2 * count..].iter().all(|&word| word == usize::MAX));
    (workspace, forest)
}

fn geometry(path: SourcePath<'_, '_, '_>, nodes: &[Node], edges: &[[usize; 2]]) -> Vec<usize> {
    let mut words =
        vec![0; Weave::workspace_len(nodes.len(), path.unfolding().event_count()).unwrap()];
    let weave = Weave::check(path, nodes, &mut words).unwrap();
    // Compare the new linear marker with the independent checked pair query,
    // including reordered, Parallel, inactive and Dormant literal coordinates.
    for target in 0..weave.event_count() {
        let mut incoming = vec![usize::MAX; weave.event_count()];
        weave.mark_original_before(target, &mut incoming).unwrap();
        for (before, &marked) in incoming.iter().enumerate() {
            assert_eq!(
                marked != 0,
                weave.before(
                    weave.relocate(before).unwrap(),
                    weave.relocate(target).unwrap()
                ),
                "incoming marker disagrees for original {before} -> {target}"
            );
        }
    }
    for &[first, second] in edges {
        assert!(path.source_before(first, second));
        assert!(weave.before(
            weave.relocate(first).unwrap(),
            weave.relocate(second).unwrap()
        ));
    }
    (0..weave.event_count())
        .map(|slot| weave.original(slot).unwrap())
        .collect()
}

fn complete(
    path: SourcePath<'_, '_, '_>,
    nodes: &mut [Node],
    contexts: &[[usize; 2]],
) -> Option<(usize, bool)> {
    complete_with_cuts(path, nodes, contexts, &[])
}

fn complete_with_cuts(
    path: SourcePath<'_, '_, '_>,
    nodes: &mut [Node],
    contexts: &[[usize; 2]],
    cuts: &[Cut],
) -> Option<(usize, bool)> {
    let selected = |slots: Vec<usize>| {
        slots
            .into_iter()
            .filter(|&slot| path.actors(slot).is_some())
            .collect::<Vec<_>>()
    };
    let before = selected(geometry(path, nodes, &[]));
    let (mut workspace, mut forest) = preparation(path, nodes);
    let count = path.unfolding().event_count();
    for (index, context) in contexts.iter().enumerate() {
        forest[2 * count + 2 * index..2 * count + 2 * index + 2].copy_from_slice(context);
    }
    let result = search::complete_inactive_source_frontiers(
        path,
        Capture::new(&[], Some(0)).unwrap(),
        cuts,
        nodes,
        &mut workspace,
        &mut forest,
    );
    if result.is_some() {
        assert_eq!(selected(geometry(path, nodes, &[])), before);
    }
    result
}

fn nullable(mut rows: Vec<TapEvent>) -> Vec<TapEvent> {
    rows[0] = super::word(rows[0], 0, (rows[0].ts() & 0x10000) | 2);
    for row in &mut rows {
        if row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1 {
            *row = super::word(*row, 12, row.arg1() | 8);
        }
    }
    rows
}

#[test]
fn repeated_choices_repair_a_required_edge_to_the_next_visit() {
    let global = g::route(
        g::send::<7, 7, g::Msg<1, ()>>(),
        g::route(
            g::send::<7, 7, g::Msg<2, ()>>(),
            g::send::<7, 7, g::Msg<3, ()>>(),
        )
        .resolve::<78>(),
    )
    .resolve::<77>()
    .roll();
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let steps = [
        Unfold::Source,
        Unfold::Source,
        Unfold::Source,
        Unfold::Choice([1, 2]),
        Unfold::Choice([0, 3]),
        Unfold::Once(4),
        Unfold::More([5, 4]),
    ];
    let choices = [
        RouteChoice {
            span: [0, 3],
            right: false,
        },
        RouteChoice {
            span: [3, 6],
            right: true,
        },
        RouteChoice {
            span: [4, 6],
            right: true,
        },
    ];
    with_path(&rows, &steps, &choices, |path| {
        assert_eq!(
            path.selections()
                .map(|c| (c.span, c.right))
                .collect::<Vec<_>>(),
            [([0, 3], false), ([3, 6], true), ([4, 6], true)]
        );
        let mut nodes = sequence(&[0, 5, 1, 2, 3, 4]);
        let mut words = vec![0; Weave::workspace_len(nodes.len(), 6).unwrap()];
        let initial = Weave::check(path, &nodes, &mut words).unwrap();
        assert!(path.source_before(1, 5));
        assert!(!initial.before(initial.relocate(1).unwrap(), initial.relocate(5).unwrap()));
        assert_eq!(complete(path, &mut nodes, &[]), Some((11, true)));
        assert_eq!(
            geometry(path, &nodes, &[[1, 5], [2, 5]]),
            [0, 1, 2, 5, 3, 4]
        );
    });
}

#[test]
fn zero_parallel_targets_allow_a_real_frontier_repair() {
    let global = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        )
        .resolve::<77>(),
        g::send::<7, 7, g::Msg<3, ()>>(),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [0, 2],
            right: false,
        }],
        |path| {
            let mut nodes = sequence(&[0, 2, 1]);
            assert_eq!(complete(path, &mut nodes, &[]), Some((5, true)));
            assert_eq!(geometry(path, &nodes, &[[1, 2]]), [0, 1, 2]);
        },
    );
}

#[test]
fn nullable_body_frontiers_do_not_reimpose_a_discharged_continuation_edge() {
    let global = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        )
        .resolve::<77>()
        .roll(),
        g::send::<7, 7, g::Msg<3, ()>>(),
    );
    let rows = nullable(tap::projected(&project::<7>(&global)).collect());
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [0, 2],
            right: false,
        }],
        |path| {
            let mut cuts = [Cut {
                scope: 0,
                anchor: 0,
            }; 1];
            assert_eq!(source_cut_locators(path, &mut cuts), Ok(1));
            assert_eq!(cuts[0].anchor, 0);
            assert!(path.actors(0).is_some() && path.actors(1).is_none());
            for (event, expected) in [true, true, false].into_iter().enumerate() {
                assert_eq!(source_cut_body_member(path, &cuts, event), expected);
            }
            assert!(path.source_before(1, 2));
            assert!(source_cut_discharges(path, &cuts, 1, 2));

            let original = sequence(&[0, 2, 1]);
            let mut without_cuts = original.clone();
            assert_eq!(complete(path, &mut without_cuts, &[]), Some((5, true)));
            assert_eq!(geometry(path, &without_cuts, &[[1, 2]]), [0, 1, 2]);

            let mut with_cuts = original.clone();
            assert_eq!(
                complete_with_cuts(path, &mut with_cuts, &[], &cuts),
                Some((5, false))
            );
            assert_eq!(with_cuts, original);
            assert_eq!(geometry(path, &with_cuts, &[]), [0, 2, 1]);
            // This is source geometry only. The locator grants no actual
            // Endpoint admission, callback readiness or visit completion.
        },
    );
}

#[test]
fn nullable_discharge_keeps_a_required_successor_inside_its_body() {
    let global = g::seq(
        g::seq(
            g::route(
                g::send::<7, 7, g::Msg<1, ()>>(),
                g::send::<7, 7, g::Msg<2, ()>>(),
            )
            .resolve::<77>(),
            g::send::<7, 7, g::Msg<3, ()>>(),
        )
        .roll(),
        g::send::<7, 7, g::Msg<4, ()>>(),
    );
    let rows = nullable(tap::projected(&project::<7>(&global)).collect());
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [0, 2],
            right: false,
        }],
        |path| {
            let mut cuts = [Cut {
                scope: 0,
                anchor: 0,
            }; 1];
            assert_eq!(source_cut_locators(path, &mut cuts), Ok(1));
            for (event, expected) in [true, true, true, false].into_iter().enumerate() {
                assert_eq!(source_cut_body_member(path, &cuts, event), expected);
            }
            assert!(path.source_before(1, 2) && path.source_before(1, 3));
            assert!(!source_cut_discharges(path, &cuts, 1, 2));
            assert!(source_cut_discharges(path, &cuts, 1, 3));
            let mut nodes = sequence(&[0, 2, 3, 1]);
            assert_eq!(
                complete_with_cuts(path, &mut nodes, &[], &cuts),
                Some((7, true))
            );
            // The body-to-continuation permission must not erase the
            // independently required edge to the body's own final event.
            assert_eq!(geometry(path, &nodes, &[[1, 2]]), [0, 1, 2, 3]);
        },
    );
}

#[test]
fn nullable_frontier_cuts_keep_edges_to_a_different_enclosing_visit() {
    let global = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        )
        .resolve::<77>()
        .roll(),
        g::send::<7, 7, g::Msg<3, ()>>(),
    )
    .roll();
    let positive: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let keys = super::roll_keys(&positive);
    assert_eq!(keys.len(), 2);
    // Only the inner body is nullable. Its two actual enclosing visits must
    // remain distinct even though their static source origins are identical.
    let rows = super::nullable(positive, &keys[1..]);
    let steps = [Unfold::Source, Unfold::Once(0), Unfold::More([1, 0])];
    let choices = [
        RouteChoice {
            span: [0, 2],
            right: false,
        },
        RouteChoice {
            span: [3, 5],
            right: false,
        },
    ];
    with_path(&rows, &steps, &choices, |path| {
        let mut cuts = [Cut {
            scope: 0,
            anchor: 0,
        }; 2];
        assert_eq!(source_cut_locators(path, &mut cuts), Ok(2));
        assert_eq!(
            cuts,
            [
                Cut {
                    scope: keys[1],
                    anchor: 0
                },
                Cut {
                    scope: keys[1],
                    anchor: 3
                },
            ]
        );
        for (event, expected) in [true, true, false, true, true, false]
            .into_iter()
            .enumerate()
        {
            assert_eq!(source_cut_body_member(path, &cuts, event), expected);
        }
        // Equal static origins in another visit do not belong to this cut.
        assert!(source_cut_body_member(path, &cuts[..1], 1));
        assert!(!source_cut_body_member(path, &cuts[..1], 4));
        assert!(!source_cut_body_member(path, &cuts[1..], 1));
        assert!(source_cut_body_member(path, &cuts[1..], 4));
        assert!(path.source_before(1, 2) && path.source_before(1, 5));
        assert!(path.source_before(4, 5));
        assert!(source_cut_discharges(path, &cuts, 1, 2));
        assert!(source_cut_discharges(path, &cuts, 4, 5));
        assert!(!source_cut_discharges(path, &cuts, 1, 3));
        assert!(!source_cut_discharges(path, &cuts, 1, 5));

        let original = sequence(&[0, 2, 3, 5, 1, 4]);
        let mut without_cuts = original.clone();
        assert_eq!(complete(path, &mut without_cuts, &[]), Some((11, true)));
        assert_eq!(
            geometry(path, &without_cuts, &[[1, 2], [4, 5]]),
            [0, 1, 2, 3, 4, 5]
        );

        let mut with_cuts = original;
        assert_eq!(
            complete_with_cuts(path, &mut with_cuts, &[], &cuts),
            Some((11, true))
        );
        assert_eq!(
            geometry(path, &with_cuts, &[[1, 3], [1, 5]]),
            [0, 2, 1, 3, 5, 4]
        );
    });
}

#[test]
fn outer_nullable_body_prefilter_includes_a_nested_dormant_literal() {
    let global = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::seq(
                g::send::<7, 7, g::Msg<2, ()>>().roll(),
                g::send::<7, 7, g::Msg<3, ()>>(),
            ),
        )
        .resolve::<77>()
        .roll(),
        g::send::<7, 7, g::Msg<4, ()>>(),
    );
    let rows = nullable(tap::projected(&project::<7>(&global)).collect());
    let steps = [
        Unfold::Source,
        Unfold::Dormant,
        Unfold::Source,
        Unfold::Sequence([1, 2]),
        Unfold::Choice([0, 3]),
        Unfold::Once(4),
        Unfold::Source,
        Unfold::Sequence([5, 6]),
    ];
    with_path(
        &rows,
        &steps,
        &[RouteChoice {
            span: [0, 3],
            right: false,
        }],
        |path| {
            let cuts = actual_source_cuts(path);
            assert_eq!(cuts.len(), 1);
            assert_eq!(cuts[0].anchor, 0);
            assert!(path.unfolding().dormant(1));
            assert!(path.actors(1).is_none() && path.actors(2).is_none());
            for (event, expected) in [true, true, true, false].into_iter().enumerate() {
                assert_eq!(source_cut_body_member(path, &cuts, event), expected);
            }
            // The inner Dormant Roll has no own invocation. Its literal still
            // belongs to the actual outer Once, with the same original D.
            assert!(source_cut_discharges(path, &cuts, 1, 3));
            assert!(source_cut_discharges(path, &cuts, 2, 3));
            assert!(!source_cut_discharges(path, &cuts, 1, 2));

            let original = sequence(&[0, 3, 1, 2]);
            let mut without_cuts = original.clone();
            assert_eq!(complete(path, &mut without_cuts, &[]), Some((7, true)));
            assert_eq!(
                geometry(path, &without_cuts, &[[1, 2], [1, 3], [2, 3]]),
                [0, 1, 2, 3]
            );
            let mut with_cuts = original.clone();
            assert_eq!(
                complete_with_cuts(path, &mut with_cuts, &[], &cuts),
                Some((7, false))
            );
            assert_eq!(with_cuts, original);
            assert_eq!(geometry(path, &with_cuts, &[[1, 2]]), [0, 3, 1, 2]);
        },
    );
}

#[test]
fn body_prefilter_keeps_the_outer_context_of_retained_children() {
    let positive = super::retained_parent_snapshot(false);
    let keys = super::roll_keys(&positive);
    assert_eq!(keys.len(), 2);
    // The child gets a distinct inner visit, but retains the actual outer
    // invocation used by this cut. Only that outer Roll is nullable.
    let rows = super::nullable(positive, &keys[..1]);
    for (step, inserted) in [
        (
            Unfold::After {
                retained: keys[1],
                earlier: 0,
                next: 1,
            },
            3,
        ),
        (
            Unfold::Before {
                retained: keys[1],
                earlier: 0,
                next: 1,
                focus: [2, 3],
            },
            2,
        ),
        (
            Unfold::Alongside {
                retained: keys[1],
                earlier: 0,
                next: 1,
                focus: [2, 3],
            },
            2,
        ),
    ] {
        with_path(
            &rows,
            &[Unfold::Source, Unfold::Source, step],
            &[],
            |path| {
                assert_eq!(path.unfolding().event_count(), 4);
                assert_eq!(path.origin(inserted), Some(1));
                assert!(path.actors(inserted).is_some());
                let continuation = (0..path.unfolding().event_count())
                    .find(|&event| path.origin(event) == Some(2))
                    .unwrap();
                let cuts = actual_source_cuts(path);
                assert_eq!(
                    cuts,
                    [Cut {
                        scope: keys[0],
                        anchor: 0,
                    }]
                );
                assert!(source_cut_body_member(path, &cuts, inserted));
                assert!(!source_cut_body_member(path, &cuts, continuation));
                assert!(source_cut_discharges(path, &cuts, inserted, continuation));
            },
        );
    }
}

#[test]
fn valid_zero_targets_and_zero_passes_are_identity() {
    let global = g::route(
        g::send::<7, 7, g::Msg<1, ()>>(),
        g::send::<7, 7, g::Msg<2, ()>>(),
    )
    .resolve::<77>();
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [0, 2],
            right: false,
        }],
        |path| {
            let mut nodes = sequence(&[0, 1]);
            let before = nodes.clone();
            assert_eq!(complete(path, &mut nodes, &[]), Some((3, false)));
            let (mut workspace, mut forest) = preparation(path, &nodes);
            let mut geometry =
                vec![0; Weave::workspace_len(nodes.len(), path.unfolding().event_count()).unwrap()];
            assert_eq!(
                search::restore_source_parallel_forest(
                    path,
                    Capture::new(&[], Some(0)).unwrap(),
                    &mut nodes,
                    &mut workspace,
                    &mut forest,
                    &mut geometry
                ),
                Some((3, 0))
            );
            assert_eq!(nodes, before);
        },
    );
}

#[test]
fn indivisible_parallel_source_conflicts_stay_unmoved() {
    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>(),
        g::seq(
            g::route(
                g::send::<7, 7, g::Msg<2, ()>>(),
                g::send::<7, 7, g::Msg<3, ()>>(),
            )
            .resolve::<77>(),
            g::send::<7, 7, g::Msg<4, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [1, 3],
            right: false,
        }],
        |path| {
            let mut nodes = vec![
                Node::Original(0),
                Node::Original(3),
                Node::Parallel([0, 1]),
                Node::Original(1),
                Node::Sequence([2, 3]),
                Node::Original(2),
                Node::Sequence([4, 5]),
            ];
            let before = nodes.clone();
            assert!(path.source_before(0, 2) && path.source_before(2, 3));
            assert_eq!(complete(path, &mut nodes, &[]), Some((7, false)));
            assert_eq!(nodes, before);
        },
    );
}

#[test]
fn disjoint_preview_contexts_keep_their_internal_order_after_source_repair() {
    let global = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        )
        .resolve::<77>(),
        g::route(
            g::send::<7, 7, g::Msg<3, ()>>(),
            g::send::<7, 7, g::Msg<4, ()>>(),
        )
        .resolve::<78>(),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let choices = [
        RouteChoice {
            span: [0, 2],
            right: false,
        },
        RouteChoice {
            span: [2, 4],
            right: false,
        },
    ];
    with_path(&rows, &[Unfold::Source], &choices, |path| {
        let mut nodes = sequence(&[0, 2, 1, 3]);
        let before = nodes.clone();
        assert_eq!(complete(path, &mut nodes, &[[2, 4]]), Some((7, true)));
        let after = geometry(path, &nodes, &[[1, 2], [1, 3]]);
        assert_eq!(after, [0, 1, 2, 3]);
        let protected = |order: Vec<usize>| {
            order
                .into_iter()
                .filter(|&slot| (2..4).contains(&slot))
                .collect::<Vec<_>>()
        };
        assert_eq!(protected(after), protected(geometry(path, &before, &[])));

        // The moving arm itself still cannot intersect a protected context.
        let mut intersecting = before.clone();
        assert_eq!(
            complete(path, &mut intersecting, &[[0, 2]]),
            Some((7, false))
        );
        assert_eq!(intersecting, before);
    });
}

#[test]
fn an_unrelated_protected_inactive_slot_does_not_block_a_source_frontier() {
    let global = g::par(
        g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        )
        .resolve::<77>(),
        g::seq(
            g::route(
                g::send::<8, 8, g::Msg<3, ()>>(),
                g::send::<8, 8, g::Msg<4, ()>>(),
            )
            .resolve::<78>(),
            g::send::<8, 8, g::Msg<5, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let choices = [
        RouteChoice {
            span: [0, 2],
            right: false,
        },
        RouteChoice {
            span: [2, 4],
            right: false,
        },
    ];
    with_path(&rows, &[Unfold::Source], &choices, |path| {
        assert!(path.actors(1).is_none() && path.actors(3).is_none());
        assert!(!path.source_before(1, 3) && !path.source_before(3, 1));
        assert!(path.source_before(3, 4));
        let mut nodes = vec![
            Node::Original(0),
            Node::Original(2),
            Node::Parallel([0, 1]),
            Node::Original(4),
            Node::Sequence([2, 3]),
            Node::Original(1),
            Node::Sequence([4, 5]),
            Node::Original(3),
            Node::Sequence([6, 7]),
        ];
        let before = nodes.clone();
        let context_order = |nodes: &[Node]| {
            let mut words = vec![0; Weave::workspace_len(nodes.len(), 5).unwrap()];
            let weave = Weave::check(path, nodes, &mut words).unwrap();
            let first = weave.relocate(0).unwrap();
            let second = weave.relocate(1).unwrap();
            (weave.before(first, second), weave.before(second, first))
        };
        let original_context = context_order(&before);
        assert_eq!(original_context, (true, false));
        assert_eq!(complete(path, &mut nodes, &[[0, 2]]), Some((9, true)));
        assert_eq!(&nodes[..3], &before[..3]);
        assert_eq!(context_order(&nodes), original_context);
        assert_eq!(geometry(path, &nodes, &[[3, 4]]), [0, 2, 3, 4, 1]);
        let mut words = vec![0; Weave::workspace_len(nodes.len(), 5).unwrap()];
        let weave = Weave::check(path, &nodes, &mut words).unwrap();
        let first = weave.relocate(0).unwrap();
        let second = weave.relocate(2).unwrap();
        assert!(!weave.before(first, second) && !weave.before(second, first));
    });
}

#[test]
fn a_skipped_arm_remains_while_an_independent_frontier_is_repaired() {
    let global = g::par(
        g::seq(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::seq(
                g::route(
                    g::send::<7, 7, g::Msg<2, ()>>(),
                    g::send::<7, 7, g::Msg<3, ()>>(),
                )
                .resolve::<77>(),
                g::send::<7, 7, g::Msg<4, ()>>(),
            ),
        ),
        g::seq(
            g::route(
                g::send::<8, 8, g::Msg<5, ()>>(),
                g::send::<8, 8, g::Msg<6, ()>>(),
            )
            .resolve::<78>(),
            g::send::<8, 8, g::Msg<7, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let choices = [
        RouteChoice {
            span: [1, 3],
            right: false,
        },
        RouteChoice {
            span: [4, 6],
            right: false,
        },
    ];
    with_path(&rows, &[Unfold::Source], &choices, |path| {
        let mut nodes = vec![Node::Original(0), Node::Original(3), Node::Parallel([0, 1])];
        let mut root = 2;
        for slot in [1, 4, 6, 2, 5] {
            let next = nodes.len();
            nodes.push(Node::Original(slot));
            nodes.push(Node::Sequence([root, next]));
            root = nodes.len() - 1;
        }
        assert_eq!(complete(path, &mut nodes, &[]), Some((13, true)));
        assert_eq!(
            &nodes[..3],
            &[Node::Original(0), Node::Original(3), Node::Parallel([0, 1])]
        );
        assert_eq!(geometry(path, &nodes, &[[5, 6]]), [0, 3, 1, 4, 5, 6, 2]);
    });
}

#[test]
fn dormant_nonseed_predecessors_are_not_removed_from_frontier_bounds() {
    let global = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>().roll(),
        )
        .resolve::<77>(),
        g::seq(
            g::route(
                g::send::<7, 7, g::Msg<3, ()>>(),
                g::send::<7, 7, g::Msg<4, ()>>(),
            )
            .resolve::<78>(),
            g::send::<7, 7, g::Msg<5, ()>>(),
        ),
    );
    let rows = nullable(tap::projected(&project::<7>(&global)).collect());
    let steps = [
        Unfold::Source,
        Unfold::Dormant,
        Unfold::Choice([0, 1]),
        Unfold::Source,
        Unfold::Sequence([2, 3]),
    ];
    let choices = [
        RouteChoice {
            span: [0, 2],
            right: false,
        },
        RouteChoice {
            span: [2, 4],
            right: false,
        },
    ];
    with_path(&rows, &steps, &choices, |path| {
        assert!(path.unfolding().dormant(1));
        assert!(path.source_before(1, 3) && path.source_before(3, 4));
        let mut nodes = sequence(&[0, 2, 4, 1, 3]);
        let before = nodes.clone();
        assert_eq!(complete(path, &mut nodes, &[]), Some((9, false)));
        assert_eq!(nodes, before);
    });
}

#[test]
fn selected_empty_and_mixed_inactive_arms_keep_exact_membership() {
    let global = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<1, ()>>().roll(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        )
        .resolve::<77>(),
        g::send::<7, 7, g::Msg<3, ()>>(),
    );
    let rows = nullable(tap::projected(&project::<7>(&global)).collect());
    let steps = [
        Unfold::Dormant,
        Unfold::Source,
        Unfold::Choice([0, 1]),
        Unfold::Source,
        Unfold::Sequence([2, 3]),
    ];
    with_path(
        &rows,
        &steps,
        &[RouteChoice {
            span: [0, 2],
            right: false,
        }],
        |path| {
            assert!(path.actors(0).is_none() && path.actors(1).is_none());
            assert_eq!(path.selection([0, 2]), Some(false));
            let mut nodes = sequence(&[2, 0, 1]);
            assert_eq!(complete(path, &mut nodes, &[]), Some((5, true)));
            assert_eq!(geometry(path, &nodes, &[[1, 2]]), [1, 2, 0]);
            assert_eq!(path.selection([0, 2]), Some(false));
        },
    );
    let global = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::seq(
                g::send::<7, 7, g::Msg<2, ()>>().roll(),
                g::send::<7, 7, g::Msg<3, ()>>(),
            ),
        )
        .resolve::<77>(),
        g::send::<7, 7, g::Msg<4, ()>>(),
    );
    let rows = nullable(tap::projected(&project::<7>(&global)).collect());
    let steps = [
        Unfold::Source,
        Unfold::Dormant,
        Unfold::Source,
        Unfold::Sequence([1, 2]),
        Unfold::Choice([0, 3]),
        Unfold::Source,
        Unfold::Sequence([4, 5]),
    ];
    with_path(
        &rows,
        &steps,
        &[RouteChoice {
            span: [0, 3],
            right: false,
        }],
        |path| {
            assert!(path.unfolding().dormant(1));
            let mut nodes = sequence(&[0, 3, 1, 2]);
            assert_eq!(complete(path, &mut nodes, &[]), Some((7, true)));
            assert_eq!(geometry(path, &nodes, &[[1, 3], [2, 3]]), [0, 1, 2, 3]);
        },
    );
}

#[test]
fn malformed_contexts_short_storage_and_duplicate_literals_are_declined() {
    let global = g::route(
        g::seq(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        ),
        g::seq(
            g::send::<7, 7, g::Msg<3, ()>>(),
            g::send::<7, 7, g::Msg<4, ()>>(),
        ),
    )
    .resolve::<77>();
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [0, 4],
            right: false,
        }],
        |path| {
            let mut nodes = sequence(&[0, 1, 2, 3]);
            assert_eq!(complete(path, &mut nodes, &[[1, 4]]), None);
            let (mut workspace, mut forest) = preparation(path, &nodes);
            let last = forest.len() - 1;
            assert_eq!(
                search::source_parallel_forest(path, &mut forest[..last]),
                None
            );
            assert_eq!(
                search::complete_inactive_source_frontiers(
                    path,
                    Capture::new(&[], Some(0)).unwrap(),
                    &[],
                    &mut nodes,
                    &mut workspace,
                    &mut forest[..last]
                ),
                None
            );
            let (mut workspace, mut forest) = preparation(path, &nodes);
            nodes[1] = Node::Original(0);
            assert_eq!(
                search::complete_inactive_source_frontiers(
                    path,
                    Capture::new(&[], Some(0)).unwrap(),
                    &[],
                    &mut nodes,
                    &mut workspace,
                    &mut forest
                ),
                None
            );
        },
    );
}

fn woven_before(path: SourcePath<'_, '_, '_>, nodes: &[Node], first: usize, second: usize) -> bool {
    let mut words =
        vec![0; Weave::workspace_len(nodes.len(), path.unfolding().event_count()).unwrap()];
    let weave = Weave::check(path, nodes, &mut words).unwrap();
    weave.before(
        weave.relocate(first).unwrap(),
        weave.relocate(second).unwrap(),
    )
}

#[test]
fn observed_long_call_does_not_pull_later_work_past_a_blocked_source_frontier() {
    let global = g::par(
        g::send::<8, 9, g::Msg<1, ()>>().roll().allow_empty(),
        g::par(
            g::seq(
                g::send::<0, 1, g::Msg<2, ()>>(),
                g::send::<1, 2, g::Msg<3, ()>>(),
            ),
            g::seq(
                g::send::<3, 4, g::Msg<4, ()>>(),
                g::send::<4, 5, g::Msg<5, ()>>(),
            ),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        assert_eq!(path.unfolding().event_count(), 5);
        let cuts = actual_source_cuts(path);
        assert!(!cuts.is_empty());
        let sources: Vec<_> = rows
            .iter()
            .filter(|row| row.id() == tap::PROJECTED_SOURCE)
            .copied()
            .collect();
        assert_eq!(sources.len(), 5);

        // Synthetic complete observation table for proposal geometry only.
        // Its operation identities come from the actual compiled global above;
        // it is not an Endpoint execution or an acceptance/transport witness.
        // Long call0 spans [0,14]. Call2 [4,6] waits on call1 [1,3], while
        // later call3 [7,9] is ready. Unbounded overlap batching used to take
        // 0,1,3 together, imposing 3->2 despite the earlier pending frontier.
        let observations = [
            (0, tap::SEND_POLL),
            (1, tap::SEND_POLL),
            (1, tap::ENDPOINT_SEND),
            (1, tap::ENDPOINT_RECV),
            (2, tap::SEND_POLL),
            (2, tap::ENDPOINT_SEND),
            (2, tap::ENDPOINT_RECV),
            (3, tap::SEND_POLL),
            (3, tap::ENDPOINT_SEND),
            (3, tap::ENDPOINT_RECV),
            (4, tap::SEND_POLL),
            (4, tap::ENDPOINT_SEND),
            (4, tap::ENDPOINT_RECV),
            (0, tap::ENDPOINT_SEND),
            (0, tap::ENDPOINT_RECV),
        ];
        let records: Vec<TapEvent> = observations
            .iter()
            .enumerate()
            .map(|(ordinal, &(origin, kind))| {
                let source = sources[origin];
                let from = (source.arg0() >> 24) as u8;
                let to = (source.arg0() >> 16) as u8;
                let lane = (source.arg0() >> 8) as u8;
                let receiving = kind == tap::ENDPOINT_RECV;
                let view = if receiving { to } else { from };
                let direction = if receiving { 2 } else { 1 };
                let key = (u16::from(view) << 8)
                    | u16::from(if kind == tap::SEND_POLL {
                        view
                    } else {
                        direction
                    });
                let argument = if kind == tap::SEND_POLL {
                    0xffff_0000 | origin as u32
                } else {
                    (u32::from(view) << 24) | (u32::from(lane) << 16) | origin as u32
                };
                let mut bytes = [0; 16];
                bytes[..4].copy_from_slice(&(ordinal as u32).to_be_bytes());
                bytes[4..6].copy_from_slice(&kind.to_be_bytes());
                bytes[6..8].copy_from_slice(&key.to_be_bytes());
                bytes[8..12].copy_from_slice(&1_u32.to_be_bytes());
                bytes[12..].copy_from_slice(&argument.to_be_bytes());
                bytes.into()
            })
            .collect();
        let capture = Capture::new(&records, Some(15)).unwrap();
        let mut previous = None;
        for poison in [0, usize::MAX] {
            let mut workspace = vec![poison; search::workspace_len(path, capture).unwrap()];
            let mut nodes = vec![Node::Original(usize::MAX); 9];
            assert_eq!(
                search::observed(path, capture, 1, &cuts, &mut nodes, &mut workspace),
                Some(9)
            );
            let mut slots = geometry(path, &nodes, &[[1, 2], [3, 4]]);
            slots.sort_unstable();
            assert_eq!(slots, [0, 1, 2, 3, 4]);
            assert!(woven_before(path, &nodes, 2, 3));
            assert!(!woven_before(path, &nodes, 3, 2));
            let mut words = vec![poison; Weave::workspace_len(nodes.len(), 5).unwrap()];
            let weave = Weave::check(path, &nodes, &mut words).unwrap();
            let mut evidence = vec![CutEvidence::new(); cuts.len()];
            let mut scratch = vec![poison; rows.len()];
            weave
                .checked_order_many(&cuts, &mut evidence, &mut scratch)
                .unwrap();
            let expected = nodes.clone();
            nodes.fill(Node::Original(usize::MAX));
            assert_eq!(
                search::restore_observed(path, capture, &mut nodes, &workspace),
                Some(9)
            );
            assert_eq!(nodes, expected);
            if let Some(previous) = previous.replace(nodes.clone()) {
                assert_eq!(nodes, previous);
            }
        }
    });
}

#[test]
fn source_parallel_candidates_remove_a_batch_edge_to_an_independent_successor() {
    let global = g::par(
        g::seq(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        ),
        g::send::<8, 8, g::Msg<3, ()>>(),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        assert_eq!(path.unfolding().event_count(), 3);
        assert!(path.source_before(0, 1));
        assert!(!path.source_before(2, 1));
        assert!(!path.source_before(1, 2));
        // Source: Parallel(Sequence(a,b),c). A coarse observed batch instead
        // produced Sequence(Parallel(a,c),b), introducing the unwanted c->b.
        let mut nodes = vec![
            Node::Original(0),
            Node::Original(2),
            Node::Parallel([0, 1]),
            Node::Original(1),
            Node::Sequence([2, 3]),
        ];
        assert!(woven_before(path, &nodes, 2, 1));
        assert_eq!(geometry(path, &nodes, &[[0, 1]]), [0, 2, 1]);
        let (mut workspace, mut forest) = preparation(path, &nodes);
        // Source-only discovery includes the actual split without requiring
        // any overlapping or even known timing intervals.
        assert_eq!(search::source_parallel_forest(path, &mut forest), Some(1));
        assert_eq!(&forest[..3], &[0, 1, 0]);
        assert!(forest[3..6].iter().all(|&word| word == 0));
        assert!(forest[6..].iter().all(|&word| word == usize::MAX));
        let mut words = vec![0; Weave::workspace_len(nodes.len(), 3).unwrap()];
        assert_eq!(
            search::restore_source_parallel_forest(
                path,
                Capture::new(&[], Some(0)).unwrap(),
                &mut nodes,
                &mut workspace,
                &mut forest,
                &mut words,
            ),
            Some((5, 1))
        );
        assert!(!woven_before(path, &nodes, 2, 1));
        assert!(!woven_before(path, &nodes, 1, 2));
        assert_eq!(geometry(path, &nodes, &[[0, 1]]), [0, 1, 2]);
        // Geometry only: no Endpoint operation or capture was admitted here.
    });
}

fn restore_geometry_forest(
    path: SourcePath<'_, '_, '_>,
    nodes: &mut [Node],
    target: [usize; 3],
    context: [usize; 2],
) -> Option<(usize, usize)> {
    let count = path.unfolding().event_count();
    assert_eq!(
        path.unfolding()
            .indexed_parts([target[0], target[2]], path.index),
        Some((NodeKind::Parallel, target[1]))
    );
    assert_eq!(path.selection(context), Some(false));
    let mut geometry = vec![0; Weave::workspace_len(nodes.len(), count).unwrap()];
    Weave::check(path, nodes, &mut geometry).unwrap();
    let capture = Capture::new(&[], Some(0)).unwrap();
    let mut workspace = vec![0; search::workspace_len(path, capture).unwrap()];
    let mut forest = vec![0; 4 * count];
    forest[2 * count..].fill(usize::MAX);
    forest[target[1] - 1] = 1;
    forest[2 * count..2 * count + 2].copy_from_slice(&context);
    // These are hand-selected source targets and actual proposal geometry.
    // No observed crossing, preview event or completed capture is invented.
    // E0 may contain a Sequence inside a Parallel: restoration checks the
    // actual Weave geometry, independently of observed batch shape.
    search::restore_source_parallel_forest(
        path,
        capture,
        nodes,
        &mut workspace,
        &mut forest,
        &mut geometry,
    )
}

fn nullable_prefix_parallel_choice() -> Vec<TapEvent> {
    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>().roll(),
        g::par(
            g::send::<8, 8, g::Msg<2, ()>>(),
            g::route(
                g::send::<7, 7, g::Msg<3, ()>>(),
                g::send::<7, 7, g::Msg<4, ()>>(),
            )
            .resolve::<77>(),
        ),
    );
    nullable(tap::projected(&project::<7>(&global)).collect())
}

#[test]
fn forest_skips_a_target_that_adds_a_new_predecessor_to_a_protected_choice() {
    let rows = nullable_prefix_parallel_choice();
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [2, 4],
            right: false,
        }],
        |path| {
            let mut nodes = sequence(&[2, 3, 0, 1]);
            let before = nodes.clone();
            let mut cuts = [Cut {
                scope: 0,
                anchor: 0,
            }; 1];
            assert_eq!(source_cut_locators(path, &mut cuts), Ok(1));
            for member in 2..4 {
                assert!(path.source_before(0, member));
                assert!(source_cut_discharges(path, &cuts, 0, member));
                assert!(!woven_before(path, &before, 0, member));
            }
            assert_eq!(
                restore_geometry_forest(path, &mut nodes, [1, 2, 4], [2, 4]),
                Some((7, 0))
            );
            assert_eq!(nodes, before);
            assert_eq!(geometry(path, &nodes, &[]), [2, 3, 0, 1]);
        },
    );
}

#[test]
fn forest_keeps_a_target_when_its_protected_predecessors_already_exist() {
    let rows = nullable_prefix_parallel_choice();
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [2, 4],
            right: false,
        }],
        |path| {
            let mut nodes = sequence(&[0, 1, 2, 3]);
            for member in 2..4 {
                assert!(woven_before(path, &nodes, 0, member));
                assert!(woven_before(path, &nodes, 1, member));
            }
            assert_eq!(
                restore_geometry_forest(path, &mut nodes, [1, 2, 4], [2, 4]),
                Some((7, 1))
            );
            assert_eq!(geometry(path, &nodes, &[[0, 2], [0, 3]]), [0, 1, 2, 3]);
            for member in 2..4 {
                assert!(woven_before(path, &nodes, 0, member));
                assert!(!woven_before(path, &nodes, 1, member));
                assert!(!woven_before(path, &nodes, member, 1));
            }
            assert!(woven_before(path, &nodes, 2, 3));
        },
    );
}

#[test]
fn preview_refinement_removes_waits_without_reintroducing_protected_incoming_edges() {
    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>().roll(),
        g::par(
            g::seq(
                g::send::<8, 8, g::Msg<2, ()>>(),
                g::send::<8, 8, g::Msg<3, ()>>(),
            ),
            g::route(
                g::send::<7, 7, g::Msg<4, ()>>(),
                g::send::<7, 7, g::Msg<5, ()>>(),
            )
            .resolve::<77>(),
        ),
    );
    let rows = nullable(tap::projected(&project::<7>(&global)).collect());
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [3, 5],
            right: false,
        }],
        |path| {
            let mut preview = sequence(&[1, 3, 4, 0, 2]);
            let original = preview.clone();
            let cuts = actual_source_cuts(path);
            assert_eq!(path.unfolding().event_count(), 5);
            assert!(path.actors(3).is_some());
            assert!(path.actors(4).is_none());
            assert!(woven_before(path, &preview, 4, 2));
            for query in 3..5 {
                assert!(source_cut_discharges(path, &cuts, 0, query));
                assert!(!woven_before(path, &preview, 0, query));
            }
            // The source-wide reconstruction would reintroduce 0 -> 3/4,
            // so its existing protected-context guard correctly refuses it.
            assert_eq!(
                restore_geometry_forest(path, &mut preview, [1, 3, 5], [3, 5]),
                Some((9, 0))
            );
            assert_eq!(preview, original);

            // Refine the actual preview directly, without that reconstruction.
            // The independent oracle checks every pair and original literal.
            assert!(checked_prepared_batch_refinement(path, &cuts, &mut preview) > 0);
            for first in 0..5 {
                for second in 0..5 {
                    assert_eq!(
                        woven_before(path, &preview, first, second),
                        first == 1 && second == 2,
                        "unexpected preview relation {first} -> {second}"
                    );
                }
            }
            assert!(path.actors(4).is_none());
        },
    );
}

#[test]
fn forest_checks_the_final_ancestor_chain_not_each_temporary_pass() {
    let global = g::par(
        g::send::<9, 9, g::Msg<1, ()>>(),
        g::seq(
            g::send::<7, 7, g::Msg<2, ()>>(),
            g::par(
                g::send::<8, 8, g::Msg<3, ()>>(),
                g::route(
                    g::send::<7, 7, g::Msg<4, ()>>(),
                    g::send::<7, 7, g::Msg<5, ()>>(),
                )
                .resolve::<77>(),
            ),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [3, 5],
            right: false,
        }],
        |path| {
            // E0 = Parallel(0, Sequence(1, 2, 3, 4)).
            let mut nodes = vec![
                Node::Original(0),
                Node::Original(1),
                Node::Original(2),
                Node::Sequence([1, 2]),
                Node::Original(3),
                Node::Sequence([3, 4]),
                Node::Original(4),
                Node::Sequence([5, 6]),
                Node::Parallel([0, 7]),
            ];
            for member in 3..5 {
                assert!(!woven_before(path, &nodes, 0, member));
                assert!(!woven_before(path, &nodes, member, 0));
                assert!(woven_before(path, &nodes, 1, member));
                assert!(woven_before(path, &nodes, 2, member));
            }

            // The single inner restoration really adds 0 -> context. That
            // temporary edge must not reject its safe full ancestor chain.
            let mut intermediate = nodes.clone();
            let capture = Capture::new(&[], Some(0)).unwrap();
            let mut workspace = vec![0; search::workspace_len(path, capture).unwrap()];
            assert_eq!(
                search::restore_source_parallel(
                    path,
                    capture,
                    [2, 3, 5],
                    &mut intermediate,
                    &mut workspace,
                ),
                Some(9)
            );
            for member in 3..5 {
                assert!(woven_before(path, &intermediate, 0, member));
            }

            assert_eq!(
                restore_geometry_forest(path, &mut nodes, [2, 3, 5], [3, 5]),
                Some((9, 2))
            );
            assert_eq!(geometry(path, &nodes, &[[1, 3], [1, 4]]), [0, 1, 2, 3, 4]);
            for member in 3..5 {
                assert!(!woven_before(path, &nodes, 0, member));
                assert!(!woven_before(path, &nodes, member, 0));
                assert!(!woven_before(path, &nodes, 2, member));
                assert!(!woven_before(path, &nodes, member, 2));
                assert!(woven_before(path, &nodes, 1, member));
            }
            assert!(woven_before(path, &nodes, 3, 4));
        },
    );
}

// Real projected-source geometry, without fabricated accepted calls.
fn checked_batch_refinement(
    path: SourcePath<'_, '_, '_>,
    cuts: &[Cut],
    nodes: &mut [Node],
    selected_nodes: usize,
) -> usize {
    let count = path.unfolding().event_count();
    geometry(path, nodes, &[]);
    let before: Vec<_> = (0..count)
        .map(|first| {
            (0..count)
                .map(|second| woven_before(path, nodes, first, second))
                .collect::<Vec<_>>()
        })
        .collect();
    let mut parents = vec![usize::MAX; nodes.len()];
    let mut saved = vec![usize::MAX; 3 * nodes.len()];
    let changes = search::refine_observed_batches(
        path,
        cuts,
        nodes,
        selected_nodes,
        &mut parents,
        &mut saved,
    )
    .expect("projected source fits its existing caller-owned workspaces");
    let mut literals = geometry(path, nodes, &[]);
    literals.sort_unstable();
    assert_eq!(literals, (0..count).collect::<Vec<_>>());
    let mut removed = 0usize;
    for (first, row) in before.iter().enumerate() {
        for (second, &old) in row.iter().enumerate() {
            let after = woven_before(path, nodes, first, second);
            assert!(!after || old, "new pair {first}->{second}");
            if path.unfolding().before(first, second)
                && !source_cut_discharges(path, cuts, first, second)
            {
                assert!(old, "fixture omitted required {first}->{second}");
                assert!(after, "refinement lost required {first}->{second}");
            }
            removed += usize::from(old && !after);
        }
    }
    assert_eq!(changes == 0, removed == 0);
    changes
}

#[test]
fn batch_refinement_keeps_the_actual_dependency_and_removes_the_other_batch_wait() {
    let global = g::par(
        g::seq(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        ),
        g::send::<8, 8, g::Msg<3, ()>>(),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let mut nodes = vec![
            Node::Original(0),
            Node::Original(2),
            Node::Parallel([0, 1]),
            Node::Original(1),
            Node::Sequence([2, 3]),
        ];
        assert!(woven_before(path, &nodes, 2, 1));
        let selected_nodes = nodes.len();
        assert!(checked_batch_refinement(path, &[], &mut nodes, selected_nodes) > 0);
        assert!(woven_before(path, &nodes, 0, 1));
        assert!(!woven_before(path, &nodes, 2, 1));
        assert!(!woven_before(path, &nodes, 1, 2));
    });
}

#[test]
fn batch_refinement_handles_an_intervening_batch_and_two_later_operations() {
    // IDs: rolled request=0, reply=1, continuation=2; independent pair=3,4.
    let global = g::par(
        g::seq(
            g::seq(
                g::send::<7, 7, g::Msg<1, ()>>(),
                g::send::<7, 7, g::Msg<2, ()>>(),
            )
            .roll(),
            g::send::<7, 7, g::Msg<3, ()>>(),
        ),
        g::seq(
            g::send::<8, 8, g::Msg<4, ()>>(),
            g::send::<8, 8, g::Msg<5, ()>>(),
        ),
    );
    let rows = nullable(tap::projected(&project::<7>(&global)).collect());
    with_path(&rows, &[Unfold::Source], &[], |path| {
        assert_eq!(path.unfolding().event_count(), 5);
        let cuts = actual_source_cuts(path);
        assert_eq!(cuts.len(), 1);
        assert!(path.source_before(1, 2));
        assert!(source_cut_discharges(path, &cuts, 1, 2));
        assert!(!path.source_before(2, 1));
        // An early [0,2] batch, intervening 3, then the two-member [4,1] batch.
        let mut nodes = vec![
            Node::Original(0),
            Node::Original(2),
            Node::Parallel([0, 1]),
            Node::Original(3),
            Node::Sequence([2, 3]),
            Node::Original(4),
            Node::Original(1),
            Node::Parallel([5, 6]),
            Node::Sequence([4, 7]),
        ];
        assert!(woven_before(path, &nodes, 2, 1));
        let selected_nodes = nodes.len();
        assert!(checked_batch_refinement(path, &cuts, &mut nodes, selected_nodes) > 0);
        assert!(woven_before(path, &nodes, 0, 1));
        assert!(woven_before(path, &nodes, 3, 4));
        assert!(!woven_before(path, &nodes, 2, 1));
        assert!(!woven_before(path, &nodes, 1, 2));
    });
}

#[test]
fn batch_refinement_retains_both_genuine_predecessors() {
    let global = g::seq(
        g::par(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<8, 8, g::Msg<2, ()>>(),
        ),
        g::send::<7, 7, g::Msg<3, ()>>(),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let mut nodes = vec![
            Node::Original(0),
            Node::Original(1),
            Node::Parallel([0, 1]),
            Node::Original(2),
            Node::Sequence([2, 3]),
        ];
        assert!(path.source_before(0, 2));
        assert!(path.source_before(1, 2));
        let selected_nodes = nodes.len();
        assert_eq!(
            checked_batch_refinement(path, &[], &mut nodes, selected_nodes),
            0
        );
        assert!(woven_before(path, &nodes, 0, 2));
        assert!(woven_before(path, &nodes, 1, 2));
    });
}

#[test]
fn batch_refinement_uses_the_same_nullable_cut_for_a_required_source_edge() {
    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>().roll(),
        g::send::<7, 7, g::Msg<2, ()>>(),
    );
    let rows = nullable(tap::projected(&project::<7>(&global)).collect());
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let cuts = actual_source_cuts(path);
        assert_eq!(cuts.len(), 1);
        assert!(path.source_before(0, 1));
        assert!(source_cut_discharges(path, &cuts, 0, 1));
        let mut retained = sequence(&[0, 1]);
        assert_eq!(checked_batch_refinement(path, &[], &mut retained, 3), 0);
        assert!(woven_before(path, &retained, 0, 1));
        let mut discharged = sequence(&[0, 1]);
        assert!(checked_batch_refinement(path, &cuts, &mut discharged, 3) > 0);
        assert!(!woven_before(path, &discharged, 0, 1));
        assert!(!woven_before(path, &discharged, 1, 0));
    });
}

#[test]
fn batch_refinement_preserves_the_unselected_original_suffix() {
    let global = g::par(
        g::seq(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::route(
                g::send::<7, 7, g::Msg<2, ()>>(),
                g::send::<7, 7, g::Msg<3, ()>>(),
            )
            .resolve::<77>(),
        ),
        g::send::<8, 8, g::Msg<4, ()>>(),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [1, 3],
            right: false,
        }],
        |path| {
            assert!(path.actors(2).is_none());
            let mut nodes = vec![
                Node::Original(0),
                Node::Original(3),
                Node::Parallel([0, 1]),
                Node::Original(1),
                Node::Sequence([2, 3]),
                Node::Original(2),
                Node::Sequence([4, 5]),
            ];
            let incoming: Vec<_> = (0..4)
                .map(|slot| woven_before(path, &nodes, slot, 2))
                .collect();
            assert!(checked_batch_refinement(path, &[], &mut nodes, 5) > 0);
            assert!(path.actors(2).is_none());
            assert!(!woven_before(path, &nodes, 3, 1));
            for (slot, old) in incoming.into_iter().enumerate() {
                assert_eq!(woven_before(path, &nodes, slot, 2), old);
                assert!(!woven_before(path, &nodes, 2, slot));
            }
        },
    );
}

#[test]
fn batch_refinement_removes_only_the_independent_wait_inside_a_sequence_context() {
    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>(),
        g::par(
            g::send::<8, 8, g::Msg<2, ()>>(),
            g::send::<7, 7, g::Msg<3, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        assert!(path.source_before(0, 1));
        assert!(path.source_before(0, 2));
        assert!(!path.source_before(1, 2));
        let mut nodes = sequence(&[0, 1, 2]);
        assert!(woven_before(path, &nodes, 1, 2));
        assert!(checked_batch_refinement(path, &[], &mut nodes, 5) > 0);
        assert!(woven_before(path, &nodes, 0, 1));
        assert!(woven_before(path, &nodes, 0, 2));
        assert!(!woven_before(path, &nodes, 1, 2));
        assert!(!woven_before(path, &nodes, 2, 1));
    });
}

#[test]
fn batch_refinement_reassociates_a_required_chain_without_changing_any_pair() {
    let global = g::seq(
        g::seq(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        ),
        g::send::<7, 7, g::Msg<3, ()>>(),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let mut nodes = sequence(&[0, 1, 2]);
        assert_eq!(checked_batch_refinement(path, &[], &mut nodes, 5), 0);
        assert!(woven_before(path, &nodes, 0, 1));
        assert!(woven_before(path, &nodes, 0, 2));
        assert!(woven_before(path, &nodes, 1, 2));
    });
}

#[test]
fn final_batch_refinement_includes_inactive_literals_and_keeps_their_source_dependencies() {
    let global = g::par(
        g::seq(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::route(
                g::send::<7, 7, g::Msg<2, ()>>(),
                g::send::<7, 7, g::Msg<3, ()>>(),
            )
            .resolve::<77>(),
        ),
        g::send::<8, 8, g::Msg<4, ()>>(),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [1, 3],
            right: false,
        }],
        |path| {
            assert!(path.actors(2).is_none());
            let mut nodes = vec![
                Node::Original(0),
                Node::Original(3),
                Node::Parallel([0, 1]),
                Node::Original(1),
                Node::Sequence([2, 3]),
                Node::Original(2),
                Node::Sequence([4, 5]),
            ];
            assert!(woven_before(path, &nodes, 1, 2));
            assert!(woven_before(path, &nodes, 3, 2));
            let whole_root = nodes.len();
            assert!(checked_batch_refinement(path, &[], &mut nodes, whole_root) > 0);
            assert!(path.actors(2).is_none());
            assert!(woven_before(path, &nodes, 0, 1));
            assert!(woven_before(path, &nodes, 0, 2));
            assert!(!woven_before(path, &nodes, 1, 2));
            assert!(!woven_before(path, &nodes, 3, 2));
            assert!(!woven_before(path, &nodes, 3, 1));
        },
    );
}

#[test]
fn final_batch_refinement_removes_a_discharged_wait_between_two_inactive_arms() {
    let global = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        )
        .resolve::<77>()
        .roll(),
        g::route(
            g::send::<7, 7, g::Msg<3, ()>>(),
            g::send::<7, 7, g::Msg<4, ()>>(),
        )
        .resolve::<78>(),
    );
    let rows = nullable(tap::projected(&project::<7>(&global)).collect());
    with_path(
        &rows,
        &[Unfold::Source],
        &[
            RouteChoice {
                span: [0, 2],
                right: true,
            },
            RouteChoice {
                span: [2, 4],
                right: false,
            },
        ],
        |path| {
            let cuts = actual_source_cuts(path);
            assert_eq!(path.unfolding().event_count(), 4);
            assert_eq!(cuts.len(), 1);
            assert!(path.actors(0).is_none());
            assert!(path.actors(3).is_none());
            assert!(path.source_before(0, 3));
            assert!(source_cut_discharges(path, &cuts, 0, 3));
            // Both inactive literals are outside the closed selected prefix.
            // These geometry checks grant no accepted call or ready query.
            let original = sequence(&[1, 2, 0, 3]);
            let mut selected_only = original.clone();
            checked_batch_refinement(path, &cuts, &mut selected_only, 3);
            assert!(woven_before(path, &selected_only, 0, 3));
            let mut complete = original;
            let whole_root = complete.len();
            assert!(checked_batch_refinement(path, &cuts, &mut complete, whole_root) > 0);
            assert!(!woven_before(path, &complete, 0, 3));
            assert!(!woven_before(path, &complete, 3, 0));
            assert!(path.actors(0).is_none());
            assert!(path.actors(3).is_none());
            assert!(path.actors(1).is_some());
            assert!(path.actors(2).is_some());
        },
    );
}

// Exercise the production full-root wrapper with its existing caller-owned
// space, and compare its relation with the independent checked pair oracle.
fn checked_prepared_batch_refinement(
    path: SourcePath<'_, '_, '_>,
    cuts: &[Cut],
    nodes: &mut [Node],
) -> usize {
    let count = path.unfolding().event_count();
    geometry(path, nodes, &[]);
    let before: Vec<_> = (0..count)
        .map(|first| {
            (0..count)
                .map(|second| woven_before(path, nodes, first, second))
                .collect::<Vec<_>>()
        })
        .collect();
    let capture = Capture::new(&[], Some(0)).unwrap();
    let mut workspace = vec![usize::MAX; search::workspace_len(path, capture).unwrap()];
    let changes = search::refine_prepared_proposal(path, capture, cuts, nodes, &mut workspace)
        .expect("two sweeps reuse the complete existing proposal workspace");
    let mut literals = geometry(path, nodes, &[]);
    literals.sort_unstable();
    assert_eq!(literals, (0..count).collect::<Vec<_>>());
    let mut removed = 0usize;
    for (first, row) in before.iter().enumerate() {
        for (second, &old) in row.iter().enumerate() {
            let after = woven_before(path, nodes, first, second);
            assert!(!after || old, "new pair {first}->{second}");
            if path.unfolding().before(first, second)
                && !source_cut_discharges(path, cuts, first, second)
            {
                assert!(old, "fixture omitted required {first}->{second}");
                assert!(after, "refinement lost required {first}->{second}");
            }
            removed += usize::from(old && !after);
        }
    }
    assert_eq!(changes == 0, removed == 0);
    changes
}

#[test]
fn prepared_batch_refinement_separates_an_independent_right_sequence_prefix() {
    // Source C and B are independent; each must precede D. The prepared
    // right-associated tree imposes one unnecessary C -> B wait.
    let global = g::seq(
        g::par(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<8, 8, g::Msg<2, ()>>(),
        ),
        g::send::<7, 7, g::Msg<3, ()>>(),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let original = vec![
            Node::Original(0),
            Node::Original(1),
            Node::Original(2),
            Node::Sequence([1, 2]),
            Node::Sequence([0, 3]),
        ];
        assert!(!path.source_before(0, 1));
        assert!(path.source_before(0, 2));
        assert!(path.source_before(1, 2));
        let mut forward_only = original.clone();
        assert_eq!(checked_batch_refinement(path, &[], &mut forward_only, 5), 0);
        assert!(woven_before(path, &forward_only, 0, 1));

        let mut complete = original;
        assert!(checked_prepared_batch_refinement(path, &[], &mut complete) > 0);
        assert!(!woven_before(path, &complete, 0, 1));
        assert!(!woven_before(path, &complete, 1, 0));
        assert!(woven_before(path, &complete, 0, 2));
        assert!(woven_before(path, &complete, 1, 2));
    });
}

#[test]
fn prepared_batch_refinement_extracts_an_independent_right_parallel_component() {
    // Source IDs are B=0,C=1,D=2. The candidate gives B an artificial incoming
    // edge from C, while C -> D is a genuine required edge.
    let global = g::par(
        g::send::<8, 8, g::Msg<1, ()>>(),
        g::seq(
            g::send::<7, 7, g::Msg<2, ()>>(),
            g::send::<7, 7, g::Msg<3, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let original = vec![
            Node::Original(1),
            Node::Original(0),
            Node::Original(2),
            Node::Parallel([1, 2]),
            Node::Sequence([0, 3]),
        ];
        assert!(!path.source_before(1, 0));
        assert!(path.source_before(1, 2));
        let mut forward_only = original.clone();
        assert_eq!(checked_batch_refinement(path, &[], &mut forward_only, 5), 0);
        assert!(woven_before(path, &forward_only, 1, 0));

        let mut complete = original;
        assert!(checked_prepared_batch_refinement(path, &[], &mut complete) > 0);
        assert!(woven_before(path, &complete, 1, 2));
        for peer in [1, 2] {
            assert!(!woven_before(path, &complete, 0, peer));
            assert!(!woven_before(path, &complete, peer, 0));
        }
    });
}

#[test]
fn prepared_batch_refinement_retains_both_required_right_parallel_edges() {
    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>(),
        g::par(
            g::send::<8, 8, g::Msg<2, ()>>(),
            g::send::<7, 7, g::Msg<3, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let mut nodes = vec![
            Node::Original(0),
            Node::Original(1),
            Node::Original(2),
            Node::Parallel([1, 2]),
            Node::Sequence([0, 3]),
        ];
        assert!(path.source_before(0, 1));
        assert!(path.source_before(0, 2));
        assert_eq!(checked_prepared_batch_refinement(path, &[], &mut nodes), 0);
        assert!(woven_before(path, &nodes, 0, 1));
        assert!(woven_before(path, &nodes, 0, 2));
        assert!(!woven_before(path, &nodes, 1, 2));
        assert!(!woven_before(path, &nodes, 2, 1));
    });
}

#[test]
fn prepared_batch_refinement_reverses_the_same_cut_and_body_cache_coordinates() {
    // Source IDs are C=0,D=1,B=2. Nullable C,D share one actual roll body:
    // C -> D stays required, while its cut discharges C -> B and D -> B.
    let global = g::seq(
        g::seq(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        )
        .roll()
        .allow_empty(),
        g::send::<7, 7, g::Msg<3, ()>>(),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let cuts = actual_source_cuts(path);
        assert_eq!(cuts.len(), 1);
        assert!(path.source_before(0, 1));
        assert!(path.source_before(0, 2));
        assert!(!source_cut_discharges(path, &cuts, 0, 1));
        assert!(source_cut_discharges(path, &cuts, 0, 2));
        assert!(!source_cut_discharges(path, &cuts, 2, 0));
        assert!(source_cut_body_member(path, &cuts, 0));
        assert!(!source_cut_body_member(path, &cuts, 2));
        let original = vec![
            Node::Original(0),
            Node::Original(2),
            Node::Original(1),
            Node::Sequence([1, 2]),
            Node::Sequence([0, 3]),
        ];
        let mut forward_only = original.clone();
        assert!(checked_batch_refinement(path, &cuts, &mut forward_only, 5) > 0);
        assert!(!woven_before(path, &forward_only, 2, 1));
        assert!(woven_before(path, &forward_only, 0, 2));

        let mut complete = original;
        assert!(checked_prepared_batch_refinement(path, &cuts, &mut complete) > 0);
        assert!(woven_before(path, &complete, 0, 1));
        for member in [0, 1] {
            assert!(!woven_before(path, &complete, member, 2));
            assert!(!woven_before(path, &complete, 2, member));
        }
    });
}

// Real projected-source partition checks against the independent geometry.
fn checked_parallel_group_refinement(
    path: SourcePath<'_, '_, '_>,
    cuts: &[Cut],
    nodes: &mut [Node],
) -> usize {
    let count = path.unfolding().event_count();
    geometry(path, nodes, &[]);
    let before: Vec<_> = (0..count)
        .map(|first| {
            (0..count)
                .map(|second| woven_before(path, nodes, first, second))
                .collect::<Vec<_>>()
        })
        .collect();
    let mut parents = vec![usize::MAX; nodes.len()];
    let mut saved = vec![usize::MAX; 3 * nodes.len()];
    let changes = search::refine_parallel_groups(path, cuts, nodes, &mut parents, &mut saved)
        .expect("component grouping fits the existing parent and snapshot storage");
    let mut literals = geometry(path, nodes, &[]);
    literals.sort_unstable();
    assert_eq!(literals, (0..count).collect::<Vec<_>>());
    let mut removed = 0usize;
    for (first, row) in before.iter().enumerate() {
        for (second, &old) in row.iter().enumerate() {
            let after = woven_before(path, nodes, first, second);
            assert!(!after || old, "grouping added {first}->{second}");
            if path.unfolding().before(first, second)
                && !source_cut_discharges(path, cuts, first, second)
            {
                assert!(old, "fixture omitted required {first}->{second}");
                assert!(after, "grouping lost required {first}->{second}");
            }
            removed += usize::from(old && !after);
        }
    }
    assert_eq!(changes == 0, removed == 0);
    changes
}

#[test]
fn parallel_grouping_separates_diagonal_dependencies_and_keeps_whole_sequences() {
    // A is itself Sequence(0,1); B=2, C=3, D=4. Only A->B and C->D
    // connect the frontiers. Each whole side has a genuine dependency.
    let global = g::par(
        g::seq(
            g::seq(
                g::send::<7, 7, g::Msg<1, ()>>(),
                g::send::<7, 7, g::Msg<2, ()>>(),
            ),
            g::send::<7, 7, g::Msg<3, ()>>(),
        ),
        g::seq(
            g::send::<8, 8, g::Msg<4, ()>>(),
            g::send::<8, 8, g::Msg<5, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let original = vec![
            Node::Original(0),
            Node::Original(1),
            Node::Sequence([0, 1]),
            Node::Original(3),
            Node::Parallel([2, 3]),
            Node::Original(2),
            Node::Original(4),
            Node::Parallel([5, 6]),
            Node::Sequence([4, 7]),
        ];
        let mut forward_only = original.clone();
        assert_eq!(checked_batch_refinement(path, &[], &mut forward_only, 9), 0);
        let mut partitioned = original.clone();
        assert_eq!(
            checked_parallel_group_refinement(path, &[], &mut partitioned),
            1
        );
        for [first, second] in [[0, 1], [0, 2], [1, 2], [3, 4]] {
            assert!(woven_before(path, &partitioned, first, second));
        }
        for [first, second] in [[0, 4], [1, 4], [3, 2]] {
            assert!(!woven_before(path, &partitioned, first, second));
            assert!(!woven_before(path, &partitioned, second, first));
        }
        // A grouping-only change must reach the real wrapper's change count.
        let mut complete = original;
        assert!(checked_prepared_batch_refinement(path, &[], &mut complete) > 0);
        for first in 0..5 {
            for second in 0..5 {
                assert_eq!(
                    woven_before(path, &complete, first, second),
                    woven_before(path, &partitioned, first, second)
                );
            }
        }
    });
}

#[test]
fn parallel_grouping_keeps_a_connected_required_graph() {
    let global = g::seq(
        g::par(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<8, 8, g::Msg<2, ()>>(),
        ),
        g::par(
            g::send::<7, 7, g::Msg<3, ()>>(),
            g::send::<8, 8, g::Msg<4, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let mut nodes = vec![
            Node::Original(0),
            Node::Original(1),
            Node::Parallel([0, 1]),
            Node::Original(2),
            Node::Original(3),
            Node::Parallel([3, 4]),
            Node::Sequence([2, 5]),
        ];
        let original = nodes.clone();
        assert_eq!(checked_parallel_group_refinement(path, &[], &mut nodes), 0);
        assert_eq!(nodes, original);
        for first in 0..2 {
            for second in 2..4 {
                assert!(path.source_before(first, second));
                assert!(woven_before(path, &nodes, first, second));
            }
        }
    });
}

#[test]
fn parallel_grouping_supports_left_only_and_right_only_groups() {
    // IDs 0 and 5 are independent. The two middle chains give two genuine
    // two-sided groups beside these one-sided identity groups.
    let global = g::par(
        g::par(
            g::send::<9, 9, g::Msg<1, ()>>(),
            g::seq(
                g::send::<7, 7, g::Msg<2, ()>>(),
                g::send::<7, 7, g::Msg<3, ()>>(),
            ),
        ),
        g::par(
            g::seq(
                g::send::<8, 8, g::Msg<4, ()>>(),
                g::send::<8, 8, g::Msg<5, ()>>(),
            ),
            g::send::<10, 10, g::Msg<6, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let mut nodes = vec![
            Node::Original(0),
            Node::Original(1),
            Node::Parallel([0, 1]),
            Node::Original(3),
            Node::Parallel([2, 3]),
            Node::Original(2),
            Node::Original(4),
            Node::Parallel([5, 6]),
            Node::Original(5),
            Node::Parallel([7, 8]),
            Node::Sequence([4, 9]),
        ];
        assert_eq!(checked_parallel_group_refinement(path, &[], &mut nodes), 1);
        assert!(woven_before(path, &nodes, 1, 2));
        assert!(woven_before(path, &nodes, 3, 4));
        for isolated in [0, 5] {
            for peer in 0..6 {
                assert!(!woven_before(path, &nodes, isolated, peer));
                assert!(!woven_before(path, &nodes, peer, isolated));
            }
        }
        assert!(!woven_before(path, &nodes, 1, 4));
        assert!(!woven_before(path, &nodes, 3, 2));
    });
}

#[test]
fn parallel_grouping_uses_actual_asymmetric_cuts_for_inactive_literals() {
    let global = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        )
        .resolve::<77>()
        .roll()
        .allow_empty(),
        g::send::<7, 7, g::Msg<3, ()>>(),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [0, 2],
            right: true,
        }],
        |path| {
            assert!(path.actors(0).is_none());
            assert!(path.actors(1).is_some());
            let cuts = actual_source_cuts(path);
            assert_eq!(cuts.len(), 1);
            for first in 0..2 {
                assert!(path.source_before(first, 2));
                assert!(source_cut_discharges(path, &cuts, first, 2));
                assert!(!source_cut_discharges(path, &cuts, 2, first));
            }
            let original = vec![
                Node::Original(0),
                Node::Original(1),
                Node::Parallel([0, 1]),
                Node::Original(2),
                Node::Sequence([2, 3]),
            ];
            let mut retained = original.clone();
            assert_eq!(
                checked_parallel_group_refinement(path, &[], &mut retained),
                0
            );
            // A selected-only guard would wrongly split this required no-cut graph.
            assert!(woven_before(path, &retained, 0, 2));
            let mut discharged = original;
            assert_eq!(
                checked_parallel_group_refinement(path, &cuts, &mut discharged),
                1
            );
            for first in 0..2 {
                assert!(!woven_before(path, &discharged, first, 2));
                assert!(!woven_before(path, &discharged, 2, first));
            }
            assert!(path.actors(0).is_none());
        },
    );
}

fn checked_refinement_pair_potential(path: SourcePath<'_, '_, '_>, nodes: &[Node]) -> usize {
    geometry(path, nodes, &[]);
    let count = path.unfolding().event_count();
    let mut expected = 0usize;
    for first in 0..count {
        for second in 0..count {
            expected += usize::from(woven_before(path, nodes, first, second));
        }
    }
    let mut parents = vec![usize::MAX; nodes.len()];
    let mut saved = vec![usize::MAX; 3 * nodes.len()];
    let potential = search::refinement_pair_potential(count, nodes, &mut parents, &mut saved)
        .expect("the independently checked full tree has an exact pair count");
    assert_eq!(potential, expected);
    potential
}

#[test]
fn prepared_batch_refinement_repeats_after_grouping_exposes_an_inner_wait() {
    // Source a=0,b=1,d=2,c=3,e=4 requires a->b, a->d and c->e.
    // The first grouping exposes Seq(Seq(a,b),d), whose b->d wait can
    // only be removed by a subsequent directional sweep.
    let global = g::par(
        g::seq(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::par(
                g::send::<7, 7, g::Msg<2, ()>>(),
                g::send::<7, 7, g::Msg<3, ()>>(),
            ),
        ),
        g::seq(
            g::send::<8, 8, g::Msg<4, ()>>(),
            g::send::<8, 8, g::Msg<5, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let original = vec![
            Node::Original(0),
            Node::Original(1),
            Node::Sequence([0, 1]),
            Node::Original(3),
            Node::Parallel([2, 3]),
            Node::Original(2),
            Node::Original(4),
            Node::Parallel([5, 6]),
            Node::Sequence([4, 7]),
        ];
        assert_eq!(path.unfolding().event_count(), 5);
        assert!(!path.source_before(1, 2));
        assert_eq!(checked_refinement_pair_potential(path, &original), 7);

        let mut grouped = original.clone();
        assert_eq!(
            checked_parallel_group_refinement(path, &[], &mut grouped),
            1
        );
        assert_eq!(checked_refinement_pair_potential(path, &grouped), 4);
        assert!(woven_before(path, &grouped, 1, 2));

        let mut complete = original;
        assert!(checked_prepared_batch_refinement(path, &[], &mut complete) > 0);
        assert_eq!(checked_refinement_pair_potential(path, &complete), 3);
        assert!(!woven_before(path, &complete, 1, 2));
        for first in 0..5 {
            for second in 0..5 {
                assert_eq!(
                    woven_before(path, &complete, first, second),
                    path.source_before(first, second)
                );
            }
        }
    });
}

#[test]
fn refinement_potential_matches_the_independent_order_and_stops_at_zero() {
    let global = g::par(
        g::send::<7, 7, g::Msg<1, ()>>(),
        g::par(
            g::send::<8, 8, g::Msg<2, ()>>(),
            g::send::<9, 9, g::Msg<3, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let parallel = vec![
            Node::Original(0),
            Node::Original(1),
            Node::Parallel([0, 1]),
            Node::Original(2),
            Node::Parallel([2, 3]),
        ];
        let mut mixed = parallel.clone();
        mixed[4] = Node::Sequence([2, 3]);
        let mut sequence = mixed.clone();
        sequence[2] = Node::Sequence([0, 1]);
        for (nodes, expected) in [(&parallel, 0), (&mixed, 2), (&sequence, 3)] {
            assert_eq!(checked_refinement_pair_potential(path, nodes), expected);
        }
        let mut unchanged = parallel;
        assert_eq!(
            checked_prepared_batch_refinement(path, &[], &mut unchanged),
            0
        );
        assert_eq!(checked_refinement_pair_potential(path, &unchanged), 0);
    });
}

#[test]
fn refinement_potential_rejects_non_bijective_and_shared_geometry() {
    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>(),
        g::seq(
            g::send::<7, 7, g::Msg<2, ()>>(),
            g::send::<7, 7, g::Msg<3, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let valid = vec![
            Node::Original(0),
            Node::Original(1),
            Node::Sequence([0, 1]),
            Node::Original(2),
            Node::Sequence([2, 3]),
        ];
        let mut duplicate = valid.clone();
        duplicate[1] = Node::Original(0);
        let mut out_of_range = valid.clone();
        out_of_range[3] = Node::Original(3);
        let mut shared = valid.clone();
        shared[4] = Node::Sequence([2, 1]);
        let mut forward_child = valid;
        forward_child[2] = Node::Sequence([0, 4]);
        let count = path.unfolding().event_count();
        for (case, nodes) in [duplicate, out_of_range, shared, forward_child]
            .into_iter()
            .enumerate()
        {
            let mut words = vec![0; Weave::workspace_len(nodes.len(), count).unwrap()];
            assert!(
                Weave::check(path, &nodes, &mut words).is_err(),
                "invalid geometry case {case} passed the independent checker"
            );
            let mut parents = vec![usize::MAX; nodes.len()];
            let mut saved = vec![usize::MAX; 3 * nodes.len()];
            assert_eq!(
                search::refinement_pair_potential(count, &nodes, &mut parents, &mut saved),
                None,
                "invalid geometry case {case} acquired a potential"
            );
        }
    });
}

#[test]
fn prepared_batch_refinement_groups_a_diagonal_beneath_a_shared_prefix() {
    // P=0, A=1, B=2, C=3, D=4. Source requires P->all, A->B and C->D.
    // The coarse tree Seq(Seq(P,Par(A,C)),Par(B,D)) has two extra pairs.
    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>(),
        g::par(
            g::seq(
                g::send::<7, 7, g::Msg<2, ()>>(),
                g::send::<7, 7, g::Msg<3, ()>>(),
            ),
            g::seq(
                g::send::<8, 8, g::Msg<4, ()>>(),
                g::send::<8, 8, g::Msg<5, ()>>(),
            ),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let original = vec![
            Node::Original(0),
            Node::Original(1),
            Node::Original(3),
            Node::Parallel([1, 2]),
            Node::Sequence([0, 3]),
            Node::Original(2),
            Node::Original(4),
            Node::Parallel([5, 6]),
            Node::Sequence([4, 7]),
        ];
        assert_eq!(path.unfolding().event_count(), 5);
        assert_eq!(checked_refinement_pair_potential(path, &original), 8);

        let mut unexposed = original.clone();
        assert_eq!(
            checked_parallel_group_refinement(path, &[], &mut unexposed),
            0
        );
        assert_eq!(checked_refinement_pair_potential(path, &unexposed), 8);

        // Association alone preserves all pairs, but exposes the inner
        // diagonal frontier before the opposite sweep can hide it again.
        let mut exposed = original.clone();
        assert_eq!(checked_batch_refinement(path, &[], &mut exposed, 9), 0);
        assert_eq!(checked_refinement_pair_potential(path, &exposed), 8);
        assert_eq!(
            checked_parallel_group_refinement(path, &[], &mut exposed),
            1
        );
        assert_eq!(checked_refinement_pair_potential(path, &exposed), 6);

        let mut complete = original;
        assert!(checked_prepared_batch_refinement(path, &[], &mut complete) > 0);
        assert_eq!(checked_refinement_pair_potential(path, &complete), 6);
        for first in 0..5 {
            for second in 0..5 {
                assert_eq!(
                    woven_before(path, &complete, first, second),
                    path.source_before(first, second)
                );
            }
        }
    });
}

fn inactive_transfer_conflict_rows() -> Vec<TapEvent> {
    type Loan = g::Msg<2, hibana::Endpoint<'static, 9>>;
    type Return = g::Msg<3, hibana::Endpoint<'static, 9>>;
    let global = g::seq(
        g::route(
            g::send::<0, 1, g::Msg<1, ()>>(),
            g::seq(g::send::<0, 1, Loan>(), g::send::<1, 0, Return>()),
        )
        .resolve::<77>()
        .roll()
        .allow_empty(),
        g::par(
            g::seq(
                g::send::<8, 8, g::Msg<4, ()>>(),
                g::send::<9, 2, g::Msg<5, ()>>(),
            ),
            g::send::<9, 3, g::Msg<6, ()>>(),
        ),
    );
    tap::projected(&project::<0>(&global)).collect()
}

fn inactive_transfer_conflict_nodes() -> Vec<Node> {
    // S=0 is the skip arm; A=1 and R=2 loan and return resource 9.
    // C=3 must precede D=4, while E=5 is independent of that source pair.
    // The candidate is Par(S, Seq(Par(Seq(A,R),C),Par(D,E))).
    // Keeping A->D, A->E and C->D forces C->E in every no-new-edge
    // sequence/parallel refinement of this shape. Inactive A and R must
    // not supply that extra transfer/use veto after their cut is discharged.
    vec![
        Node::Original(0),
        Node::Original(1),
        Node::Original(2),
        Node::Sequence([1, 2]),
        Node::Original(3),
        Node::Parallel([3, 4]),
        Node::Original(4),
        Node::Original(5),
        Node::Parallel([6, 7]),
        Node::Sequence([5, 8]),
        Node::Parallel([0, 9]),
    ]
}

#[test]
fn prepared_refinement_releases_inactive_transfer_conflicts_and_keeps_source_edges() {
    let rows = inactive_transfer_conflict_rows();
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [0, 3],
            right: false,
        }],
        |path| {
            assert_eq!(path.unfolding().event_count(), 6);
            assert_eq!(path.actors(0), Some([0, 1]));
            assert!(path.actors(1).is_none());
            assert!(path.actors(2).is_none());
            assert_eq!(path.actors(4), Some([0, 2]));
            assert_eq!(path.actors(5), Some([0, 3]));
            let cuts = actual_source_cuts(path);
            assert_eq!(cuts.len(), 1);
            for before in 0..3 {
                for after in 3..6 {
                    assert!(path.source_before(before, after));
                    assert!(source_cut_discharges(path, &cuts, before, after));
                }
            }
            for [before, after] in [[1, 2], [3, 4]] {
                assert!(path.source_before(before, after));
                assert!(!source_cut_discharges(path, &cuts, before, after));
            }

            let mut nodes = inactive_transfer_conflict_nodes();
            assert!(woven_before(path, &nodes, 3, 5));
            assert!(checked_prepared_batch_refinement(path, &cuts, &mut nodes) > 0);
            // The helper checks every literal pair, including the inactive
            // arm's required 1->2 edge, against the unchanged source/cut rule.
            assert!(woven_before(path, &nodes, 1, 2));
            assert!(woven_before(path, &nodes, 3, 4));
            assert!(!woven_before(path, &nodes, 3, 5));
            assert!(!woven_before(path, &nodes, 5, 3));
            for transfer in [1, 2] {
                for used in [4, 5] {
                    assert!(!woven_before(path, &nodes, transfer, used));
                    assert!(!woven_before(path, &nodes, used, transfer));
                }
            }
            let mut geometry = vec![0; Weave::workspace_len(nodes.len(), 6).unwrap()];
            let weave = Weave::check(path, &nodes, &mut geometry).unwrap();
            let mut evidence = vec![CutEvidence::new(); cuts.len()];
            let mut scratch = vec![0; rows.len()];
            let checked = weave
                .checked_order_many(&cuts, &mut evidence, &mut scratch)
                .unwrap();
            assert_eq!(checked.actors(4), Some([0, 2]));
            assert_eq!(checked.actors(5), Some([0, 3]));
        },
    );
}

#[test]
fn prepared_refinement_preserves_both_selected_transfer_conflicts() {
    let rows = inactive_transfer_conflict_rows();
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [0, 3],
            right: true,
        }],
        |path| {
            assert!(path.actors(0).is_none());
            assert_eq!(path.actors(1), Some([0, 1]));
            assert_eq!(path.actors(2), Some([1, 0]));
            assert_eq!(path.actors(4), Some([0, 2]));
            assert_eq!(path.actors(5), Some([0, 3]));
            let cuts = actual_source_cuts(path);
            assert_eq!(cuts.len(), 1);
            let mut nodes = inactive_transfer_conflict_nodes();
            assert_eq!(
                checked_prepared_batch_refinement(path, &cuts, &mut nodes),
                0
            );
            for transfer in [1, 2] {
                for used in [4, 5] {
                    // Source order is discharged here. The selected
                    // transfer/use conflict independently retains this edge.
                    assert!(source_cut_discharges(path, &cuts, transfer, used));
                    assert!(woven_before(path, &nodes, transfer, used));
                }
            }
            assert!(woven_before(path, &nodes, 1, 2));
            assert!(woven_before(path, &nodes, 3, 4));
            assert!(woven_before(path, &nodes, 3, 5));
            let mut geometry = vec![0; Weave::workspace_len(nodes.len(), 6).unwrap()];
            let weave = Weave::check(path, &nodes, &mut geometry).unwrap();
            let mut evidence = vec![CutEvidence::new(); cuts.len()];
            let mut scratch = vec![0; rows.len()];
            weave
                .checked_order_many(&cuts, &mut evidence, &mut scratch)
                .unwrap();
        },
    );
}

#[test]
fn refined_inactive_transfer_cannot_bypass_reselected_ownership_checks() {
    let rows = inactive_transfer_conflict_rows();
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [0, 3],
            right: false,
        }],
        |path| {
            let cuts = actual_source_cuts(path);
            let mut nodes = inactive_transfer_conflict_nodes();
            assert!(checked_prepared_batch_refinement(path, &cuts, &mut nodes) > 0);
            let mut geometry = vec![0; Weave::workspace_len(nodes.len(), 6).unwrap()];
            let weave = Weave::check(path, &nodes, &mut geometry).unwrap();
            let mut evidence = vec![CutEvidence::new(); cuts.len()];
            let mut scratch = vec![0; rows.len()];
            let checked = weave
                .checked_order_many(&cuts, &mut evidence, &mut scratch)
                .unwrap();

            // Select the other real source arm with its own actor/owner fold.
            // The original selection's proposal policy grants it no authority.
            let source = path.unfolding();
            let mut alternative_words = vec![0; source.path_workspace_len().unwrap()];
            let alternative = source
                .select(
                    &[RouteChoice {
                        span: [0, 3],
                        right: true,
                    }],
                    &mut alternative_words,
                )
                .unwrap();
            assert_eq!(alternative.actors(1), Some([0, 1]));
            assert_eq!(alternative.actors(2), Some([1, 0]));
            assert_eq!(alternative.actors(4), Some([0, 2]));
            let mut alternative_geometry = vec![0; Weave::workspace_len(nodes.len(), 6).unwrap()];
            let reselected = Weave::check(alternative, &nodes, &mut alternative_geometry).unwrap();
            assert!(matches!(
                reselected.check_ownership(&mut scratch),
                Err(Error::ParallelResource { role: 9, .. })
            ));
            assert!(
                checked
                    .order
                    .expect("the original selection has a checked finite order")
                    .reselect(alternative, &mut scratch, &mut None)
                    .is_none()
            );
        },
    );
}
#[test]
fn constructed_origins_survive_checked_order_and_real_route_reselection() {
    let global = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<41, ()>>(),
            g::send::<7, 7, g::Msg<42, ()>>(),
        )
        .resolve::<77>()
        .roll()
        .allow_empty(),
        g::send::<7, 7, g::Msg<43, ()>>(),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(
        &rows,
        &[Unfold::Source],
        &[RouteChoice {
            span: [0, 2],
            right: false,
        }],
        |path| {
            let source = path.unfolding();
            assert_eq!(source.event_count(), 3);
            super::assert_constructed_origins(path);
            assert_eq!(path.actors(0), Some([7, 7]));
            assert_eq!(path.actors(1), None);
            let cuts = actual_source_cuts(path);
            assert_eq!(cuts.len(), 1);
            let scope = cuts[0].scope;
            let invocation = roll_invocation(path, scope, 0).unwrap();
            assert_eq!(roll_invocation(path, scope, 1), Some(invocation));
            assert_eq!(roll_invocation(path, scope, 2), None);
            assert!(source.protocol().scope(u16::MAX).is_none());
            for event in [0, source.event_count(), usize::MAX] {
                assert_eq!(roll_invocation(path, u16::MAX, event), None);
            }

            // Retain the original Parallel regression and additionally check
            // a woven Sequence edge absent from the original route.
            for joining in [Node::Parallel([0, 1]), Node::Sequence([0, 1])] {
                let adds_order = matches!(joining, Node::Sequence(_));
                let nodes = [
                    Node::Original(0),
                    Node::Original(1),
                    joining,
                    Node::Original(2),
                    Node::Sequence([2, 3]),
                ];
                let mut geometry = vec![0; Weave::workspace_len(nodes.len(), 3).unwrap()];
                let weave = Weave::check(path, &nodes, &mut geometry).unwrap();
                let mut evidence = vec![CutEvidence::new(); cuts.len()];
                let mut scratch = vec![0; rows.len()];
                let checked = weave
                    .checked_order_many(&cuts, &mut evidence, &mut scratch)
                    .unwrap();
                super::assert_constructed_origins(checked);
                assert!(!source.before(0, 1));
                assert_eq!(checked.source_before(0, 1), adds_order);
                assert!(checked.original_order().uses_index());
                assert!(!checked.original_order().before(0, 1));
                // Event1 is currently unselected, so this reaches alternative
                // propagation rather than the direct readiness shortcut.
                for poison in [0, usize::MAX] {
                    let mut query = vec![poison; checked.query_workspace_len().unwrap()];
                    assert!(checked.query_from_word(
                        core::iter::empty(),
                        (SourcePoint::Local(1), 7),
                        &mut query,
                    ));
                    assert!(query[..3].iter().all(|word| word & IMPOSSIBLE_OWNER == 0));
                    // The original/current left arm is excluded by this
                    // query. Ownership refinement must not reopen it.
                    assert_eq!(query[0] & 3, 2);
                }
                let order = checked.order.unwrap();
                for right in [true, false] {
                    let mut words = vec![0; source.path_workspace_len().unwrap()];
                    let alternative = source
                        .select(
                            &[RouteChoice {
                                span: [0, 2],
                                right,
                            }],
                            &mut words,
                        )
                        .unwrap();
                    let reselected = order
                        .reselect(alternative, &mut scratch, &mut None)
                        .unwrap();
                    super::assert_constructed_origins(reselected);
                    assert_eq!(reselected.source_before(0, 1), adds_order);
                    assert!(!reselected.original_order().before(0, 1));
                    let selected = usize::from(right);
                    assert_eq!(reselected.actors(selected), Some([7, 7]));
                    assert_eq!(reselected.actors(1 - selected), None);
                    for event in 0..2 {
                        assert_eq!(roll_invocation(reselected, scope, event), Some(invocation));
                    }
                    for event in [2, source.event_count(), usize::MAX] {
                        assert_eq!(roll_invocation(reselected, scope, event), None);
                    }
                }
            }
        },
    );
}

#[test]
fn original_order_index_covers_regular_projected_expansions_and_inactive_literals() {
    let global = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<51, ()>>(),
            g::send::<7, 7, g::Msg<52, ()>>().roll().allow_empty(),
        )
        .resolve::<77>()
        .roll(),
        g::par(
            g::send::<7, 7, g::Msg<53, ()>>(),
            g::send::<8, 8, g::Msg<54, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let steps = [
        Unfold::Source,
        Unfold::Dormant,
        Unfold::Choice([0, 1]),
        Unfold::Once(2),
        Unfold::Source,
        Unfold::More([3, 4]),
        Unfold::Source,
        Unfold::Source,
        Unfold::Parallel([6, 7]),
        Unfold::Sequence([5, 8]),
    ];
    with_path(
        &rows,
        &steps,
        &[
            RouteChoice {
                span: [0, 2],
                right: false,
            },
            RouteChoice {
                span: [2, 4],
                right: true,
            },
        ],
        |path| {
            assert!(path.original_order().uses_index());
            assert_eq!(path.unfolding().event_count(), 6);
            assert!(path.unfolding().dormant(1));
            assert_eq!(path.actors(1), None);
            assert_eq!(path.actors(2), None);
            assert_eq!(path.actors(3), Some([7, 7]));
            assert_eq!(path.actors(5), Some([8, 8]));
        },
    );

    // Independent repeats the two disjoint original parallel children. It
    // is a genuine selected path, not a manually fabricated index or actor row.
    let global = g::par(
        g::send::<7, 7, g::Msg<55, ()>>(),
        g::send::<8, 8, g::Msg<56, ()>>(),
    )
    .roll();
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let steps = [
        Unfold::Source,
        Unfold::Once(0),
        Unfold::More([1, 0]),
        Unfold::Source,
        Unfold::Once(3),
        Unfold::Independent([2, 4]),
    ];
    with_path(&rows, &steps, &[], |path| {
        assert!(path.original_order().uses_index());
        assert_eq!(path.unfolding().event_count(), 3);
        assert_eq!(path.actors(0), Some([7, 7]));
        assert_eq!(path.actors(1), Some([7, 7]));
        assert_eq!(path.actors(2), Some([8, 8]));
        assert!(path.original_order().before(0, 1));
        assert!(!path.original_order().before(0, 2));
    });
}

#[test]
fn original_order_keeps_raw_fallback_for_lifted_choice_and_no_resume_cut() {
    let global = g::seq(
        g::send::<7, 7, g::Msg<61, ()>>(),
        g::route(
            g::send::<7, 7, g::Msg<62, ()>>(),
            g::send::<7, 7, g::Msg<63, ()>>(),
        )
        .resolve::<77>(),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let scope = rows
        .iter()
        .find(|row| row.id() == tap::PROJECTED_CHOICE)
        .unwrap()
        .causal_key();
    for right in [false, true] {
        let steps = [
            Unfold::Source,
            Unfold::LiftChoice {
                earlier: 0,
                parent: [0, 1, 3],
                choice_split: 2,
                scope,
                choice_on_right: true,
                right,
            },
        ];
        with_path(
            &rows,
            &steps,
            &[RouteChoice {
                span: [0, 3],
                right,
            }],
            |path| {
                assert!(!path.original_order().uses_index());
                assert_eq!(path.unfolding().event_count(), 3);
            },
        );
    }

    let global = g::par(
        g::seq(
            g::send::<7, 7, g::Msg<64, ()>>(),
            g::send::<7, 7, g::Msg<65, ()>>(),
        ),
        g::seq(
            g::send::<8, 8, g::Msg<66, ()>>(),
            g::send::<8, 8, g::Msg<67, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let steps = [
        Unfold::Source,
        Unfold::Between {
            earlier: 0,
            resume: None,
            branches: [0, 2, 4],
            through: [1, 3],
        },
    ];
    with_path(&rows, &steps, &[], |path| {
        assert!(!path.original_order().uses_index());
        assert_eq!(path.unfolding().event_count(), 4);
        assert!(
            path.index[..9]
                .as_chunks::<3>()
                .0
                .iter()
                .any(|row| row[2] == crate::protocol::path::LAYOUT_CUT)
        );
    });
}

fn cached_cut_matrix_for_test(
    path: SourcePath<'_, '_, '_>,
    cuts: &[Cut],
) -> (bool, Vec<Vec<bool>>, Vec<usize>, Vec<usize>) {
    let count = path.unfolding().event_count();
    // Poisoned storage detects a builder that ORs without clearing old words.
    let mut bodies = vec![usize::MAX; count];
    let mut targets = vec![usize::MAX; count];
    let cached = search::prepare_cut_cache(path, cuts, &mut bodies, &mut targets).is_some();
    assert_eq!(
        cached,
        cuts.len() <= usize::BITS as usize,
        "a full supplied cache must use the native word bound, not truncate cuts"
    );
    let matrix = (0..count)
        .map(|before| {
            (0..count)
                .map(|after| {
                    if cached {
                        bodies[before] & targets[after] != 0
                    } else {
                        source_cut_discharges(path, cuts, before, after)
                    }
                })
                .collect::<Vec<_>>()
        })
        .collect();
    (cached, matrix, bodies, targets)
}

fn assert_cached_cut_matrix_matches_original(path: SourcePath<'_, '_, '_>, cuts: &[Cut]) {
    let count = path.unfolding().event_count();
    let (cached, matrix, bodies, targets) = cached_cut_matrix_for_test(path, cuts);
    for before in 0..count {
        if cached {
            assert_eq!(
                bodies[before] != 0,
                source_cut_body_member(path, cuts, before),
                "cached body membership changed original literal {before}"
            );
            if cuts.is_empty() {
                assert_eq!(bodies[before], 0);
                assert_eq!(targets[before], 0);
            }
        }
        for (after, &cached_discharge) in matrix[before].iter().enumerate() {
            let original = source_cut_discharges(path, cuts, before, after);
            assert_eq!(
                cached_discharge, original,
                "cached discharge changed {before}->{after}, cuts={cuts:?}"
            );
            assert_eq!(
                path.unfolding().before(before, after) && !cached_discharge,
                path.unfolding().before(before, after) && !original,
                "cache changed the all-literal Required predicate"
            );
        }
    }
}

// Two genuine inner nullable invocations in different outer visits. Equal
// static origins must not make the first cut discharge into the second visit.
fn with_two_mask_cache_visits(run: impl FnOnce(SourcePath<'_, '_, '_>)) {
    let global = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        )
        .resolve::<77>()
        .roll()
        .allow_empty(),
        g::send::<7, 7, g::Msg<3, ()>>(),
    )
    .roll();
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let steps = [Unfold::Source, Unfold::Once(0), Unfold::More([1, 0])];
    let choices = [
        RouteChoice {
            span: [0, 2],
            right: false,
        },
        RouteChoice {
            span: [3, 5],
            right: false,
        },
    ];
    with_path(&rows, &steps, &choices, run);
}

#[test]
fn discharge_cache_distinguishes_inactive_literals_and_enclosing_visits() {
    with_two_mask_cache_visits(|path| {
        let cuts = actual_source_cuts(path);
        assert_eq!(cuts.len(), 2);
        assert_eq!(path.unfolding().event_count(), 6);
        assert!(path.actors(1).is_none() && path.actors(4).is_none());
        assert_eq!(path.origin(1), path.origin(4));
        for catalogue in [&cuts[..1], &cuts[1..], cuts.as_slice()] {
            assert_cached_cut_matrix_matches_original(path, catalogue);
        }
        let (_, matrix, _, _) = cached_cut_matrix_for_test(path, &cuts);
        assert!(matrix[1][2] && matrix[4][5]);
        assert!(!matrix[1][5] && !matrix[1][3]);
        assert!(!matrix[2][1] && !matrix[5][4]);
    });
}

#[test]
fn discharge_cache_uses_the_last_native_word_bit_and_keeps_full_overflow_fallback() {
    with_two_mask_cache_visits(|path| {
        let cuts = actual_source_cuts(path);
        assert_eq!(cuts.len(), 2);
        let width = usize::BITS as usize;
        // Only the final cut can discharge 4->5. Repeated earlier cuts do not
        // accidentally satisfy that pair, including at the highest native bit.
        let mut at_limit = vec![cuts[0]; width - 1];
        at_limit.push(cuts[1]);
        assert!(!source_cut_discharges(path, &at_limit[..width - 1], 4, 5));
        assert!(source_cut_discharges(path, &at_limit, 4, 5));
        assert_cached_cut_matrix_matches_original(path, &at_limit);
        let (cached, matrix, bodies, targets) = cached_cut_matrix_for_test(path, &at_limit);
        assert!(cached && matrix[4][5]);
        let highest = 1usize << (width - 1);
        assert_eq!(bodies[4], highest);
        assert_eq!(targets[5], highest);

        let mut overflow = vec![cuts[0]; width];
        overflow.push(cuts[1]);
        assert!(!source_cut_discharges(path, &overflow[..width], 4, 5));
        assert!(source_cut_discharges(path, &overflow, 4, 5));
        assert_cached_cut_matrix_matches_original(path, &overflow);
        assert!(!cached_cut_matrix_for_test(path, &overflow).0);

        // This is the production wrapper, not just the test adapter's fallback.
        // Every catalogue denotes exactly the same original discharge union;
        // truncating overflow to the first word would change these results.
        // The discriminating 4->5 edge is present before refinement. The full
        // union permits removing it; a first-word truncation would retain it.
        let original = sequence(&[0, 1, 2, 3, 4, 5]);
        let mut ordinary = original.clone();
        let expected_steps = checked_prepared_batch_refinement(path, &cuts, &mut ordinary);
        assert!(!woven_before(path, &ordinary, 4, 5));
        for catalogue in [&at_limit, &overflow] {
            let mut actual = original.clone();
            let steps = checked_prepared_batch_refinement(path, catalogue, &mut actual);
            assert_eq!(steps, expected_steps);
            assert_eq!(actual, ordinary);
            for before in 0..6 {
                for after in 0..6 {
                    assert_eq!(
                        woven_before(path, &actual, before, after),
                        woven_before(path, &ordinary, before, after)
                    );
                }
            }
        }
    });
}

#[test]
fn discharge_cache_invalid_locators_add_no_bits_and_do_not_hide_valid_cuts() {
    with_two_mask_cache_visits(|path| {
        let cuts = actual_source_cuts(path);
        let invalid_anchor = Cut {
            scope: cuts[0].scope,
            anchor: path.unfolding().event_count(),
        };
        let invalid_scope = Cut {
            scope: u16::MAX,
            anchor: cuts[0].anchor,
        };
        for invalid in [invalid_anchor, invalid_scope] {
            assert_cached_cut_matrix_matches_original(path, &[invalid]);
            let (_, matrix, bodies, targets) = cached_cut_matrix_for_test(path, &[invalid]);
            assert!(matrix.iter().flatten().all(|&value| !value));
            assert!(bodies.iter().chain(&targets).all(|&word| word == 0));
            let mixed = [invalid, cuts[0], cuts[1]];
            assert_cached_cut_matrix_matches_original(path, &mixed);
            assert_eq!(
                cached_cut_matrix_for_test(path, &mixed).1,
                cached_cut_matrix_for_test(path, &cuts).1
            );
        }
    });
}

#[test]
fn discharge_cache_reverse_pass_uses_original_coordinates_and_existing_workspace() {
    let global = g::seq(
        g::seq(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::send::<7, 7, g::Msg<2, ()>>(),
        )
        .roll()
        .allow_empty(),
        g::send::<7, 7, g::Msg<3, ()>>(),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        let cuts = actual_source_cuts(path);
        assert_cached_cut_matrix_matches_original(path, &cuts);
        assert!(source_cut_discharges(path, &cuts, 0, 2));
        assert!(!source_cut_discharges(path, &cuts, 2, 0));
        let original = vec![
            Node::Original(0),
            Node::Original(2),
            Node::Original(1),
            Node::Sequence([1, 2]),
            Node::Sequence([0, 3]),
        ];
        let mut forward = original.clone();
        checked_batch_refinement(path, &cuts, &mut forward, original.len());
        assert!(woven_before(path, &forward, 0, 2));

        let mut full = original;
        assert!(checked_prepared_batch_refinement(path, &cuts, &mut full) > 0);
        assert!(woven_before(path, &full, 0, 1));
        for member in [0, 1] {
            assert!(!woven_before(path, &full, member, 2));
            assert!(!woven_before(path, &full, 2, member));
        }
        // The full helper allocates precisely workspace_len(), filled with
        // poison; success here also checks the cache/parents/saved split.
    });
}

#[test]
fn discharge_cache_empty_catalogue_handles_the_single_literal_workspace_boundary() {
    let global = g::send::<7, 7, g::Msg<1, ()>>();
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    with_path(&rows, &[Unfold::Source], &[], |path| {
        assert_eq!(path.unfolding().event_count(), 1);
        assert_cached_cut_matrix_matches_original(path, &[]);
        let mut nodes = vec![Node::Original(0)];
        assert_eq!(checked_prepared_batch_refinement(path, &[], &mut nodes), 0);
        assert_eq!(nodes, [Node::Original(0)]);
    });
}

fn target_edge_rows(cover_first_route: bool) -> Vec<TapEvent> {
    let body = g::send::<7, 7, g::Msg<1, ()>>().roll().allow_empty();
    let first = g::route(
        g::send::<7, 7, g::Msg<2, ()>>(),
        g::send::<7, 7, g::Msg<3, ()>>(),
    )
    .resolve::<77>();
    let second = g::route(
        g::send::<7, 7, g::Msg<4, ()>>(),
        g::send::<7, 7, g::Msg<5, ()>>(),
    )
    .resolve::<78>();
    if cover_first_route {
        let global = g::seq(body, g::seq(first.roll().allow_empty(), second));
        tap::projected(&project::<7>(&global)).collect()
    } else {
        let global = g::seq(body, g::seq(first, second));
        tap::projected(&project::<7>(&global)).collect()
    }
}

#[test]
fn immutable_target_edges_preserve_all_successes_and_each_possible_cut_repair() {
    for cover_first_route in [false, true] {
        let rows = target_edge_rows(cover_first_route);
        let current = [
            RouteChoice {
                span: [1, 3],
                right: false,
            },
            RouteChoice {
                span: [3, 5],
                right: false,
            },
        ];
        with_path(&rows, &[Unfold::Source], &current, |path| {
            let source = path.unfolding();
            assert_eq!(source.event_count(), 5);
            assert_eq!(path.actors(2), None);
            let cuts = actual_source_cuts(path);
            assert_eq!(cuts.len(), if cover_first_route { 2 } else { 1 });
            let nodes = sequence(&[0, 1, 3, 2, 4]);
            let mut geometry = vec![0; Weave::workspace_len(nodes.len(), 5).unwrap()];
            let weave = Weave::check(path, &nodes, &mut geometry).unwrap();
            let mut evidence = vec![CutEvidence::new(); cuts.len()];
            let mut scratch = vec![0; rows.len()];
            let checked = weave
                .checked_order_many(&cuts, &mut evidence, &mut scratch)
                .unwrap();
            let order = checked.order.unwrap();
            assert!(path.original_order().before(2, 3));
            assert!(!order.before(2, 3));
            assert!(order.before(3, 2));

            // The same immutable lost edge is incoming for target3 and
            // outgoing for target2. Event2 is absent in the current path.
            for (target, excluded) in [(3, 2), (2, 3)] {
                let mut expected_flags = None;
                for poison in [0, usize::MAX] {
                    let mut domains = vec![poison; 5];
                    checked.mark_source_before(target, &mut domains);
                    let before = domains.clone();
                    order.mark_impossible_target_edges(checked, target, &mut domains);
                    let flags: Vec<_> = domains
                        .iter()
                        .map(|word| word & IMPOSSIBLE_TARGET_EDGE != 0)
                        .collect();
                    for event in 0..5 {
                        assert_eq!(
                            domains[event] & !IMPOSSIBLE_TARGET_EDGE,
                            before[event] & !IMPOSSIBLE_TARGET_EDGE
                        );
                        assert_eq!(flags[event], !cover_first_route && event == excluded);
                    }
                    if let Some(expected) = &expected_flags {
                        assert_eq!(&flags, expected);
                    } else {
                        expected_flags = Some(flags);
                    }

                    let mut exhaustive_first = None;
                    let mut filtered_first = None;
                    for code in 0..4 {
                        let choices = [
                            RouteChoice {
                                span: [1, 3],
                                right: code & 2 != 0,
                            },
                            RouteChoice {
                                span: [3, 5],
                                right: code & 1 != 0,
                            },
                        ];
                        let mut words = vec![0; source.path_workspace_len().unwrap()];
                        let candidate = source.select(&choices, &mut words).unwrap();
                        let full = order.reselect(candidate, &mut scratch, &mut None);
                        assert_eq!(full.is_some(), cover_first_route || code != 2);
                        if full.is_some() && candidate.actors(target).is_some() {
                            exhaustive_first.get_or_insert(code);
                            let kept = (0..5).all(|event| {
                                candidate.actors(event).is_none()
                                    || domains[event] & IMPOSSIBLE_TARGET_EDGE == 0
                            });
                            assert!(
                                kept,
                                "target={target}, code={code}, cover={cover_first_route}"
                            );
                            if kept {
                                filtered_first.get_or_insert(code);
                            }
                        }
                    }
                    assert!(exhaustive_first.is_some());
                    assert_eq!(filtered_first, exhaustive_first);
                }
            }

            // Inactive target reaches actual necessary propagation and
            // complete reselect, with the original earlier Local in history.
            for poison in [0, usize::MAX] {
                let mut query = vec![poison; checked.query_workspace_len().unwrap()];
                assert!(checked.query_from_word(
                    [SourcePoint::Local(0)].into_iter(),
                    (SourcePoint::Local(2), 7),
                    &mut query,
                ));
                assert_eq!(query[3] & IMPOSSIBLE_TARGET_EDGE != 0, !cover_first_route);
            }
        });
    }
}

#[test]
fn target_edge_filter_keeps_dormant_padding_neutral_outside_all_cut_bodies() {
    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>().roll().allow_empty(),
        g::seq(
            g::route(
                g::send::<7, 7, g::Msg<2, ()>>(),
                g::seq(
                    g::send::<7, 7, g::Msg<3, ()>>().roll().allow_empty(),
                    g::send::<7, 7, g::Msg<4, ()>>(),
                ),
            )
            .resolve::<77>()
            .roll()
            .allow_empty(),
            g::send::<7, 7, g::Msg<5, ()>>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let steps = [
        Unfold::Source,
        Unfold::Source,
        Unfold::Dormant,
        Unfold::Source,
        Unfold::Sequence([2, 3]),
        Unfold::Choice([1, 4]),
        Unfold::Once(5),
        Unfold::Source,
        Unfold::Sequence([6, 7]),
        Unfold::Sequence([0, 8]),
    ];
    with_path(
        &rows,
        &steps,
        &[RouteChoice {
            span: [1, 4],
            right: false,
        }],
        |path| {
            let source = path.unfolding();
            assert_eq!(source.event_count(), 5);
            assert!(source.dormant(2));
            let all_cuts = actual_source_cuts(path);
            let cuts: Vec<_> = all_cuts
                .into_iter()
                .filter(|cut| {
                    let bounds = source.protocol().scope(cut.scope).unwrap();
                    bounds.start == 0 && bounds.end == 1
                })
                .collect();
            assert_eq!(cuts.len(), 1);
            let nodes = sequence(&[0, 1, 3, 4, 2]);
            let mut geometry = vec![0; Weave::workspace_len(nodes.len(), 5).unwrap()];
            let weave = Weave::check(path, &nodes, &mut geometry).unwrap();
            let mut evidence = vec![CutEvidence::new(); cuts.len()];
            let mut scratch = vec![0; rows.len()];
            let checked = weave
                .checked_order_many(&cuts, &mut evidence, &mut scratch)
                .unwrap();
            let order = checked.order.unwrap();
            assert!(path.original_order().before(2, 3));
            assert!(!order.before(2, 3));
            assert_eq!(path.origin(2), Some(2));
            for poison in [0, usize::MAX] {
                let mut domains = vec![poison; 5];
                order.mark_impossible_target_edges(checked, 3, &mut domains);
                assert_eq!(domains[2] & IMPOSSIBLE_TARGET_EDGE, 0);
                assert!(
                    domains
                        .iter()
                        .all(|word| word & !IMPOSSIBLE_TARGET_EDGE
                            == poison & !IMPOSSIBLE_TARGET_EDGE)
                );
            }
            // Selecting the right arm keeps the Dormant subtree neutral.
            let mut words = vec![0; source.path_workspace_len().unwrap()];
            let alternative = source
                .select(
                    &[RouteChoice {
                        span: [1, 4],
                        right: true,
                    }],
                    &mut words,
                )
                .unwrap();
            assert!(alternative.actors(2).is_none());
            assert!(
                order
                    .reselect(alternative, &mut scratch, &mut None)
                    .is_some()
            );
        },
    );
}
