extern crate std;

#[path = "tests/frontier.rs"]
mod frontier;

#[path = "tests/ownership_prune.rs"]
mod ownership_prune;

use super::*;
use crate::Protocol;
use hibana::{
    Endpoint, g,
    runtime::{
        program::project,
        tap::{self, TapEvent},
    },
};
use std::{vec, vec::Vec};

fn word(event: TapEvent, offset: usize, value: u32) -> TapEvent {
    let mut bytes: [u8; 16] = event.into();
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    bytes.into()
}

fn roll_keys(snapshot: &[TapEvent]) -> Vec<u16> {
    snapshot
        .iter()
        .filter(|row| {
            row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1 && row.arg1() & 3 == 0
        })
        .map(|row| row.causal_key())
        .collect()
}

fn nullable(mut snapshot: Vec<TapEvent>, keys: &[u16]) -> Vec<TapEvent> {
    snapshot[0] = word(snapshot[0], 0, (snapshot[0].ts() & 0x10000) | 2);
    for row in &mut snapshot {
        if row.id() == tap::PROJECTED_SCOPE && keys.contains(&row.causal_key()) {
            *row = word(*row, 12, row.arg1() | 8);
        }
    }
    snapshot
}

fn snapshot(outer_repeat: bool, same_bounds: bool) -> Vec<TapEvent> {
    type Loan<'a> = g::Msg<4, Endpoint<'a, 9>>;
    type Return<'a> = g::Msg<5, Endpoint<'a, 9>>;
    let body = g::seq(
        g::send::<9, 2, g::Msg<1, ()>>(),
        g::seq(
            g::send::<10, 2, g::Msg<2, ()>>(),
            g::send::<9, 2, g::Msg<3, ()>>(),
        ),
    );
    let continuation = g::seq(g::send::<0, 1, Loan>(), g::send::<1, 0, Return>());
    if same_bounds {
        let source = g::seq(body.roll().roll(), continuation);
        tap::projected(&project::<0>(&source)).collect()
    } else if outer_repeat {
        let source = g::seq(body.roll(), continuation).roll();
        tap::projected(&project::<0>(&source)).collect()
    } else {
        let source = g::seq(body.roll(), continuation);
        tap::projected(&project::<0>(&source)).collect()
    }
}

fn assert_constructed_origins(path: SourcePath<'_, '_, '_>) {
    let source = path.unfolding();
    for event in (0..source.event_count()).chain([source.event_count(), usize::MAX]) {
        assert_eq!(path.origin(event), source.origin(event), "event {event}");
    }
    assert_original_order(path);
}

fn assert_original_order(path: SourcePath<'_, '_, '_>) {
    let source = path.unfolding();
    let original = path.original_order();
    let count = source.event_count();
    // The raw constructor walk is the independent oracle, including all
    // inactive/Dormant literals, reverse pairs and both invalid boundaries.
    for first in (0..count).chain([count, usize::MAX]) {
        for second in (0..count).chain([count, usize::MAX]) {
            assert_eq!(
                original.before(first, second),
                source.before(first, second),
                "original order {first} -> {second}, steps={:?}",
                source.derivation()
            );
        }
    }
}

fn with_path(snapshot: &[TapEvent], steps: &[Unfold], f: impl FnOnce(SourcePath<'_, '_, '_>)) {
    let mut protocol_storage = vec![0; Protocol::workspace_len(snapshot).unwrap()];
    let protocol = Protocol::new(snapshot, &mut protocol_storage).unwrap();
    let mut proof = vec![0; Protocol::unfolding_workspace_len(steps)];
    let source = protocol.unfolding(steps, &mut proof).unwrap();
    let mut storage = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut storage).unwrap();
    assert_constructed_origins(path);
    f(path);
}

fn woven_nodes() -> [Node; 9] {
    [
        Node::Original(0),
        Node::Original(1),
        Node::Original(3),
        Node::Original(4),
        Node::Sequence([2, 3]),
        Node::Parallel([1, 4]),
        Node::Original(2),
        Node::Sequence([5, 6]),
        Node::Sequence([0, 7]),
    ]
}

fn linear_nodes(order: &[usize]) -> Vec<Node> {
    let mut nodes = vec![Node::Original(order[0])];
    for &event in &order[1..] {
        let prior = nodes.len() - 1;
        nodes.push(Node::Original(event));
        nodes.push(Node::Sequence([prior, prior + 1]));
    }
    nodes
}

#[test]
fn the_proved_partial_shape_keeps_actual_slots_bindings_and_internal_edges() {
    let positive = snapshot(false, false);
    let key = roll_keys(&positive)[0];
    let records = nullable(positive, &[key]);
    with_path(&records, &[Unfold::Source], |path| {
        let nodes = woven_nodes();
        let mut scratch = vec![0; Weave::workspace_len(nodes.len(), 5).unwrap()];
        let weave = Weave::check(path, &nodes, &mut scratch).unwrap();
        assert_eq!(
            (0..5)
                .map(|old| weave.relocate(old).unwrap())
                .collect::<Vec<_>>(),
            [0, 1, 4, 2, 3]
        );
        assert_eq!(
            (0..5)
                .map(|new| weave.original(new).unwrap())
                .collect::<Vec<_>>(),
            [0, 1, 3, 4, 2]
        );
        for old in 0..5 {
            let new = weave.relocate(old).unwrap();
            assert_eq!(weave.origin(new), path.origin(old));
            assert_eq!(weave.actors(new), path.actors(old));
            assert!(!weave.dormant(new));
        }
        assert_eq!(weave.parts([0, 5]), Some((NodeKind::Sequence, 1)));
        assert_eq!(weave.parts([1, 4]), Some((NodeKind::Parallel, 2)));
        assert!(weave.before(2, 3));
        assert!(weave.before(3, 4));
        assert!(!weave.before(1, 2));
        assert!(!weave.before(2, 1));
        let cut = weave.bind_cut(key, 0).unwrap();
        weave.check_source_edges(&cut).unwrap();
        weave.check_ownership(&mut [0; 256]).unwrap();
        assert_eq!(
            weave.relocate_point(SourcePoint::Accepted(2)),
            Some(SourcePoint::Accepted(4))
        );
        assert_eq!(
            weave.relocate_point(SourcePoint::Received(3)),
            Some(SourcePoint::Received(2))
        );
        assert_eq!(weave.relocate_point(SourcePoint::Local(0)), None);
    });
}

#[test]
fn finite_layout_rejects_duplicate_missing_forward_and_unreachable_nodes() {
    let records = snapshot(false, false);
    with_path(&records, &[Unfold::Source], |path| {
        let mut duplicate = woven_nodes();
        duplicate[3] = Node::Original(3);
        let mut scratch = vec![0; 100];
        assert!(matches!(
            Weave::check(path, &duplicate, &mut scratch),
            Err(Error::Duplicate { original: 3 })
        ));
        let missing = linear_nodes(&[0, 1, 2, 3]);
        assert!(matches!(
            Weave::check(path, &missing, &mut scratch),
            Err(Error::Count {
                expected: 5,
                actual: 4
            })
        ));
        let mut forward = woven_nodes();
        forward[4] = Node::Sequence([2, 8]);
        assert!(matches!(
            Weave::check(path, &forward, &mut scratch),
            Err(Error::Node { index: 4 })
        ));
        let mut unused = woven_nodes().to_vec();
        unused[8] = Node::Original(4);
        unused.push(Node::Sequence([0, 7]));
        assert!(matches!(
            Weave::check(path, &unused, &mut scratch),
            Err(Error::Node { index: 8 })
        ));
        let nodes = woven_nodes();
        let weave = Weave::check(path, &nodes, &mut scratch).unwrap();
        let key = roll_keys(&records)[0];
        assert!(matches!(weave.bind_cut(key, 0), Err(Error::Scope { .. })));
    });
}

#[test]
fn source_edge_guard_does_not_replace_original_binding_or_parallel_ownership_checks() {
    let positive = snapshot(false, false);
    let key = roll_keys(&positive)[0];
    let records = nullable(positive, &[key]);
    with_path(&records, &[Unfold::Source], |path| {
        let foreign = linear_nodes(&[0, 3, 1, 2, 4]);
        let mut scratch = vec![0; 100];
        let weave = Weave::check(path, &foreign, &mut scratch).unwrap();
        weave
            .check_source_edges(&weave.bind_cut(key, 0).unwrap())
            .unwrap();
        assert_eq!(
            weave.check_ownership(&mut [0; 256]),
            Err(Error::Binding {
                original: 2,
                relocated: 3
            })
        );
        let blanket = [
            Node::Original(0),
            Node::Original(1),
            Node::Original(2),
            Node::Sequence([1, 2]),
            Node::Sequence([0, 3]),
            Node::Original(3),
            Node::Original(4),
            Node::Sequence([5, 6]),
            Node::Parallel([4, 7]),
        ];
        let weave = Weave::check(path, &blanket, &mut scratch).unwrap();
        weave
            .check_source_edges(&weave.bind_cut(key, 0).unwrap())
            .unwrap();
        assert!(matches!(
            weave.check_ownership(&mut [0; 256]),
            Err(Error::ParallelResource { role: 9, .. })
        ));
        let reordered_body = linear_nodes(&[1, 0, 2, 3, 4]);
        let weave = Weave::check(path, &reordered_body, &mut scratch).unwrap();
        assert_eq!(
            weave.check_source_edges(&weave.bind_cut(key, 0).unwrap()),
            Err(Error::Edge {
                before: 0,
                after: 1
            })
        );
        let reordered_continuation = linear_nodes(&[0, 1, 2, 4, 3]);
        let weave = Weave::check(path, &reordered_continuation, &mut scratch).unwrap();
        assert_eq!(
            weave.check_source_edges(&weave.bind_cut(key, 0).unwrap()),
            Err(Error::Edge {
                before: 3,
                after: 4
            })
        );
    });
}

#[test]
fn actual_enclosing_visits_and_identically_bounded_scopes_are_distinct() {
    let positive = snapshot(true, false);
    let keys = roll_keys(&positive);
    let records = nullable(positive, &keys[1..]);
    let steps = [Unfold::Source, Unfold::Once(0), Unfold::More([1, 0])];
    with_path(&records, &steps, |path| {
        let nodes = linear_nodes(&(0..10).collect::<Vec<_>>());
        let mut scratch = vec![0; Weave::workspace_len(nodes.len(), 10).unwrap()];
        let weave = Weave::check(path, &nodes, &mut scratch).unwrap();
        let cut = weave.bind_cut(keys[1], 0).unwrap();
        assert!(cut.discharges(2, 3));
        assert!(!cut.body_member(7));
        assert!(!cut.discharges(2, 8));
    });
    let positive = snapshot(false, true);
    let keys = roll_keys(&positive);
    let records = nullable(positive, &keys);
    with_path(&records, &[Unfold::Source], |path| {
        let nodes = woven_nodes();
        let mut scratch = vec![0; 100];
        let weave = Weave::check(path, &nodes, &mut scratch).unwrap();
        assert!(weave.bind_cut(keys[0], 0).unwrap().discharges(2, 3));
        assert!(!weave.bind_cut(keys[1], 0).unwrap().discharges(2, 3));
    });
}

#[test]
fn static_padding_keeps_its_original_identity_and_cannot_supply_a_partial_anchor() {
    let positive = snapshot(false, false);
    let key = roll_keys(&positive)[0];
    let records = nullable(positive, &[key]);
    let steps = [Unfold::Dormant, Unfold::Source, Unfold::Sequence([0, 1])];
    with_path(&records, &steps, |path| {
        let nodes = linear_nodes(&[3, 4, 0, 1, 2]);
        let mut scratch = vec![0; 100];
        let weave = Weave::check(path, &nodes, &mut scratch).unwrap();
        let mut domains = [usize::MAX; 5];
        weave.mark_impossible_owners(&mut domains, &mut [usize::MAX; 5], &mut [usize::MAX; 256]);
        for old in 0..3 {
            let new = weave.relocate(old).unwrap();
            assert!(weave.dormant(new));
            assert_eq!(weave.origin(new), Some(old as u16));
            assert_eq!(weave.actors(new), None);
            assert_eq!(weave.relocate_point(SourcePoint::Accepted(old)), None);
            assert_eq!(domains[old] & IMPOSSIBLE_OWNER, 0);
        }
        assert!(matches!(
            weave.bind_cut(key, 0),
            Err(Error::Invocation { event: 0 })
        ));
        weave.check_ownership(&mut [0; 256]).unwrap();
    });
}

fn retained_parent_snapshot(parallel_tail: bool) -> Vec<TapEvent> {
    let body = g::seq(
        g::send::<1, 2, g::Msg<1, ()>>(),
        g::send::<1, 2, g::Msg<2, ()>>().roll(),
    )
    .roll();
    if parallel_tail {
        let source = g::seq(
            body,
            g::par(
                g::seq(
                    g::send::<1, 2, g::Msg<3, ()>>(),
                    g::send::<1, 2, g::Msg<4, ()>>(),
                ),
                g::seq(
                    g::send::<1, 2, g::Msg<5, ()>>(),
                    g::send::<1, 2, g::Msg<6, ()>>(),
                ),
            ),
        );
        tap::projected(&project::<1>(&source)).collect()
    } else {
        let source = g::seq(body, g::send::<1, 2, g::Msg<3, ()>>());
        tap::projected(&project::<1>(&source)).collect()
    }
}

#[test]
fn retained_parent_context_survives_after_before_and_alongside_without_reusing_child_identity() {
    let records = retained_parent_snapshot(false);
    let keys = roll_keys(&records);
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
        with_path(&records, &[Unfold::Source, Unfold::Source, step], |path| {
            assert_eq!(
                path.original_order().uses_index(),
                matches!(step, Unfold::After { .. })
            );
            assert_eq!(path.origin(inserted), Some(1));
            assert_eq!(path.actors(inserted), Some([1, 2]));
            let parent = roll_invocation(path, keys[0], 0).unwrap();
            assert_eq!(roll_invocation(path, keys[0], inserted), Some(parent));
            assert_ne!(
                roll_invocation(path, keys[1], 1).unwrap(),
                roll_invocation(path, keys[1], inserted).unwrap()
            );
            assert_eq!(roll_invocation(path, keys[0], 4), None);
        });
    }
}

#[test]
fn retained_parent_context_survives_between_the_actual_parallel_prefixes() {
    let records = retained_parent_snapshot(true);
    let keys = roll_keys(&records);
    let steps = [
        Unfold::Source,
        Unfold::Source,
        Unfold::Between {
            earlier: 0,
            resume: Some((keys[1], 1)),
            branches: [2, 4, 6],
            through: [3, 5],
        },
    ];
    with_path(&records, &steps, |path| {
        assert!(!path.original_order().uses_index());
        let source = path.unfolding();
        let new_child = (2..source.event_count())
            .find(|&event| path.origin(event) == Some(1))
            .unwrap();
        assert_eq!(path.actors(new_child), Some([1, 2]));
        assert_eq!(
            roll_invocation(path, keys[0], new_child),
            roll_invocation(path, keys[0], 0)
        );
        assert_ne!(
            roll_invocation(path, keys[1], new_child).unwrap(),
            roll_invocation(path, keys[1], 1).unwrap()
        );
    });
}

#[test]
fn retained_parent_context_uses_the_latest_actual_outer_visit() {
    let records = retained_parent_snapshot(false);
    let keys = roll_keys(&records);
    // The same Source DAG node is used in two outer visits. Proof-leaf base
    // distinguishes them, and the retained child belongs to the latest one.
    let steps = [
        Unfold::Source,
        Unfold::Once(0),
        Unfold::More([1, 0]),
        Unfold::Source,
        Unfold::Sequence([2, 3]),
        Unfold::Source,
        Unfold::Before {
            retained: keys[1],
            earlier: 4,
            next: 5,
            focus: [4, 5],
        },
    ];
    with_path(&records, &steps, |path| {
        assert_eq!(path.origin(4), Some(1));
        let old = roll_invocation(path, keys[0], 0).unwrap();
        let current = roll_invocation(path, keys[0], 2).unwrap();
        assert_ne!(old, current);
        assert_eq!(roll_invocation(path, keys[0], 4), Some(current));
        assert_ne!(
            roll_invocation(path, keys[1], 3).unwrap(),
            roll_invocation(path, keys[1], 4).unwrap()
        );
    });
}

#[test]
fn retained_parent_context_finds_a_selected_anchor_after_an_unselected_first_slot() {
    let source = g::seq(
        g::seq(
            g::send::<1, 2, g::Msg<1, ()>>(),
            g::route(
                g::send::<1, 2, g::Msg<2, ()>>(),
                g::send::<1, 2, g::Msg<3, ()>>(),
            )
            .roll(),
        )
        .roll(),
        g::send::<1, 2, g::Msg<4, ()>>(),
    );
    let records: Vec<_> = tap::projected(&project::<1>(&source)).collect();
    let keys = roll_keys(&records);
    let steps = [
        Unfold::Source,
        Unfold::Source,
        Unfold::Before {
            retained: keys[1],
            earlier: 0,
            next: 1,
            focus: [3, 4],
        },
    ];
    let mut protocol_storage = vec![0; Protocol::workspace_len(&records).unwrap()];
    let protocol = Protocol::new(&records, &mut protocol_storage).unwrap();
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let unfolded = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut storage = vec![0; unfolded.path_workspace_len().unwrap()];
    let path = unfolded
        .select(
            &[
                crate::RouteChoice {
                    span: [1, 3],
                    right: true,
                },
                crate::RouteChoice {
                    span: [3, 5],
                    right: true,
                },
            ],
            &mut storage,
        )
        .unwrap();
    assert_constructed_origins(path);
    assert_eq!(path.actors(1), None);
    assert_eq!(path.actors(2), Some([1, 2]));
    assert_eq!(path.actors(4), Some([1, 2]));
    assert_eq!(
        roll_invocation(path, keys[0], 4),
        roll_invocation(path, keys[0], 0)
    );
    assert!(roll_invocation(path, keys[0], 4).is_some());
}
