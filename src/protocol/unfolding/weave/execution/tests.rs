//! Static source-word safety tests. These are not Endpoint captures or a
//! qualification of public nullable execution, whose lowering gate is closed.
extern crate std;

use super::*;
use crate::protocol::RootedMemo;
use crate::{Protocol, SourcePoint, WordError};
use SourcePoint::{Accepted as A, Received as R, Sent as S};
use hibana::{
    Endpoint, g,
    runtime::{
        program::project,
        tap::{self, TapEvent},
    },
};
use std::{vec, vec::Vec};

fn word(row: TapEvent, offset: usize, value: u32) -> TapEvent {
    let mut bytes: [u8; 16] = row.into();
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    bytes.into()
}

fn snapshot(nested_optional_seed: bool) -> (Vec<TapEvent>, u16) {
    type Loan<'r> = g::Msg<6, Endpoint<'r, 9>>;
    type Return<'r> = g::Msg<7, Endpoint<'r, 9>>;
    let tail = g::seq(
        g::send::<2, 9, g::Msg<2, ()>>(),
        g::seq(
            g::send::<10, 2, g::Msg<3, ()>>(),
            g::send::<9, 2, g::Msg<4, ()>>(),
        ),
    );
    let continuation = g::seq(
        g::send::<0, 1, g::Msg<5, ()>>(),
        g::seq(g::send::<0, 1, Loan>(), g::send::<1, 0, Return>()),
    )
    .roll();
    let mut rows: Vec<_> = if nested_optional_seed {
        let source = g::seq(
            g::seq(g::send::<9, 2, g::Msg<1, ()>>().roll(), tail).roll(),
            continuation,
        );
        tap::projected(&project::<0>(&source)).collect()
    } else {
        let source = g::seq(
            g::seq(g::send::<9, 2, g::Msg<1, ()>>(), tail).roll(),
            continuation,
        );
        tap::projected(&project::<0>(&source)).collect()
    };
    let keys: Vec<_> = rows
        .iter()
        .filter(|row| {
            row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1 && row.arg1() & 3 == 0
        })
        .map(|row| row.causal_key())
        .collect();
    let nullable = if nested_optional_seed {
        &keys[..2]
    } else {
        &keys[..1]
    };
    rows[0] = word(rows[0], 0, (rows[0].ts() & 0x10000) | 2);
    for row in &mut rows {
        if row.id() == tap::PROJECTED_SCOPE && nullable.contains(&row.causal_key()) {
            *row = word(*row, 12, row.arg1() | 8);
        }
    }
    (rows, keys[0])
}

fn chain(nodes: &mut Vec<Node>, events: &[usize]) -> usize {
    let mut root = nodes.len();
    nodes.push(Node::Original(events[0]));
    for &event in &events[1..] {
        let leaf = nodes.len();
        nodes.push(Node::Original(event));
        nodes.push(Node::Sequence([root, leaf]));
        root = nodes.len() - 1;
    }
    root
}

fn linear(events: &[usize]) -> Vec<Node> {
    let mut nodes = Vec::new();
    chain(&mut nodes, events);
    nodes
}

fn partial() -> Vec<Node> {
    let mut nodes = Vec::new();
    let prefix = chain(&mut nodes, &[0, 1]);
    let independent = chain(&mut nodes, &[2]);
    let continuation = chain(&mut nodes, &[4, 5, 6]);
    let parallel = nodes.len();
    nodes.push(Node::Parallel([independent, continuation]));
    let tail = chain(&mut nodes, &[3]);
    let after = nodes.len();
    nodes.push(Node::Sequence([parallel, tail]));
    nodes.push(Node::Sequence([prefix, after]));
    nodes
}

fn with_path(
    nested: bool,
    steps: &[Unfold],
    nodes: &[Node],
    f: impl FnOnce(SourcePath<'_, '_, '_>),
) {
    let (records, key) = snapshot(nested);
    let mut protocol_space = vec![0; Protocol::workspace_len(&records).unwrap()];
    let protocol = Protocol::new(&records, &mut protocol_space).unwrap();
    let mut proof = vec![0; Protocol::unfolding_workspace_len(steps)];
    let source = protocol.unfolding(steps, &mut proof).unwrap();
    let mut path_space = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut path_space).unwrap();
    let mut geometry = vec![0; Weave::workspace_len(nodes.len(), source.event_count()).unwrap()];
    let weave = Weave::check(path, nodes, &mut geometry).unwrap();
    let cut = weave.bind_cut(key, 0).unwrap();
    let checked = weave.checked_order_view(&cut, &mut [0; 256]).unwrap();
    f(checked);
}

#[test]
fn real_return_receipt_reopens_the_same_body_tail_and_independent_suffix_stays_live() {
    with_path(false, &[Unfold::Source], &partial(), |path| {
        let mut history = vec![
            A(0),
            S(0),
            R(0),
            A(1),
            S(1),
            R(1),
            A(4),
            S(4),
            R(4),
            A(5),
            S(5),
            R(5),
            A(2),
            S(2),
            R(2),
        ];
        path.check_word(&history).unwrap();
        assert_eq!(
            path.cut_failure(
                history.iter().copied(),
                A(3),
                &|p| history.contains(&p),
                &mut RootedMemo::new(path.unfolding().protocol())
            ),
            Some(9)
        );
        history.extend([A(6), S(6)]);
        path.check_word(&history).unwrap();
        assert_eq!(
            path.cut_failure(
                history.iter().copied(),
                A(3),
                &|p| history.contains(&p),
                &mut RootedMemo::new(path.unfolding().protocol())
            ),
            Some(9)
        );
        history.push(R(6));
        assert_eq!(
            path.cut_failure(
                history.iter().copied(),
                A(3),
                &|p| history.contains(&p),
                &mut RootedMemo::new(path.unfolding().protocol())
            ),
            None
        );
        history.extend([A(3), S(3), R(3)]);
        path.check_word(&history).unwrap();
    });
}

#[test]
fn original_unreceived_input_and_unpublished_input_cannot_disappear_at_the_cut() {
    with_path(
        false,
        &[Unfold::Source],
        &linear(&[0, 4, 5, 6, 1, 2, 3]),
        |path| {
            for prefix in [
                vec![A(0), S(0), R(0)],
                vec![A(0), S(0), R(0), A(1)],
                vec![A(0), S(0), R(0), A(1), S(1)],
            ] {
                path.check_word(&prefix).unwrap();
                let mut attempt = prefix.clone();
                attempt.push(A(4));
                assert_eq!(
                    path.check_word(&attempt),
                    Err(WordError::NullableCut {
                        index: prefix.len(),
                        role: 9
                    })
                );
                let mut bits = vec![0; path.unfolding().event_count()];
                for point in &prefix {
                    bits[point.event()] |= point.bit();
                }
                let mut scratch = vec![0; path.query_workspace_len().unwrap()];
                assert!(!path.query_ready(
                    (prefix.iter().copied(), &bits),
                    (A(4), 0),
                    &mut scratch,
                    &mut RootedMemo::new(path.unfolding().protocol())
                ));
            }
        },
    );
}

#[test]
fn zero_owner_path_is_original_and_an_inner_nullable_seed_cannot_supply_it() {
    let nodes = linear(&[4, 5, 6, 0, 1, 2, 3]);
    with_path(false, &[Unfold::Source], &nodes, |path| {
        path.check_word(&[
            A(4),
            S(4),
            R(4),
            A(5),
            S(5),
            R(5),
            A(6),
            S(6),
            R(6),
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
            R(3),
        ])
        .unwrap();
    });
    with_path(true, &[Unfold::Source], &nodes, |path| {
        assert_eq!(
            path.check_word(&[A(4)]),
            Err(WordError::NullableCut { index: 0, role: 9 })
        );
    });
}

#[test]
fn accepted_new_head_uses_its_own_return_not_an_older_visit_receipt() {
    let steps = [
        Unfold::Source,
        Unfold::Source,
        Unfold::Once(1),
        Unfold::More([2, 1]),
        Unfold::Sequence([0, 3]),
    ];
    let nodes = linear(&[0, 1, 2, 4, 5, 6, 7, 8, 9, 3]);
    with_path(false, &steps, &nodes, |path| {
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
            A(4),
            S(4),
            R(4),
            A(5),
            S(5),
            R(5),
            A(6),
            S(6),
            R(6),
            A(7),
        ];
        path.check_word(&history).unwrap();
        assert!(history.contains(&R(6)) && !history.contains(&S(7)));
        assert_eq!(
            path.cut_failure(
                history.iter().copied(),
                A(3),
                &|p| history.contains(&p),
                &mut RootedMemo::new(path.unfolding().protocol())
            ),
            Some(9)
        );
        history.extend([S(7), R(7), A(8), S(8), R(8), A(9), S(9)]);
        path.check_word(&history).unwrap();
        assert_eq!(
            path.cut_failure(
                history.iter().copied(),
                A(3),
                &|p| history.contains(&p),
                &mut RootedMemo::new(path.unfolding().protocol())
            ),
            Some(9)
        );
        history.push(R(9));
        history.extend([A(3), S(3), R(3)]);
        path.check_word(&history).unwrap();
    });
}
