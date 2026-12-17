//! Static selection/codec-boundary fixtures, not nullable Endpoint captures.
//! The marker-only fixture conversion exercises the separately checked v2
//! snapshot schema; actual execution conformance uses unmodified producer TAP.
extern crate std;

use super::*;
use crate::Protocol;
use hibana::{
    g,
    runtime::{
        program::project,
        tap::{self, TapEvent},
    },
};
use std::{vec, vec::Vec};

fn nullable(mut records: Vec<TapEvent>, keys: &[u16]) -> Vec<TapEvent> {
    let rewrite = |row: TapEvent, offset: usize, value: u32| {
        let mut bytes: [u8; 16] = row.into();
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        TapEvent::from(bytes)
    };
    records[0] = rewrite(records[0], 0, (records[0].ts() & 0x10000) | 2);
    for row in &mut records {
        if row.id() == tap::PROJECTED_SCOPE && keys.contains(&row.causal_key()) {
            *row = rewrite(*row, 12, row.arg1() | 8);
        }
    }
    records
}

fn roll_keys(records: &[TapEvent], width: usize) -> Vec<u16> {
    records
        .iter()
        .filter(|row| {
            row.id() == tap::PROJECTED_SCOPE
                && row.causal_key() >> 13 == 1
                && row.arg1() & 3 == 0
                && records.iter().any(|end| {
                    end.id() == tap::PROJECTED_SCOPE
                        && end.causal_key() == row.causal_key()
                        && end.arg1() & 3 == 2
                        && (end.arg0() - row.arg0()) as usize == width
                })
        })
        .map(|row| row.causal_key())
        .collect()
}

fn values(path: &SourcePath<'_, '_, '_>) -> Vec<([usize; 2], bool)> {
    let source = path.unfolding();
    let count = source.event_count();
    let mut actors = vec![0; 2 * count];
    let mut scratch = vec![0; source.path_workspace_len().unwrap()];
    let mut callbacks = Vec::new();
    let replayed = source
        .select_by(
            |span, _, _| {
                let right = path.selection(span).unwrap();
                callbacks.push((span, right));
                Ok(right)
            },
            |_, _| true,
            &mut actors,
            path.index,
            &mut scratch,
            None,
        )
        .unwrap();
    let mut catalogue: Vec<_> = replayed
        .selections()
        .map(|choice| (choice.span, choice.right))
        .collect();
    let mut visited = callbacks.clone();
    visited.sort_unstable();
    catalogue.sort_unstable();
    assert_eq!(visited, catalogue);
    assert!(
        callbacks
            .windows(2)
            .all(|pair| pair[0].0[0] <= pair[1].0[0])
    );
    for bound in 0..=count {
        let retained = catalogue.iter().filter(|entry| entry.0[0] <= bound).count();
        assert!(
            callbacks[..retained]
                .iter()
                .all(|entry| entry.0[0] <= bound)
        );
        assert!(callbacks[retained..].iter().all(|entry| entry.0[0] > bound));
    }
    path.selections()
        .map(|choice| (choice.span, choice.right))
        .collect()
}

#[test]
fn callback_prefix_count_is_independent_of_boundary_iterator_order() {
    let global = g::route(
        g::seq(
            g::send::<7, 7, g::Msg<1, ()>>(),
            g::route(
                g::send::<7, 7, g::Msg<2, ()>>(),
                g::send::<7, 7, g::Msg<3, ()>>(),
            )
            .resolve::<78>(),
        ),
        g::send::<7, 7, g::Msg<4, ()>>(),
    )
    .resolve::<77>();
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let mut protocol_storage = vec![0; Protocol::workspace_len(&rows).unwrap()];
    let protocol = Protocol::new(&rows, &mut protocol_storage).unwrap();
    let steps = [Unfold::Source];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    for right in [false, true] {
        let mut words = vec![0; source.path_workspace_len().unwrap()];
        let path = source
            .select(
                &[
                    RouteChoice {
                        span: [0, 4],
                        right: false,
                    },
                    RouteChoice {
                        span: [1, 3],
                        right,
                    },
                ],
                &mut words,
            )
            .unwrap();
        // Callback preorder starts at0 then1. The boundary iterator does not.
        assert_eq!(values(&path), [([1, 3], right), ([0, 4], false)]);
    }
}

#[test]
fn separately_dormant_arms_retain_the_required_parent_choice() {
    let global = g::route(
        g::send::<7, 7, g::Msg<1, ()>>().roll(),
        g::send::<7, 7, g::Msg<2, ()>>().roll(),
    )
    .resolve::<77>();
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let keys = roll_keys(&rows, 1);
    assert_eq!(keys.len(), 2);
    let rows = nullable(rows, &keys);
    let mut protocol_storage = vec![0; Protocol::workspace_len(&rows).unwrap()];
    let protocol = Protocol::new(&rows, &mut protocol_storage).unwrap();
    let steps = [Unfold::Dormant, Unfold::Dormant, Unfold::Choice([0, 1])];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    assert!(!source.dormant_span([0, 2]));
    assert!(source.dormant_span([0, 1]));
    assert!(source.dormant_span([1, 2]));
    let mut storage = vec![0; source.path_workspace_len().unwrap()];
    assert!(matches!(
        source.select(&[], &mut storage),
        Err(PathError::Choice { .. })
    ));
    for right in [false, true] {
        let choice = RouteChoice {
            span: [0, 2],
            right,
        };
        let path = source.select(&[choice], &mut storage).unwrap();
        assert!((0..2).all(|event| path.actors(event).is_none()));
        assert_eq!(values(&path), [([0, 2], right)]);
        assert_eq!(path.selection([0, 2]), Some(right));
        let saved: Vec<_> = path.selections().collect();
        let mut restored = vec![0; source.path_workspace_len().unwrap()];
        let replay = source.select(&saved, &mut restored).unwrap();
        assert_eq!(values(&replay), values(&path));
        assert!(matches!(
            source.select(&[choice, choice], &mut restored),
            Err(PathError::Choice { .. })
        ));
        let extra = RouteChoice {
            span: [0, 1],
            right: false,
        };
        assert!(matches!(
            source.select(&[choice, extra], &mut restored),
            Err(PathError::Choice { .. })
        ));
    }
}

#[test]
fn an_empty_selected_arm_is_not_inferred_from_its_unselected_active_sibling() {
    let global = g::route(
        g::send::<7, 7, g::Msg<1, ()>>().roll(),
        g::send::<7, 7, g::Msg<2, ()>>(),
    )
    .resolve::<77>();
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let keys = roll_keys(&rows, 1);
    let rows = nullable(rows, &keys);
    let mut protocol_storage = vec![0; Protocol::workspace_len(&rows).unwrap()];
    let protocol = Protocol::new(&rows, &mut protocol_storage).unwrap();
    let steps = [Unfold::Dormant, Unfold::Source, Unfold::Choice([0, 1])];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    for right in [false, true] {
        let mut storage = vec![0; source.path_workspace_len().unwrap()];
        let path = source
            .select(
                &[RouteChoice {
                    span: [0, 2],
                    right,
                }],
                &mut storage,
            )
            .unwrap();
        assert_eq!(path.actors(0), None);
        assert_eq!(path.actors(1), right.then_some([7, 7]));
        assert_eq!(values(&path), [([0, 2], right)]);
    }
}

#[test]
fn one_dormant_body_has_no_internal_route_selection() {
    let global = g::route(
        g::send::<7, 7, g::Msg<1, ()>>(),
        g::send::<7, 7, g::Msg<2, ()>>(),
    )
    .resolve::<77>()
    .roll();
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let keys = roll_keys(&rows, 2);
    let rows = nullable(rows, &keys);
    let mut protocol_storage = vec![0; Protocol::workspace_len(&rows).unwrap()];
    let protocol = Protocol::new(&rows, &mut protocol_storage).unwrap();
    let steps = [Unfold::Dormant];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    assert!(source.dormant_span([0, 2]));
    let mut storage = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut storage).unwrap();
    assert!(path.selections().next().is_none());
    assert_eq!(path.selection([0, 2]), None);
    for right in [false, true] {
        assert!(matches!(
            source.select(
                &[RouteChoice {
                    span: [0, 2],
                    right
                }],
                &mut storage
            ),
            Err(PathError::Choice { .. })
        ));
    }
}

#[test]
fn repeated_original_route_contexts_keep_independent_empty_arm_choices() {
    let global = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<1, ()>>().roll(),
            g::send::<7, 7, g::Msg<2, ()>>().roll(),
        )
        .resolve::<77>(),
        g::send::<7, 7, g::Msg<3, ()>>(),
    )
    .roll();
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let keys = roll_keys(&rows, 1);
    assert_eq!(keys.len(), 2);
    let rows = nullable(rows, &keys);
    let mut protocol_storage = vec![0; Protocol::workspace_len(&rows).unwrap()];
    let protocol = Protocol::new(&rows, &mut protocol_storage).unwrap();
    // The same proof nodes are reused by two different outer source visits.
    // Their real suffix operation makes each outer visit nonempty.
    let steps = [
        Unfold::Dormant,
        Unfold::Dormant,
        Unfold::Choice([0, 1]),
        Unfold::Source,
        Unfold::Sequence([2, 3]),
        Unfold::Once(4),
        Unfold::More([5, 4]),
    ];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    assert_eq!(source.event_count(), 6);
    let choices = [
        RouteChoice {
            span: [0, 2],
            right: false,
        },
        RouteChoice {
            span: [3, 5],
            right: true,
        },
    ];
    let mut storage = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&choices, &mut storage).unwrap();
    assert_eq!(values(&path), [([0, 2], false), ([3, 5], true)]);
    assert_eq!(
        (0..6)
            .filter(|&event| path.actors(event).is_some())
            .collect::<Vec<_>>(),
        [2, 5]
    );
    let saved: Vec<_> = path.selections().collect();
    let mut restored = vec![0; source.path_workspace_len().unwrap()];
    let replay = source.select(&saved, &mut restored).unwrap();
    assert_eq!(values(&replay), values(&path));
    assert!(source.select(&choices[..1], &mut restored).is_err());
}

#[test]
fn empty_grafted_domain_keeps_its_later_repair_and_skips_only_the_suffix() {
    let body = g::seq(
        g::route(
            g::send::<7, 7, g::Msg<2, ()>>().roll(),
            g::send::<7, 7, g::Msg<3, ()>>(),
        )
        .resolve::<77>(),
        g::route(
            g::send::<7, 7, g::Msg<4, ()>>().roll(),
            g::send::<7, 7, g::Msg<5, ()>>(),
        )
        .resolve::<78>(),
    );
    let global = g::seq(
        g::send::<7, 7, g::Msg<1, ()>>().roll(),
        g::seq(
            body.roll(),
            g::route(
                g::send::<7, 7, g::Msg<6, ()>>(),
                g::send::<7, 7, g::Msg<7, ()>>(),
            )
            .resolve::<79>(),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let keys = roll_keys(&rows, 1);
    assert_eq!(keys.len(), 3);
    let retained = keys[0];
    let rows = nullable(rows, &keys[1..]);
    let mut protocol_storage = vec![0; Protocol::workspace_len(&rows).unwrap()];
    let protocol = Protocol::new(&rows, &mut protocol_storage).unwrap();
    let steps = [
        Unfold::Source,
        Unfold::Once(0),
        Unfold::Dormant,
        Unfold::Source,
        Unfold::Choice([2, 3]),
        Unfold::Dormant,
        Unfold::Source,
        Unfold::Choice([5, 6]),
        Unfold::Sequence([4, 7]),
        Unfold::Once(8),
        Unfold::More([9, 8]),
        Unfold::Source,
        Unfold::Sequence([10, 11]),
        Unfold::Sequence([1, 12]),
        Unfold::Before {
            retained,
            earlier: 13,
            next: 1,
            focus: [7, 9],
        },
    ];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let count = source.event_count();
    assert_eq!(count, 12);
    let mut words = vec![0; source.path_workspace_len().unwrap()];
    let (actors, rest) = words.split_at_mut(2 * count);
    let (parts, scratch) = rest.split_at_mut(Layout::path_index_words(count).unwrap());
    source.index_source(parts, actors, scratch).unwrap();
    let order_start = Layout::binary_words(count).unwrap() + count;
    let order = &parts[order_start..order_start + count];
    assert_eq!(order, [7, 0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11]);

    let mut verdicts = Vec::new();
    for code in 0..8 {
        let mut callbacks = Vec::new();
        let mut certificate = Some(usize::MAX);
        let result = source.select_by(
            |span, _, _| {
                let right = match span[0] {
                    1 | 3 => true, // The first visit's two forced callbacks.
                    5 => code & 4 != 0,
                    8 => code & 2 != 0,
                    10 => code & 1 != 0,
                    other => panic!("unexpected callback start {other}"),
                };
                callbacks.push((span, right));
                Ok(right)
            },
            |_, _| true,
            actors,
            parts,
            scratch,
            Some(&mut certificate),
        );
        assert_eq!(callbacks.len(), 5);
        if code < 2 {
            assert!(matches!(result, Err(PathError::EmptyVisit { event: 5 })));
            assert_eq!(certificate, Some(4));
        } else {
            assert!(result.is_ok());
            assert_eq!(certificate, None);
        }
        let accepted = result.is_ok();
        // Both route arms in the extra visit are absent, but the grafted A7
        // is selected between them. It must never be included in the domain.
        if code < 2 {
            let (event, domain) = source.empty_addition(&actors[..count], order).unwrap();
            assert_eq!(event, 5);
            assert_eq!(domain, [5, 6, 8, 9]);
            assert_eq!(actors[7], 7 << 8 | 7);
            assert!(domain.iter().all(|&event| actors[event] == usize::MAX));
            // An event-only bound would keep only three callbacks and omit
            // the start8 route that supplies the first actual repair at code2.
            assert_eq!(
                callbacks.iter().filter(|entry| entry.0[0] <= event).count(),
                3
            );
        }
        verdicts.push((accepted, certificate));
    }
    let exhaustive_first = verdicts.iter().position(|verdict| verdict.0).unwrap();
    let mut candidate = 0;
    let mut checked = 0;
    let optimized_first = loop {
        checked += 1;
        let (accepted, certificate) = verdicts[candidate];
        if accepted {
            break candidate;
        }
        // Prefix lengths include the two forced callbacks as the real query
        // does. Only the remaining three callbacks are free alternatives.
        let kept = certificate.unwrap_or(5) - 2;
        let next = ((candidate >> (3 - kept)) + 1) << (3 - kept);
        assert!(verdicts[candidate..next].iter().all(|verdict| !verdict.0));
        candidate = next;
    };
    assert_eq!(exhaustive_first, 2);
    assert_eq!(optimized_first, exhaustive_first);
    assert_eq!(checked, 2);
}

#[test]
fn selection_certificates_never_survive_an_earlier_failure_or_success() {
    let global = g::send::<7, 7, g::Msg<1, ()>>();
    let rows: Vec<_> = tap::projected(&project::<7>(&global)).collect();
    let mut protocol_storage = vec![0; Protocol::workspace_len(&rows).unwrap()];
    let protocol = Protocol::new(&rows, &mut protocol_storage).unwrap();
    let steps = [Unfold::Source];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut words = vec![0; source.path_workspace_len().unwrap()];
    let (actors, rest) = words.split_at_mut(2);
    let (parts, scratch) = rest.split_at_mut(Layout::path_index_words(1).unwrap());
    source.index_source(parts, actors, scratch).unwrap();
    for allow in [false, true] {
        let mut certificate = Some(999);
        let result = source.select_by(
            |_, _, _| unreachable!(),
            |_, _| allow,
            actors,
            parts,
            scratch,
            Some(&mut certificate),
        );
        assert_eq!(result.is_ok(), allow);
        if !allow {
            assert!(matches!(result, Err(PathError::Binding { event: 0 })));
        }
        assert_eq!(certificate, None);
    }
    let mut certificate = Some(999);
    assert!(matches!(
        source.select_by(
            |_, _, _| unreachable!(),
            |_, _| true,
            actors,
            parts,
            &mut [],
            Some(&mut certificate),
        ),
        Err(PathError::Workspace { .. })
    ));
    assert_eq!(certificate, None);
}
