//! Static source-catalogue conformance only. Marker conversion uses the
//! separately checked v2 snapshot schema; these are not Endpoint captures.
extern crate std;

use super::*;
use crate::{Protocol, RouteChoice, Unfold};
use hibana::{
    Endpoint, g,
    runtime::{
        program::project,
        tap::{self, TapEvent},
    },
};
use std::{vec, vec::Vec};

fn roll_keys(records: &[TapEvent]) -> Vec<u16> {
    records
        .iter()
        .filter(|row| {
            row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1 && row.arg1() & 3 == 0
        })
        .map(|row| row.causal_key())
        .collect()
}

fn nullable(mut records: Vec<TapEvent>, scopes: &[u16]) -> Vec<TapEvent> {
    let rewrite = |row: TapEvent, offset: usize, value: u32| {
        let mut bytes: [u8; 16] = row.into();
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        TapEvent::from(bytes)
    };
    records[0] = rewrite(records[0], 0, (records[0].ts() & 0x10000) | 2);
    for row in &mut records {
        if row.id() == tap::PROJECTED_SCOPE && scopes.contains(&row.causal_key()) {
            *row = rewrite(*row, 12, row.arg1() | 8);
        }
    }
    records
}

fn with_path(
    records: &[TapEvent],
    steps: &[Unfold],
    choices: &[RouteChoice],
    f: impl FnOnce(SourcePath<'_, '_, '_>),
) {
    let mut protocol_space = vec![0; Protocol::workspace_len(records).unwrap()];
    let protocol = Protocol::new(records, &mut protocol_space).unwrap();
    let mut proof = vec![0; Protocol::unfolding_workspace_len(steps)];
    let source = protocol.unfolding(steps, &mut proof).unwrap();
    let mut path_space = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(choices, &mut path_space).unwrap();
    f(path);
}

#[test]
fn an_inner_nullable_seed_cannot_supply_its_outer_tail() {
    let source = g::seq(
        g::send::<9, 2, g::Msg<1, ()>>().roll(),
        g::send::<2, 9, g::Msg<2, ()>>(),
    )
    .roll();
    let rows: Vec<_> = tap::projected(&project::<9>(&source)).collect();
    let keys = roll_keys(&rows);
    assert_eq!(keys.len(), 2);
    for inner_nullable in [false, true] {
        let marked = if inner_nullable {
            keys.as_slice()
        } else {
            &keys[..1]
        };
        let records = nullable(rows.clone(), marked);
        with_path(&records, &[Unfold::Source], &[], |path| {
            assert!(original_before(path, 0, 1));
            assert_eq!(hard_edge(path, 0, 1), !inner_nullable);
            assert_eq!(rooted_catalogue(path, keys[0], 9), !inner_nullable);
            assert_eq!(wire_head_roles(path, keys[0], 9), Some([1 << 9, 0, 0, 0]));
            assert_eq!(
                leaf_regions(
                    path,
                    keys[0],
                    9,
                    &mut RootedMemo::new(path.unfolding().protocol())
                ),
                !inner_nullable
            );
        });
    }
}

#[test]
fn dormant_selection_does_not_erase_the_original_remote_nonresource_suffix() {
    let good = g::route(
        g::send::<9, 2, g::Msg<1, ()>>(),
        g::send::<9, 2, g::Msg<2, ()>>(),
    )
    .roll();
    // Actor10 performs the same suffix for either route. It need not learn
    // the choice, and its independent send has no owner9-origin receipt.
    let bad = g::seq(
        g::route(
            g::send::<9, 2, g::Msg<1, ()>>(),
            g::send::<9, 2, g::Msg<2, ()>>(),
        ),
        g::send::<10, 11, g::Msg<3, ()>>(),
    )
    .roll();
    for (rows, rooted) in [
        (
            tap::projected(&project::<9>(&good)).collect::<Vec<_>>(),
            true,
        ),
        (
            tap::projected(&project::<9>(&bad)).collect::<Vec<_>>(),
            false,
        ),
    ] {
        let keys = roll_keys(&rows);
        let records = nullable(rows, &keys);
        with_path(&records, &[Unfold::Dormant], &[], |path| {
            assert!((0..path.unfolding().event_count()).all(|event| path.actors(event).is_none()));
            assert_eq!(rooted_catalogue(path, keys[0], 9), rooted);
            assert_eq!(wire_head_roles(path, keys[0], 9), Some([1 << 9, 0, 0, 0]));
        });
    }
}

#[test]
fn earlier_retained_restoration_stays_in_the_raw_future_catalogue() {
    type Away<'r> = g::Msg<4, Endpoint<'r, 9>>;
    type Back<'r> = g::Msg<5, Endpoint<'r, 9>>;
    type Retire<'r> = g::Msg<7, Endpoint<'r, 9>>;
    for repeated_prefix in [false, true] {
        let prefix = g::seq(g::send::<0, 1, Away>(), g::send::<1, 0, Back>());
        let tail = g::seq(
            g::send::<9, 3, g::Msg<6, ()>>().roll(),
            g::send::<0, 2, Retire>(),
        );
        let rows: Vec<_> = if repeated_prefix {
            tap::projected(&project::<0>(&g::seq(prefix.roll(), tail))).collect()
        } else {
            tap::projected(&project::<0>(&g::seq(prefix, tail))).collect()
        };
        let body = *roll_keys(&rows).last().unwrap();
        let records = nullable(rows, &[body]);
        with_path(&records, &[Unfold::Source], &[], |path| {
            assert_eq!(actors(path, 2), Some([0, 3]));
            assert_eq!(wire_head_roles(path, body, 0), Some([1 << 9, 0, 0, 0]));
            assert_eq!(nonrepeating(path, 0), !repeated_prefix);
            assert_eq!(nonrepeating(path, 1), !repeated_prefix);
            assert!(!nonrepeating(path, 2));
            assert!(nonrepeating(path, 3));
            assert!(original_before(path, 1, 3));
            assert_eq!(no_restore(path, body, Some(3), 9, 0), !repeated_prefix);
            assert!(!no_restore(path, body, None, 9, 0));
        });
    }
}
mod rooted_memo_regression {
    use super::*;

    // Count evaluations of the real predicate, never a supplied certificate.
    fn query(
        memo: &mut RootedMemo<'_>,
        path: SourcePath<'_, '_, '_>,
        body: u16,
        owner: u8,
    ) -> (bool, usize) {
        let expected = rooted_catalogue(path, body, owner);
        let source = path.unfolding();
        let mut evaluated = 0;
        let answer = memo.check(source.protocol(), body, owner, || {
            evaluated += 1;
            rooted_catalogue(path, body, owner)
        });
        assert_eq!(answer, expected);
        (answer, evaluated)
    }

    #[test]
    fn genuine_catalogues_keep_two_larger_successes_and_recheck_every_miss() {
        fn public_traits<T: Clone + Copy + Send + Sync>() {}
        public_traits::<Protocol<'static>>();
        public_traits::<crate::Unfolded<'static, 'static>>();
        public_traits::<SourcePath<'static, 'static, 'static>>();

        let small = g::send::<9, 2, g::Msg<1, ()>>().roll().allow_empty();
        let middle = g::seq(
            g::send::<9, 2, g::Msg<2, ()>>(),
            g::send::<9, 2, g::Msg<3, ()>>(),
        )
        .roll()
        .allow_empty();
        let large = g::seq(
            g::seq(
                g::send::<9, 2, g::Msg<4, ()>>(),
                g::send::<9, 2, g::Msg<5, ()>>(),
            ),
            g::seq(
                g::send::<9, 2, g::Msg<6, ()>>(),
                g::send::<9, 2, g::Msg<7, ()>>(),
            ),
        )
        .roll()
        .allow_empty();
        let records: Vec<_> =
            tap::projected(&project::<9>(&g::seq(small, g::seq(middle, large)))).collect();
        let keys = roll_keys(&records);
        assert_eq!(keys.len(), 3);
        assert_eq!(records[0].ts() & 0xffff, 2);
        with_path(&records, &[Unfold::Source], &[], |path| {
            assert_eq!(path.unfolding().event_count(), 7);
            assert_eq!(
                keys.iter()
                    .map(|&key| bounds(path, key).unwrap().len())
                    .collect::<Vec<_>>(),
                vec![1, 2, 4]
            );
            let source = path.unfolding();
            let mut memo = RootedMemo::new(source.protocol());
            assert_eq!(query(&mut memo, path, 0, 0), (false, 1));
            assert_eq!(memo.successes, [None; 2]);
            for (index, evaluated) in [(0, 1), (1, 1), (2, 1), (1, 0), (2, 0), (0, 1), (0, 1)] {
                assert_eq!(query(&mut memo, path, keys[index], 9), (true, evaluated));
            }
            let retained = memo.successes;
            assert_eq!(query(&mut memo, path, keys[2], 2), (false, 1));
            assert_eq!(query(&mut memo, path, u16::MAX, 9), (false, 1));
            assert_eq!(query(&mut memo, path, 0, 0), (false, 1));
            assert_eq!(memo.successes, retained);
            assert_eq!(query(&mut memo, path, keys[1], 9), (true, 0));
            assert_eq!(query(&mut memo, path, keys[2], 9), (true, 0));
        });
    }

    #[test]
    fn genuine_source_and_index_identity_misses_never_publish_foreign_success() {
        let good = g::seq(
            g::send::<9, 2, g::Msg<31, ()>>(),
            g::send::<2, 9, g::Msg<32, ()>>(),
        )
        .roll()
        .allow_empty();
        let other = g::seq(
            g::send::<10, 2, g::Msg<31, ()>>(),
            g::send::<2, 9, g::Msg<32, ()>>(),
        )
        .roll()
        .allow_empty();
        let records: Vec<_> = tap::projected(&project::<9>(&good)).collect();
        let copied = records.clone();
        let other_records: Vec<_> = tap::projected(&project::<9>(&other)).collect();
        let body = roll_keys(&records)[0];
        assert_eq!(roll_keys(&other_records), vec![body]);
        with_path(&records, &[Unfold::Source], &[], |path| {
            let source = path.unfolding();
            let protocol = source.protocol();
            let mut memo = RootedMemo::new(protocol);
            assert_eq!(query(&mut memo, path, body, 9), (true, 1));
            let retained = memo.successes;
            // Same records, independently validated and still-live index.
            with_path(&records, &[Unfold::Source], &[], |other| {
                let source = other.unfolding();
                let other_protocol = source.protocol();
                assert!(core::ptr::eq(protocol.records, other_protocol.records));
                assert!(!core::ptr::eq(
                    protocol.scope_index,
                    other_protocol.scope_index
                ));
                assert_eq!(query(&mut memo, other, body, 9), (true, 1));
                assert_eq!(memo.successes, retained);
            });
            // Identical projected bytes do not make a different borrow a hit.
            with_path(&copied, &[Unfold::Source], &[], |other| {
                assert!(!core::ptr::eq(
                    protocol.records,
                    other.unfolding().protocol().records
                ));
                assert_eq!(query(&mut memo, other, body, 9), (true, 1));
                assert_eq!(memo.successes, retained);
            });
            // Same numeric scope and shape, but a different genuine source
            // roots owner10 instead. Neither its failure nor success leaks.
            with_path(&other_records, &[Unfold::Source], &[], |other| {
                assert_eq!(bounds(other, body), bounds(path, body));
                assert_eq!(query(&mut memo, other, body, 9), (false, 1));
                assert_eq!(query(&mut memo, other, body, 10), (true, 1));
                assert_eq!(memo.successes, retained);
            });
            assert_eq!(query(&mut memo, path, body, 10), (false, 1));
            assert_eq!(query(&mut memo, path, body, 9), (true, 0));
            assert_eq!(memo.successes, retained);
        });
    }

    #[test]
    fn genuine_selected_alternatives_share_only_the_fixed_original_catalogue() {
        let global = g::route(
            g::send::<9, 2, g::Msg<41, ()>>(),
            g::send::<9, 2, g::Msg<42, ()>>(),
        )
        .resolve::<173>()
        .roll()
        .allow_empty();
        let records: Vec<_> = tap::projected(&project::<9>(&global)).collect();
        let body = roll_keys(&records)[0];
        let mut protocol_space = vec![0; Protocol::workspace_len(&records).unwrap()];
        let protocol = Protocol::new(&records, &mut protocol_space).unwrap();
        let steps = [Unfold::Source];
        let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
        let source = protocol.unfolding(&steps, &mut proof).unwrap();
        let mut memo = RootedMemo::new(protocol);
        for (index, right) in [false, true, false].into_iter().enumerate() {
            let mut workspace = vec![0; source.path_workspace_len().unwrap()];
            let path = source
                .select(
                    &[RouteChoice {
                        span: [0, 2],
                        right,
                    }],
                    &mut workspace,
                )
                .unwrap();
            let selected = usize::from(right);
            assert_eq!(path.actors(selected), Some([9, 2]));
            assert_eq!(path.actors(1 - selected), None);
            path.check_word(&[
                crate::SourcePoint::Accepted(selected),
                crate::SourcePoint::Sent(selected),
                crate::SourcePoint::Received(selected),
            ])
            .unwrap();
            assert_eq!(
                query(&mut memo, path, body, 9),
                (true, usize::from(index == 0))
            );
        }
    }
}

mod owner_join_regression {
    use super::*;

    type HeadLoan<'r> = g::Msg<211, Endpoint<'r, 11>>;
    type SinkLoan<'r> = g::Msg<212, Endpoint<'r, 12>>;
    type SpareLoan<'r> = g::Msg<213, Endpoint<'r, 13>>;

    fn genuine_nullable_body(records: &[TapEvent]) -> u16 {
        assert_eq!(records[0].ts() & 0xffff, 2, "genuine nullable format");
        let bodies: Vec<_> = records
            .iter()
            .filter(|row| {
                row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1 && row.arg1() == 8
            })
            .map(|row| row.causal_key())
            .collect();
        assert_eq!(bodies.len(), 1, "one actual minimum-zero body");
        bodies[0]
    }

    #[test]
    fn projected_coowned_owner_join_keeps_the_owner_frontier_for_the_next_send() {
        let body = g::seq(
            g::route(
                g::send::<11, 12, g::Msg<1, ()>>(),
                g::send::<11, 12, g::Msg<2, ()>>(),
            )
            .resolve::<173>(),
            g::seq(
                g::send::<12, 2, g::Msg<3, ()>>(),
                g::seq(
                    g::send::<2, 3, g::Msg<4, ()>>(),
                    g::seq(g::send::<11, 3, SpareLoan>(), g::send::<3, 11, SpareLoan>()),
                ),
            ),
        );
        let source = g::seq(
            g::seq(g::send::<0, 1, HeadLoan>(), g::send::<0, 1, SinkLoan>()),
            g::seq(g::send::<0, 1, SpareLoan>(), body.roll().allow_empty()),
        );
        let records: Vec<_> = tap::projected(&project::<1>(&source)).collect();
        let body = genuine_nullable_body(&records);
        // Rows0..3 are real bootstrap loans. Original heads3,4 have distinct
        // logical roles but the same physical sender/receiver1. Joined row5
        // supplies the receiver2 frontier needed by row6. Row7 carries an
        // Endpoint, so it cannot rejoin as a wire and needs the sender1
        // frontier. Row8 returns the same Endpoint for the next body visit.
        for right in [false, true] {
            with_path(
                &records,
                &[Unfold::Source],
                &[RouteChoice {
                    span: [3, 5],
                    right,
                }],
                |path| {
                    assert_eq!(path.unfolding().event_count(), 9);
                    assert_eq!(bounds(path, body), Some(3..9));
                    assert_eq!(actors(path, 3), Some([1, 1]));
                    assert_eq!(actors(path, 4), Some([1, 1]));
                    assert_eq!(actors(path, 5), Some([1, 2]));
                    assert_eq!(actors(path, 6), Some([2, 3]));
                    assert_eq!(actors(path, 7), Some([1, 3]));
                    assert_eq!(actors(path, 8), Some([3, 1]));
                    assert_eq!(path.actors(3 + usize::from(right)), Some([1, 1]));
                    assert_eq!(path.actors(4 - usize::from(right)), None);
                    assert!(!required_in_context(path, 5, 3));
                    assert!(!required_in_context(path, 5, 4));
                    assert_eq!(message(path, 7).causal_key() >> 8, 1);
                    assert_eq!(wire_head_roles(path, body, 1), Some([1 << 11, 0, 0, 0]));
                    assert!(
                        rooted_origin(path, 3, 9, 5, 1),
                        "both raw arms root the join"
                    );
                    assert!(
                        rooted_origin(path, 3, 9, 6, 1),
                        "the joined receiver stays rooted"
                    );
                    assert!(
                        rooted_origin(path, 3, 9, 7, 1),
                        "the joined sender roots the Endpoint transfer"
                    );
                    assert!(rooted_catalogue(path, body, 1));
                },
            );
        }
    }

    #[test]
    fn projected_owner_join_refuses_an_endpoint_head_in_the_other_arm() {
        // Match the core's unsupported-head control: one arm is wire, the
        // other transfers and returns a real Endpoint payload. The extra
        // real bootstrap loan makes both selected paths ownership-correct.
        let body = g::seq(
            g::route(
                g::send::<11, 12, g::Msg<1, ()>>(),
                g::seq(
                    g::send::<11, 12, SpareLoan>(),
                    g::send::<12, 11, SpareLoan>(),
                ),
            )
            .resolve::<173>(),
            g::send::<12, 2, g::Msg<3, ()>>(),
        );
        let source = g::seq(
            g::seq(g::send::<0, 1, HeadLoan>(), g::send::<0, 1, SinkLoan>()),
            g::seq(g::send::<0, 1, SpareLoan>(), body.roll().allow_empty()),
        );
        let records: Vec<_> = tap::projected(&project::<1>(&source)).collect();
        let body = genuine_nullable_body(&records);
        for right in [false, true] {
            with_path(
                &records,
                &[Unfold::Source],
                &[RouteChoice {
                    span: [3, 6],
                    right,
                }],
                |path| {
                    assert_eq!(path.unfolding().event_count(), 7);
                    assert_eq!(actors(path, 3), Some([1, 1]));
                    assert_eq!(actors(path, 4), Some([1, 1]));
                    assert_eq!(actors(path, 6), Some([1, 2]));
                    assert!(source_head(path, 3, 3));
                    assert!(source_head(path, 3, 4));
                    assert_eq!(message(path, 3).causal_key() >> 8, 0);
                    assert_eq!(message(path, 4).causal_key() >> 8, 1);
                    assert!(hard_edge(path, 3, 6));
                    assert!(hard_edge(path, 4, 6));
                    assert_eq!(wire_head_roles(path, body, 1), None);
                    assert!(!rooted_origin(path, 3, 7, 6, 1));
                    assert!(!rooted_catalogue(path, body, 1));
                },
            );
        }
    }

    #[test]
    fn projected_owner_join_does_not_treat_an_inner_route_head_as_mandatory() {
        let hidden_heads = g::route(
            g::send::<11, 12, g::Msg<1, ()>>(),
            g::send::<11, 12, g::Msg<2, ()>>(),
        )
        .resolve::<174>();
        let body = g::seq(
            g::route(hidden_heads, g::send::<11, 12, g::Msg<3, ()>>()).resolve::<173>(),
            g::send::<12, 2, g::Msg<4, ()>>(),
        );
        let source = g::seq(
            g::seq(g::send::<0, 1, HeadLoan>(), g::send::<0, 1, SinkLoan>()),
            body.roll().allow_empty(),
        );
        let records: Vec<_> = tap::projected(&project::<1>(&source)).collect();
        let body = genuine_nullable_body(&records);
        let paths = [
            vec![
                RouteChoice {
                    span: [2, 5],
                    right: false,
                },
                RouteChoice {
                    span: [2, 4],
                    right: false,
                },
            ],
            vec![
                RouteChoice {
                    span: [2, 5],
                    right: false,
                },
                RouteChoice {
                    span: [2, 4],
                    right: true,
                },
            ],
            vec![RouteChoice {
                span: [2, 5],
                right: true,
            }],
        ];
        for choices in paths {
            with_path(&records, &[Unfold::Source], &choices, |path| {
                assert_eq!(path.unfolding().event_count(), 6);
                for head in 2..5 {
                    assert_eq!(actors(path, head), Some([1, 1]));
                    assert!(source_head(path, 2, head));
                    assert!(hard_edge(path, head, 5));
                }
                assert!(!range_requires(path, 2, 4, 2));
                assert!(!range_requires(path, 2, 4, 3));
                assert_eq!(wire_head_roles(path, body, 1), Some([1 << 11, 0, 0, 0]));
                // A whole-arm mandatory head cannot be inferred from one
                // selected inner arm. This is the existing rule's conservative
                // certificate boundary, not an illegal-execution assertion.
                assert!(!rooted_origin(path, 2, 6, 5, 1));
                assert!(!rooted_catalogue(path, body, 1));
            });
        }
    }

    #[test]
    fn projected_owner_join_keeps_the_original_roll_domain() {
        let heads = g::route(
            g::send::<11, 12, g::Msg<1, ()>>(),
            g::send::<11, 12, g::Msg<2, ()>>(),
        )
        .resolve::<173>()
        .roll();
        let body = g::seq(heads, g::send::<12, 2, g::Msg<3, ()>>());
        let source = g::seq(
            g::seq(g::send::<0, 1, HeadLoan>(), g::send::<0, 1, SinkLoan>()),
            body.roll().allow_empty(),
        );
        let records: Vec<_> = tap::projected(&project::<1>(&source)).collect();
        let body = genuine_nullable_body(&records);
        assert_eq!(roll_keys(&records).len(), 2);
        for right in [false, true] {
            with_path(
                &records,
                &[Unfold::Source],
                &[RouteChoice {
                    span: [2, 4],
                    right,
                }],
                |path| {
                    assert_eq!(path.unfolding().event_count(), 5);
                    assert_eq!(actors(path, 2), Some([1, 1]));
                    assert_eq!(actors(path, 3), Some([1, 1]));
                    assert_eq!(actors(path, 4), Some([1, 2]));
                    // This child is positive: hard_edge alone is insufficient
                    // to reject it. The join and suffix belong to distinct
                    // original roll domains, despite the shared start index.
                    assert!(hard_edge(path, 2, 4));
                    assert!(hard_edge(path, 3, 4));
                    assert_eq!(wire_head_roles(path, body, 1), Some([1 << 11, 0, 0, 0]));
                    assert!(!rooted_origin(path, 2, 5, 4, 1));
                    assert!(!rooted_catalogue(path, body, 1));
                },
            );
        }
    }
}
