//! Finite differential tests for rejection of source alternatives. These
//! inspect the unchanged ownership checker, not runtime Endpoint authority.
use super::*;
use crate::RouteChoice;

fn ownership_choice_snapshot() -> Vec<TapEvent> {
    type Loan<'r> = g::Msg<1, Endpoint<'r, 9>>;
    type GiveBack<'r> = g::Msg<5, Endpoint<'r, 9>>;
    type TakeAgain<'r> = g::Msg<6, Endpoint<'r, 9>>;
    type Return<'r> = g::Msg<10, Endpoint<'r, 9>>;
    let global = g::seq(
        g::send::<0, 1, Loan>(),
        g::seq(
            g::route(
                g::seq(
                    g::send::<1, 1, g::Msg<2, ()>>(),
                    g::send::<9, 1, g::Msg<3, ()>>(),
                ),
                g::send::<1, 1, g::Msg<4, ()>>(),
            )
            .resolve::<77>(),
            g::seq(
                g::route(
                    g::seq(g::send::<1, 0, GiveBack>(), g::send::<0, 1, TakeAgain>()),
                    g::send::<1, 1, g::Msg<7, ()>>(),
                )
                .resolve::<78>(),
                g::seq(
                    g::route(
                        g::send::<2, 2, g::Msg<8, ()>>(),
                        g::send::<2, 2, g::Msg<9, ()>>(),
                    )
                    .resolve::<79>(),
                    g::send::<1, 0, Return>(),
                ),
            ),
        ),
    );
    tap::projected(&project::<0>(&global)).collect()
}

#[test]
fn certified_suffix_skips_preserve_the_first_ownership_repair() {
    let rows = ownership_choice_snapshot();
    let mut protocol_space = vec![0; Protocol::workspace_len(&rows).unwrap()];
    let protocol = Protocol::new(&rows, &mut protocol_space).unwrap();
    let steps = [Unfold::Source];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    assert_eq!(source.event_count(), 10);
    // The last original return precedes the extra selected use. The absent
    // TakeAgain can repair it, but only if its own route decision changes.
    let nodes = linear_nodes(&[0, 3, 6, 9, 5, 1, 2, 4, 7, 8]);
    let mut verdicts = Vec::new();
    for code in 0..8 {
        let choices = [
            RouteChoice {
                span: [1, 4],
                right: code & 4 != 0,
            },
            RouteChoice {
                span: [4, 7],
                right: code & 2 == 0,
            },
            RouteChoice {
                span: [7, 9],
                right: code & 1 != 0,
            },
        ];
        let mut words = vec![0; source.path_workspace_len().unwrap()];
        let path = source.select(&choices, &mut words).unwrap();
        let mut geometry = vec![0; Weave::workspace_len(nodes.len(), 10).unwrap()];
        let weave = Weave::check(path, &nodes, &mut geometry).unwrap();
        let mut scratch = vec![0; rows.len()];
        let checked = weave.check_ownership(&mut scratch);
        let retained = checked
            .as_ref()
            .err()
            .and_then(|error| weave.rejected_choice_prefix(*error));
        if code < 2 {
            assert_eq!(
                checked,
                Err(Error::Binding {
                    original: 2,
                    relocated: 6
                })
            );
            assert_eq!(path.actors(5), None);
            assert_eq!(path.actors(9), Some([1, 0]));
            // Omitting the absent potential loan would incorrectly yield 1
            // and skip the real repair at code2. Only the final choice is dead.
            assert_eq!(retained, Some(2));
        } else {
            assert_eq!(checked, Ok(()));
        }
        verdicts.push((checked.is_ok(), retained));
    }
    let exhaustive_first = verdicts.iter().position(|verdict| verdict.0).unwrap();
    let mut candidate = 0;
    let mut checked_candidates = 0;
    let optimized_first = loop {
        checked_candidates += 1;
        let (accepted, retained) = verdicts[candidate];
        if accepted {
            break candidate;
        }
        let retained = retained.unwrap_or(3);
        let next = ((candidate >> (3 - retained)) + 1) << (3 - retained);
        assert!(verdicts[candidate..next].iter().all(|verdict| !verdict.0));
        candidate = next;
    };
    assert_eq!(exhaustive_first, 2);
    assert_eq!(optimized_first, exhaustive_first);
    assert_eq!(checked_candidates, 2);
}

#[test]
fn dynamic_failed_binding_retains_the_exhaustive_search() {
    type Loan<'r> = g::Msg<1, Endpoint<'r, 9>>;
    let global = g::seq(
        g::route(g::send::<0, 1, Loan>(), g::send::<0, 1, g::Msg<2, ()>>()).resolve::<77>(),
        g::send::<9, 2, g::Msg<3, ()>>(),
    );
    let rows: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let mut protocol_space = vec![0; Protocol::workspace_len(&rows).unwrap()];
    let protocol = Protocol::new(&rows, &mut protocol_space).unwrap();
    let steps = [Unfold::Source];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut words = vec![0; source.path_workspace_len().unwrap()];
    let path = source
        .select(
            &[RouteChoice {
                span: [0, 2],
                right: false,
            }],
            &mut words,
        )
        .unwrap();
    let layout = Layout::checked(protocol);
    assert!(rows[layout.bindings.start + 2].arg0() >= 256);
    let nodes = linear_nodes(&[2, 0, 1]);
    let mut geometry = vec![0; Weave::workspace_len(nodes.len(), 3).unwrap()];
    let weave = Weave::check(path, &nodes, &mut geometry).unwrap();
    let error = weave.check_ownership(&mut vec![0; rows.len()]).unwrap_err();
    assert_eq!(
        error,
        Error::Binding {
            original: 2,
            relocated: 0
        }
    );
    assert_eq!(weave.rejected_choice_prefix(error), None);
    let mut domains = vec![usize::MAX; 3];
    weave.mark_impossible_owners(&mut domains, &mut [usize::MAX; 3], &mut [usize::MAX; 256]);
    assert_eq!(domains[2] & IMPOSSIBLE_OWNER, 0);
}

#[test]
fn dynamic_last_write_retains_the_exhaustive_search() {
    type Loan<'r> = g::Msg<1, Endpoint<'r, 9>>;
    type Other<'r> = g::Msg<3, Endpoint<'r, 10>>;
    type Return<'r> = g::Msg<5, Endpoint<'r, 9>>;
    let global = g::seq(
        g::send::<0, 1, Loan>(),
        g::seq(
            g::send::<9, 1, g::Msg<2, ()>>(),
            g::seq(
                g::route(g::send::<0, 2, Other>(), g::send::<0, 2, g::Msg<4, ()>>())
                    .resolve::<77>(),
                g::send::<1, 10, Return>(),
            ),
        ),
    );
    let rows: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let mut protocol_space = vec![0; Protocol::workspace_len(&rows).unwrap()];
    let protocol = Protocol::new(&rows, &mut protocol_space).unwrap();
    let steps = [Unfold::Source];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let nodes = linear_nodes(&[0, 2, 3, 4, 1]);
    let layout = Layout::checked(protocol);
    assert!(rows[layout.bindings.start + 1].arg0() < 256);
    assert!(rows[layout.bindings.start + 4].arg1() >= 256);
    for right in [false, true] {
        let mut words = vec![0; source.path_workspace_len().unwrap()];
        let path = source
            .select(
                &[RouteChoice {
                    span: [2, 4],
                    right,
                }],
                &mut words,
            )
            .unwrap();
        let mut geometry = vec![0; Weave::workspace_len(nodes.len(), 5).unwrap()];
        let weave = Weave::check(path, &nodes, &mut geometry).unwrap();
        let error = weave.check_ownership(&mut vec![0; rows.len()]).unwrap_err();
        assert_eq!(
            error,
            Error::Binding {
                original: 1,
                relocated: 4
            }
        );
        assert_eq!(weave.rejected_choice_prefix(error), None);
        let mut domains = vec![usize::MAX; 5];
        weave.mark_impossible_owners(&mut domains, &mut [usize::MAX; 5], &mut [usize::MAX; 256]);
        assert_eq!(domains[1] & IMPOSSIBLE_OWNER, 0);
    }
}

#[test]
fn known_owner_domains_keep_all_optional_repairs_and_use_mandatory_resets() {
    let rows = ownership_choice_snapshot();
    let mut protocol_space = vec![0; Protocol::workspace_len(&rows).unwrap()];
    let protocol = Protocol::new(&rows, &mut protocol_space).unwrap();
    let steps = [Unfold::Source];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let count = source.event_count();
    assert_eq!(count, 10);
    let selection = |code| {
        [
            RouteChoice {
                span: [1, 4],
                right: code & 4 != 0,
            },
            RouteChoice {
                span: [4, 7],
                right: code & 2 == 0,
            },
            RouteChoice {
                span: [7, 9],
                right: code & 1 != 0,
            },
        ]
    };
    for (permutation, reset, first_success) in [
        ([0, 3, 6, 9, 5, 1, 2, 4, 7, 8], false, 2),
        ([0, 4, 5, 3, 6, 9, 1, 2, 7, 8], true, 4),
    ] {
        let nodes = linear_nodes(&permutation);
        for current in 0..8 {
            let mut words = vec![0; source.path_workspace_len().unwrap()];
            let path = source.select(&selection(current), &mut words).unwrap();
            let mut geometry = vec![0; Weave::workspace_len(nodes.len(), count).unwrap()];
            let weave = Weave::check(path, &nodes, &mut geometry).unwrap();
            for poison in [0, usize::MAX] {
                let mut domains = vec![poison; count];
                let mut coverage = vec![poison; count];
                let mut scratch = vec![poison; rows.len()];
                weave.mark_impossible_owners(&mut domains, &mut coverage, &mut scratch);
                assert_eq!(domains[2] & IMPOSSIBLE_OWNER != 0, reset);
                for event in 0..count {
                    assert_eq!(
                        domains[event] & !IMPOSSIBLE_OWNER,
                        poison & !IMPOSSIBLE_OWNER
                    );
                    assert_eq!(
                        coverage[event] != 0,
                        path.selections()
                            .any(|choice| choice.span[0] <= event && event < choice.span[1]),
                    );
                }
                let mut original_first = None;
                let mut filtered_first = None;
                for alternative in 0..8 {
                    let mut other_words = vec![0; source.path_workspace_len().unwrap()];
                    let other = source
                        .select(&selection(alternative), &mut other_words)
                        .unwrap();
                    let mut other_geometry =
                        vec![0; Weave::workspace_len(nodes.len(), count).unwrap()];
                    let other_weave = Weave::check(other, &nodes, &mut other_geometry).unwrap();
                    let accepted = other_weave.check_ownership(&mut scratch).is_ok();
                    let retained = (0..count).all(|event| {
                        other.actors(event).is_none() || domains[event] & IMPOSSIBLE_OWNER == 0
                    });
                    if accepted {
                        assert!(
                            retained,
                            "current={current}, alternative={alternative}, reset={reset}"
                        );
                        original_first.get_or_insert(alternative);
                        if retained {
                            filtered_first.get_or_insert(alternative);
                        }
                    }
                }
                assert_eq!(original_first, Some(first_success));
                assert_eq!(filtered_first, original_first);
            }
        }
    }
}

#[test]
fn closed_owner_domains_preserve_all_admitted_repairs() {
    let rows = ownership_choice_snapshot();
    let mut protocol_space = vec![0; Protocol::workspace_len(&rows).unwrap()];
    let protocol = Protocol::new(&rows, &mut protocol_space).unwrap();
    let steps = [Unfold::Source];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let count = source.event_count();
    let selection = |code| {
        [
            RouteChoice {
                span: [1, 4],
                right: code & 4 != 0,
            },
            RouteChoice {
                span: [4, 7],
                right: code & 2 == 0,
            },
            RouteChoice {
                span: [7, 9],
                right: code & 1 != 0,
            },
        ]
    };
    for (permutation, unconditional_reset) in [
        ([0, 3, 6, 9, 5, 1, 2, 4, 7, 8], false),
        ([0, 4, 5, 3, 6, 9, 1, 2, 7, 8], true),
    ] {
        let nodes = linear_nodes(&permutation);
        for current in 0..8 {
            let mut words = vec![0; source.path_workspace_len().unwrap()];
            let path = source.select(&selection(current), &mut words).unwrap();
            let mut geometry = vec![0; Weave::workspace_len(nodes.len(), count).unwrap()];
            let weave = Weave::check(path, &nodes, &mut geometry).unwrap();
            // Include zero and opposite-singleton domains, and current paths
            // outside the admitted set. The filter must remain conservative.
            for encoded in 0..64 {
                let masks = [encoded & 3, (encoded >> 2) & 3, (encoded >> 4) & 3];
                for poison in [0, usize::MAX] {
                    let mut domains = vec![poison; count];
                    for (choice, mask) in selection(current).iter().zip(masks) {
                        let (_, split) = source.indexed_parts(choice.span, path.index).unwrap();
                        domains[split - 1] = (domains[split - 1] & !3) | mask;
                    }
                    let before = domains.clone();
                    let mut coverage = vec![poison; count];
                    let mut scratch = vec![poison; rows.len()];
                    weave.mark_impossible_owners(&mut domains, &mut coverage, &mut scratch);
                    for event in 0..count {
                        assert_eq!(
                            domains[event] & !IMPOSSIBLE_OWNER,
                            before[event] & !IMPOSSIBLE_OWNER
                        );
                    }
                    if !unconditional_reset && masks == [3, 2, 3] {
                        // The forced current right arm makes TakeAgain absent.
                        // Its opposite-current case must still keep that loan
                        // optional, rather than claiming immutable absence.
                        assert_eq!(domains[2] & IMPOSSIBLE_OWNER != 0, current & 2 == 0);
                    }
                    let mut original_first = None;
                    let mut filtered_first = None;
                    for alternative in 0..8 {
                        let selected = selection(alternative);
                        if !selected
                            .iter()
                            .zip(masks)
                            .all(|(choice, mask)| mask & (1 << usize::from(choice.right)) != 0)
                        {
                            continue;
                        }
                        let mut other_words = vec![0; source.path_workspace_len().unwrap()];
                        let other = source.select(&selected, &mut other_words).unwrap();
                        let mut other_geometry =
                            vec![0; Weave::workspace_len(nodes.len(), count).unwrap()];
                        let other_weave = Weave::check(other, &nodes, &mut other_geometry).unwrap();
                        if other_weave.check_ownership(&mut scratch).is_ok() {
                            original_first.get_or_insert(alternative);
                            let kept = (0..count).all(|event| {
                                other.actors(event).is_none()
                                    || domains[event] & IMPOSSIBLE_OWNER == 0
                            });
                            assert!(
                                kept,
                                "current={current}, alternative={alternative}, masks={masks:?}"
                            );
                            if kept {
                                filtered_first.get_or_insert(alternative);
                            }
                        }
                    }
                    assert_eq!(filtered_first, original_first);
                }
            }
        }
    }
}

#[test]
fn owner_domain_coverage_uses_complete_nested_spans_in_any_catalogue_order() {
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
    let mut protocol_space = vec![0; Protocol::workspace_len(&rows).unwrap()];
    let protocol = Protocol::new(&rows, &mut protocol_space).unwrap();
    let steps = [Unfold::Source];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    assert_eq!(source.event_count(), 4);
    let nodes = linear_nodes(&[0, 1, 2, 3]);
    for (outer, inner) in [(false, false), (false, true), (true, false)] {
        let mut choices = vec![RouteChoice {
            span: [0, 4],
            right: outer,
        }];
        if !outer {
            choices.push(RouteChoice {
                span: [1, 3],
                right: inner,
            });
        }
        let mut words = vec![0; source.path_workspace_len().unwrap()];
        let path = source.select(&choices, &mut words).unwrap();
        let spans: Vec<_> = path.selections().map(|choice| choice.span).collect();
        if outer {
            assert_eq!(spans, [[0, 4]]);
        } else {
            assert_eq!(spans, [[1, 3], [0, 4]]);
        }
        let mut geometry = vec![0; Weave::workspace_len(nodes.len(), 4).unwrap()];
        let weave = Weave::check(path, &nodes, &mut geometry).unwrap();
        let mut domains = [usize::MAX; 4];
        let mut coverage = [usize::MAX; 4];
        weave.mark_impossible_owners(&mut domains, &mut coverage, &mut []);
        assert_eq!(coverage, [1; 4]);
        assert!(domains.iter().all(|word| word & IMPOSSIBLE_OWNER == 0));
        weave.check_ownership(&mut []).unwrap();
        for outer_mask in 0..4 {
            for inner_mask in 0..4 {
                domains.fill(usize::MAX);
                domains[2] = (domains[2] & !3) | outer_mask;
                domains[1] = (domains[1] & !3) | inner_mask;
                weave.mark_impossible_owners(&mut domains, &mut coverage, &mut []);
                if outer_mask != 1 << usize::from(outer) {
                    // Even a forced inner callback cannot uncover a row when
                    // the outer current arm may differ. Its low bits may be
                    // stale because the alternative never visits that child.
                    assert_eq!(coverage, [1; 4]);
                }
                for (other_outer, other_inner) in [(false, false), (false, true), (true, false)] {
                    if outer_mask & (1 << usize::from(other_outer)) == 0
                        || !other_outer && inner_mask & (1 << usize::from(other_inner)) == 0
                    {
                        continue;
                    }
                    let mut other_choices = vec![RouteChoice {
                        span: [0, 4],
                        right: other_outer,
                    }];
                    if !other_outer {
                        other_choices.push(RouteChoice {
                            span: [1, 3],
                            right: other_inner,
                        });
                    }
                    let mut other_words = vec![0; source.path_workspace_len().unwrap()];
                    let other = source.select(&other_choices, &mut other_words).unwrap();
                    for (event, &covered) in coverage.iter().enumerate() {
                        if covered == 0 {
                            assert_eq!(path.actors(event).is_some(), other.actors(event).is_some());
                        }
                    }
                }
            }
        }
    }
}
