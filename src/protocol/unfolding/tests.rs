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
                session: 1,
                observed_producers: &observed,
                order: &mut order,
                occurrences: &mut occurrences,
                acceptances: &mut acceptances,
            },
            &mut scratch,
        )
        .unwrap();
    path.check_execution(&captures, &witness, &mut scratch)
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
    let mut actors = vec![0; source.event_count()];
    let mut selection = vec![0; source.path_workspace_len().unwrap()];
    let path = source
        .select_by(
            |_, _, _| Ok(false),
            |_, _| true,
            &mut actors,
            &parts,
            &mut selection,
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
