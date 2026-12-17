//! Actual Endpoint evidence, copied without changing the compiled snapshot or
//! complete producer prefix. These are finite prefixes: terminal returns in
//! the compiled source remain unexecuted. This does not qualify an application.
extern crate std;

use super::*;
use crate::{
    Acceptance, ExecutionStorage, Protocol, RecordId, WeaveCut, WeaveCutEvidence, WeaveStorage,
    WeaveWitness,
};
use hibana::runtime::tap::{self, TapEvent};
use std::{vec, vec::Vec};

struct Case {
    name: &'static str,
    records: &'static [u8],
    checkpoint: &'static str,
}

macro_rules! case {
    ($name:literal) => {
        Case {
            name: $name,
            records: include_bytes!(concat!("fixtures/", $name, "/capture.tap")),
            checkpoint: include_str!(concat!("fixtures/", $name, "/checkpoint.json")),
        }
    };
}

const CASES: &[Case] = &[
    case!("00-zero"),
    case!("01-partial-before-loaded"),
    case!("02-loan-received"),
    case!("03-independent-suffix"),
    case!("04-return-queued"),
    case!("05-return-received"),
    case!("06-tail-received"),
];

const SECOND_VISIT: &[Case] = &[
    case!("07-second-partial-before-loaded"),
    case!("08-second-loan-received"),
    case!("09-second-independent-suffix"),
    case!("10-second-return-queued"),
    case!("11-second-return-received"),
    case!("12-second-tail-received"),
];

fn records(bytes: &[u8]) -> Vec<TapEvent> {
    assert_eq!(bytes.len() % 16, 0);
    bytes
        .as_chunks::<16>()
        .0
        .iter()
        .map(|row| TapEvent::from(*row))
        .collect()
}

fn checkpoint_number(json: &str, key: &str) -> u32 {
    let key = std::format!("\"{key}\":");
    json.split_once(&key)
        .unwrap()
        .1
        .split([',', '}'])
        .next()
        .unwrap()
        .trim()
        .parse()
        .unwrap()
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

/// A finite candidate order, not a duplicate protocol. Every leaf is an index
/// in the actually compiled immutable snapshot. The checker must validate all
/// original origins, scopes, bindings, custody and permitted nullable edges.
fn candidate() -> Vec<Node> {
    let mut nodes = Vec::new();
    let before = chain(&mut nodes, &[0, 1, 2, 3, 4, 5]);
    let independent = chain(&mut nodes, &[6]);
    let borrowed = chain(&mut nodes, &[8, 9, 10, 11, 12]);
    let parallel = nodes.len();
    nodes.push(Node::Parallel([independent, borrowed]));
    let after = chain(&mut nodes, &[7, 13, 14]);
    let joined = nodes.len();
    nodes.push(Node::Sequence([parallel, after]));
    nodes.push(Node::Sequence([before, joined]));
    nodes
}

#[test]
fn actual_nullable_prefixes_replay_all_records_and_same_invocation_returns() {
    let exported = records(include_bytes!("fixtures/projection.tap"));
    let mut protocol_storage = vec![0; Protocol::workspace_len(&exported).unwrap()];
    let protocol = Protocol::new(&exported, &mut protocol_storage).unwrap();
    let nullable: Vec<_> = exported
        .iter()
        .filter(|row| {
            row.id() == tap::PROJECTED_SCOPE
                && row.causal_key() >> 13 == 1
                && row.arg1() & 3 == 0
                && row.arg1() & 8 != 0
        })
        .map(|row| row.causal_key())
        .collect();
    assert_eq!(nullable.len(), 1);
    let steps = [Unfold::Source];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    assert_eq!(source.event_count(), 15);
    let mut path_storage = vec![0; source.path_workspace_len().unwrap()];
    let original = source.select(&[], &mut path_storage).unwrap();
    let nodes = candidate();
    let mut geometry = vec![0; Weave::workspace_len(nodes.len(), source.event_count()).unwrap()];
    let weave = Weave::check(original, &nodes, &mut geometry).unwrap();
    let cut = weave.bind_cut(nullable[0], 2).unwrap();
    let mut catalogue = vec![0; 16 * source.event_count() + 256];
    let checked = weave.checked_order_view(&cut, &mut catalogue).unwrap();
    let mut previous: Vec<TapEvent> = Vec::new();
    for case in CASES {
        let actual = records(case.records);
        // Read the separately saved producer counter. Never infer it from the
        // supplied record length. Each saved prefix extends the identical one.
        let checkpoint = checkpoint_number(case.checkpoint, "checkpoint");
        assert_eq!(checkpoint_number(case.checkpoint, "session"), 1711);
        assert_eq!(checkpoint_number(case.checkpoint, "physical_effects"), 0);
        assert!(actual.starts_with(&previous), "{}", case.name);
        let captures = [Capture::new(&actual, Some(checkpoint)).unwrap()];
        let mut order = vec![
            RecordId {
                producer: 0,
                ordinal: 0
            };
            actual.len()
        ];
        let mut occurrences = vec![None; actual.len()];
        let mut acceptances = vec![
            Acceptance {
                first_poll: RecordId {
                    producer: 0,
                    ordinal: 0
                },
                before: 0,
            };
            actual.len()
        ];
        let observed = vec![0; actual.len()];
        let mut prospective =
            vec![Unfold::Source; checked.prospective_unfolding_capacity().unwrap()];
        let mut scratch = vec![0; checked.interpretation_workspace_len(&captures).unwrap()];
        let witness = checked
            .interpret(
                &captures,
                ExecutionStorage {
                    session: 1711,
                    observed_producers: &observed,
                    order: &mut order,
                    occurrences: &mut occurrences,
                    acceptances: &mut acceptances,
                    prospective_unfolding: &mut prospective,
                },
                &mut scratch,
            )
            .unwrap_or_else(|error| std::panic!("{}: {error:?}", case.name));
        let mut replay = vec![
            0;
            checked
                .execution_workspace_len(&captures, &witness)
                .unwrap()
        ];
        weave
            .check_captures(
                &cut,
                &captures,
                &witness,
                &mut prospective,
                &mut catalogue,
                &mut replay,
            )
            .unwrap_or_else(|error| std::panic!("{}: {error:?}", case.name));
        let proposals = [WeaveCut {
            scope: nullable[0],
            anchor: 2,
        }];
        let proposal = WeaveWitness {
            nodes: &nodes,
            cuts: &proposals,
        };
        let mut public_geometry = vec![0; proposal.workspace_len(source.event_count()).unwrap()];
        let mut public_cuts = [WeaveCutEvidence::new(); 1];
        let mut public_replay = vec![
            0;
            original
                .weave_execution_workspace_len(&captures, &witness)
                .unwrap()
        ];
        let audited = original
            .check_weave(
                &captures,
                proposal,
                WeaveStorage {
                    geometry: &mut public_geometry,
                    cuts: &mut public_cuts,
                },
                ExecutionWitness {
                    session: witness.session,
                    order: witness.order,
                    occurrences: witness.occurrences,
                    acceptances: witness.acceptances,
                },
                &mut prospective,
                &mut public_replay,
            )
            .unwrap_or_else(|error| std::panic!("public {}: {error:?}", case.name));
        let exposed = audited
            .weave()
            .expect("checked finite evidence is preserved");
        assert_eq!(exposed.nodes(), nodes);
        assert_eq!(exposed.cuts().collect::<Vec<_>>(), proposals);
        assert_eq!(audited.execution().order, witness.order);
        assert_eq!(witness.order.len(), actual.len());
        assert!(
            witness
                .order
                .iter()
                .enumerate()
                .all(|(ordinal, id)| { id.producer == 0 && id.ordinal == ordinal })
        );
        // The producer checkpoint proves completeness of this prefix, not
        // completion of the two terminal source returns.
        assert!(
            witness
                .occurrences
                .iter()
                .all(|event| !matches!(event, Some(13 | 14)))
        );
        std::println!(
            "actual_prefix={} records={} acceptances={} checked=true session_complete=false",
            case.name,
            actual.len(),
            witness.acceptances.len()
        );
        previous = actual;
    }
}

#[test]
fn actual_prefix_checkpoint_rejects_missing_suffix_before_any_source_claim() {
    let case = CASES.last().unwrap();
    let actual = records(case.records);
    let checkpoint = checkpoint_number(case.checkpoint, "checkpoint");
    assert!(matches!(
        Capture::new(&actual[..actual.len() - 1], Some(checkpoint)),
        Err(crate::CaptureError::Length { expected, actual: count })
            if expected == checkpoint && count + 1 == actual.len()
    ));
}

/// No finite order, choice, occurrence or invocation is supplied to this
/// search. Only the actual compiled projection and complete original capture
/// plus independently saved checkpoint are inputs. Every winning result is
/// reconstructed and rechecked by the same public execution checker.
#[test]
fn automatic_search_replays_thirteen_actual_prefixes_and_two_actual_visits() {
    use crate::{AuditError, AuditStorage, WeaveNode, WeaveSearchStorage};
    let exported = records(include_bytes!("fixtures/projection.tap"));
    let mut protocol_storage = vec![0; Protocol::workspace_len(&exported).unwrap()];
    let protocol = Protocol::new(&exported, &mut protocol_storage).unwrap();
    let capacity = 32;
    let mut expanded_slots = exported
        .iter()
        .filter(|row| row.id() == tap::PROJECTED_SOURCE)
        .count();
    let mut capacity_reports = 0;
    let mut previous = Vec::new();
    for (index, case) in CASES.iter().chain(SECOND_VISIT).enumerate() {
        let actual = records(case.records);
        assert!(actual.starts_with(&previous), "{}", case.name);
        let checkpoint = checkpoint_number(case.checkpoint, "checkpoint");
        assert_eq!(checkpoint_number(case.checkpoint, "session"), 1711);
        let captures = [Capture::new(&actual, Some(checkpoint)).unwrap()];
        loop {
            let size = protocol.weave_storage_capacity(expanded_slots).unwrap();
            let mut unfolding = vec![Unfold::Source; capacity];
            let mut nodes = vec![WeaveNode::Original(0); size.nodes];
            let mut cuts = vec![
                WeaveCut {
                    scope: 0,
                    anchor: 0
                };
                size.cuts
            ];
            let mut evidence = vec![WeaveCutEvidence::new(); size.cuts];
            let mut geometry = vec![0; size.geometry];
            let mut order = vec![
                RecordId {
                    producer: 0,
                    ordinal: 0
                };
                actual.len()
            ];
            let mut occurrences = vec![None; actual.len()];
            let mut acceptances = vec![
                Acceptance {
                    first_poll: RecordId {
                        producer: 0,
                        ordinal: 0
                    },
                    before: 0,
                };
                actual.len()
            ];
            let observed = vec![0; actual.len()];
            let mut prospective =
                vec![Unfold::Source; protocol.prospective_unfolding_capacity(capacity).unwrap()];
            let mut workspace = vec![
                0;
                protocol
                    .weave_audit_workspace_len(&captures, capacity, expanded_slots)
                    .unwrap()
            ];
            let audit = match protocol.audit_with_weaves(
                &captures,
                AuditStorage {
                    unfolding: &mut unfolding,
                    execution: ExecutionStorage {
                        session: 1711,
                        observed_producers: &observed,
                        order: &mut order,
                        occurrences: &mut occurrences,
                        acceptances: &mut acceptances,
                        prospective_unfolding: &mut prospective,
                    },
                },
                WeaveSearchStorage {
                    event_capacity: expanded_slots,
                    nodes: &mut nodes,
                    cuts: &mut cuts,
                    evidence: &mut evidence,
                    geometry: &mut geometry,
                },
                &mut workspace,
            ) {
                Ok(audit) => audit,
                Err(AuditError::ExpandedCapacity { required, actual }) => {
                    assert_eq!(actual, expanded_slots);
                    assert!(required > actual);
                    std::println!(
                        "actual_prefix={} expanded_capacity_insufficient={} actual_candidate_slots={} verdict=none",
                        case.name,
                        actual,
                        required
                    );
                    expanded_slots = required;
                    capacity_reports += 1;
                    continue;
                }
                Err(error) => std::panic!("automatic {}: {error:?}", case.name),
            };
            let source = audit.path().unfolding();
            assert_eq!(audit.execution().order.len(), actual.len());
            assert!(
                audit
                    .execution()
                    .occurrences
                    .iter()
                    .flatten()
                    .all(|&event| !matches!(source.origin(event), Some(13 | 14)))
            );
            let seeds = audit
                .execution()
                .occurrences
                .iter()
                .flatten()
                .copied()
                .filter(|&event| source.origin(event) == Some(2))
                .collect::<std::collections::BTreeSet<_>>();
            if index >= CASES.len() {
                assert_eq!(seeds.len(), 2, "{}", case.name);
            }
            std::println!(
                "automatic_actual_prefix={} records={} acceptances={} original_slots={} cuts={} actual_seed_visits={} checked=true session_complete=false",
                case.name,
                actual.len(),
                audit.execution().acceptances.len(),
                source.event_count(),
                audit.weave().map_or(0, |view| view.cuts().len()),
                seeds.len()
            );
            break;
        }
        previous = actual;
    }
    assert!(
        capacity_reports > 0,
        "the second real visit must exercise explicit growth"
    );
}

/// Isolate the second-C prefix from the outer derivation enumeration. This is
/// a checked finite expansion of the exact immutable source, not a replacement
/// global. The order and occurrence interpretation are still generated by the
/// same generic proposal/checker functions as automatic audit.
#[test]
fn actual_second_loan_with_explicit_two_visit_original_expansion() {
    use crate::protocol::{unfolding::weave::source_cut_locators, weave::search};
    let exported = records(include_bytes!("fixtures/projection.tap"));
    let mut protocol_storage = vec![0; Protocol::workspace_len(&exported).unwrap()];
    let protocol = Protocol::new(&exported, &mut protocol_storage).unwrap();
    let steps = [
        Unfold::Source,
        Unfold::Source,
        Unfold::Source,
        Unfold::Once(2),
        Unfold::Source,
        Unfold::More([3, 4]),
        Unfold::Source,
        Unfold::Once(6),
        Unfold::Source,
        Unfold::More([7, 8]),
        Unfold::Source,
        Unfold::Sequence([9, 10]),
        Unfold::Sequence([5, 11]),
        Unfold::Sequence([1, 12]),
        Unfold::Sequence([0, 13]),
    ];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol
        .unfolding(&steps, &mut proof)
        .expect("same original source, two real visits");
    assert_eq!(source.event_count(), 26);
    let mut path_storage = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut path_storage).unwrap();
    let case = &SECOND_VISIT[1];
    assert_eq!(case.name, "08-second-loan-received");
    let actual = records(case.records);
    let captures = [Capture::new(
        &actual,
        Some(checkpoint_number(case.checkpoint, "checkpoint")),
    )
    .unwrap()];
    let mut cuts = vec![
        WeaveCut {
            scope: 0,
            anchor: 0
        };
        26
    ];
    let cut_count = source_cut_locators(path, &mut cuts).expect("all original invocations");
    assert_eq!(cut_count, 2);
    let mut nodes = vec![Node::Original(0); 51];
    let mut proposal_scratch = vec![0; search::workspace_len(path, captures[0]).unwrap()];
    let node_count = search::observed(
        path,
        captures[0],
        1711,
        &cuts[..cut_count],
        &mut nodes,
        &mut proposal_scratch,
    )
    .expect("source/capture proposal exists");
    std::println!(
        "explicit_two_visit cuts={:?} nodes={:?}",
        &cuts[..cut_count],
        &nodes[..node_count]
    );
    let proposal = WeaveWitness {
        nodes: &nodes[..node_count],
        cuts: &cuts[..cut_count],
    };
    let mut geometry = vec![0; proposal.workspace_len(26).unwrap()];
    let mut evidence = vec![WeaveCutEvidence::new(); cut_count];
    let mut order = vec![
        RecordId {
            producer: 0,
            ordinal: 0
        };
        actual.len()
    ];
    let mut occurrences = vec![None; actual.len()];
    let mut acceptances = vec![
        Acceptance {
            first_poll: RecordId {
                producer: 0,
                ordinal: 0
            },
            before: 0
        };
        actual.len()
    ];
    let observed = vec![0; actual.len()];
    let mut prospective = vec![Unfold::Source; path.prospective_unfolding_capacity().unwrap()];
    let mut scratch = vec![0; path.weave_interpretation_workspace_len(&captures).unwrap()];
    let audited = path
        .interpret_weave(
            &captures,
            proposal,
            WeaveStorage {
                geometry: &mut geometry,
                cuts: &mut evidence,
            },
            ExecutionStorage {
                session: 1711,
                observed_producers: &observed,
                order: &mut order,
                occurrences: &mut occurrences,
                acceptances: &mut acceptances,
                prospective_unfolding: &mut prospective,
            },
            &mut scratch,
        )
        .unwrap_or_else(|error| std::panic!("explicit two-visit {}: {error:?}", case.name));
    std::println!(
        "explicit_two_visit_actual={} records={} acceptances={} checked=true session_complete=false",
        case.name,
        actual.len(),
        audited.execution().acceptances.len()
    );
}

#[test]
fn observed_cut_masks_preserve_late_actual_visits_and_saved_nodes() {
    use crate::protocol::{
        unfolding::weave::{source_cut_discharges, source_cut_locators},
        weave::search,
    };
    let exported = records(include_bytes!("fixtures/projection.tap"));
    let mut protocol_storage = vec![0; Protocol::workspace_len(&exported).unwrap()];
    let protocol = Protocol::new(&exported, &mut protocol_storage).unwrap();
    let steps = [
        Unfold::Source,
        Unfold::Source,
        Unfold::Source,
        Unfold::Once(2),
        Unfold::Source,
        Unfold::More([3, 4]),
        Unfold::Source,
        Unfold::Once(6),
        Unfold::Source,
        Unfold::More([7, 8]),
        Unfold::Source,
        Unfold::Sequence([9, 10]),
        Unfold::Sequence([5, 11]),
        Unfold::Sequence([1, 12]),
        Unfold::Sequence([0, 13]),
    ];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    assert_eq!(source.event_count(), 26);
    let mut path_storage = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut path_storage).unwrap();
    let mut cuts = vec![
        WeaveCut {
            scope: 0,
            anchor: 0
        };
        26
    ];
    let cut_count = source_cut_locators(path, &mut cuts).unwrap();
    assert_eq!(cut_count, 2);
    cuts.truncate(cut_count);
    assert!((0..26).any(|before| (0..26).any(|after| {
        path.actors(before).is_some()
            && path.actors(after).is_some()
            && path.original_order().before(before, after)
            && source_cut_discharges(path, &cuts[1..], before, after)
            && !source_cut_discharges(path, &cuts[..1], before, after)
    })));
    let width = usize::BITS as usize;
    let mut saw_distinct_proposal_without_last_cut = false;
    for case in &SECOND_VISIT[2..] {
        let actual = records(case.records);
        let capture = Capture::new(
            &actual,
            Some(checkpoint_number(case.checkpoint, "checkpoint")),
        )
        .unwrap();
        let mut nodes = vec![Node::Original(usize::MAX); 51];
        let mut scratch = vec![usize::MAX; search::workspace_len(path, capture).unwrap()];
        let node_count = search::observed(path, capture, 1711, &cuts, &mut nodes, &mut scratch)
            .unwrap_or_else(|| std::panic!("complete actual proposal {}", case.name));
        assert_eq!(node_count, 51);
        let expected = nodes.clone();
        nodes.fill(Node::Original(usize::MAX));
        assert_eq!(
            search::restore_observed(path, capture, &mut nodes, &scratch),
            Some(node_count)
        );
        assert_eq!(nodes, expected, "{} exact successful snapshot", case.name);

        // Duplicate cuts are private proposal inputs only. The independent
        // witness checker continues to receive the original unique catalogue.
        // Its decisive last cut occupies either the highest bit or the first
        // position beyond one native word; silently truncating it must matter.
        for length in [width, width + 1] {
            let mut catalogue = vec![cuts[0]; length];
            catalogue[length - 1] = cuts[1];
            nodes.fill(Node::Original(usize::MAX));
            scratch.fill(usize::MAX);
            assert_eq!(
                search::observed(path, capture, 1711, &catalogue, &mut nodes, &mut scratch),
                Some(node_count),
                "{} complete catalogue length={length}",
                case.name,
            );
            assert_eq!(nodes, expected, "{} catalogue length={length}", case.name);
            nodes.fill(Node::Original(usize::MAX));
            assert_eq!(
                search::restore_observed(path, capture, &mut nodes, &scratch),
                Some(node_count)
            );
            assert_eq!(nodes, expected, "{} restored length={length}", case.name);
        }
        nodes.fill(Node::Original(usize::MAX));
        scratch.fill(usize::MAX);
        let incomplete =
            search::observed(path, capture, 1711, &cuts[..1], &mut nodes, &mut scratch);
        saw_distinct_proposal_without_last_cut |=
            incomplete != Some(node_count) || nodes != expected;
    }
    assert!(
        saw_distinct_proposal_without_last_cut,
        "the actual late visit must distinguish a dropped final cut"
    );
}
