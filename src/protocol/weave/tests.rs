//! Static multi-cut source correspondence. Empty complete observations here
//! assert no Endpoint execution; actual captures have their separate tests.
extern crate std;
use super::*;
use crate::{Protocol, RecordId};
use hibana::{
    g,
    runtime::{
        program::project,
        tap::{self, TapEvent},
    },
};
use std::{vec, vec::Vec};

fn snapshot() -> (Vec<TapEvent>, Vec<u16>) {
    let source = g::seq(
        g::send::<0, 1, g::Msg<1, ()>>().roll(),
        g::seq(
            g::send::<1, 2, g::Msg<2, ()>>(),
            g::seq(
                g::send::<3, 4, g::Msg<3, ()>>().roll(),
                g::send::<4, 5, g::Msg<4, ()>>(),
            ),
        ),
    );
    let mut rows: Vec<_> = tap::projected(&project::<0>(&source)).collect();
    let rewrite = |row: TapEvent, offset: usize, value: u32| {
        let mut bytes: [u8; 16] = row.into();
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        TapEvent::from(bytes)
    };
    rows[0] = rewrite(rows[0], 0, (rows[0].ts() & 0x10000) | 2);
    let mut scopes = Vec::new();
    for row in &mut rows {
        if row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1 {
            if row.arg1() & 3 == 0 {
                scopes.push(row.causal_key());
            }
            *row = rewrite(*row, 12, row.arg1() | 8);
        }
    }
    (rows, scopes)
}

fn with_path(run: impl FnOnce(SourcePath<'_, '_, '_>, &[u16], &[WeaveNode])) {
    let (rows, scopes) = snapshot();
    assert_eq!(scopes.len(), 2);
    let mut protocol_storage = vec![0; Protocol::workspace_len(&rows).unwrap()];
    let protocol = Protocol::new(&rows, &mut protocol_storage).unwrap();
    let steps = [Unfold::Source];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut storage = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut storage).unwrap();
    let nodes = [
        WeaveNode::Original(1),
        WeaveNode::Original(0),
        WeaveNode::Sequence([0, 1]),
        WeaveNode::Original(3),
        WeaveNode::Original(2),
        WeaveNode::Sequence([3, 4]),
        WeaveNode::Sequence([2, 5]),
    ];
    run(path, &scopes, &nodes);
}

#[test]
fn one_original_catalogue_requires_both_distinct_source_cuts() {
    with_path(|path, scopes, nodes| {
        let all = [
            WeaveCut {
                scope: scopes[0],
                anchor: 0,
            },
            WeaveCut {
                scope: scopes[1],
                anchor: 2,
            },
        ];
        let captures = [Capture::new(&[], Some(0)).unwrap()];
        for proposals in [&all[..1], &all[1..], &all[..]] {
            let proposal = WeaveWitness {
                nodes,
                cuts: proposals,
            };
            let mut geometry = vec![0; proposal.workspace_len(4).unwrap()];
            let mut cuts = vec![WeaveCutEvidence::new(); proposals.len()];
            let execution = ExecutionWitness {
                session: 1,
                order: &[],
                occurrences: &[],
                acceptances: &[],
            };
            let mut scratch = vec![
                0;
                path.weave_execution_workspace_len(&captures, &execution)
                    .unwrap()
            ];
            let result = path.check_weave(
                &captures,
                proposal,
                WeaveStorage {
                    geometry: &mut geometry,
                    cuts: &mut cuts,
                },
                execution,
                &mut [],
                &mut scratch,
            );
            if proposals.len() == 2 {
                let audited = result.unwrap();
                assert_eq!(audited.weave().unwrap().cuts().collect::<Vec<_>>(), all);
                assert!(audited.execution().order.is_empty());
            } else {
                assert!(matches!(
                    result,
                    Err(WeaveAuditError::Geometry(WeaveError::Edge { .. }))
                ));
            }
        }
    });
}

#[test]
fn duplicate_actual_invocations_and_missing_captures_yield_no_audit() {
    with_path(|path, scopes, nodes| {
        let same = WeaveCut {
            scope: scopes[0],
            anchor: 0,
        };
        let proposals = [same, same];
        let proposal = WeaveWitness {
            nodes,
            cuts: &proposals,
        };
        let mut geometry = vec![0; proposal.workspace_len(4).unwrap()];
        let mut cuts = [WeaveCutEvidence::new(); 2];
        let captures = [Capture::new(&[], Some(0)).unwrap()];
        let execution = ExecutionWitness {
            session: 1,
            order: &[RecordId {
                producer: 0,
                ordinal: 0,
            }],
            occurrences: &[Some(0)],
            acceptances: &[],
        };
        let mut scratch = vec![
            0;
            path.weave_execution_workspace_len(&captures, &execution)
                .unwrap()
        ];
        assert!(matches!(
            path.check_weave(
                &captures,
                proposal,
                WeaveStorage {
                    geometry: &mut geometry,
                    cuts: &mut cuts
                },
                execution,
                &mut [],
                &mut scratch,
            ),
            Err(WeaveAuditError::Geometry(WeaveError::DuplicateCut {
                first: 0,
                second: 1
            }))
        ));
        let valid = [
            same,
            WeaveCut {
                scope: scopes[1],
                anchor: 2,
            },
        ];
        let execution = ExecutionWitness {
            session: 1,
            order: &[RecordId {
                producer: 0,
                ordinal: 0,
            }],
            occurrences: &[Some(0)],
            acceptances: &[],
        };
        assert!(matches!(
            path.check_weave(
                &captures,
                WeaveWitness {
                    nodes,
                    cuts: &valid
                },
                WeaveStorage {
                    geometry: &mut geometry,
                    cuts: &mut cuts
                },
                execution,
                &mut [],
                &mut scratch,
            ),
            Err(WeaveAuditError::Execution(_))
        ));
    });
}
