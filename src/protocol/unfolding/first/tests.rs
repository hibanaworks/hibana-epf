//! Static metadata/source tests; no nullable Endpoint execution is claimed.
extern crate std;
use super::*;
use crate::{
    Protocol,
    SourcePoint::{Accepted as A, Received as R, Sent as S},
};
use hibana::{
    g,
    runtime::{
        program::project,
        tap::{self, TapEvent},
    },
};
use std::{vec, vec::Vec};

fn snapshot(nullable: bool) -> (Vec<TapEvent>, u16) {
    let source = g::seq(
        g::seq(
            g::send::<0, 2, g::Msg<1, ()>>(),
            g::send::<2, 0, g::Msg<2, ()>>(),
        )
        .roll(),
        g::send::<1, 0, g::Msg<3, ()>>(),
    );
    let mut records: Vec<_> = tap::projected(&project::<0>(&source)).collect();
    let scope = records
        .iter()
        .find(|row| row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1)
        .unwrap()
        .causal_key();
    if nullable {
        let rewrite = |row: TapEvent, offset: usize, value: u32| {
            let mut bytes: [u8; 16] = row.into();
            bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
            TapEvent::from(bytes)
        };
        records[0] = rewrite(records[0], 0, (records[0].ts() & 0x10000) | 2);
        for row in &mut records {
            if row.id() == tap::PROJECTED_SCOPE && row.causal_key() == scope {
                *row = rewrite(*row, 12, row.arg1() | 8);
            }
        }
    }
    (records, scope)
}

#[test]
fn fresh_first_keeps_old_padding_and_all_old_selected_rows_without_reentry_credit() {
    let (records, scope) = snapshot(true);
    let mut protocol_words = vec![0; Protocol::workspace_len(&records).unwrap()];
    let protocol = Protocol::new(&records, &mut protocol_words).unwrap();
    let old_steps = [Unfold::Dormant, Unfold::Source, Unfold::Sequence([0, 1])];
    let mut old_proof = vec![0; Protocol::unfolding_workspace_len(&old_steps)];
    let old = protocol.unfolding(&old_steps, &mut old_proof).unwrap();
    let mut old_storage = vec![0; old.path_workspace_len().unwrap()];
    let old_path = old.select(&[], &mut old_storage).unwrap();
    let capacity = protocol
        .prospective_unfolding_capacity(old_steps.len())
        .unwrap();
    let mut steps = vec![Unfold::Source; capacity];
    let mut proof = vec![0; 5 * capacity];
    assert!(prospective::graft(old, 0, scope, &mut steps, &mut proof).is_none());
    let inserted = graft(old, 0, scope, &mut steps, &mut proof).unwrap();
    assert_eq!(
        (inserted.boundary, inserted.width, inserted.query),
        (2, 2, 2)
    );
    let fresh = protocol
        .unfolding(&steps[..inserted.steps], &mut proof)
        .unwrap();
    let mut storage = vec![0; fresh.path_workspace_len().unwrap()];
    let path = fresh.select(&[], &mut storage).unwrap();
    for event in 0..old.event_count() {
        assert_eq!(inserted.original(inserted.map(event)), Some(event));
        assert_eq!(path.origin(inserted.map(event)), old_path.origin(event));
        assert_eq!(path.actors(inserted.map(event)), old_path.actors(event));
    }
    for event in 0..2 {
        assert!(fresh.dormant(event));
        assert_eq!(path.actors(event), None);
    }
    for event in 2..4 {
        assert_eq!(inserted.original(event), None);
        assert!(path.actors(event).is_some());
        assert!(!fresh.reentered(event, scope));
    }
    path.check_word(&[A(2), S(2), R(2), A(3), S(3), R(3), A(4), S(4), R(4)])
        .unwrap();
    // Reusing its old padding would renumber an already selected first visit.
    let mut duplicate_steps = vec![Unfold::Source; capacity * 2];
    let mut duplicate_proof = vec![0; 10 * capacity];
    assert!(graft(fresh, 0, scope, &mut duplicate_steps, &mut duplicate_proof).is_none());
}

#[test]
fn positive_source_cannot_become_a_dormant_first_entry() {
    let (records, scope) = snapshot(false);
    let mut protocol_words = vec![0; Protocol::workspace_len(&records).unwrap()];
    let protocol = Protocol::new(&records, &mut protocol_words).unwrap();
    let mut proof = [0; 5];
    let source = protocol.unfolding(&[Unfold::Source], &mut proof).unwrap();
    assert!(graft(source, 0, scope, &mut [Unfold::Source; 20], &mut [0; 100]).is_none());
}

#[test]
fn padding_gives_no_credit_and_does_not_hide_the_later_real_completed_visit() {
    let (records, scope) = snapshot(true);
    let mut protocol_words = vec![0; Protocol::workspace_len(&records).unwrap()];
    let protocol = Protocol::new(&records, &mut protocol_words).unwrap();
    let steps = [
        Unfold::Dormant,
        Unfold::Source,
        Unfold::More([0, 1]),
        Unfold::More([2, 1]),
        Unfold::Source,
        Unfold::Sequence([3, 4]),
    ];
    let mut proof = [0; 30];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut storage = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut storage).unwrap();
    assert!(!source.reentered(2, scope));
    assert!(source.reentered(4, scope));
    assert_eq!(source.copy_range(0, 0), None);
    assert!(!path.completed_incoming_visit(4, 6, 0, |_| false));
    assert!(!path.completed_incoming_visit(4, 6, 0, |point| [S(0), R(1)].contains(&point)));
    assert!(path.completed_incoming_visit(4, 6, 0, |point| [S(2), R(3)].contains(&point)));
}
