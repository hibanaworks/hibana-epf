//! Static search-construction checks. No synthetic runtime completion or
//! nullable Endpoint execution is asserted by these snapshot fixtures.
extern crate std;

use super::*;
use hibana::{g, runtime::program::project};
use std::{vec, vec::Vec};

fn nullable(mut records: Vec<tap::TapEvent>) -> Vec<tap::TapEvent> {
    let rewrite = |row: tap::TapEvent, offset: usize, value: u32| {
        let mut bytes: [u8; 16] = row.into();
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        tap::TapEvent::from(bytes)
    };
    records[0] = rewrite(records[0], 0, (records[0].ts() & 0x1_0000) | 2);
    for row in &mut records {
        if row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1 {
            *row = rewrite(*row, 12, row.arg1() | 8);
        }
    }
    records
}

#[test]
fn nullable_derivation_adds_true_zero_without_replacing_positive_source() {
    let global = g::send::<0, 0, g::Msg<1, ()>>().roll();
    let original: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    for zero in [false, true] {
        let records = if zero {
            nullable(original.clone())
        } else {
            original.clone()
        };
        let mut protocol_words = vec![0; Protocol::workspace_len(&records).unwrap()];
        let protocol = Protocol::new(&records, &mut protocol_words).unwrap();
        let mut steps = [Unfold::Source];
        let mut words = [0; 8];
        let mut candidates = Derivations::new(protocol, &mut steps, &mut words);
        assert_eq!(candidates.next(), Some(1));
        assert!(matches!(candidates.steps[0], Unfold::Source));
        if zero {
            assert_eq!(candidates.next(), Some(1));
            assert!(matches!(candidates.steps[0], Unfold::Dormant));
            let mut proof = [0; 5];
            let source = protocol.unfolding(candidates.steps, &mut proof).unwrap();
            let mut selected = vec![0; source.path_workspace_len().unwrap()];
            assert_eq!(source.select(&[], &mut selected).unwrap().actors(0), None);
        }
        assert_eq!(candidates.next(), None);
    }
}

#[test]
fn nullable_search_skips_dormant_routes_and_counts_only_selected_candidates() {
    let global = g::par(
        g::route(
            g::send::<0, 0, g::Msg<1, ()>>(),
            g::send::<0, 0, g::Msg<2, ()>>(),
        )
        .roll(),
        g::route(
            g::send::<0, 0, g::Msg<3, ()>>(),
            g::send::<0, 0, g::Msg<4, ()>>(),
        ),
    );
    let original: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    for zero in [false, true] {
        let records = if zero {
            nullable(original.clone())
        } else {
            original.clone()
        };
        let mut protocol_words = vec![0; Protocol::workspace_len(&records).unwrap()];
        let protocol = Protocol::new(&records, &mut protocol_words).unwrap();
        let mut steps = [Unfold::Source; 16];
        let mut seed_words = [0; 256];
        let size =
            super::super::unfolding::generate::seed(protocol, &[], 1, &mut steps, &mut seed_words)
                .unwrap();
        assert_eq!(
            steps[..size]
                .iter()
                .any(|step| matches!(step, Unfold::Dormant)),
            zero
        );
        let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps[..size])];
        let source = protocol.unfolding(&steps[..size], &mut proof).unwrap();
        assert_eq!(source.event_count(), 4);
        let mut parts = vec![0; Layout::path_index_words(4).unwrap()];
        let mut actors = [0; 4];
        let mut scratch = [0; 256];
        source
            .index_source(&mut parts, &mut actors, &mut scratch)
            .unwrap();
        let mut children = [0; 6];
        let root = route_child_index(&parts[..Layout::binary_words(4).unwrap()], &mut children);
        let layout = Layout::checked(protocol);
        let mut routes = vec![[0; 2]; protocol.audit_route_slots(&layout)];
        protocol.index_audit_routes(&layout, &mut routes);
        let mut choices = [0; 12];
        let mut slack = [0; 4];
        let available = || {
            (0..4)
                .filter(|&event| !source.dormant(event))
                .map(|event| source.origin(event).unwrap())
        };
        assert_eq!(
            occurrence_slack(&[1, 0, 0, 0], available(), &mut slack),
            !zero
        );
        assert!(occurrence_slack(&[0; 4], available(), &mut slack));
        let selected = route_choices(
            source,
            (&parts, &children, root),
            &mut choices,
            (0, 0),
            (&[], 1, &mut routes),
            &mut scratch,
            &mut slack,
        )
        .unwrap();
        assert_eq!(selected, if zero { 1 } else { 2 });
        let chosen: Vec<_> = read_choices(&choices[..3 * selected]).collect();
        let mut selected_words = vec![0; source.path_workspace_len().unwrap()];
        let path = source.select(&chosen, &mut selected_words).unwrap();
        assert_eq!(path.actors(0).is_some(), !zero);
        assert_eq!(path.actors(1), None);
        assert_eq!(path.actors(2), Some([0, 0]));
        assert_eq!(path.actors(3), None);
        assert_eq!(slack, [usize::from(!zero), 0, 1, 0]);
    }
}

#[test]
fn nullable_search_can_discard_an_arm_containing_padding_without_spending_its_budget() {
    let global = g::route(
        g::par(
            g::route(
                g::send::<0, 0, g::Msg<1, ()>>(),
                g::send::<0, 0, g::Msg<2, ()>>(),
            )
            .roll(),
            g::send::<0, 0, g::Msg<3, ()>>(),
        ),
        g::send::<0, 0, g::Msg<4, ()>>(),
    );
    let records = nullable(tap::projected(&project::<0>(&global)).collect());
    let mut protocol_words = vec![0; Protocol::workspace_len(&records).unwrap()];
    let protocol = Protocol::new(&records, &mut protocol_words).unwrap();
    let steps = [
        Unfold::Dormant,
        Unfold::Source,
        Unfold::Parallel([0, 1]),
        Unfold::Source,
        Unfold::Choice([2, 3]),
    ];
    let mut proof = [0; 25];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut parts = vec![0; Layout::path_index_words(4).unwrap()];
    let mut actors = [0; 4];
    let mut scratch = [0; 256];
    source
        .index_source(&mut parts, &mut actors, &mut scratch)
        .unwrap();
    let mut children = [0; 6];
    let root = route_child_index(&parts[..Layout::binary_words(4).unwrap()], &mut children);
    let layout = Layout::checked(protocol);
    for right in [false, true] {
        let mut routes = vec![[0; 2]; protocol.audit_route_slots(&layout)];
        protocol.index_audit_routes(&layout, &mut routes);
        for row in &mut routes {
            row[1] = usize::from(right);
        }
        let mut choices = [0; 12];
        let mut slack = [0, 0, 1, 1];
        let selected = route_choices(
            source,
            (&parts, &children, root),
            &mut choices,
            (0, 0),
            (&[], 1, &mut routes),
            &mut scratch,
            &mut slack,
        )
        .unwrap();
        assert_eq!(selected, 1);
        assert_eq!(slack, [0, 0, usize::from(!right), usize::from(right)]);
        let chosen: Vec<_> = read_choices(&choices[..3 * selected]).collect();
        let mut selected_words = vec![0; source.path_workspace_len().unwrap()];
        let path = source.select(&chosen, &mut selected_words).unwrap();
        assert_eq!(path.actors(0), None);
        assert_eq!(path.actors(1), None);
        assert_eq!(path.actors(2).is_some(), !right);
        assert_eq!(path.actors(3).is_some(), right);
    }
}
