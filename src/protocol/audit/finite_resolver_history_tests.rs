//! Necessary-condition controls over compiled source descriptors, including
//! explicit checked marker variants that distinguish the two refusal guards.
//! These small synthetic record pairs test only the optional filter; they are
//! not claimed as runtime traces or complete audit certificates. The separate
//! unchanged public Endpoint fixture supplies that end-to-end coverage.
extern crate std;

use super::*;
use hibana::{g, runtime::program::project};
use std::{vec, vec::Vec};

fn record(ordinal: u32, kind: u16, key: u16, session: u32, detail: u32) -> tap::TapEvent {
    let mut bytes = [0; 16];
    bytes[..4].copy_from_slice(&ordinal.to_be_bytes());
    bytes[4..6].copy_from_slice(&kind.to_be_bytes());
    bytes[6..8].copy_from_slice(&key.to_be_bytes());
    bytes[8..12].copy_from_slice(&session.to_be_bytes());
    bytes[12..].copy_from_slice(&detail.to_be_bytes());
    tap::TapEvent::from(bytes)
}

fn rewrite(row: tap::TapEvent, offset: usize, value: u32) -> tap::TapEvent {
    let mut bytes: [u8; 16] = row.into();
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    tap::TapEvent::from(bytes)
}

fn finite_source() -> Vec<tap::TapEvent> {
    let global = g::route(
        g::send::<0, 1, g::Msg<1, ()>>(),
        g::send::<0, 1, g::Msg<2, ()>>(),
    )
    .resolve::<77>();
    tap::projected(&project::<0>(&global)).collect()
}

fn pair(snapshot: &[tap::TapEvent], prior_kind: u16, prior_right: bool) -> [tap::TapEvent; 2] {
    let mut workspace = vec![0; Protocol::workspace_len(snapshot).unwrap()];
    let protocol = Protocol::new(snapshot, &mut workspace).unwrap();
    let scope = snapshot
        .iter()
        .find(|row| row.id() == tap::PROJECTED_CHOICE)
        .unwrap()
        .causal_key();
    let bounds = protocol.scope(scope).unwrap();
    let origin = if prior_right {
        bounds.split.unwrap()
    } else {
        bounds.start
    };
    [
        record(0, prior_kind, 1, 1, origin),
        record(
            1,
            tap::RESOLVER_AUDIT,
            u16::from(!prior_right),
            1,
            (u32::from(scope) << 16) | 77,
        ),
    ]
}

fn conflicts(snapshot: &[tap::TapEvent], producers: &[&[tap::TapEvent]], session: u32) -> bool {
    let mut workspace = vec![0; Protocol::workspace_len(snapshot).unwrap()];
    let protocol = Protocol::new(snapshot, &mut workspace).unwrap();
    let captures: Vec<_> = producers
        .iter()
        .map(|rows| Capture::new(rows, Some(u32::try_from(rows.len()).unwrap())).unwrap())
        .collect();
    protocol.finite_resolver_history_conflict(&captures, session)
}

#[test]
fn finite_resolver_filter_recognizes_both_arms_and_every_genuine_commit_kind() {
    let snapshot = finite_source();
    for kind in [
        tap::ENDPOINT_SEND,
        tap::ENDPOINT_RECV,
        tap::ENDPOINT_SESSION,
    ] {
        for right in [false, true] {
            let rows = pair(&snapshot, kind, right);
            assert!(conflicts(&snapshot, &[&rows], 1));
        }
    }
}

#[test]
fn finite_resolver_filter_declines_polls_callbacks_selections_and_same_arm() {
    let snapshot = finite_source();
    for kind in [
        tap::SEND_POLL,
        tap::RESOLVER_AUDIT,
        tap::ROUTE_ARM_SELECTION,
    ] {
        let mut rows = pair(&snapshot, kind, false);
        if kind == tap::RESOLVER_AUDIT {
            rows[0] = record(0, kind, 0, 1, rows[1].arg1());
        } else if kind == tap::ROUTE_ARM_SELECTION {
            rows[0] = record(0, kind, 1, 1, rows[1].arg1() & 0xffff_0000);
        }
        assert!(!conflicts(&snapshot, &[&rows], 1));
    }
    for right in [false, true] {
        let mut rows = pair(&snapshot, tap::ENDPOINT_SEND, right);
        rows[1] = record(1, tap::RESOLVER_AUDIT, u16::from(right), 1, rows[1].arg1());
        assert!(!conflicts(&snapshot, &[&rows], 1));
    }
    let original = pair(&snapshot, tap::ENDPOINT_SEND, false);
    let reversed = [rewrite(original[1], 0, 0), rewrite(original[0], 0, 1)];
    assert!(!conflicts(&snapshot, &[&reversed], 1));
}

#[test]
fn finite_resolver_filter_declines_other_actor_session_and_producer() {
    let snapshot = finite_source();
    let original = pair(&snapshot, tap::ENDPOINT_SEND, false);
    let mut other_actor = original;
    other_actor[0] = record(0, tap::ENDPOINT_SEND, 0x0101, 1, original[0].arg1());
    assert!(!conflicts(&snapshot, &[&other_actor], 1));
    let mut prior_session = original;
    prior_session[0] = rewrite(prior_session[0], 8, 2);
    assert!(!conflicts(&snapshot, &[&prior_session], 1));
    let mut current_session = original;
    current_session[1] = rewrite(current_session[1], 8, 2);
    assert!(!conflicts(&snapshot, &[&current_session], 1));
    assert!(!conflicts(&snapshot, &[&original], 2));
    let prior = [original[0]];
    let current = [rewrite(original[1], 0, 0)];
    assert!(!conflicts(&snapshot, &[&prior, &current], 1));
}

#[test]
fn finite_resolver_filter_declines_nonpositive_outcomes_and_wrong_mechanism() {
    let snapshot = finite_source();
    let original = pair(&snapshot, tap::ENDPOINT_SEND, false);
    for outcome in [2u16, 254, 255] {
        let rows = [
            original[0],
            record(1, tap::RESOLVER_AUDIT, outcome, 1, original[1].arg1()),
        ];
        assert!(!conflicts(&snapshot, &[&rows], 1));
    }
    let wrong_resolver = [
        original[0],
        rewrite(original[1], 12, original[1].arg1() + 1),
    ];
    assert!(!conflicts(&snapshot, &[&wrong_resolver], 1));
    let unknown_scope = [original[0], rewrite(original[1], 12, (8191 << 16) | 77)];
    assert!(!conflicts(&snapshot, &[&unknown_scope], 1));
    let outside_source = [rewrite(original[0], 12, u32::from(u16::MAX)), original[1]];
    assert!(!conflicts(&snapshot, &[&outside_source], 1));
}

#[test]
fn finite_resolver_filter_declines_a_checked_reenterable_route_without_a_roll() {
    let mut snapshot = finite_source();
    for marker in &mut snapshot {
        if marker.id() == tap::PROJECTED_SCOPE
            && marker.causal_key() >> 13 == 0
            && marker.arg1() & 3 == 0
        {
            *marker = rewrite(*marker, 12, marker.arg1() | 4);
        }
    }
    let rows = pair(&snapshot, tap::ENDPOINT_SEND, false);
    assert!(!conflicts(&snapshot, &[&rows], 1));
}

#[test]
fn finite_resolver_filter_declines_positive_nullable_enclosing_and_nested_rolls() {
    let snapshots: [Vec<tap::TapEvent>; 4] = [
        {
            let global = g::route(
                g::send::<0, 1, g::Msg<1, ()>>(),
                g::send::<0, 1, g::Msg<2, ()>>(),
            )
            .resolve::<77>()
            .roll();
            tap::projected(&project::<0>(&global)).collect()
        },
        {
            let global = g::route(
                g::send::<0, 1, g::Msg<1, ()>>(),
                g::send::<0, 1, g::Msg<2, ()>>(),
            )
            .resolve::<77>()
            .roll()
            .allow_empty();
            tap::projected(&project::<0>(&global)).collect()
        },
        {
            let global = g::route(
                g::send::<0, 1, g::Msg<1, ()>>().roll(),
                g::send::<0, 1, g::Msg<2, ()>>(),
            )
            .resolve::<77>();
            tap::projected(&project::<0>(&global)).collect()
        },
        {
            let global = g::route(
                g::send::<0, 1, g::Msg<1, ()>>().roll().allow_empty(),
                g::send::<0, 1, g::Msg<2, ()>>(),
            )
            .resolve::<77>();
            tap::projected(&project::<0>(&global)).collect()
        },
    ];
    for mut snapshot in snapshots {
        // Make the mode guard decline nothing in this test. The original
        // roll intervals and their positive/nullable tags stay unchanged;
        // Protocol::new must accept the marker variant before the test runs.
        for marker in &mut snapshot {
            if marker.id() == tap::PROJECTED_SCOPE
                && marker.causal_key() >> 13 == 0
                && marker.arg1() & 3 == 0
            {
                *marker = rewrite(*marker, 12, marker.arg1() & !4);
            }
        }
        let rows = pair(&snapshot, tap::ENDPOINT_SEND, false);
        assert!(!conflicts(&snapshot, &[&rows], 1));
    }
}

#[test]
fn finite_resolver_filter_keeps_adjacent_disjoint_rolls_eligible() {
    let snapshots: [Vec<tap::TapEvent>; 2] = [
        {
            let global = g::seq(
                g::send::<0, 0, g::Msg<3, ()>>().roll().allow_empty(),
                g::route(
                    g::send::<0, 1, g::Msg<1, ()>>(),
                    g::send::<0, 1, g::Msg<2, ()>>(),
                )
                .resolve::<77>(),
            );
            tap::projected(&project::<0>(&global)).collect()
        },
        {
            let global = g::seq(
                g::route(
                    g::send::<0, 1, g::Msg<1, ()>>(),
                    g::send::<0, 1, g::Msg<2, ()>>(),
                )
                .resolve::<77>(),
                g::send::<0, 0, g::Msg<3, ()>>().roll(),
            );
            tap::projected(&project::<0>(&global)).collect()
        },
    ];
    for snapshot in snapshots {
        let rows = pair(&snapshot, tap::ENDPOINT_SEND, false);
        assert!(conflicts(&snapshot, &[&rows], 1));
    }
}
