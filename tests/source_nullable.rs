//! Static source-witness tests. The public nullable Endpoint projection gate
//! remains closed; these fixtures do not claim a nullable runtime execution.
use hibana::{
    Endpoint, g,
    runtime::{
        program::project,
        tap::{self, TapEvent},
    },
};
use hibana_epf::{
    PathError, Protocol, RouteChoice,
    SourcePoint::{Accepted as A, Local as L, Received as R, Sent as S},
    Unfold, UnfoldingError, WordError,
};

fn word(event: TapEvent, offset: usize, value: u32) -> TapEvent {
    let mut bytes: [u8; 16] = event.into();
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    bytes.into()
}

// Change only the already-proved snapshot minimum metadata. Sources, initial
// issuance, actor equations and all local rows remain the exported originals.
fn nullable(mut rows: Vec<TapEvent>, keys: &[u16]) -> Vec<TapEvent> {
    let version = (rows[0].ts() & 0x1_0000) | 2;
    rows[0] = word(rows[0], 0, version);
    for row in &mut rows {
        if row.id() == tap::PROJECTED_SCOPE && keys.contains(&row.causal_key()) {
            assert_eq!(row.causal_key() >> 13, 1);
            *row = word(*row, 12, row.arg1() | 8);
        }
    }
    rows
}

fn rolls(rows: &[TapEvent]) -> Vec<u16> {
    rows.iter()
        .filter(|row| {
            row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1 && row.arg1() & 3 == 0
        })
        .map(|row| row.causal_key())
        .collect()
}

#[test]
fn dormant_requires_the_exact_original_nullable_roll() {
    let global = g::send::<0, 1, g::Msg<1, ()>>().roll();
    let positive: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let minimum_zero = nullable(positive.clone(), &rolls(&positive));
    for (snapshot, expected) in [(&positive, false), (&minimum_zero, true)] {
        let mut storage = vec![0; Protocol::workspace_len(snapshot).unwrap()];
        let protocol = Protocol::new(snapshot, &mut storage).unwrap();
        let mut proof = [0; 5];
        assert_eq!(
            protocol.unfolding(&[Unfold::Dormant], &mut proof).is_ok(),
            expected,
        );
        // The ordinary positive witness still selects the original operation.
        let source = protocol.unfolding(&[Unfold::Source], &mut proof).unwrap();
        let mut scratch = vec![0; source.path_workspace_len().unwrap()];
        assert_eq!(
            source.select(&[], &mut scratch).unwrap().actors(0),
            Some([0, 1])
        );
    }

    let global = g::seq(
        g::send::<0, 1, g::Msg<1, ()>>().roll(),
        g::send::<0, 1, g::Msg<2, ()>>(),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let snapshot = nullable(snapshot.clone(), &rolls(&snapshot));
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    assert!(matches!(
        protocol.unfolding(&[Unfold::Dormant], &mut [0; 5]),
        Err(UnfoldingError::Step { index: 0 }),
    ));
}

#[test]
fn dormant_skips_internal_choice_before_receipts_and_cannot_erase_an_accepted_point() {
    let global = g::route(
        g::send::<0, 1, g::Msg<1, ()>>(),
        g::send::<0, 1, g::Msg<2, ()>>(),
    )
    .roll();
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let snapshot = nullable(snapshot.clone(), &rolls(&snapshot));
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    let mut proof = [0; 5];
    let source = protocol.unfolding(&[Unfold::Dormant], &mut proof).unwrap();
    assert_eq!(source.event_count(), 2);
    assert_eq!(source.origin(0), Some(0));
    assert_eq!(source.origin(1), Some(1));
    let mut scratch = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut scratch).unwrap();
    assert_eq!(path.actors(0), None);
    assert_eq!(path.actors(1), None);
    path.check_word(&[]).unwrap();
    for point in [A(0), S(0), R(0), L(0), A(1), S(1), R(1), L(1)] {
        assert_eq!(
            path.check_word(&[point]),
            Err(WordError::Point { index: 0 })
        );
    }
    assert!(matches!(
        source.select(
            &[RouteChoice {
                span: [0, 2],
                right: false
            }],
            &mut scratch
        ),
        Err(PathError::Choice { .. }),
    ));
}

#[test]
fn dormant_transfer_padding_keeps_the_original_issuer_and_actual_suffix_binding() {
    type Loan<'r> = g::Msg<10, Endpoint<'r, 9>>;
    let global = g::seq(
        g::seq(g::send::<0, 1, Loan>(), g::send::<1, 0, Loan>()).roll(),
        g::send::<9, 2, g::Msg<11, ()>>(),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    assert!(snapshot.iter().any(|row| {
        row.id() == tap::PROJECTED_INITIAL_ACTOR && row.arg0() == 9 && row.arg1() == 0
    }));
    let snapshot = nullable(snapshot.clone(), &rolls(&snapshot));
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    let steps = [Unfold::Dormant, Unfold::Source, Unfold::Sequence([0, 1])];
    let mut proof = [0; 15];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut scratch = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut scratch).unwrap();
    assert_eq!([path.actors(0), path.actors(1)], [None, None]);
    assert_eq!(path.actors(2), Some([0, 2]));
    path.check_word(&[A(2), R(2), S(2)]).unwrap();
    assert_eq!(path.check_word(&[A(0)]), Err(WordError::Point { index: 0 }));
    assert_eq!(
        path.check_word(&[A(2), R(2), A(0)]),
        Err(WordError::Point { index: 2 })
    );
}

#[test]
fn a_dormant_parallel_child_does_not_erase_its_actual_sibling_or_join_edge() {
    let global = g::seq(
        g::par(
            g::send::<0, 0, g::Msg<1, ()>>().roll(),
            g::send::<0, 0, g::Msg<2, ()>>(),
        ),
        g::send::<0, 0, g::Msg<3, ()>>(),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let snapshot = nullable(snapshot.clone(), &rolls(&snapshot));
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    let steps = [
        Unfold::Dormant,
        Unfold::Source,
        Unfold::Parallel([0, 1]),
        Unfold::Source,
        Unfold::Sequence([2, 3]),
    ];
    let mut proof = [0; 25];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut scratch = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut scratch).unwrap();
    assert_eq!(path.actors(0), None);
    assert_eq!(path.actors(1), Some([0, 0]));
    assert_eq!(path.actors(2), Some([0, 0]));
    path.check_word(&[L(1), L(2)]).unwrap();
    assert_eq!(
        path.check_word(&[L(2)]),
        Err(WordError::Predecessor {
            index: 0,
            prior: L(1)
        })
    );
}

#[test]
fn nested_empty_first_visit_has_no_credit_and_extra_zero_only_more_is_rejected() {
    let global = g::send::<0, 0, g::Msg<1, ()>>().roll().roll();
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let keys = rolls(&snapshot);
    assert_eq!(keys.len(), 2);
    let snapshot = nullable(snapshot, &keys[1..]);
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    let first = [Unfold::Dormant, Unfold::Once(0)];
    let mut proof = [0; 10];
    let source = protocol.unfolding(&first, &mut proof).unwrap();
    let mut scratch = vec![0; source.path_workspace_len().unwrap()];
    let path = source.select(&[], &mut scratch).unwrap();
    assert_eq!(path.actors(0), None);
    assert_eq!(path.check_word(&[L(0)]), Err(WordError::Point { index: 0 }));

    let extra = [Unfold::Dormant, Unfold::Once(0), Unfold::More([1, 0])];
    let mut proof = [0; 15];
    let source = protocol.unfolding(&extra, &mut proof).unwrap();
    let mut scratch = vec![0; source.path_workspace_len().unwrap()];
    assert!(matches!(
        source.select(&[], &mut scratch),
        Err(PathError::EmptyVisit { .. })
    ));
}

#[test]
fn ordinary_retained_resumption_cannot_use_dormant_padding_as_its_anchor() {
    let global = g::seq(
        g::send::<0, 0, g::Msg<1, ()>>().roll(),
        g::send::<0, 0, g::Msg<2, ()>>(),
    );
    let snapshot: Vec<_> = tap::projected(&project::<0>(&global)).collect();
    let keys = rolls(&snapshot);
    let snapshot = nullable(snapshot, &keys);
    let mut storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut storage).unwrap();
    let steps = [
        Unfold::Dormant,
        Unfold::Source,
        Unfold::Sequence([0, 1]),
        Unfold::Source,
        Unfold::After {
            retained: keys[0],
            earlier: 2,
            next: 3,
        },
    ];
    let mut proof = [0; 25];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut scratch = vec![0; source.path_workspace_len().unwrap()];
    assert!(matches!(
        source.select(&[], &mut scratch),
        Err(PathError::Anchor { event: 2 })
    ));
}
