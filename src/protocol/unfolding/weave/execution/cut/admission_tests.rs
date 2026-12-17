//! Exact core ChoiceSteps through the public projection/path API.
//! SourcePoint words below are source conformance tests, not runtime captures.
//! The word test covers BOTH separate context-gate alignments.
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

// Exact declarations from core nullable/later_tests.rs:9..42.
type Loan<'r, const ROLE: u8> = g::Msg<47, Endpoint<'r, ROLE>>;
type Start = g::Msg<100, u32>;
type Trial = g::Msg<101, u32>;
type TrialReply = g::Msg<102, u32>;
type Receipt = g::Msg<103, u32>;
type LaterStart = g::Msg<110, u32>;
type LaterRate = g::Msg<111, u32>;
type LaterRateReply = g::Msg<112, u32>;
type LaterReply = g::Msg<113, u32>;
type Stop = g::Msg<120, i32>;
type Common = g::Seq<
    g::Send<11, 3, Start>,
    g::Seq<
        g::Send<12, 3, Loan<'static, 13>>,
        g::Seq<
            g::Roll<g::Seq<g::Send<13, 12, Trial>, g::Send<12, 13, TrialReply>>>,
            g::Seq<g::Send<3, 12, Loan<'static, 13>>, g::Send<3, 12, Receipt>>,
        >,
    >,
>;
type Later = g::Seq<
    g::Send<15, 3, LaterStart>,
    g::Seq<
        g::Roll<g::Seq<g::Send<15, 3, LaterRate>, g::Send<3, 15, LaterRateReply>>>,
        g::Seq<
            g::Send<12, 3, Loan<'static, 13>>,
            g::Seq<g::Send<13, 12, LaterReply>, g::Send<3, 12, Loan<'static, 13>>>,
        >,
    >,
>;
type Bootstrap = g::Seq<
    g::Send<0, 1, Loan<'static, 11>>,
    g::Seq<g::Send<0, 1, Loan<'static, 12>>, g::Send<0, 1, Loan<'static, 15>>>,
>;

// Exact declarations from core nullable/later_choice_tests.rs:7..35.
type AlternativeStart = g::Msg<114, u32>;
type ChoiceBootstrap = g::Seq<Bootstrap, g::Send<0, 1, Loan<'static, 16>>>;
// Both branches learn the head choice before the same subsequent work.
// Each branch retains its own original root and positive reply for reentry.
type ChoiceTail = g::Seq<
    g::Roll<g::Seq<g::Send<15, 3, LaterRate>, g::Send<3, 15, LaterRateReply>>>,
    g::Seq<
        g::Send<12, 3, Loan<'static, 13>>,
        g::Seq<g::Send<13, 12, LaterReply>, g::Send<3, 12, Loan<'static, 13>>>,
    >,
>;
type ChoiceLater = g::Route<Later, g::Seq<g::Send<16, 3, AlternativeStart>, ChoiceTail>>;
type ChoiceReturns = g::Seq<
    g::Send<1, 0, Loan<'static, 11>>,
    g::Seq<
        g::Send<1, 0, Loan<'static, 15>>,
        g::Seq<
            g::Send<1, 0, Loan<'static, 16>>,
            g::Seq<
                g::Send<1, 4, Stop>,
                g::Seq<g::Send<1, 0, Loan<'static, 13>>, g::Send<1, 0, Loan<'static, 12>>>,
            >,
        >,
    >,
>;
type ChoiceSteps = g::Seq<
    ChoiceBootstrap,
    g::Seq<g::Roll<Common, 0>, g::Seq<g::Roll<ChoiceLater, 0>, ChoiceReturns>>,
>;

fn choice_source() -> g::Program<ChoiceSteps> {
    let bootstrap: g::Program<Bootstrap> = g::seq(
        g::send::<0, 1, Loan<'static, 11>>(),
        g::seq(
            g::send::<0, 1, Loan<'static, 12>>(),
            g::send::<0, 1, Loan<'static, 15>>(),
        ),
    );
    let common: g::Program<Common> = g::seq(
        g::send::<11, 3, Start>(),
        g::seq(
            g::send::<12, 3, Loan<'static, 13>>(),
            g::seq(
                g::seq(g::send::<13, 12, Trial>(), g::send::<12, 13, TrialReply>()).roll(),
                g::seq(
                    g::send::<3, 12, Loan<'static, 13>>(),
                    g::send::<3, 12, Receipt>(),
                ),
            ),
        ),
    );
    let tail: g::Program<ChoiceTail> = g::seq(
        g::seq(
            g::send::<15, 3, LaterRate>(),
            g::send::<3, 15, LaterRateReply>(),
        )
        .roll(),
        g::seq(
            g::send::<12, 3, Loan<'static, 13>>(),
            g::seq(
                g::send::<13, 12, LaterReply>(),
                g::send::<3, 12, Loan<'static, 13>>(),
            ),
        ),
    );
    let later: g::Program<ChoiceLater> = g::route(
        g::seq(g::send::<15, 3, LaterStart>(), tail),
        g::seq(g::send::<16, 3, AlternativeStart>(), tail),
    );
    let returns: g::Program<ChoiceReturns> = g::seq(
        g::send::<1, 0, Loan<'static, 11>>(),
        g::seq(
            g::send::<1, 0, Loan<'static, 15>>(),
            g::seq(
                g::send::<1, 0, Loan<'static, 16>>(),
                g::seq(
                    g::send::<1, 4, Stop>(),
                    g::seq(
                        g::send::<1, 0, Loan<'static, 13>>(),
                        g::send::<1, 0, Loan<'static, 12>>(),
                    ),
                ),
            ),
        ),
    );
    g::seq(
        g::seq(bootstrap, g::send::<0, 1, Loan<'static, 16>>()),
        g::seq(
            common.roll().allow_empty(),
            g::seq(later.roll().allow_empty(), returns),
        ),
    )
}

fn with_core_choice_path(right: bool, test: impl FnOnce(SourcePath<'_, '_, '_>, u16, u16)) {
    let global = choice_source();
    let records: Vec<TapEvent> = tap::projected(&project::<1>(&global)).collect();
    assert_eq!(
        records[0].ts() & 0xffff,
        2,
        "genuine projected minimum-zero format"
    );
    let bodies: Vec<_> = records
        .iter()
        .filter(|row| {
            row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1 && row.arg1() == 8
        })
        .map(|row| row.causal_key())
        .collect();
    assert_eq!(bodies.len(), 2);
    let mut protocol_space = vec![0; Protocol::workspace_len(&records).unwrap()];
    let protocol = Protocol::new(&records, &mut protocol_space).unwrap();
    let steps = [Unfold::Source];
    let mut proof = vec![0; Protocol::unfolding_workspace_len(&steps)];
    let source = protocol.unfolding(&steps, &mut proof).unwrap();
    let mut path_space = vec![0; source.path_workspace_len().unwrap()];
    let path = source
        .select(
            &[RouteChoice {
                span: [10, 22],
                right,
            }],
            &mut path_space,
        )
        .unwrap();
    assert_eq!(source.event_count(), 28);
    assert_eq!(raw_range(path, bodies[0]), Some(4..10));
    assert_eq!(raw_range(path, bodies[1]), Some(10..22));
    test(path, bodies[0], bodies[1]);
}

fn selected_word(path: SourcePath<'_, '_, '_>, stop: usize) -> Vec<SourcePoint> {
    let mut word = Vec::new();
    for event in 0..stop {
        if path.actors(event).is_none() {
            continue;
        }
        let row = message(path, usize::from(path.origin(event).unwrap()));
        if logical(row)[0] == logical(row)[1] {
            word.push(SourcePoint::Local(event));
        } else {
            word.extend([
                SourcePoint::Accepted(event),
                SourcePoint::Sent(event),
                SourcePoint::Received(event),
            ]);
        }
    }
    word
}

#[test]
fn visit_enumeration_keeps_row_errors_and_rechecks_each_new_history() {
    use super::super::receipts::ReceiptError;
    use scope::{Context, ScopeReceiptError, actual_visit_receipts_in_context};

    for right in [false, true] {
        with_core_choice_path(right, |path, _, later| {
            let first = if right { 16 } else { 10 };
            let word = selected_word(path, 25);
            path.check_word(&word).unwrap();
            let check = |history: &[SourcePoint]| {
                actual_visit_receipts_in_context(
                    path,
                    later,
                    Context::AllActual,
                    1,
                    history.iter().copied(),
                    &|point| history.contains(&point),
                )
            };

            // Every operation contributes several rows in the same exact
            // invocation. Its first row occurs after the unrelated prefix.
            assert_eq!(check(&word), Ok(1));

            // An invalid point kind still fails after a successful check,
            // even though its event has the same cached invocation key.
            let mut malformed = word.clone();
            malformed.push(SourcePoint::Local(first));
            assert_eq!(
                check(&malformed),
                Err(ScopeReceiptError::UnboundActualOccurrence { event: first })
            );

            // A different call cannot inherit that successful receipt check.
            // Missing the first actual receive retains its precise error.
            let mut incomplete = word.clone();
            incomplete.retain(|point| *point != SourcePoint::Received(first));
            assert_eq!(
                check(&incomplete),
                Err(ScopeReceiptError::Visit {
                    anchor: first,
                    error: ReceiptError::MissingReceive { event: first },
                })
            );

            // No observed visit still means zero; the earlier successful
            // call cannot manufacture an invocation in this shorter word.
            let absent = selected_word(path, 10);
            assert_eq!(check(&absent), Ok(0));
            assert_eq!(check(&word), Ok(1));
        });
    }
}

#[test]
fn projected_core_choice_leaf_keeps_every_original_head_and_positive_child() {
    for right in [false, true] {
        with_core_choice_path(right, |path, parent, later| {
            assert!(custody::whole_body_before(path, parent, 10));
            // Directly express the old first-atom Route condition if the
            // production helper is deleted after both alignments.
            assert!(!(4..10).all(|event| super::super::required_in_context(path, event, 10)));
            assert_eq!(
                original::wire_head_roles(path, later, 1),
                Some([(1 << 15) | (1 << 16), 0, 0, 0])
            );
            assert_eq!(original::actors(path, 10), Some([1, 3]));
            assert_eq!(original::actors(path, 16), Some([1, 3]));
            assert!(original::leaf_regions(
                path,
                later,
                1,
                &mut RootedMemo::new(path.unfolding().protocol())
            ));
        });
    }
}

#[test]
fn projected_core_choice_word_requires_both_retirements_and_current_receipts() {
    // This test requires BOTH independently proved context gates to be removed.
    // Original statements and source-derived rows are never rewritten.
    for right in [false, true] {
        with_core_choice_path(right, |path, parent, later| {
            let source = path.unfolding();
            let mut memo = RootedMemo::new(source.protocol());
            let partial = selected_word(path, 24);
            path.check_word(&partial).unwrap();
            let partial_contains = |point| partial.contains(&point);
            assert!(!closed(
                path,
                later,
                1,
                false,
                partial.iter().copied(),
                &partial_contains,
                &mut memo
            ));
            assert_eq!(
                later_leaf_closed(
                    path,
                    parent,
                    13,
                    1,
                    partial.iter().copied(),
                    &partial_contains,
                    &mut memo
                ),
                None
            );
            assert!(!no_future_restoration(
                path,
                (parent, None),
                (13, 3),
                (1, true),
                partial.iter().copied(),
                &partial_contains,
                &mut memo
            ));

            // Both real original head returns are committed; Stop is still
            // unattempted. The original source loan13 is in the left arm,
            // which remains covered even when the right arm is selected.
            let word = selected_word(path, 25);
            path.check_word(&word).unwrap();
            let contains = |point| word.contains(&point);
            assert!(custody::leaf_head_permanent(path, 10, 15, 1, &contains));
            assert!(custody::leaf_head_permanent(path, 10, 16, 1, &contains));
            assert!(closed(
                path,
                later,
                1,
                false,
                word.iter().copied(),
                &contains,
                &mut memo
            ));
            assert_eq!(
                later_leaf_closed(
                    path,
                    parent,
                    13,
                    1,
                    word.iter().copied(),
                    &contains,
                    &mut memo
                ),
                Some(10..22)
            );
            // Both original restoring rows (13 and19) belong to this complete
            // scope, including the inactive arm. A new call still checks its
            // own prefix; a previous success cannot cover a partial history.
            assert!(no_future_restoration(
                path,
                (parent, None),
                (13, 3),
                (1, true),
                word.iter().copied(),
                &contains,
                &mut memo
            ));
            assert!(
                memo.successes
                    .iter()
                    .flatten()
                    .any(|key| key.scope == later && key.owner == 1)
            );
            // The same retained static success must not retain the complete
            // dynamic certificate when search restores the earlier prefix.
            assert!(!no_future_restoration(
                path,
                (parent, None),
                (13, 3),
                (1, true),
                partial.iter().copied(),
                &partial_contains,
                &mut memo
            ));
            let before_first_later_return = selected_word(path, 23);
            path.check_word(&before_first_later_return).unwrap();
            assert!(independent_head_withdrawal(path, parent, 23, 1, &|point| {
                before_first_later_return.contains(&point)
            }));

            // Explicit invalid source-word mutations are rejection controls;
            // they are not described as genuine runtime captures.
            let loan = if right { 19 } else { 13 };
            for omitted in [SourcePoint::Received(loan), SourcePoint::Sent(loan)] {
                let mut invalid = word.clone();
                invalid.retain(|point| *point != omitted);
                assert!(path.check_word(&invalid).is_err());
                assert!(!closed(
                    path,
                    later,
                    1,
                    false,
                    invalid.iter().copied(),
                    &|point| invalid.contains(&point),
                    &mut memo
                ));
            }
        });
    }
}
