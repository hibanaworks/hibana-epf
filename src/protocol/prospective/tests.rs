extern crate std;

use super::*;
use crate::RouteChoice;
use hibana::{g, runtime::program::project};
use std::{vec, vec::Vec};

#[test]
fn a_prospective_path_retains_old_arms_even_before_any_source_point() {
    // The same real compiled source is used by the actual Pending BranchSend
    // integration fixture. This tests the production structural predicate;
    // it does not infer an unobserved live lease from resolver/poll records.
    let global = g::route(
        g::send::<7, 8, g::Msg<1, ()>>(),
        g::send::<7, 8, g::Msg<2, ()>>(),
    )
    .resolve::<77>()
    .roll();
    let program = project::<7>(&global);
    let snapshot: Vec<_> = tap::projected(&program).collect();
    let mut protocol_space = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut protocol_space).unwrap();
    let actual_steps = [Unfold::Source];
    let mut actual_proof = vec![0; Protocol::unfolding_workspace_len(&actual_steps)];
    let source = protocol
        .unfolding(&actual_steps, &mut actual_proof)
        .unwrap();
    let proposed_steps = [Unfold::Source, Unfold::Source, Unfold::More([0, 1])];
    let mut proposed_proof = vec![0; Protocol::unfolding_workspace_len(&proposed_steps)];
    let proposed = protocol
        .unfolding(&proposed_steps, &mut proposed_proof)
        .unwrap();
    assert_eq!(source.event_count(), 2);
    assert_eq!(proposed.event_count(), 4);
    let graft = prospective::Graft {
        steps: proposed_steps.len(),
        boundary: 2,
        width: 2,
        query: 2,
    };
    let mut old_space = vec![0; source.path_workspace_len().unwrap()];
    let mut next_space = vec![0; proposed.path_workspace_len().unwrap()];
    for old_right in [false, true] {
        let actual = source
            .select(
                &[RouteChoice {
                    span: [0, 2],
                    right: old_right,
                }],
                &mut old_space,
            )
            .unwrap();
        actual.check_word(&[]).unwrap();
        for proposed_old_right in [false, true] {
            for new_right in [false, true] {
                let candidate = proposed
                    .select(
                        &[
                            RouteChoice {
                                span: [0, 2],
                                right: proposed_old_right,
                            },
                            RouteChoice {
                                span: [2, 4],
                                right: new_right,
                            },
                        ],
                        &mut next_space,
                    )
                    .unwrap();
                candidate.check_word(&[]).unwrap();
                assert_eq!(
                    actual.preserves_existing_path(&candidate, &graft),
                    old_right == proposed_old_right,
                    "old={old_right}, proposed_old={proposed_old_right}, new={new_right}"
                );
            }
        }
    }
}
