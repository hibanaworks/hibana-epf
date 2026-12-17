//! A real positive preview rejected by output interest before Ready publication.
//! Right is already admitted; this is not a returned-arm readiness counterexample.
//! The nullable body actually resumes inside an unfinished continuation.
#![cfg(feature = "std")]

use core::{
    cell::{Cell, RefCell},
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use hibana::{
    g::{self, Msg},
    runtime::{
        SessionKitStorage,
        ids::SessionId,
        program::project,
        resolver::{DecisionArm, ResolverRef},
        tap::{self, TapEvent},
    },
};
use hibana_epf::{Capture, CaptureError, Protocol, WeaveNode, host::ExecutionEvidence};
use std::{
    fs,
    io::Write,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

// Reuse the unchanged real framed carrier used by Hibana's Endpoint tests.
#[path = "../../hibana/tests/common/mod.rs"]
mod common;
use common::TestTransport;

const SESSION: u32 = 2718;
const RESOLVER: u16 = 77;
const WORK: u8 = 90;
const ACK: u8 = 91;
const LEAD: u8 = 92;
const LEFT: u8 = 93;
const RIGHT: u8 = 94;
const DONE: u8 = 95;
const PEER: u8 = 96;
const PEER_DONE: u8 = 97;
type Work = Msg<WORK, ()>;
type Ack = Msg<ACK, ()>;
type Lead = Msg<LEAD, ()>;
type Left = Msg<LEFT, ()>;
type Right = Msg<RIGHT, ()>;
type Done = Msg<DONE, ()>;
type Peer = Msg<PEER, ()>;
type PeerDone = Msg<PEER_DONE, ()>;

fn ready<F: Future>(name: &str, future: F) -> F::Output {
    match pin!(future)
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("{name}: the actual scheduled public operation is Pending"),
    }
}

fn save_records(path: &Path, records: &[TapEvent]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    for &row in records {
        let bytes: [u8; 16] = row.into();
        file.write_all(&bytes).unwrap();
    }
}

fn save_output(directory: &Path, name: &str, output: &Output) {
    fs::write(directory.join(format!("{name}.stdout")), &output.stdout).unwrap();
    fs::write(directory.join(format!("{name}.stderr")), &output.stderr).unwrap();
    fs::write(
        directory.join(format!("{name}.exit")),
        format!("{}\n", output.status.code().unwrap_or(-1)),
    )
    .unwrap();
}

fn audit(
    directory: &Path,
    name: &str,
    capture: &Path,
    checkpoint: u32,
    capacity: usize,
    witness: Option<&Path>,
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hibana-epf"));
    command
        .arg("audit")
        .arg(directory.join("projection.tap"))
        .arg(SESSION.to_string())
        .arg(capacity.to_string())
        .arg(capture)
        .arg(checkpoint.to_string());
    if let Some(witness) = witness {
        command.arg("--witness").arg(witness);
    }
    let output = command.output().unwrap();
    save_output(directory, name, &output);
    output
}

fn origin(snapshot: &[TapEvent], label: u8) -> u16 {
    let matching: Vec<_> = snapshot
        .iter()
        .filter(|row| row.id() == tap::PROJECTED_SOURCE && row.arg0() as u8 == label)
        .collect();
    assert_eq!(matching.len(), 1, "distinct source label {label}");
    u16::try_from(matching[0].ts()).unwrap()
}

fn operation_rows(records: &[TapEvent], kind: u16, original: u16) -> Vec<usize> {
    records
        .iter()
        .enumerate()
        .filter_map(|(ordinal, row)| {
            (row.id() == kind && row.arg0() == SESSION && row.arg1() as u16 == original)
                .then_some(ordinal)
        })
        .collect()
}

fn occurrence(candidate: &ExecutionEvidence, ordinal: usize) -> usize {
    let index = candidate
        .order
        .iter()
        .position(|id| id.producer == 0 && id.ordinal == ordinal)
        .expect("every original producer row is present");
    candidate.occurrences[index].expect("this real operation/query has an occurrence")
}

// Read the partial order of the already independently checked witness. A
// Parallel node supplies no cross-child order, even at the whole-tree root.
fn woven_before(nodes: &[WeaveNode], root: usize, first: usize, second: usize) -> bool {
    match nodes[root] {
        WeaveNode::Original(_) => false,
        WeaveNode::Sequence([a, b]) => {
            woven_before(nodes, a, first, second)
                || woven_before(nodes, b, first, second)
                || contains(nodes, a, first) && contains(nodes, b, second)
        }
        WeaveNode::Parallel([a, b]) => {
            woven_before(nodes, a, first, second) || woven_before(nodes, b, first, second)
        }
    }
}

fn contains(nodes: &[WeaveNode], root: usize, event: usize) -> bool {
    match nodes[root] {
        WeaveNode::Original(original) => original == event,
        WeaveNode::Sequence([a, b]) | WeaveNode::Parallel([a, b]) => {
            contains(nodes, a, event) || contains(nodes, b, event)
        }
    }
}

#[test]
fn actual_positive_preview_then_opposite_arm_survives_nullable_weaving() {
    let directory = std::env::var_os("HIBANA_EPF_PREVIEW_EVIDENCE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!(
                "epf-positive-preview-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ))
        });
    fs::create_dir(&directory).unwrap();
    println!("PREVIEW_EVIDENCE_DIR={}", directory.display());

    let body = g::seq(g::send::<0, 1, Work>(), g::send::<1, 0, Ack>())
        .roll()
        .allow_empty();
    let continuation = g::seq(
        g::send::<0, 1, Lead>(),
        g::par(
            g::seq(
                g::route(g::send::<0, 1, Left>(), g::send::<0, 1, Right>()).resolve::<RESOLVER>(),
                g::send::<1, 0, Done>(),
            ),
            g::seq(g::send::<0, 2, Peer>(), g::send::<2, 0, PeerDone>()),
        ),
    );
    let global = g::seq(body, continuation);
    assert_eq!(g::diagnose(&global), None);
    let p0 = project::<0>(&global);
    let p1 = project::<1>(&global);
    let p2 = project::<2>(&global);
    let snapshot: Vec<_> = tap::projected(&p0).collect();
    save_records(&directory.join("projection.tap"), &snapshot);
    assert!(snapshot.iter().any(|row| {
        row.id() == tap::PROJECTED_SCOPE && row.causal_key() >> 13 == 1 && row.arg1() == 8
    }));

    let rows = RefCell::new(Vec::new());
    let recorder = |event| rows.borrow_mut().push(event);
    let right = Cell::new(true);
    let network = TestTransport::new();
    let mut slab = [0; 64 * 1024];
    let mut storage = SessionKitStorage::uninit();
    let rv = storage
        .init()
        .rendezvous(&mut slab, network.clone())
        .unwrap();
    rv.observe(&recorder);
    rv.set_resolver(
        &p0,
        ResolverRef::<RESOLVER>::decision_state(&right, |right| {
            Ok(if right.get() {
                DecisionArm::Right
            } else {
                DecisionArm::Left
            })
        }),
    )
    .unwrap();
    let session = SessionId::new(SESSION);
    let mut owner = rv.enter(session, &p0).unwrap();
    let mut peer = rv.enter(session, &p1).unwrap();
    let mut parallel_peer = rv.enter(session, &p2).unwrap();

    // Retain the genuine partial capture even when the proposed runtime
    // schedule is rejected. Runtime errors never become synthetic tap rows.
    let runtime = catch_unwind(AssertUnwindSafe(|| {
        ready("B1 Work send", owner.send::<Work>(&())).unwrap();
        ready("B1 Work recv", peer.recv::<Work>()).unwrap();
        ready("B1 Ack send", peer.send::<Ack>(&())).unwrap();
        ready("B1 Ack recv", owner.recv::<Ack>()).unwrap();
        ready("Lead send", owner.send::<Lead>(&())).unwrap();
        ready("Lead recv", peer.recv::<Lead>()).unwrap();
        ready("Peer send", owner.send::<Peer>(&())).unwrap();
        ready("Peer recv", parallel_peer.recv::<Peer>()).unwrap();
        assert!(network.queue_is_empty());
        let preview_start = rows.borrow().len();
        let preview_outcome = {
            // The callback still chooses Right. Exact wire-output interest in
            // Left rejects that unframed plan before any Ready branch is parked.
            let mut offering = pin!(owner.offer_with_send::<Left>());
            match offering
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            {
                Poll::Ready(Ok(branch)) => {
                    let label = branch.label();
                    fs::write(
                        directory.join("first-offer.outcome"),
                        format!("unexpected Ready label={label}\n"),
                    )
                    .unwrap();
                    drop(branch);
                    panic!("interest-rejected Right must stay Pending, got Ready label={label}")
                }
                Poll::Pending => {
                    fs::write(directory.join("first-offer.outcome"), "Pending\n").unwrap();
                    "Pending_interest_rejected_then_cancelled"
                }
                Poll::Ready(Err(error)) => {
                    fs::write(
                        directory.join("first-offer.outcome"),
                        format!("unexpected error={error:?}\n"),
                    )
                    .unwrap();
                    panic!("actual interest-rejected Right preview failed: {error:?}")
                }
            }
        };
        let preview_delta = rows.borrow()[preview_start..].to_vec();
        let callbacks: Vec<_> = preview_delta
            .iter()
            .filter(|row| {
                row.id() == tap::RESOLVER_AUDIT
                    && row.arg0() == SESSION
                    && row.arg1() as u16 == RESOLVER
                    && row.causal_key() as u8 == 1
            })
            .collect();
        assert!(
            !callbacks.is_empty(),
            "poll produced no actual positive Right callback"
        );
        let preview_ordinal = callbacks[0].ts() as usize;
        let scope = (callbacks[0].arg1() >> 16) as u16;
        assert!(preview_delta.iter().all(|row| !matches!(
            row.id(),
            tap::SEND_POLL
                | tap::ENDPOINT_SEND
                | tap::ENDPOINT_RECV
                | tap::ENDPOINT_SESSION
                | tap::ROUTE_ARM_SELECTION
                | tap::SCOPE_REENTRY
        )));
        assert!(network.queue_is_empty());
        ready("B2 Work send", owner.send::<Work>(&())).unwrap();
        ready("B2 Work recv", peer.recv::<Work>()).unwrap();
        ready("B2 Ack send", peer.send::<Ack>(&())).unwrap();
        ready("B2 Ack recv", owner.recv::<Ack>()).unwrap();
        right.set(false);
        let branch = ready("actual Left offer", owner.offer_with_send::<Left>()).unwrap();
        assert_eq!(u32::from(branch.label()), u32::from(LEFT));
        ready("actual Left send", branch.send::<Left>(&())).unwrap();
        ready("actual Left recv", peer.recv::<Left>()).unwrap();
        ready("Done send", peer.send::<Done>(&())).unwrap();
        ready("Done recv", owner.recv::<Done>()).unwrap();
        ready("PeerDone send", parallel_peer.send::<PeerDone>(&())).unwrap();
        ready("PeerDone recv", owner.recv::<PeerDone>()).unwrap();
        assert!(network.queue_is_empty());
        (preview_outcome, preview_ordinal, scope)
    }));
    let checkpoint = rv
        .tap()
        .checkpoint()
        .expect("actual finite producer checkpoint");
    let records = rows.take();
    save_records(&directory.join("capture.tap"), &records);
    fs::write(
        directory.join("checkpoint.json"),
        format!(
            "{{\"session\":{SESSION},\"checkpoint\":{checkpoint},\"captured_rows\":{}}}\n",
            records.len()
        ),
    )
    .unwrap();
    let (preview_outcome, preview_ordinal, scope) = match runtime {
        Ok(result) => {
            fs::write(
                directory.join("runtime.outcome"),
                format!("complete\n{}\n", result.0),
            )
            .unwrap();
            result
        }
        Err(error) => {
            fs::write(
                directory.join("runtime.outcome"),
                "actual_public_runtime_failed; partial capture retained\n",
            )
            .unwrap();
            resume_unwind(error)
        }
    };
    let capture = Capture::new(&records, Some(checkpoint)).unwrap();
    let window: Vec<_> = rv.tap().collect();
    assert!(
        Capture::new(&window, Some(checkpoint)).is_err(),
        "this fixture must retain more than the diagnostic window"
    );
    let work_origin = origin(&snapshot, WORK);
    let ack_origin = origin(&snapshot, ACK);
    let left_origin = origin(&snapshot, LEFT);
    let right_origin = origin(&snapshot, RIGHT);
    let work_sends = operation_rows(&records, tap::ENDPOINT_SEND, work_origin);
    let ack_receives = operation_rows(&records, tap::ENDPOINT_RECV, ack_origin);
    let left_sends = operation_rows(&records, tap::ENDPOINT_SEND, left_origin);
    assert_eq!(work_sends.len(), 2);
    assert_eq!(ack_receives.len(), 2);
    assert_eq!(left_sends.len(), 1);
    let left_commit = left_sends[0];
    assert!(preview_ordinal < work_sends[1]);
    assert!(work_sends[1] < ack_receives[1] && ack_receives[1] < left_commit);
    for kind in [
        tap::ENDPOINT_SEND,
        tap::ENDPOINT_RECV,
        tap::ENDPOINT_SESSION,
    ] {
        assert!(operation_rows(&records, kind, right_origin).is_empty());
    }
    assert!(records[ack_receives[1] + 1..left_commit].iter().any(|row| {
        row.id() == tap::RESOLVER_AUDIT
            && row.arg1() as u16 == RESOLVER
            && (row.arg1() >> 16) as u16 == scope
            && row.causal_key() as u8 == 0
    }));
    println!("ACTUAL_RUNTIME_COMPLETE preview={preview_outcome} checkpoint={checkpoint}");

    let capacity = 2 * records.len() + 1;
    let witness = directory.join("witness.hepc");
    let result = audit(
        &directory,
        "audit",
        &directory.join("capture.tap"),
        checkpoint,
        capacity,
        Some(&witness),
    );
    assert!(
        result.status.success(),
        "actual complete capture audit failed: {result:?}"
    );
    let saved = fs::read(&witness).unwrap();
    let candidate = ExecutionEvidence::decode(&saved).unwrap();
    assert_eq!(candidate.encode().unwrap(), saved);
    assert_eq!(candidate.session, SESSION);
    assert_eq!(candidate.order.len(), records.len());
    let replay = Command::new(env!("CARGO_BIN_EXE_hibana-epf"))
        .arg("check")
        .arg(directory.join("projection.tap"))
        .arg(&witness)
        .arg(directory.join("capture.tap"))
        .arg(checkpoint.to_string())
        .output()
        .unwrap();
    save_output(&directory, "check", &replay);
    assert!(
        replay.status.success(),
        "independent full check: {replay:?}"
    );
    assert_eq!(
        result.stdout, replay.stdout,
        "same complete source interpretation"
    );

    let mut compiled_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut compiled_storage).unwrap();
    let mut unfolded_storage = vec![0; Protocol::unfolding_workspace_len(&candidate.unfolding)];
    let unfolded = protocol
        .unfolding(&candidate.unfolding, &mut unfolded_storage)
        .unwrap();
    let mut selected_storage = vec![0; unfolded.path_workspace_len().unwrap()];
    let path = unfolded
        .select(&candidate.choices, &mut selected_storage)
        .unwrap();
    let preview_event = occurrence(&candidate, preview_ordinal);
    let left_event = occurrence(&candidate, left_commit);
    assert_eq!(unfolded.origin(preview_event), Some(right_origin));
    assert_eq!(unfolded.origin(left_event), Some(left_origin));
    assert_eq!(path.actors(preview_event), None);
    assert_eq!(path.actors(left_event), Some([0, 1]));
    let preview_visit = path.route_visit(preview_event, scope).unwrap();
    let left_visit = path.route_visit(left_event, scope).unwrap();
    assert!(preview_visit.right && !left_visit.right);
    assert_eq!(preview_visit.span, left_visit.span);
    for original in [left_origin, right_origin] {
        assert_eq!(
            (0..unfolded.event_count())
                .filter(|&event| unfolded.origin(event) == Some(original))
                .count(),
            1,
            "finite route occurs exactly once"
        );
    }
    assert!(
        !candidate.nodes.is_empty() && !candidate.cuts.is_empty(),
        "the regression must exercise a finite woven witness"
    );
    let mut literals: Vec<_> = candidate
        .nodes
        .iter()
        .filter_map(|node| match node {
            WeaveNode::Original(event) => Some(*event),
            _ => None,
        })
        .collect();
    literals.sort_unstable();
    assert_eq!(
        literals,
        (0..unfolded.event_count()).collect::<Vec<_>>(),
        "the woven witness retains every literal, including the inactive preview, exactly once"
    );
    let lead_recv = operation_rows(&records, tap::ENDPOINT_RECV, origin(&snapshot, LEAD))[0];
    let peer_recv = operation_rows(&records, tap::ENDPOINT_RECV, origin(&snapshot, PEER))[0];
    assert!(lead_recv < preview_ordinal && peer_recv < preview_ordinal);
    let root = candidate.nodes.len() - 1;
    assert!(
        woven_before(
            &candidate.nodes,
            root,
            occurrence(&candidate, lead_recv),
            preview_event,
        ),
        "the original Lead dependency still precedes the inactive route preview"
    );
    // Peer is in an independent source branch: its actual earlier receipt
    // belongs to the prefix, not a compulsory geometry edge. The later body
    // visit may also be parallel to the preview after checked cut refinement.
    for ordinal in [work_sends[1], ack_receives[1]] {
        assert!(preview_ordinal < ordinal);
        assert!(
            !woven_before(
                &candidate.nodes,
                root,
                occurrence(&candidate, ordinal),
                preview_event,
            ),
            "the preview must not acquire a wait on the uncommitted later body visit"
        );
    }
    assert!(
        work_sends[1] < left_commit,
        "real second body visit inside continuation"
    );

    // A malformed timestamp is rejected at the real full-capture boundary,
    // independently of proposal search or the semantic late-callback control.
    let mut malformed = records.clone();
    let mut bytes: [u8; 16] = malformed[preview_ordinal].into();
    bytes[..4].copy_from_slice(&u32::try_from(preview_ordinal + 1).unwrap().to_be_bytes());
    malformed[preview_ordinal] = bytes.into();
    assert!(
        matches!(Capture::new(&malformed, Some(checkpoint)), Err(CaptureError::Ordinal { index, .. }) if index == preview_ordinal)
    );
    let malformed_path = directory.join("bad-timing.tap");
    save_records(&malformed_path, &malformed);
    let rejected = audit(
        &directory,
        "bad-timing",
        &malformed_path,
        checkpoint,
        capacity,
        None,
    );
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("capture: Ordinal"));

    // Move a genuine callback after a genuine finite opposite-arm commit.
    // Preserve every other field and every row; only producer ordinals change.
    let mut illegal = records.clone();
    let old = illegal.remove(preview_ordinal);
    let moved_left_commit = left_commit - usize::from(preview_ordinal < left_commit);
    illegal.insert(moved_left_commit + 1, old);
    for (index, row) in illegal.iter_mut().enumerate() {
        let mut bytes: [u8; 16] = (*row).into();
        bytes[..4].copy_from_slice(&u32::try_from(index).unwrap().to_be_bytes());
        *row = bytes.into();
    }
    assert_eq!(illegal.len(), capture.records().len());
    Capture::new(&illegal, Some(checkpoint)).unwrap();
    let illegal_path = directory.join("callback-after-left.tap");
    save_records(&illegal_path, &illegal);
    let rejected = audit(
        &directory,
        "callback-after-left",
        &illegal_path,
        checkpoint,
        capacity,
        None,
    );
    assert!(
        !rejected.status.success(),
        "finite committed Left cannot admit a later opposite Right callback"
    );
    let rejection = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        rejection.contains("no dynamic audit certificate"),
        "semantic rejection required: {rejection}"
    );
    assert!(!rejection.contains("capture:"));
    fs::write(directory.join("RESULT.json"), format!(
        "{{\"status\":\"PASS\",\"actual_runtime_complete\":true,\"preview\":\"{preview_outcome}\",\"checkpoint\":{checkpoint},\"public_audit_hepc_full_check\":true,\"inactive_right_before_actual_left\":true,\"actual_second_body_inside_continuation\":true,\"malformed_timing_rejected\":true,\"late_real_callback_semantically_rejected\":true,\"model_calls\":0,\"task_qualified\":false}}\n"
    )).unwrap();
}
