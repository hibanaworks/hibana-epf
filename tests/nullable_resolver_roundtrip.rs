//! Original actual Endpoint resolver capture, including a noncommitting
//! refusal, later body work and a later genuine continuation visit.
//! All witnesses pass the public audit/save/decode/check path.
#![cfg(feature = "std")]

use hibana::runtime::tap::{self, TapEvent};
use hibana_epf::{Acceptance, WeaveNode, host::ExecutionEvidence};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

const CASES: &[&str] = &[
    "00-zero",
    "01-first-loan-received",
    "02-first-tail-received",
    "03-second-loaded-before-refusal",
    "04-refused-original-future-retained",
    "05-second-tail-after-refusal",
    "06-second-loan-right-received",
    "07-third-tail-after-real-second-visit",
];

fn checkpoint(text: &str) -> u32 {
    text.split_once("\"checkpoint\":")
        .unwrap()
        .1
        .split([',', '}'])
        .next()
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

fn records(bytes: &[u8]) -> Vec<TapEvent> {
    let (rows, tail) = bytes.as_chunks::<16>();
    assert!(tail.is_empty());
    rows.iter().copied().map(TapEvent::from).collect()
}

fn output(directory: &Path, name: &str, result: &Output) {
    fs::write(directory.join(format!("{name}.stdout")), &result.stdout).unwrap();
    fs::write(directory.join(format!("{name}.stderr")), &result.stderr).unwrap();
    fs::write(
        directory.join(format!("{name}.exit")),
        format!("{}\n", result.status.code().unwrap_or(-1)),
    )
    .unwrap();
}

fn check(source: &Path, witness: &Path, capture: &Path, checkpoint: u32) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hibana-epf"))
        .arg("check")
        .arg(source)
        .arg(witness)
        .arg(capture)
        .arg(checkpoint.to_string())
        .output()
        .unwrap()
}

#[test]
fn actual_refusal_and_later_visits_roundtrip_without_invented_progress() {
    let fixtures =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nullable-resolver");
    let retained = std::env::var_os("HIBANA_EPF_RESOLVER_EVIDENCE_DIR");
    let directory = retained.as_ref().map_or_else(
        || {
            std::env::temp_dir().join(format!(
                "epf-nullable-resolver-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ))
        },
        PathBuf::from,
    );
    fs::create_dir_all(&directory).unwrap();
    let original_projection = fs::read(fixtures.join(CASES[0]).join("projection.tap")).unwrap();
    for name in CASES {
        let original = fixtures.join(name);
        let source = original.join("projection.tap");
        assert_eq!(fs::read(&source).unwrap(), original_projection);
        let capture = original.join("capture.tap");
        let checkpoint_json = fs::read_to_string(original.join("checkpoint.json")).unwrap();
        let count = checkpoint(&checkpoint_json);
        let case = directory.join(name);
        fs::create_dir(&case).unwrap();
        let witness = case.join("witness.hepc");
        let audit = Command::new(env!("CARGO_BIN_EXE_hibana-epf"))
            .arg("audit")
            .arg(&source)
            .args(["1716", "32"])
            .arg(&capture)
            .arg(count.to_string())
            .arg("--witness")
            .arg(&witness)
            .output()
            .unwrap();
        output(&case, "audit", &audit);
        assert!(audit.status.success(), "{name}: {audit:?}");
        let saved = fs::read(&witness).unwrap();
        let candidate = ExecutionEvidence::decode(&saved).unwrap();
        assert_eq!(candidate.encode().unwrap(), saved);
        assert_eq!(candidate.session, 1716);
        assert_eq!(candidate.order.len(), count as usize);
        let replay = check(&source, &witness, &capture, count);
        output(&case, "check", &replay);
        assert!(replay.status.success(), "{name}: {replay:?}");
        assert_eq!(
            audit.stdout, replay.stdout,
            "{name}: same full interpretation"
        );
        fs::write(case.join("checkpoint.json"), checkpoint_json).unwrap();
        fs::write(case.join("RESULT.json"), format!(
            "{{\"condition\":\"{name}\",\"status\":\"PASS\",\"checkpoint\":{count},\"witness_version\":{},\"cuts\":{},\"audit_save_reload_check\":true,\"session_complete\":false,\"model_calls\":0,\"task_qualified\":false}}\n",
            saved[7], candidate.cuts.len())).unwrap();
        println!(
            "actual_resolver_prefix={name} checkpoint={count} saved_decode_full_check=true session_complete=false"
        );
    }

    let name = "05-second-tail-after-refusal";
    let original = fixtures.join(name);
    let source = original.join("projection.tap");
    let capture = original.join("capture.tap");
    let count = checkpoint(&fs::read_to_string(original.join("checkpoint.json")).unwrap());
    let case = directory.join(name);
    let saved = fs::read(case.join("witness.hepc")).unwrap();
    let candidate = ExecutionEvidence::decode(&saved).unwrap();
    let actual = records(&fs::read(&capture).unwrap());
    let refusal = candidate
        .order
        .iter()
        .position(|id| {
            let row = actual[id.ordinal];
            row.id() == tap::RESOLVER_AUDIT && row.causal_key() as u8 == 254
        })
        .unwrap();
    let old = candidate.order[..refusal]
        .iter()
        .enumerate()
        .find_map(|(at, id)| {
            let row = actual[id.ordinal];
            (row.id() == tap::RESOLVER_AUDIT && row.causal_key() as u8 == 0)
                .then(|| candidate.occurrences[at].unwrap())
        })
        .unwrap();
    let head = candidate.occurrences[refusal].unwrap();
    assert_ne!(head, old, "the refusal cannot reuse C1's completed route");
    let head_node = candidate
        .nodes
        .iter()
        .position(|node| *node == WeaveNode::Original(head))
        .unwrap();
    let parallel = candidate
        .nodes
        .iter()
        .position(|node| matches!(node, WeaveNode::Parallel([first, _]) if *first == head_node))
        .expect("query head is independent of the real later Tail");
    for (index, name) in [
        "refusal-reuses-old-route-credit",
        "refusal-is-not-transport-acceptance",
        "hypothetical-head-blocks-real-later-tail",
    ]
    .iter()
    .enumerate()
    {
        let mut changed = ExecutionEvidence::decode(&saved).unwrap();
        match index {
            0 => changed.occurrences[refusal] = Some(old),
            1 => changed.acceptances.push(Acceptance {
                first_poll: changed.order[refusal],
                before: refusal + 1,
            }),
            2 => {
                let WeaveNode::Parallel(children) = changed.nodes[parallel] else {
                    unreachable!()
                };
                changed.nodes[parallel] = WeaveNode::Sequence(children);
            }
            _ => unreachable!(),
        }
        let witness = case.join(format!("{name}.hepc"));
        fs::write(&witness, changed.encode().unwrap()).unwrap();
        let rejected = check(&source, &witness, &capture, count);
        output(&case, name, &rejected);
        assert!(
            !rejected.status.success(),
            "{name}: accepted changed evidence"
        );
        assert!(rejected.stdout.is_empty(), "{name}: published audit output");
        println!("actual_resolver_negative={name} rejected=true");
    }
    let original04 = fixtures.join("04-refused-original-future-retained");
    let bytes = fs::read(original04.join("capture.tap")).unwrap();
    let missing = case.join("missing-refusal.tap");
    fs::write(&missing, &bytes[..bytes.len() - 16]).unwrap();
    let rejected = check(
        &original04.join("projection.tap"),
        &directory.join("04-refused-original-future-retained/witness.hepc"),
        &missing,
        75,
    );
    output(&case, "missing-refusal-original-checkpoint", &rejected);
    assert!(!rejected.status.success() && rejected.stdout.is_empty());
    println!("actual_resolver_negative=missing-refusal-original-checkpoint rejected=true");
    if retained.is_none() {
        fs::remove_dir_all(directory).unwrap();
    }
}
