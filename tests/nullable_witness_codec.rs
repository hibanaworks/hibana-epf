//! Real producer prefixes: audit -> saved bytes -> exact same full checker.
//! Terminal source returns remain unexecuted; no session-completion claim.
#![cfg(feature = "std")]

use hibana::runtime::tap::{self, TapEvent};
use hibana_epf::{Protocol, WeaveNode, host::ExecutionEvidence};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

const CASES: &[&str] = &[
    "00-zero",
    "01-partial-before-loaded",
    "02-loan-received",
    "03-independent-suffix",
    "04-return-queued",
    "05-return-received",
    "06-tail-received",
    "07-second-partial-before-loaded",
    "08-second-loan-received",
    "09-second-independent-suffix",
    "10-second-return-queued",
    "11-second-return-received",
    "12-second-tail-received",
];

fn checkpoint(json: &str) -> u32 {
    json.split_once("\"checkpoint\":")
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
fn thirteen_actual_prefixes_save_reload_and_reject_changed_source_visit_evidence() {
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src/protocol/unfolding/weave/execution/fixtures");
    let source = fixtures.join("projection.tap");
    let retained = std::env::var_os("HIBANA_EPF_WITNESS_EVIDENCE_DIR");
    let directory = retained.as_ref().map_or_else(
        || {
            std::env::temp_dir().join(format!(
                "epf-nullable-codec-{}-{}",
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
    for name in CASES {
        let case = directory.join(name);
        fs::create_dir(&case).unwrap();
        let original = fixtures.join(name);
        let capture = original.join("capture.tap");
        let checkpoint_json = fs::read_to_string(original.join("checkpoint.json")).unwrap();
        let count = checkpoint(&checkpoint_json);
        let witness = case.join("witness.hepc");
        let audit = Command::new(env!("CARGO_BIN_EXE_hibana-epf"))
            .arg("audit")
            .arg(&source)
            .args(["1711", "32"])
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
        assert_eq!(
            candidate.encode().unwrap(),
            saved,
            "{name}: canonical complete bytes"
        );
        assert_eq!(candidate.session, 1711);
        assert_eq!(candidate.order.len(), count as usize);
        let replay = check(&source, &witness, &capture, count);
        output(&case, "check", &replay);
        assert!(replay.status.success(), "{name}: {replay:?}");
        assert_eq!(
            audit.stdout, replay.stdout,
            "{name}: same full-check interpretation"
        );
        fs::write(case.join("checkpoint.json"), checkpoint_json).unwrap();
        fs::write(case.join("RESULT.json"), format!(
            "{{\"condition\":\"{name}\",\"status\":\"PASS\",\"checkpoint\":{count},\"witness_version\":{},\"cuts\":{},\"audit_save_reload_check\":true,\"session_complete\":false}}\n",
            saved[7], candidate.cuts.len()
        )).unwrap();
        println!(
            "actual_saved_prefix={name} checkpoint={count} version={} cuts={} checked=true session_complete=false",
            saved[7],
            candidate.cuts.len()
        );
    }

    let name = "08-second-loan-received";
    let case = directory.join(name);
    let original = fixtures.join(name);
    let capture_path = original.join("capture.tap");
    let checkpoint_value =
        checkpoint(&fs::read_to_string(original.join("checkpoint.json")).unwrap());
    let saved = fs::read(case.join("witness.hepc")).unwrap();
    let candidate = ExecutionEvidence::decode(&saved).unwrap();
    assert_eq!(saved[7], 3);
    assert_eq!(candidate.cuts.len(), 2);
    let snapshot = records(&fs::read(&source).unwrap());
    let actual = records(&fs::read(&capture_path).unwrap());
    let mut protocol_storage = vec![0; Protocol::workspace_len(&snapshot).unwrap()];
    let protocol = Protocol::new(&snapshot, &mut protocol_storage).unwrap();
    let mut expansion = vec![0; Protocol::unfolding_workspace_len(&candidate.unfolding)];
    let unfolded = protocol
        .unfolding(&candidate.unfolding, &mut expansion)
        .unwrap();
    let first_return = candidate
        .order
        .iter()
        .zip(&candidate.occurrences)
        .enumerate()
        .find_map(|(position, (id, occurrence))| {
            let event = (*occurrence)?;
            (actual[id.ordinal].id() == tap::ENDPOINT_RECV && unfolded.origin(event) == Some(12))
                .then_some((position, event))
        })
        .expect("first actual resource return was received");
    let second_return = (0..unfolded.event_count())
        .find(|&event| event != first_return.1 && unfolded.origin(event) == Some(12))
        .expect("same original return in the distinct second source visit");

    let mutations = [
        "wrong-original-scope",
        "duplicate-visit-cut",
        "missing-required-cut",
        "duplicate-original-slot",
        "forward-node-reference",
        "old-return-as-second-visit",
        "acceptance-after-its-actual-receipt",
        "wrong-session",
    ];
    for (index, name) in mutations.iter().enumerate() {
        let mut changed = ExecutionEvidence::decode(&saved).unwrap();
        match index {
            0 => changed.cuts[0].scope = 0,
            1 => changed.cuts[1] = changed.cuts[0],
            2 => {
                changed.cuts.pop();
            }
            3 => {
                let leaves = changed
                    .nodes
                    .iter()
                    .enumerate()
                    .filter_map(|(index, node)| match node {
                        WeaveNode::Original(slot) => Some((index, *slot)),
                        _ => None,
                    })
                    .take(2)
                    .collect::<Vec<_>>();
                changed.nodes[leaves[0].0] = WeaveNode::Original(leaves[1].1);
            }
            4 => {
                let count = changed.nodes.len();
                changed.nodes[count - 1] = WeaveNode::Sequence([count, 0]);
            }
            5 => changed.occurrences[first_return.0] = Some(second_return),
            6 => changed.acceptances[0].before = changed.order.len(),
            7 => changed.session += 1,
            _ => unreachable!(),
        }
        let witness = case.join(format!("{name}.hepc"));
        fs::write(&witness, changed.encode().unwrap()).unwrap();
        let rejected = check(&source, &witness, &capture_path, checkpoint_value);
        output(&case, name, &rejected);
        assert!(
            !rejected.status.success(),
            "{name}: accepted changed evidence"
        );
        assert!(rejected.stdout.is_empty(), "{name}: returned audit output");
        println!("actual_witness_negative={name} rejected=true");
    }
    let witness = case.join("witness.hepc");
    let complete = fs::read(&capture_path).unwrap();
    for (name, changed) in [
        ("missing-prefix", &complete[16..]),
        ("missing-suffix", &complete[..complete.len() - 16]),
    ] {
        let incomplete = case.join(format!("{name}.tap"));
        fs::write(&incomplete, changed).unwrap();
        let rejected = check(&source, &witness, &incomplete, checkpoint_value);
        output(&case, name, &rejected);
        assert!(!rejected.status.success());
        assert!(rejected.stdout.is_empty());
        println!(
            "actual_capture_negative={name} original_checkpoint={checkpoint_value} rejected=true"
        );
    }
    if retained.is_none() {
        fs::remove_dir_all(directory).unwrap();
    }
}
