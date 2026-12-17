//! Host codecs for the allocation-free source-execution checker.
use hibana::runtime::tap::{self, TapEvent};
use hibana_epf::{
    Acceptance, AuditError, AuditStorage, Capture, ExecutionStorage, ExecutionWitness, Protocol,
    RecordId, Unfold, Unfolded, WeaveCut, WeaveCutEvidence, WeaveNode, WeaveSearchStorage,
};
use std::{
    fs,
    io::{self, Write},
};

use hibana_epf::host::{ExecutionEvidence, try_filled};

pub(super) fn audit(mut args: Vec<String>) -> Result<(), String> {
    // The optional output names a concrete checked artifact. It is decoded
    // from the saved bytes and independently rechecked before success output.
    let output = if args.len() >= 2 && args[args.len() - 2] == "--witness" {
        let path = args.pop().unwrap();
        args.pop();
        Some(path)
    } else {
        None
    };
    if args.len() < 5 || !(args.len() - 3).is_multiple_of(2) {
        return Err("usage: hibana-epf audit PROTOCOL.bin SESSION DERIVATION_CAPACITY CAPTURE.bin CHECKPOINT [CAPTURE.bin CHECKPOINT ...] [--witness WITNESS.bin]".into());
    }
    let compiled = records(&args[0])?;
    let session = args[1].parse::<u32>().map_err(|_| "invalid session")?;
    let capacity = args[2]
        .parse::<usize>()
        .map_err(|_| "invalid derivation capacity")?;
    let input = inputs(&args[3..])?;
    let captures = captures(&input)?;
    let mut source_storage =
        vec![0; Protocol::workspace_len(&compiled).map_err(|e| format!("protocol: {e:?}"))?];
    let protocol =
        Protocol::new(&compiled, &mut source_storage).map_err(|e| format!("protocol: {e:?}"))?;
    let count = captures.iter().map(|capture| capture.records().len()).sum();
    let observed_producers: Vec<_> = captures
        .iter()
        .enumerate()
        .flat_map(|(producer, capture)| std::iter::repeat_n(producer, capture.records().len()))
        .collect();
    let mut unfolding = vec![Unfold::Source; capacity];
    let mut order = vec![
        RecordId {
            producer: 0,
            ordinal: 0
        };
        count
    ];
    let mut occurrences = vec![None; count];
    let mut acceptances = vec![
        Acceptance {
            first_poll: RecordId {
                producer: 0,
                ordinal: 0
            },
            before: 0
        };
        count
    ];
    let mut prospective = vec![
        Unfold::Source;
        protocol
            .prospective_unfolding_capacity(capacity)
            .map_err(|e| format!("query proof storage: {e:?}"))?
    ];
    let mut expanded_slots = compiled
        .iter()
        .filter(|row| row.id() == tap::PROJECTED_SOURCE)
        .count();
    loop {
        let size = protocol
            .weave_storage_capacity(expanded_slots)
            .map_err(|e| format!("finite-order storage: {e:?}"))?;
        let mut nodes = try_filled(size.nodes, WeaveNode::Original(0))?;
        let mut cuts = try_filled(
            size.cuts,
            WeaveCut {
                scope: 0,
                anchor: 0,
            },
        )?;
        let mut evidence = try_filled(size.cuts, WeaveCutEvidence::new())?;
        let mut geometry = try_filled(size.geometry, 0)?;
        let mut workspace = try_filled(
            protocol
                .weave_audit_workspace_len(&captures, capacity, expanded_slots)
                .map_err(|e| format!("audit: {e:?}"))?,
            0,
        )?;
        let checked = match protocol.audit_with_weaves(
            &captures,
            AuditStorage {
                unfolding: &mut unfolding,
                execution: ExecutionStorage {
                    session,
                    observed_producers: &observed_producers,
                    order: &mut order,
                    occurrences: &mut occurrences,
                    acceptances: &mut acceptances,
                    prospective_unfolding: &mut prospective,
                },
            },
            WeaveSearchStorage {
                event_capacity: expanded_slots,
                nodes: &mut nodes,
                cuts: &mut cuts,
                evidence: &mut evidence,
                geometry: &mut geometry,
            },
            &mut workspace,
        ) {
            Ok(checked) => checked,
            Err(AuditError::ExpandedCapacity { required, actual }) if required > actual => {
                // The independently checked candidate supplies its exact
                // size. This does not increase the finite derivation budget
                // or turn missing capacity/exhaustion into an audit.
                expanded_slots = required;
                continue;
            }
            Err(error) => return Err(format!("no dynamic audit certificate: {error:?}")),
        };
        if let Some(output) = output.as_deref() {
            let bytes = ExecutionEvidence::from_audit(&checked).encode()?;
            // A new evidence file must not overwrite a source, capture, or prior
            // witness, including an alias to one of those existing files.
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(output)
                .and_then(|mut file| file.write_all(&bytes))
                .map_err(|e| format!("{output}: {e}"))?;
            let saved = fs::read(output).map_err(|e| format!("{output}: {e}"))?;
            let decoded = ExecutionEvidence::decode(&saved)?;
            decoded.check(protocol, &captures)?;
        }
        return write_execution(checked.path().unfolding(), checked.execution());
    }
}

fn records(path: &str) -> Result<Vec<TapEvent>, String> {
    let bytes = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let (chunks, trailing) = bytes.as_chunks::<16>();
    if !trailing.is_empty() {
        return Err(format!("{path}: incomplete 16-byte record"));
    }
    Ok(chunks.iter().copied().map(TapEvent::from).collect())
}

fn inputs(args: &[String]) -> Result<Vec<(Vec<TapEvent>, u32)>, String> {
    args.as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let checkpoint = pair[1].parse().map_err(|_| "invalid producer checkpoint")?;
            Ok((records(&pair[0])?, checkpoint))
        })
        .collect()
}

fn captures(inputs: &[(Vec<TapEvent>, u32)]) -> Result<Vec<Capture<'_>>, String> {
    inputs
        .iter()
        .map(|(records, checkpoint)| {
            Capture::new(records, Some(*checkpoint)).map_err(|e| format!("capture: {e:?}"))
        })
        .collect()
}

/// Check an untrusted finite witness without searching for another one.
pub(super) fn check(args: Vec<String>) -> Result<(), String> {
    if args.len() < 4 || !(args.len() - 2).is_multiple_of(2) {
        return Err("usage: hibana-epf check PROTOCOL.bin WITNESS.bin CAPTURE.bin CHECKPOINT [CAPTURE.bin CHECKPOINT ...]".into());
    }
    let compiled = records(&args[0])?;
    let bytes = fs::read(&args[1]).map_err(|e| format!("{}: {e}", args[1]))?;
    let candidate = ExecutionEvidence::decode(&bytes)?;
    let input = inputs(&args[2..])?;
    let captures = captures(&input)?;
    let mut storage =
        vec![0; Protocol::workspace_len(&compiled).map_err(|e| format!("protocol: {e:?}"))?];
    let protocol =
        Protocol::new(&compiled, &mut storage).map_err(|e| format!("protocol: {e:?}"))?;
    candidate.with_checked(protocol, &captures, write_execution)
}
fn write_execution(
    source: Unfolded<'_, '_>,
    execution: &ExecutionWitness<'_>,
) -> Result<(), String> {
    let session = execution.session;
    let mut output = io::BufWriter::new(io::stdout().lock());
    write!(output, "{{\"kind\":\"source_interpretation\",\"session\":{session},\"expanded_events\":{},\"order\":[", source.event_count()).map_err(|e| e.to_string())?;
    for (index, (id, occurrence)) in execution
        .order
        .iter()
        .zip(execution.occurrences)
        .enumerate()
    {
        if index != 0 {
            write!(output, ",").map_err(|e| e.to_string())?;
        }
        write!(
            output,
            "{{\"producer\":{},\"ordinal\":{},\"occurrence\":",
            id.producer, id.ordinal
        )
        .map_err(|e| e.to_string())?;
        if let Some(event) = occurrence {
            write!(
                output,
                "{event},\"source_event\":{}",
                source.origin(*event).unwrap()
            )
            .map_err(|e| e.to_string())?;
        } else {
            write!(output, "null,\"source_event\":null").map_err(|e| e.to_string())?;
        }
        write!(output, "}}").map_err(|e| e.to_string())?;
    }
    write!(output, "],\"acceptances\":[").map_err(|e| e.to_string())?;
    for (index, acceptance) in execution.acceptances.iter().enumerate() {
        if index != 0 {
            write!(output, ",").map_err(|e| e.to_string())?;
        }
        write!(
            output,
            "{{\"producer\":{},\"first_poll\":{},\"before\":{}}}",
            acceptance.first_poll.producer, acceptance.first_poll.ordinal, acceptance.before
        )
        .map_err(|e| e.to_string())?;
    }
    writeln!(output, "]}}").map_err(|e| e.to_string())?;
    output.flush().map_err(|e| e.to_string())
}
