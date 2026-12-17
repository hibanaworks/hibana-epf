//! Audit one complete, independently checkpointed producer capture and then
//! check the returned finite source path and execution witness independently.
//! This host example supplies storage; it does not drive an Endpoint.
use hibana::runtime::tap::{self, TapEvent};
use hibana_epf::{Acceptance, AuditStorage, Capture, ExecutionStorage, Protocol, RecordId, Unfold};

fn records(path: &str) -> Result<Vec<TapEvent>, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    let (rows, remainder) = bytes.as_chunks::<16>();
    if !remainder.is_empty() {
        return Err(format!("{path}: incomplete 16-byte record"));
    }
    Ok(rows.iter().copied().map(TapEvent::from).collect())
}

fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 5 {
        return Err(
            "usage: capture-recheck PROJECTION CAPTURE CHECKPOINT SESSION DERIVATION_CAPACITY"
                .into(),
        );
    }
    let snapshot = records(&args[0])?;
    let records = records(&args[1])?;
    let checkpoint: u32 = args[2].parse().map_err(|_| "invalid producer checkpoint")?;
    let session: u32 = args[3].parse().map_err(|_| "invalid session")?;
    let capacity: usize = args[4].parse().map_err(|_| "invalid derivation capacity")?;
    // This example checks a single session. Refuse an accidental session
    // mismatch rather than passing a capture with no attributed operations.
    let relevant = |row: &TapEvent| {
        matches!(
            row.id(),
            tap::ENDPOINT_SEND
                | tap::ENDPOINT_RECV
                | tap::ENDPOINT_SESSION
                | tap::SEND_POLL
                | tap::RESOLVER_AUDIT
                | tap::ROUTE_ARM_SELECTION
                | tap::SCOPE_REENTRY
        )
    };
    if !records.iter().any(relevant)
        || records
            .iter()
            .filter(|row| relevant(row))
            .any(|row| row.arg0() != session)
    {
        return Err("capture does not contain exactly the requested session".into());
    }
    let captures =
        [Capture::new(&records, Some(checkpoint))
            .map_err(|error| format!("capture: {error:?}"))?];
    let mut source_storage = vec![
        0;
        Protocol::workspace_len(&snapshot)
            .map_err(|error| format!("protocol: {error:?}"))?
    ];
    let protocol = Protocol::new(&snapshot, &mut source_storage)
        .map_err(|error| format!("protocol: {error:?}"))?;
    let mut unfolding = vec![Unfold::Source; capacity];
    let observed_producers = vec![0; records.len()];
    let mut order = vec![
        RecordId {
            producer: 0,
            ordinal: 0
        };
        records.len()
    ];
    let mut occurrences = vec![None; records.len()];
    let mut acceptances = vec![
        Acceptance {
            first_poll: RecordId {
                producer: 0,
                ordinal: 0
            },
            before: 0
        };
        records.len()
    ];
    let mut workspace = vec![
        0;
        protocol
            .audit_workspace_len(&captures, capacity)
            .map_err(|error| format!("audit storage: {error:?}"))?
    ];
    let checked = protocol
        .audit(
            &captures,
            AuditStorage {
                unfolding: &mut unfolding,
                execution: ExecutionStorage {
                    prospective_unfolding: &mut vec![
                        Unfold::Source;
                        protocol
                            .prospective_unfolding_capacity(capacity)
                            .map_err(|error| format!(
                                "query proof storage: {error:?}"
                            ))?
                    ],
                    session,
                    observed_producers: &observed_producers,
                    order: &mut order,
                    occurrences: &mut occurrences,
                    acceptances: &mut acceptances,
                },
            },
            &mut workspace,
        )
        .map_err(|error| format!("audit: {error:?}"))?;
    let mut independent = vec![
        0;
        checked
            .path()
            .execution_workspace_len(&captures, checked.execution())
            .map_err(|error| format!("check storage: {error:?}"))?
    ];
    checked
        .path()
        .check_execution(
            &captures,
            checked.execution(),
            &mut vec![
                Unfold::Source;
                checked
                    .path()
                    .prospective_unfolding_capacity()
                    .map_err(|error| format!("query proof storage: {error:?}"))?
            ],
            &mut independent,
        )
        .map_err(|error| format!("independent check: {error:?}"))?;
    let unavailable = records
        .iter()
        .filter(|row| row.id() == tap::RESOLVER_AUDIT && row.causal_key() as u8 == 254)
        .count();
    println!(
        "{{\"session\":{session},\"records\":{},\"checkpoint\":{checkpoint},\"expanded_events\":{},\"acceptances\":{},\"temporary_unavailable\":{unavailable},\"independent_check\":true}}",
        records.len(),
        checked.path().unfolding().event_count(),
        checked.execution().acceptances.len(),
    );
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(2);
    }
}
