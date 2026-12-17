# hibana-epf

Development checkpoint `progress-20261112` publishes work in progress, not a
release or a complete-gate success. Use the same tag of the canonical sibling
Hibana checkout with this snapshot. Ordinary CI runs on branch pushes and pull
requests, not progress tags.

EPF observes running Hibana programs and controls registered route decisions.
Observation programs process events; policy programs return left, right or
rejection through Hibana's resolver API. The library uses `no_std`, no heap
allocation and caller-owned storage. The optional command-line tool processes
live or recorded observations and emits diagnostics.

Development uses the canonical sibling `../hibana` source, including the
version currently undergoing validation. Keep that source fixed while checking
EPF; its proof evidence records the selected Git base, dirty patch and source
hashes. Using this source does not imply that its qualification has finished.

## Observe a running endpoint

Read the runtime's tap and pass each event to EPF:

```rust
let mut tap = rendezvous.tap();
let mut storage = hibana_epf::EpfStorage::<0, 0>::new();
let epf = hibana_epf::Epf::new(&mut storage);

for event in tap.by_ref() {
    let diagnostic = epf.run(event);
    // Send or display the diagnostic using the device's I/O.
}
```

Keep `tap` and drain it again as the endpoint runs. Reading observations does
not advance the protocol. Hibana's bounded ring can overwrite unread events;
retain raw events and check their ordinals when completeness matters.

The built-in observation program reports each event. Load a filter to select
specific observations, such as transport session mismatches:

```rust
let mut image = [0u8; 64];
let len = hibana_epf::ImageSpec::ObserveSessionMismatch.write(&mut image)?;
epf.load(&image[..len])?;
```

Reserve enough image storage in `EpfStorage` when loading a program. Loading
validates the whole image before replacing the active program. A failed load
leaves the active program available; `revert` restores its previous version.

## Host tool

```sh
cargo build --locked --features std --bin hibana-epf
./target/debug/hibana-epf stream --recipe echo --out observations.hepo
```

`stream` reads canonical 16-byte `TapEvent` records from standard input. It
processes each complete record immediately, flushes its text output and writes
any binary output before waiting for the next record. The producer can keep the
pipe open. Reads may split a record across writes; EOF partway through a record
returns an error. The tool retains one input record rather than the entire
stream. These commands run observation images; build policy images with `image`
and install them in the application that registers the resolver.
Filtered events produce no output. `--out` creates a new file and
rejects an existing path, preserving earlier captures.

After adding the built tool to `PATH`, use captured input:

```sh
hibana-epf explain-tap trace.hbt
hibana-epf diagnose session-mismatch trace.hbt
hibana-epf replay --recipe echo --out observations.hepo trace.hbt
hibana-epf explain-out observations.hepo
```

Hibana owns the tap format and its field interpretation. EPF preserves the ring
ordinal, causal key and full 16-bit wire label. The ordinal is a record counter,
not elapsed time. `--out` contains compact diagnostics; keep the original tap
records for later audit because filtering can remove observations.

Observation images receive the ordinal in input word 2. Committed Endpoint
records identify the executing actor, logical role, lane and full source-event
number using Hibana's field layout. The image schema binds these interpretations;
an image for an older layout is rejected before replacing the active program.
`SEND_POLL` is emitted after source admission and encoding, immediately before
each actual transport send poll. It names the actor, logical view, session,
source event and prepared repetition reset. It is available even when the poll
returns `Pending`. Repeated polls can describe the same outstanding operation;
they do not count accepted frames, completed sends or new roll visits.
Route selections identify the actor applying or learning the selection;
resolver decisions identify the actor invoking the resolver. Match the route
site to the compiled choice row to obtain the logical controller. An incoming
frame can teach a passive receiver the arm without giving it control of the
choice. A delegated controller can be operated by a different actor. Rejected
resolver decisions retain that actor even without a later Endpoint commit.
`RESOLVER_AUDIT` results `0` and `1` name Left and Right; `255` retains
terminal rejection. Result `254` records a qualified temporary `Unavailable`.
It names no arm, changes no custody, and adds no source point or acceptance.
The checker requires the compiled scope and policy, its actual controller, and
no prior live selection by that actor in the same expanded visit. An older,
completed visit with the same source scope is distinct. A subsequent fresh
controller poll or resolver-based selection needs a real matching decision;
`254` cannot supply it. Genuine committed knowledge retains its existing
meaning and does not require another callback.
A refusal can also be supported by a separately checked prospective roll copy,
preserving the complete old selected path and exact committed prefix. That
copy is discarded after admission checking and is never an executed visit.

The raw audit record does not identify the attempted source event, message
kind, or send mode. EPF therefore does not claim to reconstruct the core's
exact ordinary-Wire preadmission qualification from this record. That boundary
is checked by the core's decoded-source proof and actual Endpoint tests. EPF
checks the source-compatible actor, scope, expanded visit and observed
nonselection within the complete capture. Retain the exact core revision with
all evidence.
The input format is versioned by the EPF image's evidence schema. Raw tap
records have no format header, so retain their runtime revision and build
receipt when saving a capture.

## Device transport and decisions

`ImageIngress` accepts a length- and hash-checked image envelope assembled by
the host tool. `TapSpool` retains a caller-sized set of observations for replay;
a full spool returns an error. UART, USB and file transport remain the device's
I/O responsibility.

```sh
hibana-epf image session-mismatch --wrap -o observe.hepf
hibana-epf recipes
```

A policy image supplies a local resolver's decision through
`epf.resolver::<ID>(fallback)?`. Register it on the compiled program:

```rust
let global = g::route(left, right).resolve::<17>();
let program = project::<ROLE>(&global);
kit.set_resolver(&program, epf.resolver::<17>(fallback)?)?;
```

As execution proceeds, `epf.run(event)` updates the observed input available to
policy programs. Endpoint operations still run directly in their localsides;
EPF supplies a decision when Hibana invokes the registered resolver. Capacity
errors are reported at registration. Policy IDs use Hibana's full `u16` range.
Without an active policy
image, the registered fallback runs. Invalid decisions and VM traps reject the
decision. A conditional policy whose input does not match also rejects; it does
not wait or invoke the fallback. Hibana still checks which endpoint may choose
and when it may act.
The native fallback's structured `ResolverError::unavailable()` is preserved
when no policy image is active. Diagnostic policy VM rejection remains
terminal; its existing output encoding does not introduce a temporary-refusal
opcode or reinterpret traps as temporary errors.

## What the observations establish

EPF reports actual endpoint, resolver, transport and lane observations. A staged
transport frame is distinct from a committed receive. Matching a label and lane
to a compiled operation establishes static membership only.

`Protocol::audit` constructs and checks a finite source execution from complete
captures and the executable's compiled protocol. It derives the unfolding,
per-visit choices, causal order, operation occurrences and supported acceptance
intervals. General Rust/Lean correspondence and qualification of the combined
consumer remain separate obligations. Missing records, counter exhaustion or a
truncated stream cannot support an audit. Application effects require their own
correspondence to accepted requests.

Request source auditing explicitly through `Protocol::audit` or the host CLI's
`audit` command. Loading an observation or policy image does not start that
search, and `Epf::run` does not perform it on every event. The diagnostic VM
observes and filters records; retain a complete, unfiltered capture for auditing.

Native tests exhaust the declared small graph, source-point subset, attribution,
resolver-identifier and unfolding-equivalence populations. These semantic
enumerations are native-only; repeating their complete Cartesian products in
Miri adds interpreter cost to an already checked semantic population. Miri runs
the remaining unit and integration fixtures, including VM storage and loaded
resolver lifetimes, real Endpoint histories, Pending/cancellation, complete
capture checks and malformed source/workspace boundaries. No native candidate
or assertion is removed, and no test is marked ignored to obtain a passing run.
The memory checks do not claim exhaustive Miri coverage of the native semantic
populations. Lean model claims and concrete Rust memory checks remain distinct.

`SCOPE_REENTRY` reports the scope actually reused by a progress commit, including
the actor, logical view, session and full scope identifier. A roll record also
names its entry source event; a route-only record names its selected arm. EPF
can observe and filter these records. The `endpoint_observation` test drives
inner and outer roll reentry and distinguishes them through the canonical
record codec and an installed observation image. This adds execution context;
it does not make filtered diagnostic output a complete history certificate.

Save `tap.checkpoint()` independently when ending a capture. Then
`Capture::new(records, checkpoint)` checks the full unfiltered prefix from that
producer. It rejects missing first or final records, gaps, duplicates,
reordering and exhausted ordinals without allocating or copying the history.
An empty prefix at checkpoint zero is valid. A checked capture establishes
record completeness relative to that trusted checkpoint, not a completed
session, authentic records or dynamic protocol eligibility. Keep each
producer's capture separate; ordinals are not a distributed clock.
`proofs/Capture.lean` proves that the length and ordinal checks accept exactly
the required ordinal prefix, reject a missing suffix and give it one end
checkpoint. It specifies completeness of ordinals, not authenticity of record
contents or protocol execution. Rust and Miri tests exercise the capture reader
and actual Endpoint runs with overwritten or continuously drained tap records.
Two defect controls omit either the count check or the ordinal check; each must
fail its corresponding Rust regression test.

`endpoint_history` drives a transport that exposes a unit frame before its
send future completes. The actual receive commits before the sender's commit
observation, between two send-poll records for the same operation. An installed
observation filter retains their full checked-operation identity. An ordered
fixture also checks that its local predecessor commits before the first poll;
an out-of-order send emits neither a send-poll record nor a frame. The tests
exercise all four transport errors after an observed poll and require no frame
or Endpoint commit. Observing a checked poll therefore cannot substitute for
evidence of acceptance. The tests also check both resolved arms and distinguish
the receiver's learned selection from the sender's resolver decision. These are legal history
fixtures for the auditor; a send-publication-before-receive rule would reject
them. Selected fixtures also pass through the source-execution checker below.

`proofs/CommitObservations.lean` erases acceptance points from Hibana's existing
source-occurrence semantics. It proves that the ordinary-message fixture has
valid source executions in either completion order, and that a receipt still
requires acceptance. Omitting that acceptance leaves the same endpoint-only
projection. The other claim is a general append law for this projection.
The ordered-send regression adds a local predecessor. A legal word sends after
that predecessor, while an early-send word violates its first readiness check.
If publication is delayed until after the predecessor, both words have exactly
the same complete endpoint-commit projection. A replay that invents acceptance
at publication cannot detect this early-send violation. Checking admission needs
evidence from before the frame can become available to a receiver.
These ten claims specify the observation boundary; they do not establish
general Rust-to-source trace refinement. The local gate imports the model from
the exact core selected in Cargo metadata, checks its revision and source
hashes, and audits every compiled local theorem and axiom, including private
and unprinted declarations. Each module is compiled once; Lean inspects the
actual declarations and their axiom dependencies rather than counting printed
reports.
Install that core's `proofs/lean/lean-toolchain`
with elan before running the gate. CI installs the same compiler.

Local operation rows alone omit control structure. A single
local send and that send inside `roll` have the same rows but disagree about
whether a second call is permitted. Two local sends in `seq` and in `route`
also have the same rows but disagree about executing the second after the
first. `endpoint_observation` exercises both pairs through actual Endpoints
and requires their complete compiled snapshots to differ.

`hibana::runtime::tap::projected(&program)` reads the same sealed program as
execution. Its snapshot includes global source operations, ordered
route/par/roll markers, choice authorities and delegation bindings before the
local rows. The two headers supply format version and section counts. These
records provide the protocol input needed to audit a history. They do not
report that history's branch selections, roll visits or completed operations.
Replaying row labels alone cannot establish dynamic eligibility, even when
every observation is retained. The source-execution checker uses the complete
snapshot rather than treating local rows as an audit choreography.

`Protocol::new(snapshot, storage)` checks that input before history replay.
It borrows the original snapshot and retains the validated, sorted scope index
in caller-owned storage. History checks use separate temporary workspace and
reuse the index. `Protocol::workspace_len(snapshot)` derives the storage size
from the declared markers and actor decisions. Validation checks section
counts, scope intervals, choice and actor references, initial issuance and
local-operation coverage.
The reader handles nested `par`/`route`/`roll` and multiple delegated resources.
It checks the actor bindings supplied by the compiler; it does not prove their
derivation from the Rust global or check a dynamic execution history.
Its temporary actor-membership workspace uses one bit per decision.

`Protocol::send_calls(capture, workspace)` links the producer's actual checked
polls to sender publication. Size the caller-owned workspace with
`send_call_workspace_len`. The calls are returned in first-poll order; iterating
their polls follows checked forward links and does not scan overlapping calls.
Repeated polls of one pending future form one call. A later roll execution of
the same source event forms another. Failed or unfinished calls retain no
publication, and a receive can occur before publication.

Preparation belongs to each poll. If another view commits a roll reentry while
a send is pending, the next poll can require a different reset. EPF requires an
intervening reset record on the same actor and session, covering that source
event. Resets on another actor, another session or another source interval do
not justify the change. This checks observed correspondence, not whether the
reset itself was enabled. A range index checks these intervals without scanning
each pending call's whole history. Workspace uses `4N + 2E + M + ceil(D / W)`
words for N capture records, E source events, M scope markers, D immutable actor
decisions and machine word width W; it is caller-owned audit scratch space.

Before yielding calls, the reader checks source identity, logical view, direction,
lane, possible actor and enclosing prepared roll. It then checks the generated
links separately: every poll occurs once, every transport publication occurs
once, links move forward and same-key calls do not overlap. Both phases use
temporary caller-owned storage; the resulting links borrow that storage.
Different producers still require separate captures, and each SessionId must
identify one run. The supplied protocol must match the executable's saved
build evidence. This correspondence does not authenticate records, establish
physical acceptance, determine current ownership or certify source eligibility.
Source eligibility requires the selected unfolding and execution check below.

`Protocol::check_custody(captures, order, workspace)` replays actual resource
transfers in a supplied causal ordering. The order must contain every record
exactly once and preserve each producer's ordinals. Send calls and FIFO receipts
are matched in that witnessed order; unrelated producer ordinals are never
treated as a shared clock. The first poll makes the transferred role unavailable
until its committed receive grants it to the recipient. Later publication does
not revoke the recipient's right or restore the sender's. Operations through a
delegated view, transfers and resolver invocations require the actual holder.
Storage is derived by `custody_workspace_len`; it is temporary audit memory,
without allocation or an application-side permission service.

`Protocol::check_routes` includes those checks, then checks observed choices
against operations and resolver results. Views on the same actor share choice
history. A poll's prepared reentry is tentative; a committed enclosing reset
starts a new visit. Repeating a completed operation requires a covering reset;
a roll reset must lead to its claimed Endpoint commit. Tests accept changing
arms through nested rolls, pending siblings sharing a reset, delayed
publication and transfers across three separate runtimes. Mutations preserve
static membership while changing the holder, choice or resolver result and
must fail the corresponding dynamic check.

These methods alone check history agreement, not source eligibility or retained
body completion. The source-execution checker combines them with a checked
finite source interpretation. A witnessed order establishes compatibility with
that order, not a unique distributed execution time.

`Protocol::unfolding` checks a finite source-unfolding witness against the
compiled source. Its postorder steps preserve sequence, parallel composition,
both choice arms, repeated and independently unfolded rolls, and resumption
before, alongside or after the continuation. Source regions are derived from
the compiled root. A shared proof step must refer to the same source region;
an insertion must name an actual continuation subtree in the complete earlier
expansion. Several retained rolls can therefore resume within the same
continuation without discarding earlier insertions. An earlier visit must
precede the inserted body; a future visit cannot supply its anchor.
No catalogue of fixed visit counts
limits the witness. The unfolding witness retains five words per proof step;
the selected path's expanded lookup storage is sized separately.

`Unfolded::select` checks a choice for each active expanded route and derives
physical actors from the original resource bindings and selected transfers.
It compares them with the compiled conditional bindings under those same
choices. Separate visits can choose different arms. Parallel transfer/use
conflicts, overlapping physical actors in independent visits, unselected
resumption anchors and changed entry owners are rejected. Path selection uses
`18N - 9 + I + C + A` caller-owned words for `N > 0` expanded messages,
`I` initial bindings, `C` compiled choices and `A = max_role + 1` actor tags.
This includes actor rows, the immutable index and reusable traversal scratch.
The checked source's binary boundaries are indexed once. The index retains
three words per boundary, three per message for origins and their permutations,
and a header plus four words per possible route boundary. Prior-roll lookup
adds two words per message and three per possible nonempty `More` invocation
(at most `N - 1`). Each chain and inverse proof-leaf rank is checked against
the source context walk before publication. Readiness then visits only prior
rolls that can supply credit, instead of walking every proof ancestor again.
Readiness queries borrow that immutable index instead of rediscovering the
same subtrees for each alternative choice. Only the actor
rows and index remain borrowed; selection scratch is reused for execution
checking. Neither index nor reconstructed history grants an operation right.
Independent visits are checked at adjacent occurrences of each physical actor
in proof-leaf order, including tails split by insertion. Transfer/use conflicts
are checked from each actual transfer instead of every ordinary message pair.

`SourcePath::check_word` checks every prefix of a proposed source word.
Acceptance, sender publication, receiver commit and a local action are
different points. It checks source order, uniqueness, wire prerequisites and
outgoing-continuation prerequisites activated by a committed resumed body.
An incoming continuation already accepted by its sender does not acquire a
new outgoing prerequisite. With ordinary repeated copies, an earlier selected
visit can supply the same physical actor's completion for a late incoming
continuation. A `Before` graft retains the same possibility through its earlier
anchor in that invocation. Both use one actor-local completion predicate.
The earlier visit must contain at least one of that actor's
operations, and all its selected local/publication/receipt points must have
committed. This never replaces transport acceptance or the same occurrence's
colocated publication, and never enables a new outgoing or local action. The
checked source sequence and enclosing invocation must match; an inner visit
in another outer iteration cannot supply credit. Alternative selections
recheck the previous receipts against their exact prefixes. Reusing a proof
DAG in two visits does not share their dynamic entry history.

Readiness queries reject an impossible logical operation kind or a mismatched
terminal actor binding before searching alternative choices. Conditional actor
bindings still undergo selection and prefix checking. This pruning does not
change the source domain. Necessary source conditions are propagated before
choice enumeration: seq/par require both children, while a route needs one
arm containing every demanded occurrence and no missing fixed-actor
predecessor. Conditional holders still require full selection and execution
checking. Point membership and demand prefix counts are derived once from the
same committed word; they never authorize an operation. A nontrivial query
inverts the immutable parent edges once and traverses known child boundaries,
instead of repeatedly climbing from each subtree's first leaf. Its caller-owned
workspace is `3E + max(4E, 2E + I + C + A)` words: domains and four point-presence
bits, reusable choice/actor arrays, traversal and demand counts, and two child
links per boundary. Selection reuses that scratch. This removes quadratic
navigation on skewed source trees; conditional choice search can still be
exponential.
Before full choice propagation, an entirely uncommitted sequential sibling
whose every leaf has a fixed operation by the querying actor already supplies
a missing predecessor in every selection. The query checks that span through
the existing immutable boundaries and prefix bits, without another index or
progress store. A missing fixed-actor leaf that is unavoidable under the exact
committed prefix also excludes the whole sequential suffix, including mixed
actors and partly committed spans. This uses the same source ancestor relation;
an unforced alternative cannot supply the certificate. Conditional bindings and
uncertified spans still use full readiness. `CompactSource.lean` proves that a valid selected
subtree is nonempty and retains a source-wide leaf certificate; finite query
comparisons check the Rust span/binding implementation against complete source
selection. These are distinct from a general Rust refinement proof.
Enclosing routes are located through the existing binary-parent index; a live
occurrence already identifies its selected arm without scanning siblings.
Native comparisons use complete choice enumeration on fixed left- and
right-associated sequences, parallel,
conditional-delegation and retained-reentry sources. They compare every point
and actor probe for all valid subsets of two canonical wire-half orders;
this is a finite comparison, not all interleavings or a general Rust refinement
proof. Route lookup is also compared with uncached structural descent.

`SourcePath::check_execution(captures, witness, prospective_unfolding, workspace)` connects the complete
captures to that selected path for one named session. The witness supplies an
expanded occurrence for every operation and control observation of that run,
and proposed acceptance boundaries. It reuses the checked call/FIFO links:
repeated polls, publication and receipt must name the same dynamic occurrence,
and different calls cannot reuse it. Choices must belong to the corresponding
selected route visit, and each observed reset must lead to its attributed
reentry. The source word is reconstructed from actual Endpoint commits and
supported acceptances, rather than supplied as an unchecked operation list.

Each acceptance must fall after its call's first poll and before its checked
publication or receipt. A call with neither completion cannot support an
acceptance. Every poll separately checks source admission at its own boundary,
including retries; it never appends acceptance or commits source progress.
Thus moving a first poll before its required local predecessor is rejected even
when every successful commit is unchanged and acceptance is proposed later.
Unfinished or failed calls remain admission queries. Workspace is caller-owned
and derived from actual capture and witness sizes, with checked arithmetic.

Actual Endpoint tests cover separate-runtime loans and unequal publication
order, changing arms through nested rolls, shared parallel resets in both
completion orders and a pending old continuation during elastic reentry.
They also reject invented acceptance after each transport error, reused dynamic
occurrences, invalid boundaries and short or malformed correspondence input.

Success is a source interpretation compatible with the witnessed causal order
and acceptance intervals under the transport contract. It does not establish
authenticity, a recovered physical acceptance time, completion of a session or
agreement with application effects. Other runs need their own witness.
General formal correspondence of the Rust checks remains unfinished. The
existing Lean claims below do not prove the entire Rust implementation.

`Protocol::audit(captures, storage, workspace)` constructs the unfolding,
per-visit route selections, causal order, source attributions and supported
acceptance intervals. Its only protocol input is the checked compiled snapshot.
`AuditStorage` holds the output derivation and execution evidence;
`audit_workspace_len` derives temporary storage, including route candidates, from that
capacity, the compiled source and the complete captures. The returned `Audit`
borrows those outputs and the retained proof and actor workspace.

The first candidate uses observed commit counts to guide repeated bodies.
Retained visits use entry observations from actors participating in both bodies
to suggest their position among continuation visits. Different senders can begin
in one order while a shared receiver consumes their frames in the other. For
the count-based candidate, the preference comes from one actor in one producer;
missing or conflicting hints preserve the source preference. Ordinals do not
order different producers. The source, actor, ownership and
execution checks still decide whether any proposed tree is acceptable.
An actor's later body may begin before an incoming continuation and finish
afterwards. The initial candidate preserves that overlap with the existing
alongside derivation, including for nested rolls. If one actor revisits the
body while a peer continues from an earlier visit, the observed candidate can
place the surplus visits after the continuation. It uses the supplied observer
arrival order to count and place visits across any number of complete producer
captures. The final execution check verifies the proposed order against the
selected source occurrences, producer order and communication constraints.
Opposite route arms add their visit demands; sequential and parallel children
share visits, while nested rolls account for their own repetitions.
Nested roll counts are not divided by enclosing visits that selected another
arm. A parallel summary of observations outside nested rolls guides each
selected arm's divisor, using the otherwise unused derivation-rank row.
Rolls remain explicit during this count-guided construction; flat unchanged
subtrees can use `Unfold::Source`. Short temporary space declines this seed,
without changing the complete derivation domain or caller storage contract.
Typed
operations can suggest an arm before a later offer records it. The preference
groups one actor's observations by enclosing resets. For a sequence whose first
child is a roll, a commit in the continuation followed by more resets of that
roll on the same actor suggests a split. The constructor keeps the early visits
before the continuation and places the later visits alongside it. For example,
one client can close a file while another continues using the registry. The
ordering hint comes from one producer's stream. The resulting execution must
still satisfy the source dependencies for every producer.
The observed seed can also place a new visit between the prefixes and suffixes
of a parallel continuation using `Unfold::Between`. Both arm cuts must
coincide with checked sequence boundaries or the ends of the arm; the retained
visit's anchor, route choices, custody and execution still undergo the usual
checks. Reentry ranks come from each actor. Observations from the same
producer can nominate both parts of the cut, counting a send and its later
receipt as one occurrence. Between producers only each source stream's own
order is used. The search restricts occurrence ranks to the subtree being
cut and reserves separate visits for opposite arms of a choice. It can place
a retained roll whose original occurrence was inside the left operand of a sequence. A visit provisionally placed around an earlier sibling can also
be moved into the enclosing continuation using the observed order. An inner
parallel cut can align that arm's prefixes and suffixes
before an enclosing cut places the resumed visit. A cut that aligns branches
without resuming a visit preserves the original source dependencies. When a
route straddles reentry, the seed can expose its selected arm across an
enclosing sequence or parallel composition. A committed operation identifies
its source arm even when its route emitted no selection record. The sibling
retains its event identities and order. The checker requires the selected arm
and checks that lifting the choice across an earlier sibling preserves its actor
bindings. Only events from the original route supply evidence for that
choice. Lean checks that lifting a selected route preserves source order.
After the three original observed proposals, a single-producer prefix can
also propose the same retained-visit chain alongside its continuation. The
absence of a later continuation commit does not make every unobserved suffix
operation a prerequisite of already observed reentry work. This extra proposal
uses only the supplied capture and existing observed visits; it adds neither
future records nor another body. It still passes all source, route, physical
actor, custody and execution checks. A producer checkpoint establishes a
complete captured prefix, not a permanently finished continuation.
The CompactSource PrefixOverlapProposal claims establish that this placement
uses the existing source-unfolding grammar, preserves occurrence capacity,
retains the initial prefix order, and adds no order between opposite parallel
arms. The accompanying firstChecked claims preserve the first successful
original proposal and the exhaustive fallback. Actual Endpoint prefix tests
also reject missing final records, reused visit occurrences and changed actors.
These model and conformance checks are distinct from a general Rust refinement
proof.
The fallback enumerates source-typed derivation trees in increasing size,
including independently repeated parallel bodies and retained-body insertion
before, alongside and after a continuation. It searches all active route arms
separately in each expansion. Parallel cuts are currently proposed by the
observed seed. Every candidate still passes `check_execution`.
An unchanged subtree is borrowed as `Unfold::Source`, denoting the established
one-copy unfolding without constructing another AST. Four Lean claims check
that this representation preserves event count, source identities, messages and
sequence order.

Binary subtree boundaries are found by classifying events on each side, including
events inserted into a retained continuation. Tests compare every interval in
mixed unfolding fixtures with exhaustive cut enumeration. Three further Lean
claims establish the insertion mapping and the boundary search under that
classification contract; they do not establish whole-Rust refinement.

There is no fixed depth or visit horizon. The caller's proof capacity bounds
this finite search. `AuditError::Exhausted` means no certificate was constructed
within that capacity; it is not a verdict that the history or global is illegal.
Worst-case search is exponential. Large-task throughput and consumer
qualification must be measured separately.

Execution checking skips prerequisites already present in the history and
avoids resumption scans when the derivation has no inserted continuation.
The prerequisite result is compared with the unfactored rule for every subset
of a request/reply's suffix points in ordinary, before and alongside fixtures,
with its initial visit either complete or absent. These finite comparisons
supplement the source-execution tests and Lean claims, rather than proving
general Rust refinement or practical completion for every finite search.

The host CLI accepts canonical 16-byte record files and an independently saved
checkpoint for each producer:

```text
hibana-epf audit protocol.bin SESSION DERIVATION_CAPACITY producer.bin CHECKPOINT [producer.bin CHECKPOINT ...]
hibana-epf check protocol.bin witness.bin producer.bin CHECKPOINT [producer.bin CHECKPOINT ...]
```

It exits unsuccessfully when no certificate is produced. Its JSON output names
the checked run, record ordering, expanded occurrences, original source events
and acceptance intervals. It does not certify session completion or application
effects. Saving an EOF-derived count as a producer checkpoint is invalid.

`audit` searches for a finite source interpretation. `check` instead receives
an untrusted candidate and runs the same library checks for source unfolding,
choices, physical actor bindings, complete captures and execution eligibility.
It does not search for a replacement when the candidate fails. A generator
that already knows its finite visit plan can therefore avoid rediscovering it
through exponential search. Both commands require real observation records and
independently saved producer checkpoints.

The host-only witness codec is defined in
[`src/bin/hibana-epf/execution.rs`](src/bin/hibana-epf/execution.rs). It stores
the session, `Unfold` steps, `RouteChoice` rows, complete record order with
expanded occurrences, and supported `Acceptance` intervals. Counts must match
the entire byte length before allocation; truncated or trailing data is an
error. A real Endpoint regression checks two resolver-controlled roll visits
and rejects changed choices, occurrences, record order, lengths and missing
capture suffixes. This codec does not add a runtime permission or progress API.

`SourcePath::interpret(captures, storage, workspace)` constructs a causal record
order, record attribution and supported acceptance boundaries for an already
checked source path. `ExecutionStorage::observed_producers` preserves the
observer's arrival order as producer indices, with producer-local ordinals
implicit in that sequence. Its inventory must match the complete captures.
The search prefers the earliest unconsumed arrival and still enumerates every
producer alternative. Arrival order is neither a distributed clock nor trusted
causal evidence; the unchanged final checker decides validity. This index adds
one workspace word per captured record and one per producer.
`ExecutionStorage` also supplies writable output arrays,
including one order slot per captured record; their initial contents are ignored.
The returned `ExecutionWitness` borrows their used portions.
Its separate `prospective_unfolding` array holds transient `Unfold` steps for
temporary resolver refusals. Before automatic auditing, obtain its capacity
from `protocol.prospective_unfolding_capacity(derivation_capacity)`; for one
already checked path, use `path.prospective_unfolding_capacity()`. Independent
`check_execution` takes the same typed scratch as its third argument. The
returned witness does not borrow it, and the witness/capture codec is unchanged.
An empty array is sufficient when the complete captures contain no temporary
refusal. Insufficient typed storage returns an explicit error.

A temporary refusal can query a separately validated fresh roll copy while
the actual complete execution retains only its performed visits. The proposal
keeps every old selected binding and active route arm, maps every old source
point injectively with its exact origin and actor, replays the ordinary word
checks, and requires ordinary admission in the fresh interval. It appends no
acceptance, selection, reset or source advance. In particular, a refused query
does not prevent a real EOF suffix from following the preceding completed
visit. `ProspectiveResolverQuery.lean` proves the stated model obligations,
including old-arm preservation with an empty source-point prefix; this is
separate from a general refinement proof of the Rust implementation.

The observation format does not identify the public operation kind or live
lease state. A resolver result and Pending poll alone cannot establish that an
outstanding BranchSend still exists. Exact core preadmission qualification
therefore remains a core obligation; EPF does not infer absent metadata.

For a single producer, an already attributed sender of the next same-actor
commit supplies a first route-observation candidate. An independent view or a
later visit can make that preference wrong: both preferred variants precede
the complete original candidate domain, and every candidate uses the same
readiness checks. No record is reassigned or certified just by this hint.
Resolver/committed-choice agreement and agreement between a poll and its latest
resolver decision only read that record's prefix. The proposer applies the
same predicates before extending that prefix, as well as in final checking.
An impossible prefix cannot be repaired by a later suffix; record attributions
are reconsidered when the search rewinds. Forward steps extend the existing
event/phase and attributed-call membership bits; only a rewind rebuilds them
from the exact retained word and record prefix. Diagnostics add no bits and
do not rescan the history. The append identities are checked in
`CaptureExecution.lean`; storage and the independent final checker are unchanged.
All 518 words of up to three query,
selection and poll records on a two-arm source are compared against enumeration
of every occurrence assignment accepted by the full checker. This finite
comparison is separate from the general source-prefix lemma in
`CaptureExecution.lean` and is not a Rust refinement theorem.
Send polls, publications and FIFO receipts share one search variable. Roll
reset attribution follows its exact next committed operation, and distinct
calls cannot reuse an expanded event. The constructor searches the finite
expanded domain and producer-order-preserving interleavings together. Each
record's possible occurrences are checked against the actual source prefix
before any later records are added. This avoids enumerating whole suffixes
of an already rejected source prefix. Custody prefixes use the same custody
walk as the complete check. Send-call grouping, static validation and producer
offsets are prepared once in the existing custody workspace. Every prefix
clears its earlier receive associations and rebuilds ranks, FIFO matching and
ownership. Backtracking cannot retain a receipt from a longer or different
prefix. First polls are sorted by session, source and witnessed position in
existing temporary columns. Each receipt consumes its group's next poll;
producer ordinal numbers never order different producers. This removes the
repeated full-prefix scan for each receipt. The final complete check prepares the send calls afresh; a failed
candidate restores the constructor's prepared columns before resuming.
No additional workspace, application progress state or public mode is added.
The prepared walk is compared with fresh preparation at every advancing and
rewinding prefix of all fifteen interleavings of a two-producer fixture. A
mutation that retains old receive associations must fail that comparison.
FIFO matching is separately compared with a direct first-unmatched-send search
at every advancing and rewinding prefix of all 90 three-producer interleavings,
for repeated sources, separate sessions and separate source groups. Reversing
the indexed queue must fail this comparison. Before path selection, the
necessary occurrence-count filter counts each expanded origin once in reused
selection scratch, with independent send/receive budgets. All 729 small commit
multisets are compared with direct counting in both one- and two-visit unfoldings;
inflating an origin's budget must fail that comparison.
Opaque diagnostics remain in the witness but have
one canonical placement between source-relevant records. Each finished
candidate is validated with `check_execution`.
It cannot substitute its own acceptance for that check.

Readiness queries retain the already checked committed prefix. While selecting
an alternative path, each reconstructed actor row must preserve recorded actors
and introduce no missing predecessor of the query or an already committed
action. A contradictory row stops selection before unrelated suffix choices;
later choices cannot repair that source prefix. A missing fixed-actor predecessor
also remains mandatory when every intervening choice arm is already forced by
a committed send, receive or local point in that arm. Transport acceptance alone
does not force an arm. The immutable binary parent index supplies those spans;
the checker neither adds a progress table nor changes the final execution check.
The unchanged part of the
committed word is not rechecked for every alternative. Small source histories,
including conditional holders, logical self actions and colocated wire halves,
are compared with complete choice enumeration and direct prefix checking.
Predecessor scans end at the target event, keeping its same-event send/receive
edge. Resumption history is consulted only for strictly earlier events, and
sender publication checks its existing acceptance without another source scan.
The general forward-dependency claims are checked in `CaptureExecution.lean`.
The finite comparison's reference still scans the whole expansion with the
unbounded source relations; it does not share these limits or shortcuts.

Acceptance is proposed after the first poll only for calls with completion
evidence. When a source stream spans producers, completion alternatives remain
in the search until the custody order and final check establish the matching
receipt. This is an allowed interval interpretation, not a physical timestamp.
Space is eight words per captured record, one per producer, custody space and
query-selection scratch (four words per expanded event, plus the source's
initial bindings and choices), without a fixed depth or visit horizon.
Worst-case search is exponential; no large-task
throughput claim is established. Failure to interpret one supplied finite path
does not reject the global or exclude another unfolding. Use `Protocol::audit`
when the unfolding and branch selections must also be constructed.

Actual Endpoint fixtures check constructed attributions for three-runtime
delegation, nested choices and predecessor violations. A separate synthetic
test compares the constructor with all 9,362 assignments for 62 small sequence
and parallel record words, including legal prefixes and impossible orderings.
For a small request/reply exchange, the result is also compared with all twenty
producer-preserving interleavings, both for a valid exchange and for an early
reply that no ordering can legalize. A defect control restricts the constructor
to grouping whole producers and must fail this comparison.
The constructor's final validation is also removed in a defect control, which
must fail the contradictory-resolver regression. Prefix source readiness alone
cannot establish that record correspondence. Open-call completion with a stream
split across producers is also checked against a separate explicit witness.
These checks do not prove general search
completeness or Rust/Lean refinement.

The selected path governs source advances. A withdrawn send or resolver attempt
can query another checked selection of the same unfolding, provided every
earlier committed operation retains its actor and prerequisites. An attempt
does not freeze an arm or create a source point. A completed finite operation
cannot supply another query, and a controller's poll must agree with its latest
observed resolver decision in that visit unless committed knowledge already
determines the arm. This remains retrospective evidence checking, not another
application permission service.

`proofs/TemporaryResolverUnavailable.lean` specifies the separate observed
outcomes, the current-visit refusal rule, nonselection, unchanged successful
and fatal decisions, and erasure of audit controls from source progress. Its
claims preserve the existing boolean decision rule and genuine committed
knowledge. They are conditional models of these checks, not a proof of the
entire Rust implementation. Actual ordinary-Wire captures exercise repeated
refusals, later real decisions, completed older visits and live branch
knowledge; capture mutations check authority, invalid result codes, premature
selection and transport admission.

A sole producer has one complete ordinal-preserving record order. Its custody
and FIFO correspondence are checked once and reused while source occurrences
are attributed; multiple producers retain the full causal-order search. A reset
can be anchored to its next committed receive only when that fixed producer
order and an already attributed sender call identify the exact occurrence.
Unanchored resets retain their original candidate domain. Final execution
checking reconstructs custody independently. Its source-word check indexes
committed prefix membership rather than rescanning the word per predecessor;
duplicate detection and error positions are unchanged. This adds one word per
expanded event to standalone execution-check storage, within the interpreter's
existing event-index region. It introduces no application state or authority.

The same temporary region marks occurrences already attributed to captured
operations. A pending poll can name an occurrence without committing a source
point, so its marker is separate from acceptance and commit membership. Rebuild
it from the exact ordered prefix after every advance or rewind, then check it
once per candidate rather than scanning all earlier records for every candidate.
Controls, absent attributions and other sessions do not mark an occurrence;
records belonging to the same existing call retain their root correspondence.
The independent final execution check remains in place. Small exhaustive Rust
comparison checks both membership and preservation of the source-phase bits;
Lean proves the corresponding filtered-prefix membership identity.

`CaptureExecution.lean` interprets these per-query selections and source advances
using the selected core's source-occurrence semantics. Its `check` relation
covers the strict source-order fragment without incoming completion credit. It proves that a checked
record list has a source execution, preserves the exact source prefix at every
append, rejects every extension of the same rejected prefix, and retains each
advance's resumption check. Polling does not append a
source point; repeating a poll cannot duplicate acceptance. Queries preserve
the committed prefix and cannot reuse a published finite operation. Concrete
opposite-arm examples accept two uncommitted attempts and reject a branch
change after publication. Its interval rules
require completion evidence and place acceptance after its poll and before each
observed completion, allowing receipt before sender publication. These are
contracts for the evidence interpreter. They do not prove the Rust snapshot
reader, occurrence matcher or whole checker implements those contracts.
The completion extension separately proves that a credited visit is nonempty,
all selected commits of its physical actor are observed, acceptance alone is
insufficient, and a missing selected commit invalidates it. Credit preserves
every outgoing/local dependency, incoming acceptance and same-event publication.
The extraction of eligible earlier visits from the Rust unfolding and the
complete implementation refinement are not established by these component
claims; the Endpoint and source-word regressions exercise that correspondence.

The selected core dependency supplies committed-body resumption and
independent visits of physically disjoint parallel rolls. The proof gate imports
that exact Git revision, including the normalization claims: moving supported
acceptance boundaries leaves admission unchanged when the committed prefix is
unchanged. The Rust source checker also uses committed-body entry, exercised by
the pending-continuation fixtures. These claims do not prove general Rust/Lean
refinement. This core preparation still needs whole-core qualification; an EPF
gate pass alone does not establish that result.

`Protocol::deliveries(captures, workspace)` connects successful receives across
producer captures to send calls. Within each session/source stream it uses the
transport's affine FIFO contract, with one producer per side. Several producers
on either side require further handoff evidence and return `Ambiguous`; their
unrelated ordinals cannot resolve the order. A missing send, reused receipt or
inconsistent producer history is rejected. It checks a common causal ordering
of every producer's records and the poll-before-receive edges, then verifies
that ordering by its defining inequalities. A cyclic exchange is rejected even
when each individual frame has a matching send. Neither this ordering nor the
first poll fixes the time of physical acceptance. Sender publication may still
follow receipt. Open sends are retained as unmatched prefix operations, without
claiming a completed session, source eligibility or payload agreement.

The temporary storage is four words per input record, one per producer plus
one, and the largest producer's send-call workspace. Captures are borrowed
unchanged; the resulting delivery links refer to producer/ordinal coordinates.
Tests drive actual owned Endpoint transfers and rolled resource requests across
three runtimes, including receipt and resource use before loan publication.
Small directed graphs are compared exhaustively with independent reachability.
`DeliveryOrder.lean` proves that increasing ranks exclude causal cycles and
allow receipt before publication. These claims specify the final order check;
they do not prove FIFO transport, the entire Rust matcher or dynamic replay.

Actual Endpoint tests include interleaved parallel calls finishing in reverse,
two rolled executions of one source event, both resolved arms, transport faults
and conditional resource holders using the resource before loan publication.
Pending continuations and both completion orders of rolled parallel views are
also driven through actual Endpoint operations. Nineteen record mutations and
eight malformed-link cases exercise rejection. The range index is compared
with direct interval updates for odd and even event counts and interleaved
actor/session groups. Four call-link defect controls remove interval,
poll-coverage or reset-evidence checks or restore the invalid preparation-immutability condition;
each must fail its named regression. `SendCalls.lean` proves five general facts
about successful record-position marking and word/bit coordinates, plus two
claims requiring a reset from the same actor/session, inside the poll interval
and covering the source event. Six exact `BitVec` claims prove mask presence,
preservation, distinctness and a truncated-index counterexample for every word
width, including 32 and 64 bits.
These models specify those checks, not a refinement proof of the whole Rust
link constructor or dynamic source replay.

## Check locally

Every successful private alternative query selects its requested target. Before
domain refinement, the checked weave therefore excludes another event if their
immutable original edge is absent from the weave and the edge's first literal
is outside every checked cut body. Both directions use expanded source slots;
literal origins are used only for the scope bounds. A range veto holds before
any selection-dependent invocation search, so changed retained anchors or
enclosing contexts cannot repair it. If any cut contains that first literal,
this narrow filter leaves the event to the complete checker. Unknown origins,
unknown scopes and Dormant padding stay conservative. One existing domain bit
is cleared and computed once per query, without new storage or allocation.

`EPFConstructedOriginLookup.lean` derives this guard from the actual invocation
entry check and the existing `SourceCutMaskCache.nativeBoundDecision`. It covers
all cuts and the complete finite selected-edge scan. The same padded source's
selected-row presence is proved equal to actor presence, and
`EPFOwnershipRejectionPrefix.lean` connects the necessary leaf exclusion to the
existing domain propagation. No literal Binding restriction is needed for this
edge filter. All full ownership, cut, edge, catalogue and readiness checks remain.

Before enumerating alternatives of a fixed checked weave, the private query
propagates known ownership from the original issuance in that exact weave
order. Full retained route spans identify rows whose presence can vary.
The first round opens both arms independently of scratch contents. Later
rounds omit a retained span from optional coverage only when the completed
domain permits exactly its current arm. Opposite-singleton and zero masks
remain conservative, including stale inner masks below a different outer arm.
Currently absent loans inside those spans remain possible; optional transfers
join both outcomes, while a mandatory successful literal transfer can establish
a known receiver again. Both immutable compiled actor references must be literal
for this filter to use a row. Dynamic bindings remain unknown.

A known literal mismatch only removes that leaf from the existing necessary
domain propagation. It does not reject unrelated arms or replace the fallible
checker. Dormant padding is never marked impossible. Temporary coverage and
owner arrays reuse existing caller scratch; the private rejection bit is reset
for each round and is ignored by ordinary queries. Necessary propagation
intersects old arm permissions with the unchanged fixed/query/commit conditions.
It repeats only when an immutable Choice boundary loses a permitted arm, so
the total number of continuing rounds is bounded by twice the Choice count.
No extra iteration cap, array, allocation or workspace capacity is introduced.
The same Lean file
below proves the successful-fold approximation, derives presence from the
existing padded selection catalogue, and composes impossible-leaf exclusion
with the original necessary predicate. It also proves admission using only
visited callbacks, preservation of each viable selected child across a domain
update, the round invariant under the existing necessary requirements, and
strict finite decrease of arm bits. This is a checked source-model result
with reviewed native correspondence, not an extraction proof for arbitrary Rust.

The fixed-weave alternative search can retain a smaller choice prefix after
an actual `Binding` rejection. It preserves the failed row and the last
selected transfer of one mismatching resource, including every absent potential
transfer between that anchor and the failure. A row is certifiable only when
absent, or when both immutable compiled actor references are literals. Full
enclosing route spans preserve its selectedness; successful source selection
already requires the literal actor pair. Present dynamic bindings, other error
kinds, and unsuccessful certification keep the original exhaustive search.
`EPFOwnershipRejectionPrefix.lean` connects the concrete fallible ownership fold,
last receiver, existing padded selected rows, callback order/count, deterministic
DFS input prefix and removal of rejected candidate blocks. It proves rejection
of the omitted alternatives, not identical first errors or arbitrary Rust
extraction. Every survivor still passes complete ownership, source edges, cut
catalogues, readiness and captured-history checks. No new allocation, capacity
limit or runtime authority is introduced.

An actual `EmptyVisit` after the complete selection DFS also supplies a
rejection certificate. It retains the enclosing choices of every row in the
original added-child proof-leaf domain, using its mapped expanded positions.
The domain may be noncontiguous after a graft; neither its representative error
event nor its bounding interval is substituted for that domain. The same Lean
file proves preservation of every absent row, rejection by the unchanged
additional-visit nonempty guard, and composition with the deterministic search
prefix. Dynamic actor expressions need no extra assumption for an absent row.
The completed raw retained-arm catalogue is used without constructing a
SourcePath before its checks pass. Only the private query requests this optional
certificate; other selectors retain their original checks without calculating it.

The observed-order proposal reuses its still-dead saved-node scratch for the
existing exact body/target cut masks. Both complete edge scans use the same
discharge relation; an over-width catalogue uses the entire original query.
Successful construction overwrites every saved node triple before a caller
can restore it. Failed attempts may leave different dead scratch bytes and do
not expose a snapshot. No workspace limit, selected literal, checked degree,
tie order, binding check, proposal fallback, or independent replay is removed.
The whole-body original-literal join also uses the checked scope-group query
already proved equal to the raw root-source walk. `EPFObservedCutCache.lean`
connects these changes to the existing source-order, cut-mask and proposal
theorems, including exact checked subtraction and the full continuation. Its
native correspondence assumptions remain explicit; this is not Rust extraction.

An overlap batch also preserves the earliest finite observation of an operation
that is still blocked by a source prerequisite or its current binding. The
unchanged ready leader advances; additional members cannot start beyond that
frontier. Degree and ownership remain fixed during the append scan, so the
minimum is computed once per batch and recomputed after the original flush.
This prevents a long independent call from pulling later work and resource
loans ahead of an earlier operation that is waiting on the current batch.
`EPFObservedFrontier` in the same Lean file proves every original append gate,
the fixed blocked set, the final finite-fold horizon bound, unique ready batch
members and leader progress. It retains the original complete-checker handoff.
This intentionally changes proposal geometry; it does not claim equality with
the old candidate, completeness of the heuristic, or acceptance from timestamps.
No allocation, workspace bound, ownership update or independent check changes.

```sh
./tools/check.sh
```

The checks include actual Endpoint choices and roll reentry, live pipe output
before EOF, partial-record rejection, image replacement, resolver behavior,
Clippy, no_std builds and strict-provenance Miri. They require Rust stable, the
Miri toolchain recorded in `tools/miri-toolchain`, `thumbv6m-none-eabi`, Lean
selected by the core dependency.

CI obtains its complete assignment from `tools/check.sh plan`. Every actual
default-feature integration target has its own required Miri job, alongside native and
unit-Miri checks. The `std` CLI/process tests declare their required feature in
Cargo and run natively. Miri jobs require nonempty passing test reports.
The same target selection runs locally; `miri-integration`
runs their union. Missing, skipped, cancelled and unsuccessful jobs fail the
final result. The host check scripts also require `jq`.
