import Std

/-!
Exact finite-history model for a call-local successful Invocation entry.
Every clone is assumed to replay the same immutable `Snapshot.history`, and
all source binding/precheck functions describe that same fixed selected path.
Those are explicit native correspondence premises, not consequences of Rust's
Clone or Iterator traits. The receipt evaluator receives the full fixed history,
never the enumerated prefix. Its exact call inputs and outcomes are retained.
No Rust extraction, native performance or capture qualification is asserted.
-/
namespace Hibana.EPFVisitEarlierReuse

inductive Point where
  | accepted (event : Nat)
  | sent (event : Nat)
  | received (event : Nat)
  | local (event : Nat)
  deriving DecidableEq, Repr

def Point.event : Point → Nat
  | .accepted event | .sent event | .received event | .local event => event

/-- Scope and the complete selected path are fixed outside this exact key. -/
inductive Invocation where
  | source (proof base : Nat)
  | once (proof base : Nat)
  | more (proof base : Nat)
  | after (proof base : Nat)
  deriving DecidableEq, Repr

inductive ScopeError (ReceiptError : Type) where
  | notNullable
  | unknownContext
  | unbound (event : Nat)
  | visit (anchor : Nat) (error : ReceiptError)

structure ReceiptCall (ReceiptError : Type) where
  point : Point
  invocation : Invocation
  outcome : Except ReceiptError Nat

structure Result (ReceiptError : Type) where
  outcome : Except (ScopeError ReceiptError) Nat
  calls : List (ReceiptCall ReceiptError)

/-- Pure snapshot of one query: original source/path/scope/context/owner and
contains are fixed in these functions. Native callers must supply the stable
history and pure-binding correspondence; this model does not prove it. -/
structure Snapshot (ReceiptError : Type) where
  history : List Point
  nullable : Bool
  contextKnown : Bool
  originalMember : Point → Bool
  contextAllows : Point → Bool
  bind : Point → Option Invocation
  validActor : Point → Bool
  receipts : List Point → Point → Invocation → Except ReceiptError Nat

inductive Decision (ReceiptError : Type) where
  | skip
  | reject (error : ScopeError ReceiptError)
  | ready (invocation : Invocation)

def current {E : Type} (snapshot : Snapshot E) (point : Point) : Decision E :=
  if !snapshot.originalMember point || !snapshot.contextAllows point then .skip
  else
    match snapshot.bind point with
    | none => .reject (.unbound point.event)
    | some invocation =>
        if !snapshot.validActor point then .reject (.unbound point.event)
        else .ready invocation

/-- The original scan uses every raw prefix row, with no new row filtering. -/
def earlier {E : Type} (snapshot : Snapshot E) (priorRows : List Point)
    (invocation : Invocation) : Bool :=
  priorRows.any fun point => decide (snapshot.bind point = some invocation)

def originalScan {E : Type} (snapshot : Snapshot E) (priorRows : List Point)
    (remaining : List Point) (visits : Nat) (calls : List (ReceiptCall E)) : Result E :=
  match remaining with
  | [] => ⟨.ok visits, calls⟩
  | point :: rest =>
      match current snapshot point with
      | .skip => originalScan snapshot (priorRows ++ [point]) rest visits calls
      | .reject error => ⟨.error error, calls⟩
      | .ready invocation =>
          if earlier snapshot priorRows invocation then
            originalScan snapshot (priorRows ++ [point]) rest visits calls
          else
            match snapshot.receipts snapshot.history point invocation with
            | .error error =>
                ⟨.error (.visit point.event error),
                  calls ++ [⟨point, invocation, .error error⟩]⟩
            | .ok selected =>
                originalScan snapshot (priorRows ++ [point]) rest (visits + 1)
                  (calls ++ [⟨point, invocation, .ok selected⟩])

def cachedScan {E : Type} (snapshot : Snapshot E) (priorRows : List Point)
    (remaining : List Point) (visits : Nat) (calls : List (ReceiptCall E))
    (cached : Option Invocation) : Result E :=
  match remaining with
  | [] => ⟨.ok visits, calls⟩
  | point :: rest =>
      match current snapshot point with
      | .skip => cachedScan snapshot (priorRows ++ [point]) rest visits calls cached
      | .reject error => ⟨.error error, calls⟩
      | .ready invocation =>
          if cached = some invocation then
            cachedScan snapshot (priorRows ++ [point]) rest visits calls cached
          else if earlier snapshot priorRows invocation then
            cachedScan snapshot (priorRows ++ [point]) rest visits calls cached
          else
            match snapshot.receipts snapshot.history point invocation with
            | .error error =>
                ⟨.error (.visit point.event error),
                  calls ++ [⟨point, invocation, .error error⟩]⟩
            | .ok selected =>
                cachedScan snapshot (priorRows ++ [point]) rest (visits + 1)
                  (calls ++ [⟨point, invocation, .ok selected⟩]) (some invocation)

/-- A retained key has both an exact earlier raw row and an actual successful
receipt call in the accumulated trace. Potential source membership is not enough. -/
def CacheValid {E : Type} (snapshot : Snapshot E) (priorRows : List Point)
    (calls : List (ReceiptCall E)) (cached : Option Invocation) : Prop :=
  ∀ invocation, cached = some invocation →
    ∃ point, point ∈ priorRows ∧ snapshot.bind point = some invocation ∧
      ∃ selected, (⟨point, invocation, .ok selected⟩ : ReceiptCall E) ∈ calls

theorem ready_preserves_the_exact_binding {E : Type}
    (snapshot : Snapshot E) (point : Point) (invocation : Invocation)
    (ready : current snapshot point = .ready invocation) :
    snapshot.bind point = some invocation := by
  cases member : snapshot.originalMember point <;>
    cases context : snapshot.contextAllows point <;>
    cases binding : snapshot.bind point <;>
    cases actor : snapshot.validActor point <;>
    simp_all [current]

theorem a_successful_entry_is_an_original_earlier_row {E : Type}
    (snapshot : Snapshot E) (priorRows : List Point) (calls : List (ReceiptCall E))
    (cached : Option Invocation) (valid : CacheValid snapshot priorRows calls cached)
    (invocation : Invocation) (hit : cached = some invocation) :
    earlier snapshot priorRows invocation = true := by
  obtain ⟨point, member, binding, _, _⟩ := valid invocation hit
  apply List.any_eq_true.mpr
  exact ⟨point, member, by simp [binding]⟩

theorem a_skipped_raw_row_preserves_the_entry {E : Type}
    (snapshot : Snapshot E) (priorRows : List Point) (calls : List (ReceiptCall E))
    (cached : Option Invocation) (valid : CacheValid snapshot priorRows calls cached)
    (point : Point) : CacheValid snapshot (priorRows ++ [point]) calls cached := by
  intro invocation hit
  obtain ⟨prior, member, binding, selected, called⟩ := valid invocation hit
  exact ⟨prior, List.mem_append.mpr (Or.inl member), binding, selected, called⟩

theorem the_successful_call_installs_its_exact_key {E : Type}
    (snapshot : Snapshot E) (priorRows : List Point) (calls : List (ReceiptCall E))
    (point : Point) (invocation : Invocation) (selected : Nat)
    (binding : snapshot.bind point = some invocation) :
    CacheValid snapshot (priorRows ++ [point])
      (calls ++ [⟨point, invocation, .ok selected⟩]) (some invocation) := by
  intro key same
  have equal : invocation = key := Option.some.inj same
  subst key
  exact ⟨point, by simp, binding, selected, by simp⟩

theorem the_complete_scan_preserves_result_and_actual_receipt_trace {E : Type}
    (snapshot : Snapshot E) (priorRows remaining : List Point) (visits : Nat)
    (calls : List (ReceiptCall E)) (cached : Option Invocation)
    (valid : CacheValid snapshot priorRows calls cached) :
    cachedScan snapshot priorRows remaining visits calls cached =
      originalScan snapshot priorRows remaining visits calls := by
  induction remaining generalizing priorRows visits calls cached with
  | nil => rfl
  | cons point rest ih =>
      cases decision : current snapshot point with
      | skip =>
          simp only [cachedScan, originalScan, decision]
          apply ih
          exact a_skipped_raw_row_preserves_the_entry snapshot priorRows calls cached valid point
      | reject error =>
          simp only [cachedScan, originalScan, decision]
      | ready invocation =>
          have binding := ready_preserves_the_exact_binding snapshot point invocation decision
          have retained :=
            a_skipped_raw_row_preserves_the_entry snapshot priorRows calls cached valid point
          simp only [cachedScan, originalScan, decision]
          by_cases hit : cached = some invocation
          · have witnessed := a_successful_entry_is_an_original_earlier_row
              snapshot priorRows calls cached valid invocation hit
            rw [if_pos hit, witnessed]
            exact ih (priorRows ++ [point]) visits calls cached retained
          · rw [if_neg hit]
            cases seen : earlier snapshot priorRows invocation with
            | false =>
                cases answer : snapshot.receipts snapshot.history point invocation with
                | error error => rfl
                | ok selected =>
                    dsimp only
                    apply ih
                    exact the_successful_call_installs_its_exact_key
                      snapshot priorRows calls point invocation selected binding
            | true =>
                exact ih (priorRows ++ [point]) visits calls cached retained

def originalQuery {E : Type} (snapshot : Snapshot E) : Result E :=
  if !snapshot.nullable then ⟨.error .notNullable, []⟩
  else if !snapshot.contextKnown then ⟨.error .unknownContext, []⟩
  else originalScan snapshot [] snapshot.history 0 []

def cachedQuery {E : Type} (snapshot : Snapshot E) : Result E :=
  if !snapshot.nullable then ⟨.error .notNullable, []⟩
  else if !snapshot.contextKnown then ⟨.error .unknownContext, []⟩
  else cachedScan snapshot [] snapshot.history 0 [] none

/-- Every call starts empty. Equality includes the visit count or exact first
error, and the complete receipt-call input/outcome trace. No scratch, prior
query result, runtime visit cursor or omitted-prefix hypothesis is supplied. -/
theorem a_fresh_query_keeps_every_count_error_and_receipt_call {E : Type}
    (snapshot : Snapshot E) : cachedQuery snapshot = originalQuery snapshot := by
  have empty : CacheValid snapshot [] [] none := by
    intro invocation impossible
    cases impossible
  have scans := the_complete_scan_preserves_result_and_actual_receipt_trace
    snapshot [] snapshot.history 0 [] none empty
  unfold cachedQuery originalQuery
  rw [scans]

#print axioms ready_preserves_the_exact_binding
#print axioms a_successful_entry_is_an_original_earlier_row
#print axioms a_skipped_raw_row_preserves_the_entry
#print axioms the_successful_call_installs_its_exact_key
#print axioms the_complete_scan_preserves_result_and_actual_receipt_trace
#print axioms a_fresh_query_keeps_every_count_error_and_receipt_call

end Hibana.EPFVisitEarlierReuse
