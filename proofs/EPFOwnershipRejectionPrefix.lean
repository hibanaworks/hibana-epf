import Hibana.NullableExpansionAdapter
import EPFConstructedOriginLookup

set_option autoImplicit false

/-!
Rejection certificates for the private, fixed-weave alternative search.
The original independent ownership checker remains mandatory. A certificate
only omits alternatives which that same checker cannot accept. An alternative
may fail earlier and with a different error.

The source interface is the existing padded finite expansion, its positive
layout, and literal compiled Binding equations. A selected row with dynamic
Binding expressions is deliberately not certified by this narrow optimization.
Native array/metadata and recorded callback correspondence is reviewed and
tested separately; this is not an extraction theorem for arbitrary Rust.
-/
namespace Hibana.EPFOwnershipRejectionPrefix

open EndpointDelegation NullableExpansion NullableExpansionAdapter

abbrev Pair := Nat × Nat
abbrev Actors := Nat → Option Pair
abbrev Owners := Nat → Nat

structure Row where
  sender : Nat
  receiver : Nat
  loan : Option Nat
  deriving DecidableEq

def writeOwner (owners : Owners) (role value : Nat) : Owners :=
  fun other => if other = role then value else owners other

def ownerStep (row : Row) (expected : Option Pair) (owners : Owners) : Option Owners :=
  match expected with
  | none => some owners
  | some pair =>
      if owners row.sender = pair.1 ∧ owners row.receiver = pair.2 then
        match row.loan with
        | none => some owners
        | some role =>
            if owners role = pair.1 then some (writeOwner owners role pair.2) else none
      else none

def ownerFold (rows : Nat → Row) (actors : Actors) : List Nat → Owners → Option Owners
  | [], owners => some owners
  | event :: rest, owners =>
      (ownerStep (rows event) (actors event) owners).bind (ownerFold rows actors rest)

def receiverWrite (rows : Nat → Row) (actors : Actors) (role event : Nat) : Option Nat :=
  if (rows event).loan = some role then (actors event).map Prod.snd else none

def lastWrite (rows : Nat → Row) (actors : Actors) (role : Nat)
    (reversePrefix : List Nat) : Option Nat :=
  reversePrefix.findSome? (receiverWrite rows actors role)

theorem successful_step_has_the_projected_owner
    (rows : Nat → Row) (actors : Actors) (event role : Nat)
    (before after : Owners)
    (success : ownerStep (rows event) (actors event) before = some after) :
    after role = (receiverWrite rows actors role event).getD (before role) := by
  cases selected : actors event with
  | none =>
      simp [ownerStep, selected] at success
      subst after
      simp [receiverWrite, selected]
  | some pair =>
      by_cases binding : before (rows event).sender = pair.1 ∧
          before (rows event).receiver = pair.2
      · cases loan : (rows event).loan with
        | none =>
            simp [ownerStep, selected, binding, loan] at success
            subst after
            simp [receiverWrite, loan]
        | some resource =>
            by_cases owned : before resource = pair.1
            · simp [ownerStep, selected, binding, loan, owned] at success
              subst after
              by_cases same : role = resource
              · subst role; simp [writeOwner, receiverWrite, selected, loan]
              · simp [writeOwner, receiverWrite, loan, same, Ne.symm same]
            · simp [ownerStep, selected, binding, loan, owned] at success
      · simp [ownerStep, selected, binding] at success

theorem successful_step_checks_both_actors
    (row : Row) (pair : Pair) (before after : Owners)
    (success : ownerStep row (some pair) before = some after) :
    before row.sender = pair.1 ∧ before row.receiver = pair.2 := by
  by_cases valid : before row.sender = pair.1 ∧ before row.receiver = pair.2
  · exact valid
  · simp [ownerStep, valid] at success

theorem successful_fold_reads_the_last_checked_receiver
    (rows : Nat → Row) (actors : Actors) (events : List Nat)
    (before after : Owners) (role : Nat)
    (success : ownerFold rows actors events before = some after) :
    after role = (lastWrite rows actors role events.reverse).getD (before role) := by
  induction events generalizing before with
  | nil =>
      simp [ownerFold] at success
      subst after
      rfl
  | cons event rest ih =>
      cases step : ownerStep (rows event) (actors event) before with
      | none => simp [ownerFold, step] at success
      | some next =>
          have restSuccess : ownerFold rows actors rest next = some after := by
            simpa [ownerFold, step] using success
          have first := successful_step_has_the_projected_owner rows actors event role before next step
          have remaining := ih next restSuccess
          rw [remaining]
          simp only [lastWrite, List.reverse_cons, List.findSome?_append]
          cases tailWrite : rest.reverse.findSome? (receiverWrite rows actors role) <;>
            simp [first]

theorem successful_fold_splits
    (rows : Nat → Row) (actors : Actors) (earlier suffix : List Nat)
    (before after : Owners)
    (success : ownerFold rows actors (earlier ++ suffix) before = some after) :
    ∃ middle, ownerFold rows actors earlier before = some middle ∧
      ownerFold rows actors suffix middle = some after := by
  induction earlier generalizing before with
  | nil => exact ⟨before, rfl, success⟩
  | cons event rest ih =>
      cases step : ownerStep (rows event) (actors event) before with
      | none => simp [ownerFold, step] at success
      | some next =>
          have tail : ownerFold rows actors (rest ++ suffix) next = some after := by
            simpa [ownerFold, step] using success
          obtain ⟨middle, first, second⟩ := ih next tail
          exact ⟨middle, by simpa [ownerFold, step] using first, second⟩

/-- Scan backwards only until the last selected loan. Every potential loan
after it is retained, including absent ones that another route could select. -/
def lastWriteSupport (rows : Nat → Row) (actors : Actors) (role : Nat) : List Nat → List Nat
  | [] => []
  | event :: rest =>
      if (rows event).loan = some role then
        event :: (if (actors event).isSome then [] else lastWriteSupport rows actors role rest)
      else lastWriteSupport rows actors role rest

theorem equal_support_preserves_the_last_write
    (rows : Nat → Row) (current alternative : Actors) (role : Nat)
    (reversePrefix : List Nat)
    (same : ∀ event ∈ lastWriteSupport rows current role reversePrefix,
      alternative event = current event) :
    lastWrite rows alternative role reversePrefix = lastWrite rows current role reversePrefix := by
  induction reversePrefix with
  | nil => rfl
  | cons event rest ih =>
      by_cases loan : (rows event).loan = some role
      · have head := same event (by simp [lastWriteSupport, loan])
        cases selected : current event with
        | none =>
            have tail : ∀ next ∈ lastWriteSupport rows current role rest,
                alternative next = current next := by
              intro next member
              exact same next (by simp [lastWriteSupport, loan, selected, member])
            simpa [lastWrite, List.findSome?_cons, receiverWrite, loan, head, selected] using ih tail
        | some pair =>
            simp [lastWrite, receiverWrite, loan, head, selected]
      · have tail : ∀ next ∈ lastWriteSupport rows current role rest,
            alternative next = current next := by
          intro next member
          exact same next (by simpa [lastWriteSupport, loan] using member)
        simpa [lastWrite, List.findSome?_cons, receiverWrite, loan] using ih tail

/-- Retaining this mismatch forbids complete success, even when irrelevant
changes cause another earlier error. -/
theorem preserved_last_write_and_binding_forbid_success
    (rows : Nat → Row) (current alternative : Actors)
    (earlier suffix : List Nat) (failed : Nat) (pair : Pair)
    (initial failureOwners : Owners) (receiverSide : Bool)
    (reached : ownerFold rows current earlier initial = some failureOwners)
    (failedRow : current failed = some pair)
    (sameRow : alternative failed = current failed)
    (sameSupport : ∀ event ∈ lastWriteSupport rows current
        (if receiverSide then (rows failed).receiver else (rows failed).sender) earlier.reverse,
      alternative event = current event)
    (mismatch : failureOwners
        (if receiverSide then (rows failed).receiver else (rows failed).sender) ≠
      (if receiverSide then pair.2 else pair.1)) :
    ∀ final, ownerFold rows alternative (earlier ++ failed :: suffix) initial ≠ some final := by
  intro final success
  obtain ⟨middle, prefixSuccess, tailSuccess⟩ :=
    successful_fold_splits rows alternative earlier (failed :: suffix) initial final success
  cases nextStep : ownerStep (rows failed) (alternative failed) middle with
  | none => simp [ownerFold, nextStep] at tailSuccess
  | some next =>
      have binding := successful_step_checks_both_actors (rows failed) pair middle next
        (by simpa [sameRow, failedRow] using nextStep)
      let role := if receiverSide then (rows failed).receiver else (rows failed).sender
      have currentOwner := successful_fold_reads_the_last_checked_receiver
        rows current earlier initial failureOwners role reached
      have alternativeOwner := successful_fold_reads_the_last_checked_receiver
        rows alternative earlier initial middle role prefixSuccess
      have writes := equal_support_preserves_the_last_write
        rows current alternative role earlier.reverse sameSupport
      have ownersEqual : middle role = failureOwners role := by
        rw [alternativeOwner, writes, ← currentOwner]
      apply mismatch
      rw [← ownersEqual]
      cases receiverSide <;> simp [role] at *
      · exact binding.1
      · exact binding.2

/-! The existing selectedRows function supplies presence; an arbitrary
dynamic actor calculation is never certified for a currently selected row. -/

structure Callback where
  start : Nat
  stop : Nat
  identity : Instance
  arm : RouteArm
  deriving DecidableEq

def retained (choices : Choices) : Padded → Nat → List Callback
  | .dormant _ _ _, _ | .atom _, _ => []
  | .seq left right, start | .par left right, start | .more left right, start =>
      retained choices left start ++ retained choices right (start + left.layout.eventCount)
  | .route identity resolver left right, start =>
      ⟨start, start + (Source.route resolver left.layout right.layout).eventCount,
        identity, choices identity⟩ ::
        (match choices identity with
        | .left => retained choices left start
        | .right => retained choices right (start + left.layout.eventCount))
  | .visit _ _ body, start => retained choices body start

def Encloses (callback : Callback) (event : Nat) : Prop :=
  callback.start ≤ event ∧ event < callback.stop

def rowsAt (choices : Choices) (tree : Padded) (start event : Nat) :=
  (selectedRows choices tree start).filter (fun row => row.1 == event)

theorem no_selected_rows_outside_the_positive_layout
    (tree : Padded) (choices : Choices) (start event : Nat)
    (outside : ¬ (start ≤ event ∧ event < start + tree.layout.eventCount)) :
    rowsAt choices tree start event = [] := by
  apply List.filter_eq_nil_iff.mpr
  intro row member
  have range := selected_rows_stay_in_positive_layout choices tree start row member
  have different : row.1 ≠ event := by
    intro equal
    subst event
    exact outside range
  simp [different]

theorem enclosing_callbacks_preserve_the_actual_selected_row
    (tree : Padded) (current alternative : Choices) (start event : Nat)
    (same : ∀ callback ∈ retained current tree start, Encloses callback event →
      alternative callback.identity = current callback.identity) :
    rowsAt alternative tree start event = rowsAt current tree start event := by
  induction tree generalizing start with
  | dormant => rfl
  | atom => rfl
  | seq left right ihl ihr | par left right ihl ihr | more left right ihl ihr =>
      have leftSame : rowsAt alternative left start event = rowsAt current left start event := by
        apply ihl start
        intro callback member enclosing
        exact same callback (by simp [retained, member]) enclosing
      have rightSame : rowsAt alternative right (start + left.layout.eventCount) event =
          rowsAt current right (start + left.layout.eventCount) event := by
        apply ihr (start + left.layout.eventCount)
        intro callback member enclosing
        exact same callback (by simp [retained, member]) enclosing
      simp only [rowsAt] at leftSame rightSame
      simp only [rowsAt, selectedRows, List.filter_append]
      rw [leftSame, rightSame]
  | route identity resolver left right ihl ihr =>
      by_cases inside : start ≤ event ∧
          event < start + (Padded.route identity resolver left right).layout.eventCount
      · let root : Callback := ⟨start,
            start + (Source.route resolver left.layout right.layout).eventCount,
            identity, current identity⟩
        have rootMember : root ∈ retained current (.route identity resolver left right) start := by
          simp [retained, root]
        have rootEncloses : Encloses root event := inside
        have choice : alternative identity = current identity := same root rootMember rootEncloses
        cases arm : current identity
        · simp only [rowsAt, selectedRows, choice, arm]
          apply ihl start
          intro callback member enclosing
          exact same callback (by simp [retained, arm, member]) enclosing
        · simp only [rowsAt, selectedRows, choice, arm]
          apply ihr (start + left.layout.eventCount)
          intro callback member enclosing
          exact same callback (by simp [retained, arm, member]) enclosing
      · rw [no_selected_rows_outside_the_positive_layout _ alternative _ _ inside,
          no_selected_rows_outside_the_positive_layout _ current _ _ inside]
  | visit identity ordinal body ih => exact ih start same

def actorRow (tree : Padded) (choices : Choices) (start : Nat)
    (literal : Nat → Option Pair) (computed : Nat → Pair) (event : Nat) : Option Pair :=
  if (rowsAt choices tree start event).isEmpty then none
  else some ((literal event).getD (computed event))

theorem absent_or_literal_row_is_preserved
    (tree : Padded) (current alternative : Choices) (start event : Nat)
    (literal : Nat → Option Pair) (computedCurrent computedAlternative : Nat → Pair)
    (same : ∀ callback ∈ retained current tree start, Encloses callback event →
      alternative callback.identity = current callback.identity)
    (certified : (rowsAt current tree start event).isEmpty = true ∨
      (literal event).isSome = true) :
    actorRow tree alternative start literal computedAlternative event =
      actorRow tree current start literal computedCurrent event := by
  have selected := enclosing_callbacks_preserve_the_actual_selected_row
    tree current alternative start event same
  rcases certified with absent | fixed
  · simp [actorRow, selected, absent]
  · cases value : literal event with
    | none => simp [value] at fixed
    | some pair => simp [actorRow, selected, value]

theorem located_callbacks_are_the_existing_selection_catalogue
    (tree : Padded) (choices : Choices) (start : Nat) :
    (retained choices tree start).map (fun callback => (callback.identity, callback.arm)) =
      tree.selections choices := by
  induction tree generalizing start with
  | dormant => rfl
  | atom => rfl
  | seq left right ihl ihr | par left right ihl ihr | more left right ihl ihr =>
      simp [retained, Padded.selections, List.map_append, ihl, ihr]
  | route identity resolver left right ihl ihr =>
      cases arm : choices identity <;> simp [retained, Padded.selections, arm, ihl, ihr]
  | visit identity ordinal body ih => exact ih start

theorem retained_callback_has_its_recorded_arm
    (tree : Padded) (choices : Choices) (start : Nat) (callback : Callback)
    (member : callback ∈ retained choices tree start) :
    callback.arm = choices callback.identity := by
  induction tree generalizing start with
  | dormant => simp [retained] at member
  | atom => simp [retained] at member
  | seq left right ihl ihr | par left right ihl ihr | more left right ihl ihr =>
      rcases List.mem_append.mp member with first | second
      · exact ihl start first
      · exact ihr (start + left.layout.eventCount) second
  | route identity resolver left right ihl ihr =>
      cases arm : choices identity <;> simp only [retained, arm, List.mem_cons] at member
      · rcases member with head | tail
        · subst callback; exact arm.symm
        · exact ihl start tail
      · rcases member with head | tail
        · subst callback; exact arm.symm
        · exact ihr (start + left.layout.eventCount) tail
  | visit identity ordinal body ih => exact ih start member

theorem retained_callback_starts_stay_in_the_layout
    (tree : Padded) (choices : Choices) (start : Nat) (callback : Callback)
    (member : callback ∈ retained choices tree start) :
    start ≤ callback.start ∧ callback.start ≤ start + tree.layout.eventCount := by
  induction tree generalizing start with
  | dormant => simp [retained] at member
  | atom => simp [retained] at member
  | seq left right ihl ihr | par left right ihl ihr | more left right ihl ihr =>
      simp only [Padded.layout, Source.eventCount]
      rcases List.mem_append.mp member with first | second
      · have bound := ihl start first; omega
      · have bound := ihr (start + left.layout.eventCount) second; omega
  | route identity resolver left right ihl ihr =>
      simp only [Padded.layout, Source.eventCount]
      cases arm : choices identity <;> simp only [retained, arm, List.mem_cons] at member
      · rcases member with head | tail
        · subst callback; simp
        · have bound := ihl start tail; omega
      · rcases member with head | tail
        · subst callback; simp
        · have bound := ihr (start + left.layout.eventCount) tail; omega
  | visit identity ordinal body ih => exact ih start member

theorem callback_starts_are_nondecreasing
    (tree : Padded) (choices : Choices) (start : Nat) :
    (retained choices tree start).Pairwise (fun first second => first.start ≤ second.start) := by
  induction tree generalizing start with
  | dormant => simp [retained]
  | atom => simp [retained]
  | seq left right ihl ihr | par left right ihl ihr | more left right ihl ihr =>
      apply List.pairwise_append.mpr
      refine ⟨ihl start, ihr (start + left.layout.eventCount), ?_⟩
      intro first firstAt second secondAt
      have firstBound := retained_callback_starts_stay_in_the_layout left choices start first firstAt
      have secondBound := retained_callback_starts_stay_in_the_layout right choices
        (start + left.layout.eventCount) second secondAt
      omega
  | route identity resolver left right ihl ihr =>
      cases arm : choices identity
      · simp only [retained, arm]
        apply List.pairwise_cons.mpr
        refine ⟨?_, ihl start⟩
        intro callback member
        exact (retained_callback_starts_stay_in_the_layout left choices start callback member).1
      · simp only [retained, arm]
        apply List.pairwise_cons.mpr
        refine ⟨?_, ihr (start + left.layout.eventCount)⟩
        intro callback member
        have bound := retained_callback_starts_stay_in_the_layout right choices
          (start + left.layout.eventCount) callback member
        change start ≤ callback.start
        omega
  | visit identity ordinal body ih => exact ih start

theorem a_monotone_callback_filter_is_an_initial_segment
    (callbacks : List Callback) (bound : Nat)
    (ordered : callbacks.Pairwise (fun first second => first.start ≤ second.start)) :
    callbacks.filter (fun callback => decide (callback.start ≤ bound)) =
      callbacks.take (callbacks.filter (fun callback => decide (callback.start ≤ bound))).length := by
  induction callbacks with
  | nil => rfl
  | cons first rest ih =>
      have order := List.pairwise_cons.mp ordered
      by_cases keep : first.start ≤ bound
      · simpa [keep, List.filter_cons] using congrArg (List.cons first) (ih order.2)
      · have empty : rest.filter (fun callback => decide (callback.start ≤ bound)) = [] := by
          apply List.filter_eq_nil_iff.mpr
          intro callback member
          have after := order.1 callback member
          have outside : ¬ callback.start ≤ bound := by omega
          simp [outside]
        simp [keep, empty]

def maximumStart : List Callback → Nat
  | [] => 0
  | callback :: rest => max callback.start (maximumStart rest)

theorem a_member_start_is_bounded (callbacks : List Callback) (callback : Callback)
    (member : callback ∈ callbacks) : callback.start ≤ maximumStart callbacks := by
  induction callbacks with
  | nil => simp at member
  | cons first rest ih =>
      rcases List.mem_cons.mp member with head | tail
      · subst callback; exact Nat.le_max_left _ _
      · exact Nat.le_trans (ih tail) (Nat.le_max_right _ _)

def rowBound (tree : Padded) (choices : Choices) (start event : Nat) : Nat :=
  maximumStart ((retained choices tree start).filter
    (fun callback => decide (callback.start ≤ event ∧ event < callback.stop)))

theorem an_enclosing_callback_is_in_the_row_bound
    (tree : Padded) (choices : Choices) (start event : Nat) (callback : Callback)
    (member : callback ∈ retained choices tree start) (enclosing : Encloses callback event) :
    callback.start ≤ rowBound tree choices start event := by
  apply a_member_start_is_bounded
  exact List.mem_filter.mpr ⟨member, by simpa [Encloses] using enclosing⟩

theorem equal_counted_callback_prefix_preserves_a_certified_row
    (tree : Padded) (current alternative : Choices) (start event bound : Nat)
    (literal : Nat → Option Pair) (computedCurrent computedAlternative : Nat → Pair)
    (enough : rowBound tree current start event ≤ bound)
    (samePrefix : (retained alternative tree start).take
        ((retained current tree start).filter (fun callback => decide (callback.start ≤ bound))).length =
      (retained current tree start).take
        ((retained current tree start).filter (fun callback => decide (callback.start ≤ bound))).length)
    (certified : (rowsAt current tree start event).isEmpty = true ∨
      (literal event).isSome = true) :
    actorRow tree alternative start literal computedAlternative event =
      actorRow tree current start literal computedCurrent event := by
  apply absent_or_literal_row_is_preserved tree current alternative start event literal
    computedCurrent computedAlternative _ certified
  intro callback member enclosing
  have within := Nat.le_trans
    (an_enclosing_callback_is_in_the_row_bound tree current start event callback member enclosing) enough
  have filtered : callback ∈ (retained current tree start).filter
      (fun callback => decide (callback.start ≤ bound)) :=
    List.mem_filter.mpr ⟨member, by simpa using within⟩
  have initial := a_monotone_callback_filter_is_an_initial_segment
    (retained current tree start) bound (callback_starts_are_nondecreasing tree current start)
  rw [initial, ← samePrefix] at filtered
  have alternativeMember := List.mem_of_mem_take filtered
  exact (retained_callback_has_its_recorded_arm tree alternative start callback alternativeMember).symm.trans
    (retained_callback_has_its_recorded_arm tree current start callback member)

/-! A deterministic binary callback program models the existing DFS decoder.
The decoder can force a branch or interpret preferred/flipped search words.
Keeping its first k input words keeps exactly its first k located callbacks. -/

inductive DecisionProgram where
  | done
  | route (site : Callback) (left right : DecisionProgram)

def DecisionProgram.run (decode : Callback → Nat → RouteArm) :
    DecisionProgram → (Nat → Nat) → List Callback
  | .done, _ => []
  | .route site left right, words =>
      let arm := decode site (words 0)
      {site with arm} :: (match arm with
        | .left => left.run decode (fun index => words (index + 1))
        | .right => right.run decode (fun index => words (index + 1)))

def DecisionProgram.trace (choices : Choices) : DecisionProgram → List Callback
  | .done => []
  | .route site left right =>
      let arm := choices site.identity
      {site with arm} :: (match arm with
        | .left => left.trace choices
        | .right => right.trace choices)

def DecisionProgram.Matches (decode : Callback → Nat → RouteArm) (choices : Choices) :
    DecisionProgram → (Nat → Nat) → Prop
  | .done, _ => True
  | .route site left right, words =>
      decode site (words 0) = choices site.identity ∧
        (match choices site.identity with
        | .left => left.Matches decode choices (fun index => words (index + 1))
        | .right => right.Matches decode choices (fun index => words (index + 1)))

theorem matching_callback_run_has_the_recorded_trace
    (program : DecisionProgram) (decode : Callback → Nat → RouteArm)
    (choices : Choices) (words : Nat → Nat)
    (conforms : program.Matches decode choices words) :
    program.run decode words = program.trace choices := by
  induction program generalizing words with
  | done => rfl
  | route site left right ihl ihr =>
      have chosen := conforms.1
      cases arm : choices site.identity
      · have tail := conforms.2
        simp only [arm] at tail
        simp only [DecisionProgram.run, chosen, DecisionProgram.trace, arm]
        rw [ihl _ tail]
      · have tail := conforms.2
        simp only [arm] at tail
        simp only [DecisionProgram.run, chosen, DecisionProgram.trace, arm]
        rw [ihr _ tail]

theorem unchanged_search_words_keep_the_located_callback_prefix
    (program : DecisionProgram) (decode : Callback → Nat → RouteArm)
    (current alternative : Nat → Nat) (count : Nat)
    (same : ∀ index < count, alternative index = current index) :
    (program.run decode alternative).take count = (program.run decode current).take count := by
  induction program generalizing count current alternative with
  | done => rfl
  | route site left right ihl ihr =>
      cases count with
      | zero => simp
      | succ count =>
          have first := same 0 (by omega)
          have tail : ∀ index < count, alternative (index + 1) = current (index + 1) := by
            intro index bound
            exact same (index + 1) (by omega)
          cases arm : decode site (current 0)
          · simp only [DecisionProgram.run, first, arm, List.take_succ_cons]
            rw [ihl _ _ count tail]
          · simp only [DecisionProgram.run, first, arm, List.take_succ_cons]
            rw [ihr _ _ count tail]

def compileChoices : Padded → Nat → DecisionProgram → DecisionProgram
  | .dormant _ _ _, _, continuation | .atom _, _, continuation => continuation
  | .seq left right, start, continuation | .par left right, start, continuation
  | .more left right, start, continuation =>
      compileChoices left start
        (compileChoices right (start + left.layout.eventCount) continuation)
  | .route identity resolver left right, start, continuation =>
      .route ⟨start, start + (Source.route resolver left.layout right.layout).eventCount,
        identity, .left⟩
        (compileChoices left start continuation)
        (compileChoices right (start + left.layout.eventCount) continuation)
  | .visit _ _ body, start, continuation => compileChoices body start continuation

theorem compiled_decisions_are_the_original_located_callbacks
    (tree : Padded) (choices : Choices) (start : Nat) (continuation : DecisionProgram) :
    (compileChoices tree start continuation).trace choices =
      retained choices tree start ++ continuation.trace choices := by
  induction tree generalizing start continuation with
  | dormant => rfl
  | atom => rfl
  | seq left right ihl ihr | par left right ihl ihr | more left right ihl ihr =>
      simp [compileChoices, retained, ihl, ihr, List.append_assoc]
  | route identity resolver left right ihl ihr =>
      cases arm : choices identity <;>
        simp [compileChoices, DecisionProgram.trace, retained, arm, ihl, ihr]
  | visit identity ordinal body ih => exact ih start continuation

theorem unchanged_search_prefix_keeps_the_padded_selection_prefix
    (tree : Padded) (decode : Callback → Nat → RouteArm)
    (current alternative : Choices) (start count : Nat)
    (currentWords alternativeWords : Nat → Nat)
    (currentRun : (compileChoices tree start .done).Matches decode current currentWords)
    (alternativeRun : (compileChoices tree start .done).Matches decode alternative alternativeWords)
    (same : ∀ index < count, alternativeWords index = currentWords index) :
    (retained alternative tree start).take count = (retained current tree start).take count := by
  have prefixSame := unchanged_search_words_keep_the_located_callback_prefix
    (compileChoices tree start .done) decode currentWords alternativeWords count same
  rw [matching_callback_run_has_the_recorded_trace _ _ _ _ alternativeRun,
    matching_callback_run_has_the_recorded_trace _ _ _ _ currentRun,
    compiled_decisions_are_the_original_located_callbacks,
    compiled_decisions_are_the_original_located_callbacks] at prefixSame
  simpa [DecisionProgram.trace] using prefixSame

/-- Boundary-index enumeration need not be callback order. Count the entire
filtered iterator; a prefix or zip of that iterator is not interchangeable. -/
theorem catalogue_permutation_preserves_the_callback_count
    (callbacks catalogue : List Callback) (bound : Nat)
    (sameEntries : catalogue.Perm callbacks) :
    (catalogue.filter (fun callback => decide (callback.start ≤ bound))).length =
      (callbacks.filter (fun callback => decide (callback.start ≤ bound))).length := by
  exact (sameEntries.filter _).length_eq

theorem a_literal_last_write_certificate_rejects_every_matching_prefix
    (tree : Padded) (current alternative : Choices) (start bound : Nat)
    (literal : Nat → Option Pair) (computedCurrent computedAlternative : Nat → Pair)
    (rows : Nat → Row) (earlier suffix : List Nat) (failed : Nat) (pair : Pair)
    (initial failureOwners : Owners) (receiverSide : Bool)
    (reached : ownerFold rows (actorRow tree current start literal computedCurrent)
      earlier initial = some failureOwners)
    (failedRow : actorRow tree current start literal computedCurrent failed = some pair)
    (samePrefix : (retained alternative tree start).take
        ((retained current tree start).filter (fun callback => decide (callback.start ≤ bound))).length =
      (retained current tree start).take
        ((retained current tree start).filter (fun callback => decide (callback.start ≤ bound))).length)
    (certified : ∀ event ∈ failed :: lastWriteSupport rows
        (actorRow tree current start literal computedCurrent)
        (if receiverSide then (rows failed).receiver else (rows failed).sender) earlier.reverse,
      rowBound tree current start event ≤ bound ∧
        ((rowsAt current tree start event).isEmpty = true ∨ (literal event).isSome = true))
    (mismatch : failureOwners
        (if receiverSide then (rows failed).receiver else (rows failed).sender) ≠
      (if receiverSide then pair.2 else pair.1)) :
    ∀ final, ownerFold rows (actorRow tree alternative start literal computedAlternative)
      (earlier ++ failed :: suffix) initial ≠ some final := by
  apply preserved_last_write_and_binding_forbid_success rows
    (actorRow tree current start literal computedCurrent)
    (actorRow tree alternative start literal computedAlternative)
    earlier suffix failed pair initial failureOwners receiverSide reached failedRow
  · have rowCertificate := certified failed (by simp)
    exact equal_counted_callback_prefix_preserves_a_certified_row tree current alternative
      start failed bound literal computedCurrent computedAlternative rowCertificate.1 samePrefix rowCertificate.2
  · intro event member
    have rowCertificate := certified event (by simp [member])
    exact equal_counted_callback_prefix_preserves_a_certified_row tree current alternative
      start event bound literal computedCurrent computedAlternative rowCertificate.1 samePrefix rowCertificate.2
  · exact mismatch

/-! An EmptyVisit error is reached only after the entire selection DFS has
completed. Its witness is the exact immutable proof-leaf child domain, mapped
back to original expanded positions. The domain can be noncontiguous and its
representative error event is not a sufficient absence witness. No actor
value or literal-binding assumption is needed to preserve an absent row. -/

theorem maximum_start_is_bounded_by_all_its_members
    (callbacks : List Callback) (bound : Nat)
    (bounded : ∀ callback ∈ callbacks, callback.start ≤ bound) :
    maximumStart callbacks ≤ bound := by
  induction callbacks with
  | nil => simp [maximumStart]
  | cons first rest ih =>
      apply Nat.max_le.mpr
      refine ⟨bounded first (by simp), ih ?_⟩
      intro callback member
      exact bounded callback (by simp [member])

def domainBound (tree : Padded) (choices : Choices) (start : Nat)
    (domain : List Nat) : Nat :=
  maximumStart ((retained choices tree start).filter (fun callback =>
    domain.any (fun event => decide (callback.start ≤ event ∧ event < callback.stop))))

theorem every_domain_row_has_its_enclosing_callbacks_in_the_domain_bound
    (tree : Padded) (choices : Choices) (start : Nat)
    (domain : List Nat) (event : Nat) (member : event ∈ domain) :
    rowBound tree choices start event ≤ domainBound tree choices start domain := by
  apply maximum_start_is_bounded_by_all_its_members
  intro callback callbackAt
  have enclosed := List.mem_filter.mp callbackAt
  apply a_member_start_is_bounded
  apply List.mem_filter.mpr
  refine ⟨enclosed.1, ?_⟩
  apply List.any_eq_true.mpr
  exact ⟨event, member, enclosed.2⟩

theorem an_absent_completed_actor_row_is_structurally_absent
    (tree : Padded) (choices : Choices) (start event : Nat)
    (literal : Nat → Option Pair) (computed : Nat → Pair) :
    actorRow tree choices start literal computed event = none ↔
      (rowsAt choices tree start event).isEmpty = true := by
  cases absent : (rowsAt choices tree start event).isEmpty <;>
    simp [actorRow, absent]

theorem an_empty_domain_stays_empty_with_its_counted_callback_prefix
    (tree : Padded) (current alternative : Choices) (start : Nat)
    (domain : List Nat) (literal : Nat → Option Pair)
    (computedCurrent computedAlternative : Nat → Pair)
    (empty : ∀ event ∈ domain,
      actorRow tree current start literal computedCurrent event = none)
    (samePrefix : (retained alternative tree start).take
        ((retained current tree start).filter (fun callback =>
          decide (callback.start ≤ domainBound tree current start domain))).length =
      (retained current tree start).take
        ((retained current tree start).filter (fun callback =>
          decide (callback.start ≤ domainBound tree current start domain))).length) :
    ∀ event ∈ domain,
      actorRow tree alternative start literal computedAlternative event = none := by
  intro event member
  have same := equal_counted_callback_prefix_preserves_a_certified_row
    tree current alternative start event (domainBound tree current start domain)
    literal computedCurrent computedAlternative
    (every_domain_row_has_its_enclosing_callbacks_in_the_domain_bound
      tree current start domain event member)
    samePrefix
    (Or.inl ((an_absent_completed_actor_row_is_structurally_absent
      tree current start event literal computedCurrent).mp (empty event member)))
  rw [same]
  exact empty event member

/-- The unchanged post-DFS guard requires a selected operation in every
immutable added-child domain before running any remaining selector checks. -/
def afterAdditionalCheck {Result : Type} (domains : List (List Nat))
    (actors : Actors) (remaining : Option Result) : Option Result :=
  if domains.all (fun domain => domain.any (fun event => (actors event).isSome))
  then remaining else none

theorem an_empty_domain_rejects_the_original_additional_visit_guard
    {Result : Type} (domains : List (List Nat)) (domain : List Nat)
    (actors : Actors) (remaining : Option Result)
    (examined : domain ∈ domains)
    (empty : ∀ event ∈ domain, actors event = none) :
    afterAdditionalCheck domains actors remaining = none := by
  by_cases accepted : domains.all
      (fun domain => domain.any (fun event => (actors event).isSome)) = true
  · have nonempty := List.all_eq_true.mp accepted domain examined
    obtain ⟨event, member, selected⟩ := List.any_eq_true.mp nonempty
    simp [empty event member] at selected
  · simp [afterAdditionalCheck, accepted]

theorem a_completed_empty_domain_certificate_forbids_selection_success
    {Result : Type} (tree : Padded) (current alternative : Choices) (start : Nat)
    (domains : List (List Nat)) (domain : List Nat)
    (literal : Nat → Option Pair) (computedCurrent computedAlternative : Nat → Pair)
    (remaining : Option Result) (examined : domain ∈ domains)
    (empty : ∀ event ∈ domain,
      actorRow tree current start literal computedCurrent event = none)
    (samePrefix : (retained alternative tree start).take
        ((retained current tree start).filter (fun callback =>
          decide (callback.start ≤ domainBound tree current start domain))).length =
      (retained current tree start).take
        ((retained current tree start).filter (fun callback =>
          decide (callback.start ≤ domainBound tree current start domain))).length) :
    afterAdditionalCheck domains
      (actorRow tree alternative start literal computedAlternative) remaining = none := by
  apply an_empty_domain_rejects_the_original_additional_visit_guard
    domains domain _ remaining examined
  exact an_empty_domain_stays_empty_with_its_counted_callback_prefix
    tree current alternative start domain literal computedCurrent computedAlternative empty samePrefix

theorem unchanged_search_words_preserve_an_empty_additional_domain
    {Result : Type} (tree : Padded) (decode : Callback → Nat → RouteArm)
    (current alternative : Choices) (start : Nat)
    (domains : List (List Nat)) (domain : List Nat)
    (literal : Nat → Option Pair) (computedCurrent computedAlternative : Nat → Pair)
    (currentWords alternativeWords : Nat → Nat) (remaining : Option Result)
    (currentRun : (compileChoices tree start .done).Matches decode current currentWords)
    (alternativeRun : (compileChoices tree start .done).Matches decode alternative alternativeWords)
    (examined : domain ∈ domains)
    (empty : ∀ event ∈ domain,
      actorRow tree current start literal computedCurrent event = none)
    (same : ∀ index < ((retained current tree start).filter (fun callback =>
        decide (callback.start ≤ domainBound tree current start domain))).length,
      alternativeWords index = currentWords index) :
    afterAdditionalCheck domains
      (actorRow tree alternative start literal computedAlternative) remaining = none := by
  apply a_completed_empty_domain_certificate_forbids_selection_success
    tree current alternative start domains domain literal computedCurrent computedAlternative
    remaining examined empty
  exact unchanged_search_prefix_keeps_the_padded_selection_prefix
    tree decode current alternative start _ currentWords alternativeWords
    currentRun alternativeRun same

/-- The direct More case is the existing nullable canonicality condition.
Native grafts use the same added-child nonemptiness guard on their exact
proof-leaf domain; no contiguous expanded interval is assumed above. -/
theorem empty_selected_rows_forbid_a_canonical_extra_visit
    (choices : Choices) (earlier body : Padded) (scope : Instance)
    (ordinal start : Nat) (empty : selectedRows choices body start = []) :
    ¬ (Padded.more earlier (.visit scope ordinal body)).Canonical choices := by
  intro canonical
  apply canonical_more_cannot_add_a_zero_only_visit choices earlier body scope ordinal canonical
  rw [← selected_rows_are_exactly_semantic_erasure choices body start, empty]
  rfl

theorem a_rejected_candidate_block_has_no_first_success
    {Candidate Result : Type} (check : Candidate → Option Result) (block : List Candidate)
    (rejected : ∀ candidate ∈ block, check candidate = none) :
    block.findSome? check = none := by
  induction block with
  | nil => rfl
  | cons candidate rest ih =>
      have head := rejected candidate (by simp)
      have tail : ∀ candidate ∈ rest, check candidate = none := by
        intro next member
        exact rejected next (by simp [member])
      simpa [head] using ih tail

/-- Skipping the dead subtree keeps the same first accepted alternative,
including the none result, while preserving the order of every survivor. -/
theorem skipping_a_certified_block_preserves_the_exhaustive_result
    {Candidate Result : Type} (check : Candidate → Option Result)
    (visited block remaining : List Candidate)
    (rejected : ∀ candidate ∈ block, check candidate = none) :
    (visited ++ block ++ remaining).findSome? check =
      (visited ++ remaining).findSome? check := by
  rw [List.findSome?_append, List.findSome?_append,
    a_rejected_candidate_block_has_no_first_success check block rejected]
  simp [List.findSome?_append]

/-! A necessary ownership filter before enumerating complete paths. The
abstract fold includes every potential loan in the same immutable weave order.
`none` means unknown, not absence and not an unowned resource. The concrete
fallible checker, including every source/parallel/cut/readiness check, remains
mandatory. Only a literal row impossible in every successful alternative is
removed from the existing necessary leaf predicate. -/

abbrev Knowledge := Nat → Option Nat

def Approximates (known : Knowledge) (owners : Owners) : Prop :=
  ∀ role actor, known role = some actor → owners role = actor

inductive Presence where
  | absent
  | mandatory
  | optional
  deriving DecidableEq

def PresenceMatches : Presence → Option Pair → Prop
  | .absent, actual => actual = none
  | .mandatory, actual => actual.isSome = true
  | .optional, _ => True

def writeKnowledge (known : Knowledge) (role : Nat) (value : Option Nat) : Knowledge :=
  fun other => if other = role then value else known other

def commonKnowledge (first second : Option Nat) : Option Nat :=
  if first = second then first else none

theorem common_knowledge_covers_both_possibilities
    (first second : Option Nat) (value : Nat)
    (same : commonKnowledge first second = some value) :
    first = some value ∧ second = some value := by
  unfold commonKnowledge at same
  split at same
  · rename_i equal
    exact ⟨same, equal.symm.trans same⟩
  · cases same

def abstractStep (row : Row) (presence : Presence)
    (receiver : Option Nat) (known : Knowledge) : Knowledge :=
  match presence, row.loan with
  | .absent, _ | _, none => known
  | .mandatory, some role => writeKnowledge known role receiver
  | .optional, some role =>
      writeKnowledge known role (commonKnowledge (known role) receiver)

def abstractFold (rows : Nat → Row) (presence : Nat → Presence)
    (receiver : Nat → Option Nat) : List Nat → Knowledge → Knowledge
  | [], known => known
  | event :: rest, known => abstractFold rows presence receiver rest
      (abstractStep (rows event) (presence event) (receiver event) known)

theorem successful_step_preserves_known_owners
    (rows : Nat → Row) (actors : Actors) (event : Nat)
    (presence : Presence) (receiver : Option Nat)
    (known : Knowledge) (before after : Owners)
    (approx : Approximates known before)
    (present : PresenceMatches presence (actors event))
    (literalReceiver : ∀ pair value, actors event = some pair →
      receiver = some value → pair.2 = value)
    (success : ownerStep (rows event) (actors event) before = some after) :
    Approximates (abstractStep (rows event) presence receiver known) after := by
  intro role value retainedValue
  have actual := successful_step_has_the_projected_owner rows actors event role before after success
  rw [actual]
  cases presence with
  | absent =>
      have absent : actors event = none := present
      simpa [abstractStep, receiverWrite, absent] using approx role value retainedValue
  | mandatory =>
      cases loan : (rows event).loan with
      | none =>
          simp only [abstractStep, loan] at retainedValue
          simpa [receiverWrite, loan] using approx role value retainedValue
      | some resource =>
          by_cases same : role = resource
          · subst role
            have receive : receiver = some value := by
              simpa [abstractStep, loan, writeKnowledge] using retainedValue
            cases selected : actors event with
            | none => simp [PresenceMatches, selected] at present
            | some pair =>
                have literal := literalReceiver pair value selected receive
                simpa [receiverWrite, loan, selected] using literal
          · have old : known role = some value := by
              simpa [abstractStep, loan, writeKnowledge, same] using retainedValue
            simpa [receiverWrite, loan, Ne.symm same] using approx role value old
  | optional =>
      cases loan : (rows event).loan with
      | none =>
          simp only [abstractStep, loan] at retainedValue
          simpa [receiverWrite, loan] using approx role value retainedValue
      | some resource =>
          by_cases same : role = resource
          · subst role
            have joint : commonKnowledge (known resource) receiver = some value := by
              simpa [abstractStep, loan, writeKnowledge] using retainedValue
            obtain ⟨old, receive⟩ := common_knowledge_covers_both_possibilities _ _ _ joint
            cases selected : actors event with
            | none =>
                simpa [receiverWrite, loan, selected] using approx resource value old
            | some pair =>
                have literal := literalReceiver pair value selected receive
                simpa [receiverWrite, loan, selected] using literal
          · have old : known role = some value := by
              simpa [abstractStep, loan, writeKnowledge, same] using retainedValue
            simpa [receiverWrite, loan, Ne.symm same] using approx role value old

theorem successful_fold_preserves_known_owners
    (rows : Nat → Row) (actors : Actors) (presence : Nat → Presence)
    (receiver : Nat → Option Nat) (events : List Nat)
    (known : Knowledge) (before after : Owners)
    (present : ∀ event, PresenceMatches (presence event) (actors event))
    (literalReceiver : ∀ event pair value, actors event = some pair →
      receiver event = some value → pair.2 = value)
    (approx : Approximates known before)
    (success : ownerFold rows actors events before = some after) :
    Approximates (abstractFold rows presence receiver events known) after := by
  induction events generalizing known before with
  | nil =>
      simp only [ownerFold, Option.some.injEq] at success
      subst after
      exact approx
  | cons event rest ih =>
      cases step : ownerStep (rows event) (actors event) before with
      | none => simp [ownerFold, step] at success
      | some next =>
          have tail : ownerFold rows actors rest next = some after := by
            simpa [ownerFold, step] using success
          exact ih _ next
            (successful_step_preserves_known_owners rows actors event
              (presence event) (receiver event) known before next approx
              (present event) (literalReceiver event) step) tail

theorem a_known_literal_mismatch_forces_absence_in_every_successful_fold
    (rows : Nat → Row) (actors : Actors) (presence : Nat → Presence)
    (receiver : Nat → Option Nat) (earlier suffix : List Nat)
    (event : Nat) (pair : Pair) (value : Nat) (receiverSide : Bool)
    (known : Knowledge) (initial final : Owners)
    (present : ∀ event, PresenceMatches (presence event) (actors event))
    (literalReceiver : ∀ event pair value, actors event = some pair →
      receiver event = some value → pair.2 = value)
    (literalRow : ∀ actual, actors event = some actual → actual = pair)
    (approx : Approximates known initial)
    (retainedValue : abstractFold rows presence receiver earlier known
        (if receiverSide then (rows event).receiver else (rows event).sender) = some value)
    (mismatch : value ≠ if receiverSide then pair.2 else pair.1)
    (success : ownerFold rows actors (earlier ++ event :: suffix) initial = some final) :
    actors event = none := by
  cases selected : actors event with
  | none => rfl
  | some actual =>
      have equal := literalRow actual selected
      subst actual
      obtain ⟨middle, first, tail⟩ :=
        successful_fold_splits rows actors earlier (event :: suffix) initial final success
      have approximation := successful_fold_preserves_known_owners
        rows actors presence receiver earlier known initial middle present literalReceiver approx first
      have owner := approximation _ value retainedValue
      cases step : ownerStep (rows event) (actors event) middle with
      | none => simp [ownerFold, step] at tail
      | some next =>
          have binding := successful_step_checks_both_actors (rows event) pair middle next
            (by simpa [selected] using step)
          exfalso
          apply mismatch
          cases receiverSide <;> simp only [Bool.false_eq_true, if_false, if_true] at owner ⊢
          · exact owner.symm.trans binding.1
          · exact owner.symm.trans binding.2

theorem no_retained_ancestor_preserves_selected_rows
    (tree : Padded) (current alternative : Choices) (start event : Nat)
    (none : ∀ callback ∈ retained current tree start, ¬ Encloses callback event) :
    rowsAt alternative tree start event = rowsAt current tree start event := by
  apply enclosing_callbacks_preserve_the_actual_selected_row tree current alternative start event
  intro callback member enclosing
  exact False.elim (none callback member enclosing)

instance enclosingDecidable (callback : Callback) (event : Nat) :
    Decidable (Encloses callback event) :=
  inferInstanceAs (Decidable (callback.start ≤ event ∧ event < callback.stop))

def sourcePresence (tree : Padded) (current : Choices) (start event : Nat) : Presence :=
  if (retained current tree start).any (fun callback => decide (Encloses callback event)) then
    .optional
  else if (rowsAt current tree start event).isEmpty then .absent else .mandatory

theorem the_complete_current_catalogue_classifies_all_alternative_presences
    (tree : Padded) (current alternative : Choices) (start event : Nat)
    (literal : Nat → Option Pair) (computed : Nat → Pair) :
    PresenceMatches (sourcePresence tree current start event)
      (actorRow tree alternative start literal computed event) := by
  by_cases enclosing : (retained current tree start).any
      (fun callback => decide (Encloses callback event)) = true
  · simp [sourcePresence, enclosing, PresenceMatches]
  · have none : ∀ callback ∈ retained current tree start, ¬ Encloses callback event := by
      intro callback member inside
      apply enclosing
      exact List.any_eq_true.mpr ⟨callback, member, by simpa using inside⟩
    have same := no_retained_ancestor_preserves_selected_rows tree current alternative start event none
    by_cases empty : (rowsAt current tree start event).isEmpty = true
    · simp [sourcePresence, enclosing, empty, PresenceMatches, actorRow, same]
    · simp [sourcePresence, enclosing, empty, PresenceMatches, actorRow, same]

theorem a_selected_literal_actor_row_has_its_fixed_pair
    (tree : Padded) (choices : Choices) (start event : Nat)
    (literal : Nat → Option Pair) (computed : Nat → Pair) (actual fixed : Pair)
    (selected : actorRow tree choices start literal computed event = some actual)
    (fixedRow : literal event = some fixed) : actual = fixed := by
  by_cases empty : (rowsAt choices tree start event).isEmpty = true
  · simp [actorRow, empty] at selected
  · simpa [actorRow, empty, fixedRow] using selected.symm

theorem padded_literal_receivers_match_all_successful_selected_rows
    (tree : Padded) (choices : Choices) (start : Nat)
    (literal : Nat → Option Pair) (computed : Nat → Pair)
    (event : Nat) (pair : Pair) (value : Nat)
    (selected : actorRow tree choices start literal computed event = some pair)
    (receiver : (literal event).map Prod.snd = some value) : pair.2 = value := by
  cases fixed : literal event with
  | none => simp [fixed] at receiver
  | some actual =>
      have equal := a_selected_literal_actor_row_has_its_fixed_pair
        tree choices start event literal computed pair actual selected fixed
      simpa [fixed, equal] using receiver

/-- This specialization discharges presence and literal-receiver premises
from the existing padded source, rather than assuming them for each candidate.
The initial issuance and woven event order are the same for every alternative. -/
theorem a_padded_source_known_mismatch_excludes_the_row_in_all_successful_alternatives
    (tree : Padded) (current alternative : Choices) (start : Nat)
    (rows : Nat → Row) (literal : Nat → Option Pair) (computed : Nat → Pair)
    (earlier suffix : List Nat) (event : Nat) (pair : Pair)
    (value : Nat) (receiverSide : Bool) (initial final : Owners)
    (fixedRow : literal event = some pair)
    (retainedValue : abstractFold rows (sourcePresence tree current start)
        (fun entry => (literal entry).map Prod.snd) earlier (fun role => some (initial role))
        (if receiverSide then (rows event).receiver else (rows event).sender) = some value)
    (mismatch : value ≠ if receiverSide then pair.2 else pair.1)
    (success : ownerFold rows (actorRow tree alternative start literal computed)
        (earlier ++ event :: suffix) initial = some final) :
    actorRow tree alternative start literal computed event = none := by
  apply a_known_literal_mismatch_forces_absence_in_every_successful_fold
    rows (actorRow tree alternative start literal computed)
    (sourcePresence tree current start) (fun entry => (literal entry).map Prod.snd)
    earlier suffix event pair value receiverSide (fun role => some (initial role))
    initial final
  · intro entry
    exact the_complete_current_catalogue_classifies_all_alternative_presences
      tree current alternative start entry literal computed
  · intro entry actual receiver selected fixed
    exact padded_literal_receivers_match_all_successful_selected_rows
      tree alternative start literal computed entry actual receiver selected fixed
  · intro actual selected
    exact a_selected_literal_actor_row_has_its_fixed_pair
      tree alternative start event literal computed actual pair selected fixedRow
  · intro role actor same
    exact Option.some.inj same
  · exact retainedValue
  · exact mismatch
  · exact success

/-- A leaf already impossible under the fallible woven checker may be conjoined
with the existing necessary predicate. No surviving success loses a leaf. -/
theorem excluding_impossible_leaves_preserves_every_successful_selection
    (actors : Actors) (necessary impossible : Nat → Prop)
    (oldNecessary : ∀ event pair, actors event = some pair → necessary event)
    (rejected : ∀ event, impossible event → actors event = none) :
    ∀ event pair, actors event = some pair → necessary event ∧ ¬ impossible event := by
  intro event pair selected
  refine ⟨oldNecessary event pair selected, ?_⟩
  intro impossibleHere
  have absent := rejected event impossibleHere
  rw [selected] at absent
  cases absent

/-! Closed necessary domains can remove a source callback from the optional
coverage only if they permit exactly its current arm. Admission quantifies
over callbacks actually visited by the alternative. Inactive choice values
are deliberately unconstrained, as in the native callback traversal. -/

abbrev Allowed := Nat → Nat → RouteArm → Bool

def opposite : RouteArm → RouteArm
  | .left => .right
  | .right => .left

def forcedSame (allowed : Allowed) (callback : Callback) : Bool :=
  allowed callback.start callback.stop callback.arm &&
    !(allowed callback.start callback.stop (opposite callback.arm))

def DomainAdmitted (allowed : Allowed) (tree : Padded) (choices : Choices)
    (start : Nat) : Prop :=
  ∀ callback ∈ retained choices tree start,
    allowed callback.start callback.stop callback.arm = true

theorem a_forced_current_arm_is_the_only_admitted_arm
    (permit : RouteArm → Bool) (current alternative : RouteArm)
    (forced : (permit current && !(permit (opposite current))) = true)
    (admitted : permit alternative = true) : alternative = current := by
  cases current <;> cases alternative <;> simp_all [opposite]

theorem only_forced_enclosing_callbacks_preserve_the_selected_row
    (allowed : Allowed) (tree : Padded) (current alternative : Choices)
    (start event : Nat)
    (admitted : DomainAdmitted allowed tree alternative start)
    (forced : ∀ callback ∈ retained current tree start, Encloses callback event →
      forcedSame allowed callback = true) :
    rowsAt alternative tree start event = rowsAt current tree start event := by
  induction tree generalizing start with
  | dormant => rfl
  | atom => rfl
  | seq left right ihl ihr | par left right ihl ihr | more left right ihl ihr =>
      have leftSame : rowsAt alternative left start event = rowsAt current left start event := by
        apply ihl start
        · intro callback member
          exact admitted callback (by simp [retained, member])
        · intro callback member enclosing
          exact forced callback (by simp [retained, member]) enclosing
      have rightSame : rowsAt alternative right (start + left.layout.eventCount) event =
          rowsAt current right (start + left.layout.eventCount) event := by
        apply ihr (start + left.layout.eventCount)
        · intro callback member
          exact admitted callback (by simp [retained, member])
        · intro callback member enclosing
          exact forced callback (by simp [retained, member]) enclosing
      simp only [rowsAt] at leftSame rightSame
      simp only [rowsAt, selectedRows, List.filter_append]
      rw [leftSame, rightSame]
  | route identity resolver left right ihl ihr =>
      by_cases inside : start ≤ event ∧
          event < start + (Padded.route identity resolver left right).layout.eventCount
      · let root : Callback := ⟨start,
            start + (Source.route resolver left.layout right.layout).eventCount,
            identity, current identity⟩
        have rootMember : root ∈ retained current (.route identity resolver left right) start := by
          simp [retained, root]
        have rootForced : forcedSame allowed root = true := forced root rootMember inside
        have alternativeAllowed : allowed root.start root.stop (alternative identity) = true := by
          exact admitted ⟨root.start, root.stop, identity, alternative identity⟩
            (by simp [retained, root])
        have choice : alternative identity = current identity :=
          a_forced_current_arm_is_the_only_admitted_arm
            (allowed root.start root.stop) (current identity) (alternative identity)
            rootForced alternativeAllowed
        cases arm : current identity
        · simp only [rowsAt, selectedRows, choice, arm]
          apply ihl start
          · intro callback member
            exact admitted callback (by simp [retained, choice, arm, member])
          · intro callback member enclosing
            exact forced callback (by simp [retained, arm, member]) enclosing
        · simp only [rowsAt, selectedRows, choice, arm]
          apply ihr (start + left.layout.eventCount)
          · intro callback member
            exact admitted callback (by simp [retained, choice, arm, member])
          · intro callback member enclosing
            exact forced callback (by simp [retained, arm, member]) enclosing
      · rw [no_selected_rows_outside_the_positive_layout _ alternative _ _ inside,
          no_selected_rows_outside_the_positive_layout _ current _ _ inside]
  | visit identity ordinal body ih => exact ih start admitted forced

def conditionalCallbacks (allowed : Allowed) (tree : Padded) (current : Choices)
    (start : Nat) : List Callback :=
  (retained current tree start).filter (fun callback => !(forcedSame allowed callback))

def domainPresence (allowed : Allowed) (tree : Padded) (current : Choices)
    (start event : Nat) : Presence :=
  if (conditionalCallbacks allowed tree current start).any
      (fun callback => decide (Encloses callback event)) then .optional
  else if (rowsAt current tree start event).isEmpty then .absent else .mandatory

theorem the_filtered_catalogue_classifies_all_domain_admitted_presences
    (allowed : Allowed) (tree : Padded) (current alternative : Choices) (start event : Nat)
    (literal : Nat → Option Pair) (computed : Nat → Pair)
    (admitted : DomainAdmitted allowed tree alternative start) :
    PresenceMatches (domainPresence allowed tree current start event)
      (actorRow tree alternative start literal computed event) := by
  by_cases enclosing : (conditionalCallbacks allowed tree current start).any
      (fun callback => decide (Encloses callback event)) = true
  · simp [domainPresence, enclosing, PresenceMatches]
  · have forced : ∀ callback ∈ retained current tree start, Encloses callback event →
        forcedSame allowed callback = true := by
      intro callback member inside
      by_cases isForced : forcedSame allowed callback = true
      · exact isForced
      · exfalso
        apply enclosing
        apply List.any_eq_true.mpr
        refine ⟨callback, ?_, by simpa using inside⟩
        simp [conditionalCallbacks, member, isForced]
    have same := only_forced_enclosing_callbacks_preserve_the_selected_row
      allowed tree current alternative start event admitted forced
    by_cases empty : (rowsAt current tree start event).isEmpty = true
    · simp [domainPresence, enclosing, empty, PresenceMatches, actorRow, same]
    · simp [domainPresence, enclosing, empty, PresenceMatches, actorRow, same]

theorem a_domain_known_mismatch_excludes_the_row_in_every_admitted_success
    (allowed : Allowed) (tree : Padded) (current alternative : Choices) (start : Nat)
    (rows : Nat → Row) (literal : Nat → Option Pair) (computed : Nat → Pair)
    (earlier suffix : List Nat) (event : Nat) (pair : Pair)
    (value : Nat) (receiverSide : Bool) (initial final : Owners)
    (admitted : DomainAdmitted allowed tree alternative start)
    (fixedRow : literal event = some pair)
    (retainedValue : abstractFold rows (domainPresence allowed tree current start)
        (fun entry => (literal entry).map Prod.snd) earlier (fun role => some (initial role))
        (if receiverSide then (rows event).receiver else (rows event).sender) = some value)
    (mismatch : value ≠ if receiverSide then pair.2 else pair.1)
    (success : ownerFold rows (actorRow tree alternative start literal computed)
        (earlier ++ event :: suffix) initial = some final) :
    actorRow tree alternative start literal computed event = none := by
  apply a_known_literal_mismatch_forces_absence_in_every_successful_fold
    rows (actorRow tree alternative start literal computed)
    (domainPresence allowed tree current start) (fun entry => (literal entry).map Prod.snd)
    earlier suffix event pair value receiverSide (fun role => some (initial role))
    initial final
  · intro entry
    exact the_filtered_catalogue_classifies_all_domain_admitted_presences
      allowed tree current alternative start entry literal computed admitted
  · intro entry actual receiver selected fixed
    exact padded_literal_receivers_match_all_successful_selected_rows
      tree alternative start literal computed entry actual receiver selected fixed
  · intro actual selected
    exact a_selected_literal_actor_row_has_its_fixed_pair
      tree alternative start event literal computed actual pair selected fixedRow
  · intro role actor same
    exact Option.some.inj same
  · exact retainedValue
  · exact mismatch
  · exact success

/-! The propagation recomputes a necessary predicate, never the final selector.
These are the original seq/par/more conjunction and route disjunction equations,
now intersected with previously completed arm permissions. -/

def necessaryViable (allowed : Allowed) (leaf : Nat → Bool) : Padded → Nat → Bool
  | .dormant _ _ _, _ => true
  | .atom _, start => leaf start
  | .seq left right, start | .par left right, start | .more left right, start =>
      necessaryViable allowed leaf left start &&
        necessaryViable allowed leaf right (start + left.layout.eventCount)
  | .route _ resolver left right, start =>
      let stop := start + (Source.route resolver left.layout right.layout).eventCount
      (allowed start stop .left && necessaryViable allowed leaf left start) ||
        (allowed start stop .right &&
          necessaryViable allowed leaf right (start + left.layout.eventCount))
  | .visit _ _ body, start => necessaryViable allowed leaf body start

theorem every_admitted_selection_with_necessary_leaves_is_viable
    (allowed : Allowed) (leaf : Nat → Bool) (tree : Padded) (choices : Choices) (start : Nat)
    (admitted : DomainAdmitted allowed tree choices start)
    (leaves : ∀ row ∈ selectedRows choices tree start, leaf row.1 = true) :
    necessaryViable allowed leaf tree start = true := by
  induction tree generalizing start with
  | dormant => rfl
  | atom occurrence =>
      exact leaves (start, occurrence) (by simp [selectedRows])
  | seq left right ihl ihr | par left right ihl ihr | more left right ihl ihr =>
      have first : necessaryViable allowed leaf left start = true := by
        apply ihl start
        · intro callback member
          exact admitted callback (by simp [retained, member])
        · intro row member
          exact leaves row (by simp [selectedRows, member])
      have second : necessaryViable allowed leaf right (start + left.layout.eventCount) = true := by
        apply ihr (start + left.layout.eventCount)
        · intro callback member
          exact admitted callback (by simp [retained, member])
        · intro row member
          exact leaves row (by simp [selectedRows, member])
      simp [necessaryViable, first, second]
  | route identity resolver left right ihl ihr =>
      have permit := admitted
        ⟨start, start + (Source.route resolver left.layout right.layout).eventCount,
          identity, choices identity⟩ (by simp [retained])
      cases arm : choices identity
      · have child : necessaryViable allowed leaf left start = true := by
          apply ihl start
          · intro callback member
            exact admitted callback (by simp [retained, arm, member])
          · intro row member
            exact leaves row (by simpa [selectedRows, arm] using member)
        simp [arm] at permit
        simp [necessaryViable, child, permit]
      · have child : necessaryViable allowed leaf right (start + left.layout.eventCount) = true := by
          apply ihr (start + left.layout.eventCount)
          · intro callback member
            exact admitted callback (by simp [retained, arm, member])
          · intro row member
            exact leaves row (by simpa [selectedRows, arm] using member)
        simp [arm] at permit
        simp [necessaryViable, child, permit]
  | visit identity ordinal body ih => exact ih start admitted leaves

def intersectDomains (old fresh : Allowed) : Allowed :=
  fun start stop arm => old start stop arm && fresh start stop arm

theorem domain_intersection_preserves_exactly_the_joint_admitted_selections
    (old fresh : Allowed) (tree : Padded) (choices : Choices) (start : Nat) :
    DomainAdmitted (intersectDomains old fresh) tree choices start ↔
      DomainAdmitted old tree choices start ∧ DomainAdmitted fresh tree choices start := by
  constructor
  · intro admitted
    constructor
    · intro callback member
      exact (Bool.and_eq_true_iff.mp (admitted callback member)).1
    · intro callback member
      exact (Bool.and_eq_true_iff.mp (admitted callback member)).2
  · rintro ⟨oldAdmitted, freshAdmitted⟩ callback member
    exact Bool.and_eq_true_iff.mpr ⟨oldAdmitted callback member, freshAdmitted callback member⟩

/-! The per-child bridge is stronger than a true root result. At each located
route, every permitted viable child keeps its arm. A recomputed arm is the
conjunction of its old permission and child viability; an unvisited boundary
retains its old word. Both satisfy this relation. Existing fixed/query/commit
requirements belong to the necessary input permissions and leaf predicate;
their unchanged native correspondence is not an additional conclusion here. -/

def NecessaryPropagation (old fresh : Allowed) (leaf : Nat → Bool) : Padded → Nat → Prop
  | .dormant _ _ _, _ | .atom _, _ => True
  | .seq left right, start | .par left right, start | .more left right, start =>
      NecessaryPropagation old fresh leaf left start ∧
        NecessaryPropagation old fresh leaf right (start + left.layout.eventCount)
  | .route _ resolver left right, start =>
      let stop := start + (Source.route resolver left.layout right.layout).eventCount
      (old start stop .left = true → necessaryViable old leaf left start = true →
        fresh start stop .left = true) ∧
      (old start stop .right = true →
        necessaryViable old leaf right (start + left.layout.eventCount) = true →
        fresh start stop .right = true) ∧
      NecessaryPropagation old fresh leaf left start ∧
      NecessaryPropagation old fresh leaf right (start + left.layout.eventCount)
  | .visit _ _ body, start => NecessaryPropagation old fresh leaf body start

theorem recomputing_a_child_mask_keeps_its_permitted_viable_arm
    (old viable : Bool) (permitted : old = true) (possible : viable = true) :
    (old && viable) = true := by simp [permitted, possible]

theorem propagation_preserves_each_visited_callback_of_a_successful_selection
    (old fresh : Allowed) (leaf : Nat → Bool) (tree : Padded) (choices : Choices) (start : Nat)
    (propagated : NecessaryPropagation old fresh leaf tree start)
    (admitted : DomainAdmitted old tree choices start)
    (leaves : ∀ row ∈ selectedRows choices tree start, leaf row.1 = true) :
    DomainAdmitted fresh tree choices start := by
  induction tree generalizing start with
  | dormant => intro callback member; simp [retained] at member
  | atom => intro callback member; simp [retained] at member
  | seq left right ihl ihr | par left right ihl ihr | more left right ihl ihr =>
      have first : DomainAdmitted fresh left choices start := by
        apply ihl start propagated.1
        · intro callback member
          exact admitted callback (by simp [retained, member])
        · intro row member
          exact leaves row (by simp [selectedRows, member])
      have second : DomainAdmitted fresh right choices (start + left.layout.eventCount) := by
        apply ihr (start + left.layout.eventCount) propagated.2
        · intro callback member
          exact admitted callback (by simp [retained, member])
        · intro row member
          exact leaves row (by simp [selectedRows, member])
      intro callback member
      rcases List.mem_append.mp member with leftMember | rightMember
      · exact first callback leftMember
      · exact second callback rightMember
  | route identity resolver left right ihl ihr =>
      have permit := admitted
        ⟨start, start + (Source.route resolver left.layout right.layout).eventCount,
          identity, choices identity⟩ (by simp [retained])
      cases arm : choices identity
      · have childAdmitted : DomainAdmitted old left choices start := by
          intro callback member
          exact admitted callback (by simp [retained, arm, member])
        have childLeaves : ∀ row ∈ selectedRows choices left start, leaf row.1 = true := by
          intro row member
          exact leaves row (by simpa [selectedRows, arm] using member)
        have childViable := every_admitted_selection_with_necessary_leaves_is_viable
          old leaf left choices start childAdmitted childLeaves
        have childFresh := ihl start propagated.2.2.1 childAdmitted childLeaves
        have rootFresh := propagated.1 (by simpa [arm] using permit) childViable
        intro callback member
        simp only [retained, arm, List.mem_cons] at member
        rcases member with head | tail
        · subst callback; exact rootFresh
        · exact childFresh callback tail
      · have childAdmitted : DomainAdmitted old right choices (start + left.layout.eventCount) := by
          intro callback member
          exact admitted callback (by simp [retained, arm, member])
        have childLeaves : ∀ row ∈ selectedRows choices right (start + left.layout.eventCount),
            leaf row.1 = true := by
          intro row member
          exact leaves row (by simpa [selectedRows, arm] using member)
        have childViable := every_admitted_selection_with_necessary_leaves_is_viable
          old leaf right choices (start + left.layout.eventCount) childAdmitted childLeaves
        have childFresh := ihr (start + left.layout.eventCount) propagated.2.2.2
          childAdmitted childLeaves
        have rootFresh := propagated.2.1 (by simpa [arm] using permit) childViable
        intro callback member
        simp only [retained, arm, List.mem_cons] at member
        rcases member with head | tail
        · subst callback; exact rootFresh
        · exact childFresh callback tail
  | visit identity ordinal body ih => exact ih start propagated admitted leaves

theorem initially_open_domains_admit_every_source_selection
    (tree : Padded) (choices : Choices) (start : Nat) :
    DomainAdmitted (fun _ _ _ => true) tree choices start := by
  intro callback member
  rfl

theorem every_necessary_round_preserves_the_original_successes
    (domains requirements : Nat → Allowed) (leaves : Nat → Nat → Bool)
    (tree : Padded) (start : Nat) (successful : Choices → Prop)
    (initial : ∀ choices, successful choices → DomainAdmitted (domains 0) tree choices start)
    (required : ∀ round choices, successful choices →
      DomainAdmitted (requirements round) tree choices start)
    (propagated : ∀ round,
      NecessaryPropagation (intersectDomains (domains round) (requirements round))
        (domains (round + 1)) (leaves round) tree start)
    (necessary : ∀ round choices, successful choices →
      DomainAdmitted (domains round) tree choices start →
      ∀ row ∈ selectedRows choices tree start, leaves round row.1 = true) :
    ∀ round choices, successful choices → DomainAdmitted (domains round) tree choices start := by
  intro round
  induction round with
  | zero => exact initial
  | succ round ih =>
      intro choices success
      have previous := ih choices success
      have permitted := (domain_intersection_preserves_exactly_the_joint_admitted_selections
        (domains round) (requirements round) tree choices start).mpr
        ⟨previous, required round choices success⟩
      exact propagation_preserves_each_visited_callback_of_a_successful_selection
        (intersectDomains (domains round) (requirements round)) (domains (round + 1))
        (leaves round) tree choices start (propagated round) permitted
        (necessary round choices success previous)

/-! Each native refinement writes a subset of the old two arm bits at every
visited boundary; unvisited words are unchanged. The source-order and owner
flags are not in this finite measure. Recomputing necessary predicates can
clear an owner flag, but cannot reopen a removed arm. -/

def ArmSubset : List Bool → List Bool → Prop
  | [], [] => True
  | newer :: newRest, older :: oldRest =>
      (newer = true → older = true) ∧ ArmSubset newRest oldRest
  | _, _ => False

def armWeight : List Bool → Nat
  | [] => 0
  | bit :: rest => (if bit then 1 else 0) + armWeight rest

theorem subset_arm_weight_never_increases (newer older : List Bool)
    (subset : ArmSubset newer older) : armWeight newer ≤ armWeight older := by
  induction newer generalizing older with
  | nil => cases older <;> simp_all [ArmSubset, armWeight]
  | cons newHead newRest ih =>
      cases older with
      | nil => simp [ArmSubset] at subset
      | cons oldHead oldRest =>
          have tail := ih oldRest subset.2
          have head := subset.1
          cases newHead <;> cases oldHead
          · simpa only [armWeight, Bool.false_eq_true, if_false, Nat.zero_add] using tail
          · simp only [armWeight, Bool.false_eq_true, if_false, if_true, Nat.zero_add]
            omega
          · simp at head
          · simp only [armWeight, if_true]
            omega

theorem a_different_arm_subset_strictly_decreases_weight (newer older : List Bool)
    (subset : ArmSubset newer older) (different : newer ≠ older) :
    armWeight newer < armWeight older := by
  induction newer generalizing older with
  | nil => cases older <;> simp_all [ArmSubset]
  | cons newHead newRest ih =>
      cases older with
      | nil => simp [ArmSubset] at subset
      | cons oldHead oldRest =>
          have tailLe := subset_arm_weight_never_increases newRest oldRest subset.2
          by_cases tailSame : newRest = oldRest
          · subst oldRest
            cases newHead <;> cases oldHead <;> simp_all [ArmSubset, armWeight]
          · have tailLt := ih oldRest subset.2 tailSame
            cases newHead <;> cases oldHead <;> simp_all [ArmSubset, armWeight] <;> omega

theorem strict_refinement_rounds_are_bounded_by_the_initial_arm_count
    (states : Nat → List Bool) (rounds : Nat)
    (shrinks : ∀ index < rounds,
      ArmSubset (states (index + 1)) (states index) ∧ states (index + 1) ≠ states index) :
    rounds + armWeight (states rounds) ≤ armWeight (states 0) := by
  induction rounds with
  | zero => simp
  | succ rounds ih =>
      have earlier := ih (fun index bound => shrinks index (by omega))
      have last := shrinks rounds (by omega)
      have decrease := a_different_arm_subset_strictly_decreases_weight
        (states (rounds + 1)) (states rounds) last.1 last.2
      omega

/-! Connect the immutable target-edge rejection to this same padded source
and the existing necessary-domain propagation. Presence is computed from the
actual selectedRows, with no literal Binding premise. Dormant has no selected
rows and remains neutral under necessaryViable. Full reselect success supplies
the complete edge gate and mandatory query-target presence. -/

theorem selected_source_presence_is_exact_actor_presence
    (tree : Padded) (choices : Choices) (start event : Nat)
    (literal : Nat → Option Pair) (computed : Nat → Pair) :
    (selectedRows choices tree start).any (fun row => row.1 == event) =
      (actorRow tree choices start literal computed event).isSome := by
  cases image : rowsAt choices tree start event with
  | nil =>
      have absent : (selectedRows choices tree start).any (fun row => row.1 == event) = false := by
        apply List.any_eq_false.mpr
        intro row member selected
        have present : row ∈ rowsAt choices tree start event :=
          List.mem_filter.mpr ⟨member, selected⟩
        simp [image] at present
      simp [actorRow, image, absent]
  | cons row rest =>
      have present : row ∈ rowsAt choices tree start event := by simp [image]
      have filtered := List.mem_filter.mp present
      have selected : (selectedRows choices tree start).any (fun entry => entry.1 == event) = true :=
        List.any_eq_true.mpr ⟨row, filtered.1, filtered.2⟩
      simp [actorRow, image, selected]

theorem target_edge_exclusion_preserves_each_successful_source_domain
    {Invocation : Type} [DecidableEq Invocation]
    (lookup : Nat → Option UInt16)
    (resume : EPFConstructedOriginLookup.ScopeBounds → Nat → Option Invocation)
    (tail : EPFConstructedOriginLookup.ScopedCut Invocation → Nat →
      EPFConstructedOriginLookup.DischargeTail)
    (cuts : List (EPFConstructedOriginLookup.ScopedCut Invocation))
    (original woven : Nat → Nat → Bool)
    (old fresh : Allowed) (necessary : Nat → Bool)
    (tree : Padded) (choices : Choices) (target : Nat)
    (targetIn : target < tree.layout.eventCount)
    (targetSelected : (selectedRows choices tree 0).any
      (fun row => row.1 == target) = true)
    (oldNecessary : ∀ row ∈ selectedRows choices tree 0, necessary row.1 = true)
    (admitted : DomainAdmitted old tree choices 0)
    (passed : EPFConstructedOriginLookup.completeSelectedEdgeGate (List.range tree.layout.eventCount)
      (fun event => (selectedRows choices tree 0).any (fun row => row.1 == event))
      original woven (EPFConstructedOriginLookup.guardedDischargeAny lookup resume tail cuts) = true)
    (propagated : NecessaryPropagation old fresh
      (fun event => necessary event &&
        !EPFConstructedOriginLookup.impossibleTargetEdge lookup cuts original woven target event)
      tree 0) : DomainAdmitted fresh tree choices 0 := by
  apply propagation_preserves_each_visited_callback_of_a_successful_selection
    old fresh _ tree choices 0 propagated admitted
  intro row member
  have selected : (selectedRows choices tree 0).any
      (fun entry => entry.1 == row.1) = true :=
    List.any_eq_true.mpr ⟨row, member, by simp⟩
  have compatible : EPFConstructedOriginLookup.impossibleTargetEdge
      lookup cuts original woven target row.1 = false := by
    cases excluded : EPFConstructedOriginLookup.impossibleTargetEdge
        lookup cuts original woven target row.1 with
    | false => rfl
    | true =>
        have rowIn := selected_rows_stay_in_positive_layout choices tree 0 row member
        have absent := EPFConstructedOriginLookup.a_mandatory_target_excludes_only_the_other_endpoint_of_an_impossible_edge
          lookup resume tail cuts (List.range tree.layout.eventCount)
          (fun event => (selectedRows choices tree 0).any (fun entry => entry.1 == event))
          original woven target row.1 (List.mem_range.mpr targetIn)
          (List.mem_range.mpr (by simpa using rowIn.2)) targetSelected excluded passed
        simp [selected] at absent
  simp [oldNecessary row member, compatible]

#print axioms selected_source_presence_is_exact_actor_presence
#print axioms target_edge_exclusion_preserves_each_successful_source_domain

end Hibana.EPFOwnershipRejectionPrefix
