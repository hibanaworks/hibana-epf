import CaptureExecution
import TemporaryResolverUnavailable

namespace Hibana.Epf.ProspectiveResolverQuery
open EndpointDelegation

/-!
A temporary resolver refusal can inspect a fresh roll visit that is never
committed. That visit belongs in a separately checked admission proposal, not
in the final execution's unfolding. The proposal below still has the same
compiled source, original issuance, source-derived actors and ordinary source
prerequisites. Its entire mapped prefix is checked from empty.

The Rust implementation must validate the source unfolding/path, injective
event insertion, origin and actor correspondence, mapped word, fresh interval
and ordinary admission before using this rule. This model is not a claim that
an arbitrary Rust implementation refines Lean.
-/

def eventOf : SourcePoint → Nat
  | .accepted event => event
  | .committed action => action.event

def mapPoint (embed : Nat → Nat) : SourcePoint → SourcePoint
  | .accepted event => .accepted (embed event)
  | .committed action => .committed ⟨embed action.event, action.side⟩

def insertEvent (boundary width event : Nat) : Nat :=
  if event < boundary then event else event + width

theorem inserted_events_preserve_old_order (boundary width first second : Nat)
    (ordered : first < second) :
    insertEvent boundary width first < insertEvent boundary width second := by
  unfold insertEvent
  split <;> split <;> omega

theorem inserted_events_do_not_merge_old_visits (boundary width : Nat) :
    Function.Injective (insertEvent boundary width) := by
  intro first second same
  unfold insertEvent at same
  split at same <;> split at same <;> omega

theorem no_old_attribution_enters_the_fresh_interval (boundary width event : Nat) :
    ¬ (boundary ≤ insertEvent boundary width event ∧ insertEvent boundary width event < boundary + width) := by
  unfold insertEvent
  split <;> omega

theorem mapping_preserves_the_observation_phase (embed : Nat → Nat) (event : Nat) :
    mapPoint embed (.accepted event) = .accepted (embed event) ∧
    mapPoint embed (.committed ⟨event, .send⟩) = .committed ⟨embed event, .send⟩ ∧
    mapPoint embed (.committed ⟨event, .receive⟩) = .committed ⟨embed event, .receive⟩ ∧
    mapPoint embed (.committed ⟨event, .local⟩) = .committed ⟨embed event, .local⟩ := by
  exact ⟨rfl, rfl, rfl, rfl⟩

theorem mapping_has_the_exact_event (embed : Nat → Nat) (point : SourcePoint) :
    eventOf (mapPoint embed point) = embed (eventOf point) := by
  cases point <;> rfl

theorem point_mapping_is_injective (embed : Nat → Nat)
    (injective : Function.Injective embed) : Function.Injective (mapPoint embed) := by
  intro first second same
  cases first with
  | accepted a =>
    cases second with
    | accepted b =>
      have equal : embed a = embed b := SourcePoint.accepted.inj same
      exact congrArg SourcePoint.accepted (injective equal)
    | committed b => cases same
  | committed a =>
    cases second with
    | accepted b => cases same
    | committed b =>
      have equal := SourcePoint.committed.inj same
      have eventSame : a.event = b.event := injective (congrArg ActionId.event equal)
      have sideSame := congrArg ActionId.side equal
      change a.side = b.side at sideSame
      cases a
      cases b
      simp_all

theorem insertion_preserves_every_prefix_boundary (history : List SourcePoint)
    (boundary width count : Nat) :
    (history.map (mapPoint (insertEvent boundary width))).take count =
      (history.take count).map (mapPoint (insertEvent boundary width)) := by
  simp

theorem insertion_preserves_the_number_of_observations (history : List SourcePoint)
    (boundary width : Nat) :
    (history.map (mapPoint (insertEvent boundary width))).length = history.length := by simp

theorem mapped_history_contains_no_fresh_observation
    (history : List SourcePoint) (boundary width : Nat) (point : SourcePoint)
    (present : point ∈ history.map (mapPoint (insertEvent boundary width))) :
    ¬ (boundary ≤ eventOf point ∧ eventOf point < boundary + width) := by
  obtain ⟨prior, _, same⟩ := List.mem_map.mp present
  subst point
  rw [mapping_has_the_exact_event]
  exact no_old_attribution_enters_the_fresh_interval boundary width (eventOf prior)

theorem an_extra_roll_proposal_has_the_same_compiled_source
    (earlier : SourceUnfolding (.roll body) old)
    (next : SourceUnfolding body fresh) :
    Nonempty (SourceUnfolding (.roll body) (.seq old fresh)) :=
  ⟨.rollMore earlier next⟩

theorem two_checked_unfoldings_keep_the_same_initial_issuance
    (first second : SourceOccurrenceCut source) :
    first.normalized.issuance = second.normalized.issuance := by
  have original : first.original = second.original :=
    Option.some.inj (first.originalAccepted.symm.trans second.originalAccepted)
  rw [first.sameIssuance, second.sameIssuance, original]

def advancesOnly (plan : SourceOccurrenceCut source) (points : List SourcePoint) :
    List (CaptureExecution.Record plan) := points.map CaptureExecution.Record.advance

theorem advances_only_retains_the_exact_points (plan : SourceOccurrenceCut source)
    (points : List SourcePoint) :
    CaptureExecution.advances (advancesOnly plan points) = points := by
  induction points with
  | nil => rfl
  | cons point rest ih =>
    change point :: CaptureExecution.advances (advancesOnly plan rest) = point :: rest
    rw [ih]

structure Proposal (source : Source) where
  plan : SourceOccurrenceCut source
  boundary : Nat
  width : Nat
  event : Nat
  actor : Nat
  /-- The source index obtains this corresponding visit by the same original
  route key at its mapped selected leaf; it is not inferred from commits. -/
  scopeImage : Scope → Scope

def Proposal.points (proposal : Proposal source) (history : List SourcePoint) : List SourcePoint :=
  history.map (mapPoint (insertEvent proposal.boundary proposal.width))

def originsAgree (plan : SourceOccurrenceCut source) (proposal : Proposal source)
    (history : List SourcePoint) : Bool :=
  history.all fun point =>
    decide ((plan.unfolding.origins 0)[eventOf point]? =
      (proposal.plan.unfolding.origins 0)[insertEvent proposal.boundary proposal.width (eventOf point)]?)

def actorsAgree (plan : SourceOccurrenceCut source) (proposal : Proposal source)
    (history : List SourcePoint) : Bool :=
  history.all fun point =>
    decide (occurrenceActor? plan point =
      occurrenceActor? proposal.plan (mapPoint (insertEvent proposal.boundary proposal.width) point))

def wordCompatible (plan : SourceOccurrenceCut source) (proposal : Proposal source)
    (history : List SourcePoint) : Bool :=
  originsAgree plan proposal history && actorsAgree plan proposal history &&
    CaptureExecution.check proposal.plan []
      (advancesOnly proposal.plan (proposal.points history))

def bindingImage (proposal : Proposal source) (row : Nat × Binding) : Nat × Binding :=
  (insertEvent proposal.boundary proposal.width row.1, row.2)

def outsideFresh (proposal : Proposal source) (row : Nat × Binding) : Bool :=
  decide (row.1 < proposal.boundary ∨ proposal.boundary + proposal.width ≤ row.1)

/-- Every preexisting selected leaf and its physical binding survives. No
previously inactive leaf becomes selected outside the new interval. -/
def bindingsAgree (plan : SourceOccurrenceCut source) (proposal : Proposal source) : Bool :=
  decide (proposal.plan.path.bindings.filter (outsideFresh proposal) =
    plan.path.bindings.map (bindingImage proposal))

def activeChoice (plan : SourceOccurrenceCut source) (choice : Selection) : Bool :=
  plan.path.bindings.any fun row =>
    decide (choice.scope.start ≤ row.1 ∧ row.1 < choice.scope.stop)

/-- Materialized choices can precede every acceptance or Endpoint commit.
Preserve all old active selections, not merely those forced by source points. -/
def choicesAgree (plan : SourceOccurrenceCut source) (proposal : Proposal source) : Bool :=
  plan.path.selections.all fun choice => !activeChoice plan choice ||
    decide (chosen? proposal.plan.path.selections (proposal.scopeImage choice.scope) = some choice.arm)

def prefixCompatible (plan : SourceOccurrenceCut source) (proposal : Proposal source)
    (history : List SourcePoint) : Bool :=
  bindingsAgree plan proposal && choicesAgree plan proposal && wordCompatible plan proposal history

theorem a_compatible_proposal_keeps_the_exact_old_selected_bindings
    (plan : SourceOccurrenceCut source) (proposal : Proposal source) (history : List SourcePoint)
    (checked : prefixCompatible plan proposal history = true) :
    proposal.plan.path.bindings.filter (outsideFresh proposal) =
      plan.path.bindings.map (bindingImage proposal) := by
  exact of_decide_eq_true ((Bool.and_eq_true_iff.mp (Bool.and_eq_true_iff.mp checked).1).1)

theorem every_old_selected_leaf_keeps_its_whole_physical_binding
    (plan : SourceOccurrenceCut source) (proposal : Proposal source) (history : List SourcePoint)
    (checked : prefixCompatible plan proposal history = true)
    (row : Nat × Binding) (selected : row ∈ plan.path.bindings) :
    bindingImage proposal row ∈ proposal.plan.path.bindings := by
  have member : bindingImage proposal row ∈ plan.path.bindings.map (bindingImage proposal) :=
    List.mem_map.mpr ⟨row, selected, rfl⟩
  rw [← a_compatible_proposal_keeps_the_exact_old_selected_bindings plan proposal history checked] at member
  exact (List.mem_filter.mp member).1

theorem no_old_inactive_leaf_becomes_a_selected_alternative
    (plan : SourceOccurrenceCut source) (proposal : Proposal source) (history : List SourcePoint)
    (checked : prefixCompatible plan proposal history = true)
    (row : Nat × Binding) (selected : row ∈ proposal.plan.path.bindings)
    (old : outsideFresh proposal row = true) :
    ∃ prior ∈ plan.path.bindings, bindingImage proposal prior = row := by
  have member := List.mem_filter.mpr ⟨selected, old⟩
  rw [a_compatible_proposal_keeps_the_exact_old_selected_bindings plan proposal history checked] at member
  exact List.mem_map.mp member

theorem an_existing_selected_arm_is_retained_without_any_commit
    (plan : SourceOccurrenceCut source) (proposal : Proposal source) (history : List SourcePoint)
    (checked : prefixCompatible plan proposal history = true)
    (choice : Selection) (selected : choice ∈ plan.path.selections)
    (active : activeChoice plan choice = true) :
    chosen? proposal.plan.path.selections (proposal.scopeImage choice.scope) = some choice.arm := by
  have allChoices := (Bool.and_eq_true_iff.mp (Bool.and_eq_true_iff.mp checked).1).2
  have retained := List.all_eq_true.mp allChoices choice selected
  rw [active, Bool.not_true, Bool.false_or] at retained
  exact of_decide_eq_true retained

theorem a_pending_materialized_choice_cannot_flip_in_an_empty_prefix
    (plan : SourceOccurrenceCut source) (proposal : Proposal source)
    (checked : prefixCompatible plan proposal [] = true)
    (choice : Selection) (selected : choice ∈ plan.path.selections)
    (active : activeChoice plan choice = true) (other : RouteArm) (different : choice.arm ≠ other) :
    chosen? proposal.plan.path.selections (proposal.scopeImage choice.scope) ≠ some other := by
  rw [an_existing_selected_arm_is_retained_without_any_commit plan proposal [] checked choice selected active]
  intro same
  exact different (Option.some.inj same)

theorem retaining_choices_never_skips_the_complete_mapped_word
    (plan : SourceOccurrenceCut source) (proposal : Proposal source) (history : List SourcePoint)
    (checked : prefixCompatible plan proposal history = true) :
    wordCompatible plan proposal history = true := (Bool.and_eq_true_iff.mp checked).2

def ready (plan : SourceOccurrenceCut source) (proposal : Proposal source)
    (history : List SourcePoint) (compiledAuthority : Bool) : Bool :=
  compiledAuthority && prefixCompatible plan proposal history &&
    decide (proposal.boundary ≤ proposal.event ∧ proposal.event < proposal.boundary + proposal.width) &&
    decide (occurrenceActor? proposal.plan (.accepted proposal.event) = some proposal.actor) &&
    CaptureExecution.admissionReady proposal.plan (proposal.points history) proposal.event

theorem a_prospective_refusal_does_not_bypass_compiled_authority
    (plan : SourceOccurrenceCut source) (proposal : Proposal source) (history : List SourcePoint) :
    ready plan proposal history false = false := by simp [ready]

theorem compatible_prefix_keeps_each_original_source_message
    (plan : SourceOccurrenceCut source) (proposal : Proposal source) (history : List SourcePoint)
    (checked : prefixCompatible plan proposal history = true)
    (point : SourcePoint) (present : point ∈ history) :
    (plan.unfolding.origins 0)[eventOf point]? =
      (proposal.plan.unfolding.origins 0)[insertEvent proposal.boundary proposal.width (eventOf point)]? := by
  have word := retaining_choices_never_skips_the_complete_mapped_word plan proposal history checked
  have flags := Bool.and_eq_true_iff.mp (Bool.and_eq_true_iff.mp word).1
  exact of_decide_eq_true (List.all_eq_true.mp flags.1 point present)

theorem compatible_prefix_keeps_each_physical_actor
    (plan : SourceOccurrenceCut source) (proposal : Proposal source) (history : List SourcePoint)
    (checked : prefixCompatible plan proposal history = true)
    (point : SourcePoint) (present : point ∈ history) :
    occurrenceActor? plan point =
      occurrenceActor? proposal.plan (mapPoint (insertEvent proposal.boundary proposal.width) point) := by
  have word := retaining_choices_never_skips_the_complete_mapped_word plan proposal history checked
  have flags := Bool.and_eq_true_iff.mp (Bool.and_eq_true_iff.mp word).1
  exact of_decide_eq_true (List.all_eq_true.mp flags.2 point present)

theorem compatible_mapped_prefix_has_a_checked_source_execution
    (plan : SourceOccurrenceCut source) (proposal : Proposal source) (history : List SourcePoint)
    (checked : prefixCompatible plan proposal history = true) :
    SourceOccurrenceExecution (occurrenceCut proposal.plan [])
      (occurrenceCut proposal.plan (proposal.points history)) (proposal.points history) := by
  have word := retaining_choices_never_skips_the_complete_mapped_word plan proposal history checked
  have checkedWord := (Bool.and_eq_true_iff.mp word).2
  have execution := CaptureExecution.checked_records_have_a_source_execution
    proposal.plan [] (advancesOnly proposal.plan (proposal.points history)) checkedWord
  simpa [advances_only_retains_the_exact_points] using execution

theorem a_ready_prospective_query_preserves_the_whole_prefix
    (plan : SourceOccurrenceCut source) (proposal : Proposal source) (history : List SourcePoint)
    (authority : Bool) (checked : ready plan proposal history authority = true) :
    prefixCompatible plan proposal history = true := by
  have a := (Bool.and_eq_true_iff.mp checked).1
  have b := (Bool.and_eq_true_iff.mp a).1
  exact (Bool.and_eq_true_iff.mp (Bool.and_eq_true_iff.mp b).1).2

theorem a_ready_prospective_query_uses_the_recorded_actor
    (plan : SourceOccurrenceCut source) (proposal : Proposal source) (history : List SourcePoint)
    (authority : Bool) (checked : ready plan proposal history authority = true) :
    occurrenceActor? proposal.plan (.accepted proposal.event) = some proposal.actor := by
  exact of_decide_eq_true ((Bool.and_eq_true_iff.mp (Bool.and_eq_true_iff.mp checked).1).2)

theorem a_ready_prospective_query_retains_ordinary_admission
    (plan : SourceOccurrenceCut source) (proposal : Proposal source) (history : List SourcePoint)
    (authority : Bool) (checked : ready plan proposal history authority = true) :
    CaptureExecution.admissionReady proposal.plan (proposal.points history) proposal.event = true :=
  (Bool.and_eq_true_iff.mp checked).2

theorem a_missing_actual_predecessor_still_blocks_a_prospective_query
    (plan : SourceOccurrenceCut source) (proposal : Proposal source) (history : List SourcePoint)
    (authority : Bool) (prior : SourcePoint)
    (present : prior ∈ sourceVisitPoints proposal.plan.path.bindings)
    (needed : sourcePointDepends proposal.plan.expanded proposal.plan.path.bindings prior
      (.accepted proposal.event) = true)
    (absent : (proposal.points history).contains prior = false) :
    ready plan proposal history authority = false := by
  apply Bool.eq_false_iff.mpr
  intro checked
  have admitted := a_ready_prospective_query_retains_ordinary_admission
    plan proposal history authority checked
  have required := (Bool.and_eq_true_iff.mp (Bool.and_eq_true_iff.mp admitted).1).2
  have completed := List.all_eq_true.mp required prior present
  change (!sourcePointDepends proposal.plan.expanded proposal.plan.path.bindings prior
    (.accepted proposal.event) || (proposal.points history).contains prior) = true at completed
  rw [needed, Bool.not_true, Bool.false_or, absent] at completed
  cases completed

inductive Record (plan : SourceOccurrenceCut source) where
  | ordinary (record : CaptureExecution.Record plan)
  | unavailable (proposal : Proposal source) (authority : Bool)

def ordinaryRecords {plan : SourceOccurrenceCut source} :
    List (Record plan) → List (CaptureExecution.Record plan)
  | [] => []
  | .ordinary record :: rest => record :: ordinaryRecords rest
  | .unavailable _ _ :: rest => ordinaryRecords rest

def check (plan : SourceOccurrenceCut source) (history : List SourcePoint) :
    List (Record plan) → Bool
  | [] => true
  | .ordinary record :: rest =>
      CaptureExecution.check plan history [record] &&
        check plan (history ++ CaptureExecution.advances [record]) rest
  | .unavailable proposal authority :: rest =>
      ready plan proposal history authority && check plan history rest

theorem a_refusal_cannot_append_acceptance_or_commit
    (plan : SourceOccurrenceCut source) (proposal : Proposal source)
    (authority : Bool) (rest : List (Record plan)) :
    CaptureExecution.advances (ordinaryRecords (.unavailable proposal authority :: rest)) =
      CaptureExecution.advances (ordinaryRecords rest) := rfl

theorem checked_prospective_observations_keep_every_ordinary_obligation
    (plan : SourceOccurrenceCut source) (history : List SourcePoint) (records : List (Record plan))
    (checked : check plan history records = true) :
    CaptureExecution.check plan history (ordinaryRecords records) = true := by
  induction records generalizing history with
  | nil => rfl
  | cons record rest ih =>
    cases record with
    | unavailable proposal authority =>
      exact ih history ((Bool.and_eq_true_iff.mp checked).2)
    | ordinary record =>
      have flags := Bool.and_eq_true_iff.mp checked
      have tail := ih (history ++ CaptureExecution.advances [record]) flags.2
      change CaptureExecution.check plan history ([record] ++ ordinaryRecords rest) = true
      rw [CaptureExecution.checking_append_preserves_the_exact_source_prefix]
      simp [flags.1, tail]

theorem completed_execution_keeps_its_original_unfolding_and_suffix
    (plan : SourceOccurrenceCut source) (history : List SourcePoint) (records : List (Record plan))
    (checked : check plan history records = true) :
    SourceOccurrenceExecution (occurrenceCut plan history)
      (occurrenceCut plan (history ++ CaptureExecution.advances (ordinaryRecords records)))
      (CaptureExecution.advances (ordinaryRecords records)) :=
  CaptureExecution.checked_records_have_a_source_execution plan history (ordinaryRecords records)
    (checked_prospective_observations_keep_every_ordinary_obligation plan history records checked)

theorem a_refused_prospective_visit_does_not_obstruct_real_eof
    (plan : SourceOccurrenceCut source) (history : List SourcePoint)
    (proposal : Proposal source) (authority : Bool) (rest : List (Record plan))
    (admitted : ready plan proposal history authority = true) :
    check plan history (.unavailable proposal authority :: rest) = check plan history rest := by
  simp [check, admitted]

theorem repeated_refusals_keep_the_same_actual_prefix
    (plan : SourceOccurrenceCut source) (history : List SourcePoint)
    (proposal : Proposal source) (authority : Bool) (rest : List (Record plan)) :
    check plan history (.unavailable proposal authority :: .unavailable proposal authority :: rest) =
      check plan history (.unavailable proposal authority :: rest) := by
  simp [check]

#print axioms inserted_events_preserve_old_order
#print axioms inserted_events_do_not_merge_old_visits
#print axioms no_old_attribution_enters_the_fresh_interval
#print axioms mapping_preserves_the_observation_phase
#print axioms mapping_has_the_exact_event
#print axioms point_mapping_is_injective
#print axioms insertion_preserves_every_prefix_boundary
#print axioms insertion_preserves_the_number_of_observations
#print axioms mapped_history_contains_no_fresh_observation
#print axioms an_extra_roll_proposal_has_the_same_compiled_source
#print axioms two_checked_unfoldings_keep_the_same_initial_issuance
#print axioms advances_only_retains_the_exact_points
#print axioms a_prospective_refusal_does_not_bypass_compiled_authority
#print axioms compatible_prefix_keeps_each_original_source_message
#print axioms compatible_prefix_keeps_each_physical_actor
#print axioms compatible_mapped_prefix_has_a_checked_source_execution
#print axioms a_ready_prospective_query_preserves_the_whole_prefix
#print axioms a_ready_prospective_query_uses_the_recorded_actor
#print axioms a_ready_prospective_query_retains_ordinary_admission
#print axioms a_missing_actual_predecessor_still_blocks_a_prospective_query
#print axioms a_refusal_cannot_append_acceptance_or_commit
#print axioms checked_prospective_observations_keep_every_ordinary_obligation
#print axioms completed_execution_keeps_its_original_unfolding_and_suffix
#print axioms a_refused_prospective_visit_does_not_obstruct_real_eof
#print axioms repeated_refusals_keep_the_same_actual_prefix
#print axioms a_compatible_proposal_keeps_the_exact_old_selected_bindings
#print axioms every_old_selected_leaf_keeps_its_whole_physical_binding
#print axioms no_old_inactive_leaf_becomes_a_selected_alternative
#print axioms an_existing_selected_arm_is_retained_without_any_commit
#print axioms a_pending_materialized_choice_cannot_flip_in_an_empty_prefix
#print axioms retaining_choices_never_skips_the_complete_mapped_word

end Hibana.Epf.ProspectiveResolverQuery
