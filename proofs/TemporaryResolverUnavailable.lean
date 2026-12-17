import CoownedResolverAudit

namespace Hibana.Epf.TemporaryResolverUnavailable

/-- These are observed resolver results, never application progress states. -/
inductive Outcome where
  | choose (right : Bool)
  | unavailable
  | reject
  deriving DecidableEq

def encode : Outcome → Nat
  | .choose false => 0
  | .choose true => 1
  | .unavailable => 254
  | .reject => 255

def decode (byte : Nat) : Option Outcome :=
  if byte == 0 then some (.choose false)
  else if byte == 1 then some (.choose true)
  else if byte == 254 then some .unavailable
  else if byte == 255 then some .reject
  else none

def selectedArm : Outcome → Option Bool
  | .choose right => some right
  | .unavailable | .reject => none

/-- Existing compiled authority checks are supplied by the immutable source
checker. Temporary refusal additionally requires no live selection in this
same expanded visit; a completed older visit is not current knowledge. -/
def auditAllowed (authority liveSelected : Bool) (outcome : Outcome) : Bool :=
  authority && match outcome with
    | .unavailable => !liveSelected
    | _ => true

def selectionSupported (outcome : Outcome) (arm : Bool) : Bool :=
  selectedArm outcome == some arm

/-- A callback without an arm is evidence of refusal, not absent evidence.
Genuine knowledge established by a later source commit retains the existing
committed-knowledge authority independently of this observation. -/
def pollAgrees (head known : Bool) (observed : Option Outcome) (arm : Bool) : Bool :=
  !head || known || match observed with
    | none => true
    | some outcome => selectionSupported outcome arm

theorem decoding_each_known_outcome (outcome : Outcome) :
    decode (encode outcome) = some outcome := by
  cases outcome with
  | choose right => cases right <;> rfl
  | unavailable => rfl
  | reject => rfl

theorem encoding_is_injective (left right : Outcome)
    (same : encode left = encode right) : left = right := by
  have decoded := congrArg decode same
  rw [decoding_each_known_outcome, decoding_each_known_outcome] at decoded
  exact Option.some.inj decoded

theorem unknown_byte_does_not_become_a_refusal
    (byte : Nat) (notLeft : byte ≠ 0) (notRight : byte ≠ 1)
    (notUnavailable : byte ≠ 254) (notReject : byte ≠ 255) :
    decode byte = none := by
  simp [decode, notLeft, notRight, notUnavailable, notReject]

theorem temporary_and_fatal_refusal_remain_distinct :
    encode .unavailable ≠ encode .reject := by decide

theorem temporary_refusal_has_no_arm : selectedArm .unavailable = none := rfl

theorem fatal_refusal_still_has_no_arm : selectedArm .reject = none := rfl

theorem temporary_refusal_cannot_support_selection (arm : Bool) :
    selectionSupported .unavailable arm = false := rfl

theorem fatal_refusal_still_cannot_support_selection (arm : Bool) :
    selectionSupported .reject arm = false := rfl

theorem a_real_decision_supports_its_own_arm (arm : Bool) :
    selectionSupported (.choose arm) arm = true := by
  cases arm <;> rfl

theorem a_refusal_never_bypasses_compiled_authority
    (known : Bool) (outcome : Outcome) :
    auditAllowed false known outcome = false := rfl

theorem a_temporary_refusal_requires_no_current_live_selection
    (authority : Bool)
    (accepted : auditAllowed authority true .unavailable = true) : False := by
  cases authority <;> simp [auditAllowed] at accepted

theorem an_authorized_unselected_refusal_is_observable :
    auditAllowed true false .unavailable = true := rfl

theorem fatal_refusal_keeps_its_previous_authority_boundary
    (authority known : Bool) :
    auditAllowed authority known .reject = authority := by
  cases authority <;> rfl

theorem successful_decisions_keep_their_previous_authority_boundary
    (authority known arm : Bool) :
    auditAllowed authority known (.choose arm) = authority := by
  cases authority <;> rfl

theorem previous_boolean_decision_rule_is_preserved
    (head known arm : Bool) (observed : Option Bool) :
    pollAgrees head known (observed.map Outcome.choose) arm =
      CoownedResolverAudit.pollAgrees head known observed arm := by
  cases observed with
  | none => rfl
  | some actual => cases actual <;> cases arm <;> rfl

theorem fresh_controller_cannot_use_temporary_refusal (arm : Bool) :
    pollAgrees true false (some .unavailable) arm = false := rfl

theorem fresh_controller_still_cannot_use_fatal_refusal (arm : Bool) :
    pollAgrees true false (some .reject) arm = false := rfl

theorem a_later_real_decision_can_authorize_a_fresh_poll (arm : Bool) :
    pollAgrees true false (some (.choose arm)) arm = true := by
  cases arm <;> rfl

theorem absence_of_a_callback_keeps_the_previous_rule (head known arm : Bool) :
    pollAgrees head known none arm = true := by
  cases head <;> cases known <;> rfl

theorem non_controller_views_gain_no_callback_requirement
    (known arm : Bool) (observed : Option Outcome) :
    pollAgrees false known observed arm = true := rfl

theorem genuine_committed_knowledge_remains_independent_authority
    (head arm : Bool) (observed : Option Outcome) :
    pollAgrees head true observed arm = true := by
  cases head <;> rfl

/-- Identity of the actual expanded route occurrence used by the checker.
The policy id is independently checked against this compiled scope. -/
structure Visit where
  session : Nat
  actor : Nat
  scope : Nat
  first : Nat
  last : Nat
  deriving DecidableEq

def sameVisit (left right : Visit) : Bool := decide (left = right)

theorem another_actor_is_not_current_knowledge (left right : Visit)
    (different : left.actor ≠ right.actor) : sameVisit left right = false := by
  have differentVisit : left ≠ right := fun same => different (congrArg Visit.actor same)
  simp [sameVisit, differentVisit]

theorem another_session_is_not_current_knowledge (left right : Visit)
    (different : left.session ≠ right.session) : sameVisit left right = false := by
  have differentVisit : left ≠ right := fun same => different (congrArg Visit.session same)
  simp [sameVisit, differentVisit]

theorem another_scope_is_not_current_knowledge (left right : Visit)
    (different : left.scope ≠ right.scope) : sameVisit left right = false := by
  have differentVisit : left ≠ right := fun same => different (congrArg Visit.scope same)
  simp [sameVisit, differentVisit]

theorem an_older_expanded_visit_is_not_current_knowledge (left right : Visit)
    (different : left.first ≠ right.first ∨ left.last ≠ right.last) :
    sameVisit left right = false := by
  have differentVisit : left ≠ right := by
    intro same
    cases different with
    | inl first => exact first (congrArg Visit.first same)
    | inr last => exact last (congrArg Visit.last same)
  simp [sameVisit, differentVisit]

/-- This is an observation erasure map, not another source interpreter. Actual
source points are supplied unchanged; every resolver audit remains a control.
The Rust bridge is operation_point returning None for RESOLVER_AUDIT. -/
def sourcePoints {Point : Type} (records : List (Sum Outcome Point)) : List Point :=
  records.filterMap fun record => match record with
    | .inl _ => none
    | .inr point => some point

theorem a_temporary_refusal_does_not_advance_the_source
    {Point : Type} (rest : List (Sum Outcome Point)) :
    sourcePoints (.inl .unavailable :: rest) = sourcePoints rest := rfl

theorem fatal_refusal_keeps_its_nonadvancing_behavior
    {Point : Type} (rest : List (Sum Outcome Point)) :
    sourcePoints (.inl .reject :: rest) = sourcePoints rest := rfl

theorem repeated_refusals_do_not_duplicate_a_source_point
    {Point : Type} (rest : List (Sum Outcome Point)) :
    sourcePoints (.inl .unavailable :: .inl .unavailable :: rest) = sourcePoints rest := rfl

theorem inserting_a_refusal_preserves_both_source_prefix_and_suffix
    {Point : Type} (before after : List (Sum Outcome Point)) :
    sourcePoints (before ++ .inl .unavailable :: after) =
      sourcePoints before ++ sourcePoints after := by
  simp [sourcePoints, List.filterMap_append]

#print axioms decoding_each_known_outcome
#print axioms encoding_is_injective
#print axioms unknown_byte_does_not_become_a_refusal
#print axioms temporary_and_fatal_refusal_remain_distinct
#print axioms temporary_refusal_has_no_arm
#print axioms fatal_refusal_still_has_no_arm
#print axioms temporary_refusal_cannot_support_selection
#print axioms fatal_refusal_still_cannot_support_selection
#print axioms a_real_decision_supports_its_own_arm
#print axioms a_refusal_never_bypasses_compiled_authority
#print axioms a_temporary_refusal_requires_no_current_live_selection
#print axioms an_authorized_unselected_refusal_is_observable
#print axioms fatal_refusal_keeps_its_previous_authority_boundary
#print axioms successful_decisions_keep_their_previous_authority_boundary
#print axioms previous_boolean_decision_rule_is_preserved
#print axioms fresh_controller_cannot_use_temporary_refusal
#print axioms fresh_controller_still_cannot_use_fatal_refusal
#print axioms a_later_real_decision_can_authorize_a_fresh_poll
#print axioms absence_of_a_callback_keeps_the_previous_rule
#print axioms non_controller_views_gain_no_callback_requirement
#print axioms genuine_committed_knowledge_remains_independent_authority
#print axioms another_actor_is_not_current_knowledge
#print axioms another_session_is_not_current_knowledge
#print axioms another_scope_is_not_current_knowledge
#print axioms an_older_expanded_visit_is_not_current_knowledge
#print axioms a_temporary_refusal_does_not_advance_the_source
#print axioms fatal_refusal_keeps_its_nonadvancing_behavior
#print axioms repeated_refusals_do_not_duplicate_a_source_point
#print axioms inserting_a_refusal_preserves_both_source_prefix_and_suffix
end Hibana.Epf.TemporaryResolverUnavailable
