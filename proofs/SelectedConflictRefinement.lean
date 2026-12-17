import Hibana.SourceBatchRounds

set_option autoImplicit false

/-!
An additional proposal policy. Source/cut obligations and missing-origin
vetoes apply to ALL literal slots. The static transfer/use veto applies when
BOTH endpoints are selected in the one fixed original selected path.

Changing that generator policy does not certify ownership of an alternative
selection. Alternative reselection and the complete independent checker are
still required for the actual path returned. No readiness, ownership, or
capture-completeness monotonicity is asserted.
-/
namespace Hibana.SelectedConflictRefinement
open NullableInactiveArmProposal SourceBatchRefinement SourceBatchRounds
open NullableExpansion NullableExpansionWeave

def Guard (before discharged : Nat → Nat → Bool)
    (known selected : Nat → Bool) (conflict : Nat → Nat → Bool)
    (first second : Nat) : Prop :=
  Required before discharged first second ∨ known first = false ∨
    known second = false ∨
    (selected first = true ∧ selected second = true ∧ conflict first second = true)

def guardDecision (before discharged : Nat → Nat → Bool)
    (known selected : Nat → Bool) (conflict : Nat → Nat → Bool)
    (first second : Nat) : Bool :=
  (before first second && !discharged first second) || !known first ||
    !known second || (selected first && selected second && conflict first second)

theorem decision_is_the_exact_guard
    (before discharged : Nat → Nat → Bool) (known selected : Nat → Bool)
    (conflict : Nat → Nat → Bool) (first second : Nat) :
    guardDecision before discharged known selected conflict first second = true ↔
      Guard before discharged known selected conflict first second := by
  simp [guardDecision, Guard, Required, or_assoc, and_assoc]

theorem all_literal_source_cut_edges_remain_guarded
    (before discharged : Nat → Nat → Bool) (known selected : Nat → Bool)
    (conflict : Nat → Nat → Bool) (first second : Nat)
    (required : Required before discharged first second) :
    Guard before discharged known selected conflict first second := Or.inl required

theorem both_selected_conflicts_remain_guarded
    (before discharged : Nat → Nat → Bool) (known selected : Nat → Bool)
    (conflict : Nat → Nat → Bool) (first second : Nat)
    (one : selected first = true) (two : selected second = true)
    (conflicting : conflict first second = true) :
    Guard before discharged known selected conflict first second :=
  Or.inr (Or.inr (Or.inr ⟨one, two, conflicting⟩))

/-- This is the precise relaxation. It does not discard source requirements
or unidentified metadata merely because a literal is currently inactive. -/
theorem an_inactive_conflict_alone_does_not_veto_a_proposal
    (before discharged : Nat → Nat → Bool) (known selected : Nat → Bool)
    (conflict : Nat → Nat → Bool) (first second : Nat)
    (sourceClear : ¬ Required before discharged first second)
    (oneKnown : known first = true) (twoKnown : known second = true)
    (inactive : selected first = false ∨ selected second = false) :
    ¬ Guard before discharged known selected conflict first second := by
  rcases inactive with one | two
  · simp [Guard, sourceClear, oneKnown, twoKnown, one]
  · simp [Guard, sourceClear, oneKnown, twoKnown, two]

theorem complete_rounds_preserve_all_literal_order_and_selected_conflicts
    (before discharged : Nat → Nat → Bool) (known selected : Nat → Bool)
    (conflict : Nat → Nat → Bool)
    (round : Schedule Nat → Option (Schedule Nat))
    (sound : ∀ input output, round input = some output →
      Refines (Guard before discharged known selected conflict) input output)
    (preview candidate : Schedule Nat) (calls : Nat)
    (completed : execute round preview = some (candidate, calls))
    (distinct : preview.leaves.Nodup) (original : Padded) (choices : Choices) :
    Refines (Guard before discharged known selected conflict) preview candidate ∧
    (∀ first second, ¬ preview.Before first second → ¬ candidate.Before first second) ∧
    (∀ first second, Required before discharged first second →
      preview.Before first second → candidate.Before first second) ∧
    (∀ first second, selected first = true → selected second = true →
      conflict first second = true → preview.Before first second →
      candidate.Before first second) ∧
    calls ≤ potential preview + 1 ∧ 0 < calls ∧ candidate.leaves.Nodup ∧
    (candidate.leaves.map fun slot => (slot, lookup (layoutRows original 0) slot)).Perm
      (preview.leaves.map fun slot => (slot, lookup (layoutRows original 0) slot)) ∧
    (candidate.leaves.filterMap
      (lookup (NullableExpansionAdapter.selectedRows choices original 0))).Perm
      (preview.leaves.filterMap
        (lookup (NullableExpansionAdapter.selectedRows choices original 0))) := by
  have result := finish (Guard before discharged known selected conflict)
    round sound preview candidate calls completed distinct original choices
  refine ⟨result.1, ?_, ?_, ?_, result.2⟩
  · intro first second absent edge
    exact absent (result.1.noNew first second edge)
  · intro first second required present
    exact result.1.retains first second (Or.inl required) present
  · intro first second one two conflicting present
    exact result.1.retains first second
      (Or.inr (Or.inr (Or.inr ⟨one, two, conflicting⟩))) present

/-- Full source retention follows only when it held for this actual input.
The weaker present-edge guarantee above needs no such extra premise. -/
theorem complete_initial_source_obligations_survive
    (before discharged : Nat → Nat → Bool) (known selected : Nat → Bool)
    (conflict : Nat → Nat → Bool) (preview candidate : Schedule Nat)
    (refined : Refines (Guard before discharged known selected conflict) preview candidate)
    (initial : ∀ first second, Required before discharged first second →
      preview.Before first second) :
    ∀ first second, Required before discharged first second → candidate.Before first second := by
  intro first second required
  exact refined.retains first second (Or.inl required) (initial first second required)

/-- The actual alternative selection is an argument of the complete checker.
The proposal's original selected-path predicate is NOT substituted for it. -/
def checkedAlternative {Candidate Selection : Type}
    (complete : Candidate → Selection → Bool) (candidate : Candidate)
    (alternative : Selection) : Option (Candidate × Selection) :=
  if complete candidate alternative then some (candidate, alternative) else none

theorem a_returned_alternative_has_its_own_complete_check
    {Candidate Selection : Type} (complete : Candidate → Selection → Bool)
    (candidate : Candidate) (alternative : Selection) (returned : Candidate × Selection)
    (accepted : checkedAlternative complete candidate alternative = some returned) :
    returned = (candidate, alternative) ∧ complete returned.1 returned.2 = true := by
  cases checked : complete candidate alternative with
  | false => simp [checkedAlternative, checked] at accepted
  | true =>
      have same : (candidate, alternative) = returned :=
        Option.some.inj (by simpa [checkedAlternative, checked] using accepted)
      exact ⟨same.symm, same ▸ checked⟩

/-- Native correspondence must bind completeSound to the unchanged full
ownership/reselection validator. This theorem never derives alternative
ownership from the original selection's static-conflict guard. -/
theorem a_reselected_result_requires_independent_actual_ownership
    {Candidate Selection : Type} (complete : Candidate → Selection → Bool)
    (owns : Candidate → Selection → Prop)
    (completeSound : ∀ candidate alternative,
      complete candidate alternative = true → owns candidate alternative)
    (candidate : Candidate) (alternative : Selection) (returned : Candidate × Selection)
    (accepted : checkedAlternative complete candidate alternative = some returned) :
    owns returned.1 returned.2 := by
  exact completeSound returned.1 returned.2
    (a_returned_alternative_has_its_own_complete_check complete candidate alternative
      returned accepted).2

/-- Readiness refusal and full-check refusal still give no certificate. -/
theorem an_ownership_rejected_alternative_cannot_return
    {Candidate Selection : Type} (complete : Candidate → Selection → Bool)
    (owns : Candidate → Selection → Prop)
    (completeSound : ∀ candidate alternative,
      complete candidate alternative = true → owns candidate alternative)
    (candidate : Candidate) (alternative : Selection)
    (rejected : ¬ owns candidate alternative) :
    checkedAlternative complete candidate alternative = none := by
  cases checked : complete candidate alternative with
  | false => simp [checkedAlternative, checked]
  | true => exact False.elim (rejected (completeSound candidate alternative checked))

#print axioms decision_is_the_exact_guard
#print axioms all_literal_source_cut_edges_remain_guarded
#print axioms both_selected_conflicts_remain_guarded
#print axioms an_inactive_conflict_alone_does_not_veto_a_proposal
#print axioms complete_rounds_preserve_all_literal_order_and_selected_conflicts
#print axioms complete_initial_source_obligations_survive
#print axioms a_returned_alternative_has_its_own_complete_check
#print axioms a_reselected_result_requires_independent_actual_ownership
#print axioms an_ownership_rejected_alternative_cannot_return

end Hibana.SelectedConflictRefinement
