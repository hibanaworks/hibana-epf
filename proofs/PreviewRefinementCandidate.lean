import Hibana.SourceBatchRounds

set_option autoImplicit false

/-!
Refine the already prepared preview BEFORE any source-wide forest rebuild.
All successful complete F/G/R/G rounds use one fixed all-literal guard.
The measured-round contract preserves the actual preview's absent incoming
edges, including inactive prospective-query literals. Geometry alone is not
readiness. The complete independent validator remains mandatory.
-/
namespace Hibana.PreviewRefinementCandidate
open NullableInactiveArmProposal SourceBatchRefinement SourceBatchRounds
open NullableExpansion NullableExpansionWeave

def NoNewIncoming (preview candidate : Schedule Nat) : Prop :=
  ∀ first second, ¬ preview.Before first second → ¬ candidate.Before first second

theorem complete_preview_rounds_keep_absent_incoming_edges
    (required : Nat → Nat → Prop)
    (round : Schedule Nat → Option (Schedule Nat))
    (sound : ∀ input output, round input = some output → Refines required input output)
    (preview candidate : Schedule Nat) (calls : Nat)
    (completed : execute round preview = some (candidate, calls))
    (distinct : preview.leaves.Nodup) (original : Padded) (choices : Choices) :
    Refines required preview candidate ∧
    NoNewIncoming preview candidate ∧
    calls ≤ potential preview + 1 ∧ 0 < calls ∧
    candidate.leaves.Nodup ∧
    (candidate.leaves.map fun slot => (slot, lookup (layoutRows original 0) slot)).Perm
      (preview.leaves.map fun slot => (slot, lookup (layoutRows original 0) slot)) ∧
    (candidate.leaves.filterMap
      (lookup (NullableExpansionAdapter.selectedRows choices original 0))).Perm
      (preview.leaves.filterMap
        (lookup (NullableExpansionAdapter.selectedRows choices original 0))) := by
  have result := finish required round sound preview candidate calls completed
    distinct original choices
  exact ⟨result.1, fun first second absent edge =>
    absent (result.1.noNew first second edge), result.2⟩

/-- No missing initial all-literal source-retention premise is fabricated. -/
theorem preview_refinement_preserves_every_present_guarded_edge
    (required : Nat → Nat → Prop) (preview candidate : Schedule Nat)
    (refined : Refines required preview candidate)
    (first second : Nat) (guarded : required first second)
    (present : preview.Before first second) : candidate.Before first second :=
  refined.retains first second guarded present

theorem every_protected_context_keeps_its_preview_incoming_upper_bound
    (preview candidate : Schedule Nat) (refined : NoNewIncoming preview candidate)
    (contextMember : Nat → Prop) (first second : Nat) (_member : contextMember second)
    (absent : ¬ preview.Before first second) : ¬ candidate.Before first second :=
  refined first second absent

/-- `none` means no prepared candidate. Fatal native errors propagate outside
this successful-value model; the old search remains independently checked. -/
def checkedFirst {Candidate : Type} (check : Candidate → Bool)
    (prepared : Option Candidate) (oldSearch : Option Candidate) : Option Candidate :=
  match prepared with
  | none => oldSearch
  | some candidate => if check candidate then some candidate else oldSearch

theorem failed_preparation_preserves_old_search
    {Candidate : Type} (check : Candidate → Bool) (oldSearch : Option Candidate) :
    checkedFirst check none oldSearch = oldSearch := rfl

theorem rejected_preview_refinement_preserves_old_search
    {Candidate : Type} (check : Candidate → Bool) (candidate : Candidate)
    (oldSearch : Option Candidate) (rejected : check candidate = false) :
    checkedFirst check (some candidate) oldSearch = oldSearch := by
  simp [checkedFirst, rejected]

theorem every_returned_candidate_passes_the_same_complete_validator
    {Candidate : Type} (check : Candidate → Bool)
    (prepared oldSearch : Option Candidate)
    (oldChecked : ∀ value, oldSearch = some value → check value = true)
    (value : Candidate) (returned : checkedFirst check prepared oldSearch = some value) :
    check value = true := by
  cases prepared with
  | none => exact oldChecked value returned
  | some candidate =>
      cases accepted : check candidate with
      | false =>
          exact oldChecked value (by simpa [checkedFirst, accepted] using returned)
      | true =>
          have same : candidate = value := by
            exact Option.some.inj (by simpa [checkedFirst, accepted] using returned)
          exact same ▸ accepted

theorem an_existing_checked_result_is_not_lost
    {Candidate : Type} (check : Candidate → Bool)
    (prepared : Option Candidate) (oldValue : Candidate) :
    ∃ value, checkedFirst check prepared (some oldValue) = some value := by
  cases prepared with
  | none => exact ⟨oldValue, rfl⟩
  | some candidate =>
      cases accepted : check candidate with
      | false => exact ⟨oldValue, by simp [checkedFirst, accepted]⟩
      | true => exact ⟨candidate, by simp [checkedFirst, accepted]⟩

/-- The prepared preview keeps its incoming bound. A returned value can also
be an independently checked old-search result; do not conflate the two. -/
theorem preview_refinement_is_checked_without_reintroducing_incoming_edges
    (required : Nat → Nat → Prop)
    (round : Schedule Nat → Option (Schedule Nat))
    (sound : ∀ input output, round input = some output → Refines required input output)
    (preview candidate : Schedule Nat) (calls : Nat)
    (completed : execute round preview = some (candidate, calls))
    (distinct : preview.leaves.Nodup) (original : Padded) (choices : Choices)
    {Candidate : Type} (encode : Schedule Nat → Candidate) (check : Candidate → Bool)
    (oldSearch : Option Candidate)
    (oldChecked : ∀ value, oldSearch = some value → check value = true)
    (value : Candidate)
    (returned : checkedFirst check (some (encode candidate)) oldSearch = some value) :
    NoNewIncoming preview candidate ∧ check value = true := by
  have refined := complete_preview_rounds_keep_absent_incoming_edges required round
    sound preview candidate calls completed distinct original choices
  exact ⟨refined.2.1,
    every_returned_candidate_passes_the_same_complete_validator check
      (some (encode candidate)) oldSearch oldChecked value returned⟩

#print axioms complete_preview_rounds_keep_absent_incoming_edges
#print axioms preview_refinement_preserves_every_present_guarded_edge
#print axioms every_protected_context_keeps_its_preview_incoming_upper_bound
#print axioms failed_preparation_preserves_old_search
#print axioms rejected_preview_refinement_preserves_old_search
#print axioms every_returned_candidate_passes_the_same_complete_validator
#print axioms an_existing_checked_result_is_not_lost
#print axioms preview_refinement_is_checked_without_reintroducing_incoming_edges

end Hibana.PreviewRefinementCandidate
