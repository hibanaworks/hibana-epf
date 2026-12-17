import Hibana.CoownedControllerHeadIndex

namespace Hibana.Epf.CoownedResolverAudit
open EndpointDelegation CoownedController

/-- The no-allocation scan used by the exported-source checker. The source
sender column comes from the same validated immutable protocol snapshot. -/
def scannedHeadView (source : Source) (sender : Nat → Nat) (view : Nat) : Bool :=
  (List.range source.eventCount).any fun event =>
    headIndex source event && sender event == view

theorem scan_has_an_exact_structural_head
    (source : Source) (sender : Nat → Nat) (view : Nat) :
    scannedHeadView source sender view = true ↔
      ∃ head ∈ firstHeads source 0, sender head.event = view := by
  constructor
  · intro checked
    obtain ⟨event, _, matched⟩ := List.any_eq_true.mp checked
    have both := Bool.and_eq_true_iff.mp matched
    have actual := indexed_heads_are_the_structural_heads source 0 event
    simp only [Nat.zero_add] at actual
    obtain ⟨head, member, eventEq⟩ := List.any_eq_true.mp (actual.trans both.1)
    have same : head.event = event := beq_iff_eq.mp eventEq
    exact ⟨head, member, (congrArg sender same).trans (beq_iff_eq.mp both.2)⟩
  · rintro ⟨head, member, selected⟩
    have inside := derived_head_is_inside_its_source_interval member
    have actual := indexed_heads_are_the_structural_heads source 0 head.event
    simp only [Nat.zero_add] at actual
    have present : ((firstHeads source 0).any fun item => item.event == head.event) = true :=
      List.any_eq_true.mpr ⟨head, member, beq_iff_eq.mpr rfl⟩
    have indexHead : headIndex source head.event = true := actual.symm.trans present
    apply List.any_eq_true.mpr
    refine ⟨head.event, List.mem_range.mpr ?_, ?_⟩
    · simpa only [Nat.zero_add] using inside.2
    · exact Bool.and_eq_true_iff.mpr ⟨indexHead, beq_iff_eq.mpr selected⟩

theorem scan_agrees_with_the_actual_logical_heads
    (source : Source) (sender : Nat → Nat) (view : Nat)
    (column : ∀ head ∈ firstHeads source 0, sender head.event = head.endpoint.role) :
    scannedHeadView source sender view = true ↔
      ∃ head ∈ firstHeads source 0, head.endpoint.role = view := by
  constructor
  · intro checked
    obtain ⟨head, member, same⟩ :=
      (scan_has_an_exact_structural_head source sender view).mp checked
    exact ⟨head, member, (column head member).symm.trans same⟩
  · rintro ⟨head, member, same⟩
    exact (scan_has_an_exact_structural_head source sender view).mpr
      ⟨head, member, (column head member).trans same⟩

/-- Scope/actor/visit filtering and committed knowledge are existing checker
conditions. A fresh head's current observed result must match its poll arm;
the canonical controller byte cannot exempt another source-derived head. -/
def pollAgrees (head known : Bool) (observed : Option Bool) (arm : Bool) : Bool :=
  !head || known || match observed with
    | none => true
    | some actual => actual == arm

theorem fresh_head_cannot_ignore_a_different_actual_decision
    (actual arm : Bool) (different : actual ≠ arm) :
    pollAgrees true false (some actual) arm = false := by
  simp [pollAgrees, different]

theorem a_secondary_head_checks_the_same_actual_decision
    (source : Source) (sender : Nat → Nat) (view canonical : Nat)
    (head : scannedHeadView source sender view = true)
    (_secondary : canonical ≠ view) (actual arm : Bool)
    (accepted : pollAgrees (scannedHeadView source sender view) false (some actual) arm = true) :
    actual = arm := by
  simpa [pollAgrees, head] using accepted

theorem a_non_head_does_not_acquire_a_callback_requirement
    (known : Bool) (observed : Option Bool) (arm : Bool) :
    pollAgrees false known observed arm = true := by simp [pollAgrees]

theorem committed_knowledge_does_not_reconsult_a_later_callback
    (head : Bool) (observed : Option Bool) (arm : Bool) :
    pollAgrees head true observed arm = true := by simp [pollAgrees]

#print axioms scan_has_an_exact_structural_head
#print axioms scan_agrees_with_the_actual_logical_heads
#print axioms fresh_head_cannot_ignore_a_different_actual_decision
#print axioms a_secondary_head_checks_the_same_actual_decision
#print axioms a_non_head_does_not_acquire_a_callback_requirement
#print axioms committed_knowledge_does_not_reconsult_a_later_callback
end Hibana.Epf.CoownedResolverAudit
