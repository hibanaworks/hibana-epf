import Hibana.SourceBatchGrouping

set_option autoImplicit false

/-!
Skip only the label-array rewrite whose old and new labels are equal.
The guard is still evaluated for every enumerated edge, in the same order.
This proves exact equality with SourceBatchGrouping.merge and its complete
scan, not merely preservation of connectivity or safety. The partial scan
also retains a failed guard evaluation. No timing claim is made.
-/
namespace Hibana.GroupingIdentityMerge

theorem merge_is_identity_when_old_equals_new
    (labels : Nat → Nat) (edge : Nat × Nat)
    (same : max (labels edge.1) (labels edge.2) =
      min (labels edge.1) (labels edge.2)) :
    SourceBatchGrouping.merge labels edge = labels := by
  funext index
  unfold SourceBatchGrouping.merge
  split
  next matched => exact same.symm.trans matched.symm
  next _ => rfl

theorem merge_is_identity_when_endpoint_labels_match
    (labels : Nat → Nat) (edge : Nat × Nat)
    (same : labels edge.1 = labels edge.2) :
    SourceBatchGrouping.merge labels edge = labels := by
  apply merge_is_identity_when_old_equals_new labels edge
  simp [same]

/-- The native optimization is exactly `if old != new { relabel(...) }`. -/
def mergeSkippingIdentity (labels : Nat → Nat) (edge : Nat × Nat) : Nat → Nat :=
  if max (labels edge.1) (labels edge.2) = min (labels edge.1) (labels edge.2) then
    labels
  else SourceBatchGrouping.merge labels edge

theorem mergeSkippingIdentity_eq_merge (labels : Nat → Nat) (edge : Nat × Nat) :
    mergeSkippingIdentity labels edge = SourceBatchGrouping.merge labels edge := by
  unfold mergeSkippingIdentity
  split
  next same => exact (merge_is_identity_when_old_equals_new labels edge same).symm
  next _ => rfl

/-- The original guard remains outside the merge optimization. -/
def scanSkippingIdentity (safe : Nat → Nat → Bool) :
    List (Nat × Nat) → (Nat → Nat) → Nat → Nat
  | [], labels => labels
  | edge :: rest, labels =>
      scanSkippingIdentity safe rest
        (if safe edge.1 edge.2 then labels else mergeSkippingIdentity labels edge)

theorem scanSkippingIdentity_eq_scan
    (safe : Nat → Nat → Bool) (edges : List (Nat × Nat)) (initial : Nat → Nat) :
    scanSkippingIdentity safe edges initial = SourceBatchGrouping.scan safe edges initial := by
  induction edges generalizing initial with
  | nil => rfl
  | cons edge rest ih =>
      simp only [scanSkippingIdentity, SourceBatchGrouping.scan,
        mergeSkippingIdentity_eq_merge, ih]

theorem the_existing_partition_contract_is_unchanged
    (safe : Nat → Nat → Bool) (edges : List (Nat × Nat)) (initial : Nat → Nat) :
    (∀ first second, initial first = initial second →
      scanSkippingIdentity safe edges initial first =
        scanSkippingIdentity safe edges initial second) ∧
    (∀ first second, (first, second) ∈ edges →
      scanSkippingIdentity safe edges initial first ≠
        scanSkippingIdentity safe edges initial second → safe first second = true) := by
  simpa only [scanSkippingIdentity_eq_scan] using
    SourceBatchGrouping.labels safe edges initial

/-- The pre-optimization native guard may decline with `none`. -/
def scanPartial (safe : Nat → Nat → Option Bool) :
    List (Nat × Nat) → (Nat → Nat) → Option (Nat → Nat)
  | [], labels => some labels
  | edge :: rest, labels =>
      match safe edge.1 edge.2 with
      | none => none
      | some allowed =>
          scanPartial safe rest
            (if allowed then labels else SourceBatchGrouping.merge labels edge)

/-- Do not skip a guard even when its endpoints already share a label. -/
def scanPartialSkippingIdentity (safe : Nat → Nat → Option Bool) :
    List (Nat × Nat) → (Nat → Nat) → Option (Nat → Nat)
  | [], labels => some labels
  | edge :: rest, labels =>
      match safe edge.1 edge.2 with
      | none => none
      | some allowed =>
          scanPartialSkippingIdentity safe rest
            (if allowed then labels else mergeSkippingIdentity labels edge)

theorem partial_scan_results_and_failures_are_exactly_equal
    (safe : Nat → Nat → Option Bool) (edges : List (Nat × Nat)) (initial : Nat → Nat) :
    scanPartialSkippingIdentity safe edges initial = scanPartial safe edges initial := by
  induction edges generalizing initial with
  | nil => rfl
  | cons edge rest ih =>
      cases decision : safe edge.1 edge.2 with
      | none => simp only [scanPartialSkippingIdentity, scanPartial, decision]
      | some allowed =>
          simp only [scanPartialSkippingIdentity, scanPartial, decision,
            mergeSkippingIdentity_eq_merge, ih]

theorem a_failed_guard_is_still_evaluated_and_declined
    (safe : Nat → Nat → Option Bool) (edge : Nat × Nat)
    (rest : List (Nat × Nat)) (labels : Nat → Nat)
    (failed : safe edge.1 edge.2 = none) :
    scanPartialSkippingIdentity safe (edge :: rest) labels = none := by
  simp only [scanPartialSkippingIdentity, failed]

theorem failure_equivalence
    (safe : Nat → Nat → Option Bool) (edges : List (Nat × Nat)) (initial : Nat → Nat) :
    scanPartialSkippingIdentity safe edges initial = none ↔
      scanPartial safe edges initial = none := by
  rw [partial_scan_results_and_failures_are_exactly_equal]

/-- The renderer and its other immutable inputs remain unchanged natively. -/
theorem downstream_rendering_is_unchanged
    {Candidate : Type} (render : (Nat → Nat) → Candidate)
    (safe : Nat → Nat → Bool) (edges : List (Nat × Nat)) (initial : Nat → Nat) :
    render (scanSkippingIdentity safe edges initial) =
      render (SourceBatchGrouping.scan safe edges initial) :=
  congrArg render (scanSkippingIdentity_eq_scan safe edges initial)

#print axioms merge_is_identity_when_old_equals_new
#print axioms merge_is_identity_when_endpoint_labels_match
#print axioms mergeSkippingIdentity_eq_merge
#print axioms scanSkippingIdentity_eq_scan
#print axioms the_existing_partition_contract_is_unchanged
#print axioms partial_scan_results_and_failures_are_exactly_equal
#print axioms a_failed_guard_is_still_evaluated_and_declined
#print axioms failure_equivalence
#print axioms downstream_rendering_is_unchanged

end Hibana.GroupingIdentityMerge
