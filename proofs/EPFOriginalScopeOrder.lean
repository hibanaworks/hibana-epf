import EPFOriginalOrderIndex

set_option autoImplicit false

/-!
The original protocol's literal order can be read from its existing checked
scope groups. Sequence separates in order; Parallel and Route separate without
order; Roll adds no literal position. This file constructs every separating
interval from the source rather than assuming equality of two order oracles.

Native correspondence: Protocol::new has checked every complete 4/2/3-marker
Route/Roll/Parallel group and laminar interval, and scope_index is a permutation
of those original markers grouped by identity. The native scan decodes the
same start/split/end triples and skips Roll groups. This is a source-index
optimization, not a runtime permission, selected-path order, or Rust extraction.
-/
namespace Hibana.EPFOriginalScopeOrder

open EndpointDelegation EPFOriginalOrderIndex

structure Separator where
  start : Nat
  split : Nat
  stop : Nat
  deriving DecidableEq, Repr

def separators : Source → Nat → List Separator
  | .send _, _ => []
  | .seq left right, base =>
      separators left base ++ separators right (base + left.eventCount)
  | .par left right, base | .route _ left right, base =>
      ⟨base, base + left.eventCount, base + left.eventCount + right.eventCount⟩ ::
        (separators left base ++ separators right (base + left.eventCount))
  | .roll body, base => separators body base

def blocks (first second : Nat) (scope : Separator) : Bool :=
  decide (scope.start ≤ first ∧ first < scope.split ∧
    scope.split ≤ second ∧ second < scope.stop)

theorem source_nonempty (source : Source) : 0 < source.eventCount := by
  induction source <;> simp_all [Source.eventCount] <;> omega

theorem constructed_separator_bounds (source : Source) (base : Nat)
    (scope : Separator) (member : scope ∈ separators source base) :
    base ≤ scope.start ∧ scope.start < scope.split ∧ scope.split < scope.stop ∧
      scope.stop ≤ base + source.eventCount := by
  induction source generalizing base with
  | send message => simp [separators] at member
  | roll body ih => exact ih base member
  | seq left right leftIH rightIH =>
      simp only [separators, List.mem_append] at member
      rcases member with found | found
      · have facts := leftIH base found
        simp only [Source.eventCount]
        omega
      · have facts := rightIH (base + left.eventCount) found
        simp only [Source.eventCount]
        omega
  | par left right leftIH rightIH
  | route resolver left right leftIH rightIH =>
      simp only [separators, List.mem_cons, List.mem_append] at member
      rcases member with rfl | found | found
      · have positiveLeft := source_nonempty left
        have positiveRight := source_nonempty right
        simp only [Source.eventCount]
        omega
      · have facts := leftIH base found
        simp only [Source.eventCount]
        omega
      · have facts := rightIH (base + left.eventCount) found
        simp only [Source.eventCount]
        omega

theorem no_separator_crosses_an_outside_pair (source : Source)
    (base first second : Nat)
    (outside : first < base ∨ base + source.eventCount ≤ second) :
    (separators source base).any (blocks first second) = false := by
  apply List.any_eq_false.mpr
  intro scope member
  have bounds := constructed_separator_bounds source base scope member
  intro blocked
  have crossing : scope.start ≤ first ∧ first < scope.split ∧
      scope.split ≤ second ∧ second < scope.stop := of_decide_eq_true blocked
  omega

theorem complete_scope_scan_matches_constructor_descent (source : Source)
    (base first second : Nat)
    (inside : base ≤ first ∧ first < second ∧ second < base + source.eventCount) :
    (!(separators source base).any (blocks first second)) =
      reference (sourceLayout source) (fun _ _ => false) base first second := by
  induction source generalizing base first second with
  | send message => simp only [Source.eventCount] at inside; omega
  | roll body ih => exact ih base first second inside
  | seq left right leftIH rightIH
  | par left right leftIH rightIH
  | route resolver left right leftIH rightIH =>
      have positiveLeft := source_nonempty left
      have positiveRight := source_nonempty right
      simp only [Source.eventCount] at inside
      by_cases secondLeft : second < base + left.eventCount
      · have noRight := no_separator_crosses_an_outside_pair right
            (base + left.eventCount) first second (Or.inl (by omega))
        have leftInside : base ≤ first ∧ first < second ∧
            second < base + left.eventCount := by omega
        have ih := leftIH base first second leftInside
        simpa [separators, List.any_append, noRight, blocks, sourceLayout,
          reference, source_layout_has_every_original_literal, secondLeft,
          show ¬ base + left.eventCount ≤ second by omega] using ih
      · by_cases firstRight : base + left.eventCount ≤ first
        · have noLeft := no_separator_crosses_an_outside_pair left base first second
              (Or.inr (by omega))
          have rightInside : base + left.eventCount ≤ first ∧ first < second ∧
              second < base + left.eventCount + right.eventCount := by omega
          have ih := rightIH (base + left.eventCount) first second rightInside
          simpa [separators, List.any_append, noLeft, blocks, sourceLayout,
            reference, source_layout_has_every_original_literal, secondLeft,
            firstRight, show ¬ first < base + left.eventCount by omega] using ih
        · have noLeft := no_separator_crosses_an_outside_pair left base first second
              (Or.inr (by omega))
          have noRight := no_separator_crosses_an_outside_pair right
              (base + left.eventCount) first second (Or.inl (by omega))
          simp [separators, List.any_append, noLeft, noRight, blocks,
            sourceLayout, reference, source_layout_has_every_original_literal,
            secondLeft, firstRight, value, inside.1,
            show first < base + left.eventCount by omega,
            show base + left.eventCount ≤ second by omega,
            show second < base + left.eventCount + right.eventCount by omega]

theorem original_scope_scan_matches_raw_order (source : Source)
    (first second : Nat) (ordered : first < second)
    (inBounds : second < source.eventCount) :
    (!(separators source 0).any (blocks first second)) = sourceWalk source first second := by
  have exactScan := complete_scope_scan_matches_constructor_descent source
    0 first second ⟨Nat.zero_le _, ordered, by simpa using inBounds⟩
  have exactWalk := source_constructor_derives_exact_reference source
    (fun _ _ => false) 0 first second ordered
  exact exactScan.trans (by simpa using exactWalk)

theorem raw_order_rejects_nonforward_pair (source : Source)
    (first second : Nat) (nonforward : second ≤ first) :
    sourceWalk source first second = false := by
  induction source generalizing first second with
  | send message => rfl
  | roll body ih => exact ih first second nonforward
  | seq left right leftIH rightIH
  | par left right leftIH rightIH
  | route resolver left right leftIH rightIH =>
      by_cases secondLeft : second < left.eventCount
      · simpa [sourceWalk, secondLeft] using leftIH first second nonforward
      · have firstRight : left.eventCount ≤ first := by omega
        simpa [sourceWalk, secondLeft, firstRight] using
          rightIH (first - left.eventCount) (second - left.eventCount) (by omega)

def scanOrRaw (source : Source) (first second : Nat) : Bool :=
  if second ≤ first then false
  else if second < source.eventCount then
    !(separators source 0).any (blocks first second)
  else sourceWalk source first second

theorem complete_dispatch_preserves_all_queries (source : Source) (first second : Nat) :
    scanOrRaw source first second = sourceWalk source first second := by
  by_cases nonforward : second ≤ first
  · simp [scanOrRaw, nonforward, raw_order_rejects_nonforward_pair source first second nonforward]
  · have ordered : first < second := by omega
    by_cases inBounds : second < source.eventCount
    · simp [scanOrRaw, nonforward, inBounds,
        original_scope_scan_matches_raw_order source first second ordered inBounds]
    · simp [scanOrRaw, nonforward, inBounds]

theorem group_order_does_not_change_the_scan (first second : Nat)
    (original grouped : List Separator) (permutation : original.Perm grouped) :
    (!original.any (blocks first second)) = (!grouped.any (blocks first second)) := by
  have same := permutation.any_eq (f := blocks first second)
  rw [same]

theorem unchanged_consumer_keeps_its_result {Result : Type}
    (source : Source) (consumer : (Nat → Nat → Bool) → Result) :
    consumer (scanOrRaw source) = consumer (sourceWalk source) := by
  have same : scanOrRaw source = sourceWalk source := by
    funext first second
    exact complete_dispatch_preserves_all_queries source first second
  rw [same]

end Hibana.EPFOriginalScopeOrder
