import Std
import SourceCutMaskCache

/-!
Finite construction model for the existing SourcePath origin table.

The input list is the complete finite image of the original Unfolded::origin
operation over its event_count slots. Each entry is the actual UInt16 result,
including inactive and dormant structural slots. The table is constructed by
widening those entries, not supplied with a lookup-equality assumption.

The native correspondence obligation is that successful index_source fills
the origin segment from this same immutable source and every production
SourcePath retains that segment with that source. This module proves the
construction, both range cases, machine-word roundtrip, and replacement inside
the unchanged scope-first invocation computation. It is not a mechanical Rust
extraction, a runtime qualification, or a performance measurement.
-/

namespace Hibana.EPFConstructedOriginLookup

def buildOrigins (origins : List UInt16) : List USize :=
  origins.map UInt16.toUSize

def packedIndex (frontWords : List USize) (origins : List UInt16)
    (suffix : List USize) : List USize :=
  frontWords ++ (buildOrigins origins ++ suffix)

def rawOrigin (origins : List UInt16) (event : Nat) : Option UInt16 :=
  origins[event]?

def indexedOrigin (frontWords : List USize) (origins : List UInt16)
    (suffix : List USize) (event : Nat) : Option UInt16 :=
  if event < origins.length then
    (packedIndex frontWords origins suffix)[frontWords.length + event]?.map USize.toUInt16
  else
    none

theorem origin_widening_preserves_value (origin : UInt16) :
    origin.toUSize.toNat = origin.toNat := by
  exact UInt16.toNat_toUSize origin

theorem origin_word_roundtrip (origin : UInt16) :
    origin.toUSize.toUInt16 = origin := by
  apply UInt16.toNat.inj
  simp only [USize.toNat_toUInt16, UInt16.toNat_toUSize]
  exact Nat.mod_eq_of_lt origin.toNat_lt

theorem constructed_segment_length (origins : List UInt16) :
    (buildOrigins origins).length = origins.length := by
  simp [buildOrigins]

theorem constructed_cell_is_original_widening (frontWords : List USize)
    (origins : List UInt16) (suffix : List USize) (event : Nat)
    (inside : event < origins.length) :
    (packedIndex frontWords origins suffix)[frontWords.length + event]? =
      (rawOrigin origins event).map UInt16.toUSize := by
  unfold packedIndex
  rw [List.getElem?_append_right (Nat.le_add_right frontWords.length event)]
  rw [Nat.add_sub_cancel_left]
  rw [List.getElem?_append_left (by simpa [buildOrigins] using inside)]
  simp only [buildOrigins, rawOrigin, List.getElem?_map]

theorem constructed_slot_is_in_bounds (frontWords : List USize)
    (origins : List UInt16) (suffix : List USize) (event : Nat)
    (inside : event < origins.length) :
    frontWords.length + event < (packedIndex frontWords origins suffix).length := by
  simp only [packedIndex, List.length_append, constructed_segment_length]
  omega

theorem constructed_origin_lookup_eq_raw (frontWords : List USize)
    (origins : List UInt16) (suffix : List USize) (event : Nat) :
    indexedOrigin frontWords origins suffix event = rawOrigin origins event := by
  by_cases inside : event < origins.length
  · unfold indexedOrigin
    rw [if_pos inside, constructed_cell_is_original_widening frontWords origins suffix event inside]
    cases image : rawOrigin origins event with
    | none => simp
    | some origin => simp
  · have outside : origins.length ≤ event := by omega
    simp only [indexedOrigin, if_neg inside, rawOrigin, List.getElem?_eq_none outside]

theorem constructed_origin_is_present_in_range (frontWords : List USize)
    (origins : List UInt16) (suffix : List USize) (event : Nat)
    (inside : event < origins.length) :
    indexedOrigin frontWords origins suffix event = some origins[event] := by
  rw [constructed_origin_lookup_eq_raw]
  simp [rawOrigin, inside]

theorem constructed_origin_is_absent_out_of_range (frontWords : List USize)
    (origins : List UInt16) (suffix : List USize) (event : Nat)
    (outside : origins.length ≤ event) :
    indexedOrigin frontWords origins suffix event = none := by
  rw [constructed_origin_lookup_eq_raw]
  exact List.getElem?_eq_none outside

theorem empty_source_rejects_every_event (frontWords suffix : List USize) (event : Nat) :
    indexedOrigin frontWords [] suffix event = none := by
  exact constructed_origin_is_absent_out_of_range frontWords [] suffix event (Nat.zero_le event)

theorem auxiliary_segments_do_not_change_origin (leftPrefix rightPrefix : List USize)
    (origins : List UInt16) (leftSuffix rightSuffix : List USize) (event : Nat) :
    indexedOrigin leftPrefix origins leftSuffix event =
      indexedOrigin rightPrefix origins rightSuffix event := by
  rw [constructed_origin_lookup_eq_raw, constructed_origin_lookup_eq_raw]

def finiteOriginal {count : Nat} (original : Fin count → UInt16)
    (event : Nat) : Option UInt16 :=
  if inside : event < count then some (original ⟨event, inside⟩) else none

/-- Enumerating each original result and widening it derives equality to the
    original finite function; no equality of the two lookup operations is a
    hypothesis. This is the native enumerate-and-fill construction. -/
theorem enumerated_table_equals_original_function {count : Nat}
    (original : Fin count → UInt16) (frontWords suffix : List USize) (event : Nat) :
    indexedOrigin frontWords (List.ofFn original) suffix event =
      finiteOriginal original event := by
  rw [constructed_origin_lookup_eq_raw]
  exact List.getElem?_ofFn

structure ScopeBounds where
  start : Nat
  stop : Nat
  first : Nat
  last : Nat

/-- The suffix is the unchanged finite invocation search, with all its retained
    ancestry, checked arithmetic, selected-anchor and fail-closed outcomes.
    Its fixed immutable path/scope environment is closed over by resume. -/
def guardedInvocation {Result : Type} (lookup : Nat → Option UInt16)
    (bounds : Option ScopeBounds) (event : Nat)
    (resume : ScopeBounds → Nat → Option Result) : Option Result := do
  let scope ← bounds
  let origin ← lookup event
  if origin.toUSize.toNat < scope.start ∨ scope.stop ≤ origin.toUSize.toNat then
    none
  else
    resume scope event

def rawInvocation {Result : Type} (origins : List UInt16)
    (bounds : Option ScopeBounds) (event : Nat)
    (resume : ScopeBounds → Nat → Option Result) : Option Result :=
  guardedInvocation (rawOrigin origins) bounds event resume

def indexedInvocation {Result : Type} (frontWords : List USize) (origins : List UInt16)
    (suffix : List USize) (bounds : Option ScopeBounds) (event : Nat)
    (resume : ScopeBounds → Nat → Option Result) : Option Result :=
  guardedInvocation (indexedOrigin frontWords origins suffix) bounds event resume

theorem scope_lookup_is_the_first_guard {Result : Type}
    (lookup : Nat → Option UInt16) (event : Nat)
    (resume : ScopeBounds → Nat → Option Result) :
    guardedInvocation lookup none event resume = none := by
  rfl

theorem invocation_origin_bounds_reject {Result : Type}
    (lookup : Nat → Option UInt16) (scope : ScopeBounds) (event : Nat)
    (origin : UInt16) (found : lookup event = some origin)
    (outside : origin.toNat < scope.start ∨ scope.stop ≤ origin.toNat)
    (resume : ScopeBounds → Nat → Option Result) :
    guardedInvocation lookup (some scope) event resume = none := by
  simp [guardedInvocation, found, outside]

theorem complete_invocation_outcome_is_unchanged {Result : Type}
    (frontWords : List USize) (origins : List UInt16) (suffix : List USize)
    (bounds : Option ScopeBounds) (event : Nat)
    (resume : ScopeBounds → Nat → Option Result) :
    indexedInvocation frontWords origins suffix bounds event resume =
      rawInvocation origins bounds event resume := by
  have lookups : indexedOrigin frontWords origins suffix = rawOrigin origins := by
    funext position
    exact constructed_origin_lookup_eq_raw frontWords origins suffix position
  simp only [indexedInvocation, rawInvocation, lookups]

theorem enumerated_invocation_outcome_is_unchanged {Result : Type} {count : Nat}
    (original : Fin count → UInt16) (frontWords suffix : List USize)
    (bounds : Option ScopeBounds) (event : Nat)
    (resume : ScopeBounds → Nat → Option Result) :
    indexedInvocation frontWords (List.ofFn original) suffix bounds event resume =
      guardedInvocation (finiteOriginal original) bounds event resume := by
  have lookups : indexedOrigin frontWords (List.ofFn original) suffix =
      finiteOriginal original := by
    funext position
    exact enumerated_table_equals_original_function original frontWords suffix position
  simp only [indexedInvocation, lookups]

theorem invocation_success_payload_is_unchanged {Result : Type}
    (frontWords : List USize) (origins : List UInt16) (suffix : List USize)
    (bounds : Option ScopeBounds) (event : Nat)
    (resume : ScopeBounds → Nat → Option Result) (result : Result) :
    indexedInvocation frontWords origins suffix bounds event resume = some result ↔
      rawInvocation origins bounds event resume = some result := by
  rw [complete_invocation_outcome_is_unchanged]

theorem invocation_failure_is_unchanged {Result : Type}
    (frontWords : List USize) (origins : List UInt16) (suffix : List USize)
    (bounds : Option ScopeBounds) (event : Nat)
    (resume : ScopeBounds → Nat → Option Result) :
    indexedInvocation frontWords origins suffix bounds event resume = none ↔
      rawInvocation origins bounds event resume = none := by
  rw [complete_invocation_outcome_is_unchanged]

/-! A mandatory query target makes some lost original edges a necessary
leaf exclusion. Only the immutable original origin/body range is used here.
The invocation suffix, retained ancestry and all remaining discharge fields
may vary arbitrarily with the alternative. The source-edge gate below is the
complete finite pair scan; passing it is necessary, not sufficient, for the
unchanged full reselect. Native decoding and query-target selectedness remain
the reviewed correspondence boundary. No actor-value/literal Binding premise
is needed. Dormant padding must remain neutral in native propagation. -/

structure ScopedCut (Invocation : Type) where
  bounds : ScopeBounds
  invocation : Invocation

structure DischargeTail where
  bodyAfter : Bool
  sameEnclosing : Bool
  hasOrigin : Bool
  targetRange : Bool
  allBodyBefore : Bool

def guardedCutDischarge {Invocation : Type} [DecidableEq Invocation]
    (lookup : Nat → Option UInt16) (resume : ScopeBounds → Nat → Option Invocation)
    (tail : ScopedCut Invocation → Nat → DischargeTail)
    (cut : ScopedCut Invocation) (first second : Nat) : Bool :=
  let rest := tail cut second
  SourceCutMaskCache.nativeBoundDecision
    (decide (guardedInvocation lookup (some cut.bounds) first resume = some cut.invocation))
    rest.bodyAfter rest.sameEnclosing rest.hasOrigin rest.targetRange rest.allBodyBefore

def outsideAllCutBodies {Invocation : Type} (lookup : Nat → Option UInt16)
    (cuts : List (ScopedCut Invocation)) (event : Nat) : Bool :=
  match lookup event with
  | none => false
  | some origin => cuts.all fun cut =>
      decide (origin.toNat < cut.bounds.start ∨ cut.bounds.stop ≤ origin.toNat)

def guardedDischargeAny {Invocation : Type} [DecidableEq Invocation]
    (lookup : Nat → Option UInt16) (resume : ScopeBounds → Nat → Option Invocation)
    (tail : ScopedCut Invocation → Nat → DischargeTail)
    (cuts : List (ScopedCut Invocation)) (first second : Nat) : Bool :=
  cuts.any fun cut => guardedCutDischarge lookup resume tail cut first second

theorem an_outside_original_origin_prevents_discharge_for_every_alternative
    {Invocation : Type} [DecidableEq Invocation]
    (lookup : Nat → Option UInt16) (resume : ScopeBounds → Nat → Option Invocation)
    (tail : ScopedCut Invocation → Nat → DischargeTail)
    (cut : ScopedCut Invocation) (first second : Nat) (origin : UInt16)
    (found : lookup first = some origin)
    (outside : origin.toNat < cut.bounds.start ∨ cut.bounds.stop ≤ origin.toNat) :
    guardedCutDischarge lookup resume tail cut first second = false := by
  have absent := invocation_origin_bounds_reject lookup cut.bounds first origin found outside resume
  simp [guardedCutDischarge, absent, SourceCutMaskCache.nativeBoundDecision]

theorem all_immutable_body_vetoes_prevent_every_discharge
    {Invocation : Type} [DecidableEq Invocation]
    (lookup : Nat → Option UInt16) (resume : ScopeBounds → Nat → Option Invocation)
    (tail : ScopedCut Invocation → Nat → DischargeTail)
    (cuts : List (ScopedCut Invocation)) (first second : Nat)
    (outside : outsideAllCutBodies lookup cuts first = true) :
    guardedDischargeAny lookup resume tail cuts first second = false := by
  cases found : lookup first with
  | none => simp [outsideAllCutBodies, found] at outside
  | some origin =>
      have allBounds : cuts.all (fun cut =>
          decide (origin.toNat < cut.bounds.start ∨ cut.bounds.stop ≤ origin.toNat)) = true := by
        simpa [outsideAllCutBodies, found] using outside
      apply List.any_eq_false.mpr
      intro cut member
      have bounds := List.all_eq_true.mp allBounds cut member
      have absent := an_outside_original_origin_prevents_discharge_for_every_alternative
        lookup resume tail cut first second origin found (by simpa using bounds)
      simp [absent]

def selectedEdgeGuard (selected : Nat → Bool) (original woven discharged : Nat → Nat → Bool)
    (first second : Nat) : Bool :=
  !(selected first && selected second && original first second) ||
    woven first second || discharged first second

def completeSelectedEdgeGate (events : List Nat) (selected : Nat → Bool)
    (original woven discharged : Nat → Nat → Bool) : Bool :=
  events.all fun first => events.all fun second =>
    selectedEdgeGuard selected original woven discharged first second

theorem the_complete_pair_scan_preserves_each_selected_original_edge
    (events : List Nat) (selected : Nat → Bool) (original woven discharged : Nat → Nat → Bool)
    (first second : Nat) (firstIn : first ∈ events) (secondIn : second ∈ events)
    (firstSelected : selected first = true) (secondSelected : selected second = true)
    (edge : original first second = true)
    (passed : completeSelectedEdgeGate events selected original woven discharged = true) :
    woven first second = true ∨ discharged first second = true := by
  have row := List.all_eq_true.mp passed first firstIn
  have pair := List.all_eq_true.mp row second secondIn
  simpa [selectedEdgeGuard, firstSelected, secondSelected, edge, Bool.or_eq_true] using pair

def impossibleTargetEdge {Invocation : Type} (lookup : Nat → Option UInt16)
    (cuts : List (ScopedCut Invocation)) (original woven : Nat → Nat → Bool)
    (target event : Nat) : Bool :=
  (original event target && !woven event target && outsideAllCutBodies lookup cuts event) ||
    (original target event && !woven target event && outsideAllCutBodies lookup cuts target)

theorem a_lost_immutable_edge_cannot_have_two_selected_endpoints
    {Invocation : Type} [DecidableEq Invocation]
    (lookup : Nat → Option UInt16) (resume : ScopeBounds → Nat → Option Invocation)
    (tail : ScopedCut Invocation → Nat → DischargeTail) (cuts : List (ScopedCut Invocation))
    (events : List Nat) (selected : Nat → Bool) (original woven : Nat → Nat → Bool)
    (first second : Nat) (firstIn : first ∈ events) (secondIn : second ∈ events)
    (firstSelected : selected first = true) (secondSelected : selected second = true)
    (edge : original first second = true) (lost : woven first second = false)
    (outside : outsideAllCutBodies lookup cuts first = true)
    (passed : completeSelectedEdgeGate events selected original woven
      (guardedDischargeAny lookup resume tail cuts) = true) : False := by
  have guard := the_complete_pair_scan_preserves_each_selected_original_edge events selected
    original woven (guardedDischargeAny lookup resume tail cuts) first second firstIn secondIn
    firstSelected secondSelected edge passed
  have none := all_immutable_body_vetoes_prevent_every_discharge lookup resume tail cuts
    first second outside
  simp [lost, none] at guard

theorem a_mandatory_target_excludes_only_the_other_endpoint_of_an_impossible_edge
    {Invocation : Type} [DecidableEq Invocation]
    (lookup : Nat → Option UInt16) (resume : ScopeBounds → Nat → Option Invocation)
    (tail : ScopedCut Invocation → Nat → DischargeTail) (cuts : List (ScopedCut Invocation))
    (events : List Nat) (selected : Nat → Bool) (original woven : Nat → Nat → Bool)
    (target event : Nat) (targetIn : target ∈ events) (eventIn : event ∈ events)
    (targetSelected : selected target = true)
    (impossible : impossibleTargetEdge lookup cuts original woven target event = true)
    (passed : completeSelectedEdgeGate events selected original woven
      (guardedDischargeAny lookup resume tail cuts) = true) : selected event = false := by
  cases actual : selected event with
  | false => rfl
  | true =>
      have cases := Bool.or_eq_true_iff.mp impossible
      rcases cases with incoming | outgoing
      · have both := Bool.and_eq_true_iff.mp incoming
        have pair := Bool.and_eq_true_iff.mp both.1
        exact False.elim (a_lost_immutable_edge_cannot_have_two_selected_endpoints
          lookup resume tail cuts events selected original woven event target eventIn targetIn
          actual targetSelected pair.1 (by simpa using pair.2) both.2 passed)
      · have both := Bool.and_eq_true_iff.mp outgoing
        have pair := Bool.and_eq_true_iff.mp both.1
        exact False.elim (a_lost_immutable_edge_cannot_have_two_selected_endpoints
          lookup resume tail cuts events selected original woven target event targetIn eventIn
          targetSelected actual pair.1 (by simpa using pair.2) both.2 passed)

theorem adding_the_target_edge_filter_keeps_every_successful_selected_leaf
    {Invocation : Type} [DecidableEq Invocation]
    (lookup : Nat → Option UInt16) (resume : ScopeBounds → Nat → Option Invocation)
    (tail : ScopedCut Invocation → Nat → DischargeTail) (cuts : List (ScopedCut Invocation))
    (events : List Nat) (selected necessary : Nat → Bool) (original woven : Nat → Nat → Bool)
    (target : Nat) (targetIn : target ∈ events) (targetSelected : selected target = true)
    (oldNecessary : ∀ event ∈ events, selected event = true → necessary event = true)
    (passed : completeSelectedEdgeGate events selected original woven
      (guardedDischargeAny lookup resume tail cuts) = true) :
    ∀ event ∈ events, selected event = true →
      (necessary event && !impossibleTargetEdge lookup cuts original woven target event) = true := by
  intro event member selectedHere
  have kept : impossibleTargetEdge lookup cuts original woven target event = false := by
    cases excluded : impossibleTargetEdge lookup cuts original woven target event with
    | false => rfl
    | true =>
        have absent := a_mandatory_target_excludes_only_the_other_endpoint_of_an_impossible_edge
          lookup resume tail cuts events selected original woven target event targetIn member
          targetSelected excluded passed
        simp [selectedHere] at absent
  simp [oldNecessary event member selectedHere, kept]

#print axioms an_outside_original_origin_prevents_discharge_for_every_alternative
#print axioms all_immutable_body_vetoes_prevent_every_discharge
#print axioms the_complete_pair_scan_preserves_each_selected_original_edge
#print axioms a_lost_immutable_edge_cannot_have_two_selected_endpoints
#print axioms a_mandatory_target_excludes_only_the_other_endpoint_of_an_impossible_edge
#print axioms adding_the_target_edge_filter_keeps_every_successful_selected_leaf

#print axioms origin_widening_preserves_value
#print axioms origin_word_roundtrip
#print axioms constructed_segment_length
#print axioms constructed_cell_is_original_widening
#print axioms constructed_slot_is_in_bounds
#print axioms constructed_origin_lookup_eq_raw
#print axioms constructed_origin_is_present_in_range
#print axioms constructed_origin_is_absent_out_of_range
#print axioms empty_source_rejects_every_event
#print axioms auxiliary_segments_do_not_change_origin
#print axioms enumerated_table_equals_original_function
#print axioms scope_lookup_is_the_first_guard
#print axioms invocation_origin_bounds_reject
#print axioms complete_invocation_outcome_is_unchanged
#print axioms enumerated_invocation_outcome_is_unchanged
#print axioms invocation_success_payload_is_unchanged
#print axioms invocation_failure_is_unchanged

end Hibana.EPFConstructedOriginLookup
