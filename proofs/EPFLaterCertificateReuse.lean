import Hibana.NullableCrossPathHeads

set_option autoImplicit false
set_option maxRecDepth 16384
set_option maxHeartbeats 4000000

namespace Hibana.EPFLaterCertificateReuse

/- One call's source/path/owner/parent/history/membership are fixed.
`complete` is the unchanged entire later certificate, including current cut.
This proves finite-search verdict equality, not Rust extraction or purity of
arbitrary stateful Fn/Clone+Iterator code. Native caller mapping is separate. -/

structure Scope where
  key : Nat
  first : Nat
  stop : Nat
  deriving DecidableEq, Repr

def Scope.contains (scope : Scope) (origin : Nat) : Bool :=
  decide (scope.first ≤ origin ∧ origin < scope.stop)

structure Marker where
  isRoll : Bool
  nullableOpen : Bool
  bounds : Option Scope

def candidate (parent : Nat) (marker : Marker) : Option Scope :=
  if marker.isRoll && marker.nullableOpen then
    match marker.bounds with
    | none => none
    | some scope =>
        if scope.key ≠ parent ∧ scope.first < scope.stop then some scope else none
  else none

def markerPasses (parent : Nat) (complete : Scope → Bool)
    (origin : Nat) (marker : Marker) : Bool :=
  match candidate parent marker with
  | none => false
  | some scope => scope.contains origin && complete scope

def originalSearch (parent : Nat) (complete : Scope → Bool)
    (origin : Nat) (markers : List Marker) : Bool :=
  markers.any (markerPasses parent complete origin)

def findWitness (parent : Nat) (complete : Scope → Bool) (origin : Nat) :
    List Marker → Option Scope
  | [] => none
  | marker :: rest =>
      match candidate parent marker with
      | none => findWitness parent complete origin rest
      | some scope =>
          if scope.contains origin && complete scope then some scope
          else findWitness parent complete origin rest

def Genuine (parent : Nat) (markers : List Marker) (scope : Scope) : Prop :=
  ∃ marker ∈ markers, candidate parent marker = some scope

def CacheSound (parent : Nat) (markers : List Marker) (complete : Scope → Bool) :
    Option Scope → Prop
  | none => True
  | some scope => Genuine parent markers scope ∧ complete scope = true

theorem candidate_keeps_the_original_scope_conditions
    {parent : Nat} {marker : Marker} {scope : Scope}
    (found : candidate parent marker = some scope) :
    marker.isRoll = true ∧ marker.nullableOpen = true ∧
      marker.bounds = some scope ∧ scope.key ≠ parent ∧ scope.first < scope.stop := by
  cases roll : marker.isRoll with
  | false => simp [candidate, roll] at found
  | true =>
    cases nullable : marker.nullableOpen with
    | false => simp [candidate, roll, nullable] at found
    | true =>
      cases bounds : marker.bounds with
      | none => simp [candidate, roll, nullable, bounds] at found
      | some actual =>
        by_cases valid : actual.key ≠ parent ∧ actual.first < actual.stop
        · have same : actual = scope := by
            simpa [candidate, roll, nullable, bounds, valid] using found
          subst scope
          exact ⟨rfl, rfl, rfl, valid.1, valid.2⟩
        · simp [candidate, roll, nullable, bounds, valid] at found

theorem witness_search_has_exactly_the_original_boolean_result
    (parent : Nat) (complete : Scope → Bool) (origin : Nat) (markers : List Marker) :
    (findWitness parent complete origin markers).isSome =
      originalSearch parent complete origin markers := by
  induction markers with
  | nil => rfl
  | cons marker rest ih =>
    cases chosen : candidate parent marker with
    | none => simpa [findWitness, originalSearch, markerPasses, chosen] using ih
    | some scope =>
      cases passed : scope.contains origin && complete scope with
      | false => simpa [findWitness, originalSearch, markerPasses, chosen, passed] using ih
      | true => simp [findWitness, originalSearch, markerPasses, chosen, passed]

theorem successful_search_extracts_a_genuine_complete_witness
    {parent : Nat} {complete : Scope → Bool} {origin : Nat}
    {markers : List Marker} {scope : Scope}
    (found : findWitness parent complete origin markers = some scope) :
    Genuine parent markers scope ∧ scope.contains origin = true ∧ complete scope = true := by
  induction markers with
  | nil => simp [findWitness] at found
  | cons marker rest ih =>
    have lift (tailFound : findWitness parent complete origin rest = some scope) :
        Genuine parent (marker :: rest) scope ∧
          scope.contains origin = true ∧ complete scope = true := by
      obtain ⟨⟨prior, present, selected⟩, covered, checked⟩ := ih tailFound
      exact ⟨⟨prior, List.mem_cons_of_mem marker present, selected⟩, covered, checked⟩
    cases chosen : candidate parent marker with
    | none => exact lift (by simpa [findWitness, chosen] using found)
    | some actual =>
      cases passed : actual.contains origin && complete actual with
      | false => exact lift (by simpa [findWitness, chosen, passed] using found)
      | true =>
        have same : actual = scope := by simpa [findWitness, chosen, passed] using found
        subst scope
        exact ⟨⟨marker, by simp, chosen⟩,
          (Bool.and_eq_true_iff.mp passed).1, (Bool.and_eq_true_iff.mp passed).2⟩

theorem a_complete_cached_witness_is_an_original_search_witness
    {parent : Nat} {markers : List Marker} {complete : Scope → Bool}
    {scope : Scope} {origin : Nat}
    (genuine : Genuine parent markers scope)
    (checked : complete scope = true) (covered : scope.contains origin = true) :
    originalSearch parent complete origin markers = true := by
  obtain ⟨marker, present, selected⟩ := genuine
  apply List.any_eq_true.mpr
  exact ⟨marker, present, by simp [markerPasses, selected, covered, checked]⟩

def fallback (parent : Nat) (markers : List Marker) (complete : Scope → Bool)
    (origin : Nat) (cached : Option Scope) : Bool × Option Scope :=
  match findWitness parent complete origin markers with
  | none => (false, cached)
  | some scope => (true, some scope)

def reuse (parent : Nat) (markers : List Marker) (complete : Scope → Bool)
    (origin : Nat) (cached : Option Scope) : Bool × Option Scope :=
  match cached with
  | none => fallback parent markers complete origin cached
  | some scope =>
      if scope.contains origin then (true, cached)
      else fallback parent markers complete origin cached

theorem complete_fallback_keeps_the_exact_result_and_success_invariant
    {parent : Nat} {markers : List Marker} {complete : Scope → Bool}
    (origin : Nat) {cached : Option Scope}
    (sound : CacheSound parent markers complete cached) :
    (fallback parent markers complete origin cached).1 =
        originalSearch parent complete origin markers ∧
      CacheSound parent markers complete (fallback parent markers complete origin cached).2 := by
  cases found : findWitness parent complete origin markers with
  | none =>
    constructor
    · simpa [fallback, found] using
        witness_search_has_exactly_the_original_boolean_result parent complete origin markers
    · simpa [fallback, found] using sound
  | some scope =>
    have facts := successful_search_extracts_a_genuine_complete_witness found
    constructor
    · simpa [fallback, found] using
        witness_search_has_exactly_the_original_boolean_result parent complete origin markers
    · simpa [fallback, found, CacheSound] using And.intro facts.1 facts.2.2

theorem a_local_hit_or_full_fallback_keeps_exact_value_and_complete_witness
    {parent : Nat} {markers : List Marker} {complete : Scope → Bool}
    (origin : Nat) {cached : Option Scope}
    (sound : CacheSound parent markers complete cached) :
    (reuse parent markers complete origin cached).1 =
        originalSearch parent complete origin markers ∧
      CacheSound parent markers complete (reuse parent markers complete origin cached).2 := by
  cases cached with
  | none =>
    simpa [reuse] using
      complete_fallback_keeps_the_exact_result_and_success_invariant origin sound
  | some scope =>
    cases covered : scope.contains origin with
    | false =>
      simpa [reuse, covered] using
        complete_fallback_keeps_the_exact_result_and_success_invariant origin sound
    | true =>
      have old := a_complete_cached_witness_is_an_original_search_witness
        sound.1 sound.2 covered
      constructor
      · simp [reuse, covered, old]
      · simpa [reuse, covered] using sound

theorem failed_fallback_does_not_cache_failure
    {parent : Nat} {markers : List Marker} {complete : Scope → Bool}
    {origin : Nat} {cached : Option Scope}
    (failed : (fallback parent markers complete origin cached).1 = false) :
    (fallback parent markers complete origin cached).2 = cached := by
  cases found : findWitness parent complete origin markers with
  | none => simp [fallback, found]
  | some scope => simp [fallback, found] at failed

theorem a_failed_reuse_attempt_keeps_the_previous_success_witness
    {parent : Nat} {markers : List Marker} {complete : Scope → Bool}
    {origin : Nat} {cached : Option Scope}
    (failed : (reuse parent markers complete origin cached).1 = false) :
    (reuse parent markers complete origin cached).2 = cached := by
  cases cached with
  | none =>
    exact failed_fallback_does_not_cache_failure (by simpa [reuse] using failed)
  | some scope =>
    cases covered : scope.contains origin with
    | false =>
      simpa [reuse, covered] using failed_fallback_does_not_cache_failure
        (by simpa [reuse, covered] using failed)
    | true => simp [reuse, covered] at failed

theorem an_outside_origin_uses_the_same_complete_fallback
    (parent : Nat) (markers : List Marker) (complete : Scope → Bool)
    (origin : Nat) (scope : Scope) (outside : scope.contains origin = false) :
    reuse parent markers complete origin (some scope) =
      fallback parent markers complete origin (some scope) := by
  simp [reuse, outside]

structure RawRow where
  origin : Nat
  insideParent : Bool
  transfersKey : Bool
  earlierNonrepeatingDeparture : Bool
  receiver : Option Nat

inductive RowCase where
  | skip
  | reject
  | restoration (origin : Nat)
  deriving DecidableEq, Repr

def classify (excluded : Nat) (row : RawRow) : RowCase :=
  if row.insideParent || !row.transfersKey || row.earlierNonrepeatingDeparture then .skip
  else
    match row.receiver with
    | none => .reject
    | some receiver => if receiver ≠ excluded then .skip else .restoration row.origin

def originalRow (parent : Nat) (markers : List Marker) (complete : Scope → Bool)
    (excluded : Nat) (row : RawRow) : Bool :=
  match classify excluded row with
  | .skip => true
  | .reject => false
  | .restoration origin => originalSearch parent complete origin markers

def originalScan (parent : Nat) (markers : List Marker) (complete : Scope → Bool)
    (excluded : Nat) (rows : List RawRow) : Bool :=
  rows.all (originalRow parent markers complete excluded)

def sharedScan (parent : Nat) (markers : List Marker) (complete : Scope → Bool)
    (excluded : Nat) : List RawRow → Option Scope → Bool
  | [], _ => true
  | row :: rest, cached =>
      match classify excluded row with
      | .skip => sharedScan parent markers complete excluded rest cached
      | .reject => false
      | .restoration origin =>
          let result := reuse parent markers complete origin cached
          result.1 && sharedScan parent markers complete excluded rest result.2

theorem the_complete_raw_row_scan_preserves_the_exact_boolean_verdict
    {parent : Nat} {markers : List Marker} {complete : Scope → Bool}
    (excluded : Nat) (rows : List RawRow) {cached : Option Scope}
    (sound : CacheSound parent markers complete cached) :
    sharedScan parent markers complete excluded rows cached =
      originalScan parent markers complete excluded rows := by
  induction rows generalizing cached with
  | nil => rfl
  | cons row rest ih =>
    cases action : classify excluded row with
    | skip =>
      simpa [sharedScan, originalScan, originalRow, action] using ih sound
    | reject => simp [sharedScan, originalScan, originalRow, action]
    | restoration origin =>
      have step := a_local_hit_or_full_fallback_keeps_exact_value_and_complete_witness origin sound
      have tail := ih step.2
      simp only [sharedScan, originalScan, List.all_cons, originalRow, action, step.1, tail]

theorem an_empty_call_local_cache_preserves_all_original_rows
    (parent : Nat) (markers : List Marker) (complete : Scope → Bool)
    (excluded : Nat) (rows : List RawRow) :
    sharedScan parent markers complete excluded rows none =
      originalScan parent markers complete excluded rows :=
  the_complete_raw_row_scan_preserves_the_exact_boolean_verdict excluded rows True.intro

theorem every_original_skip_precedes_and_preserves_the_cache
    (parent : Nat) (markers : List Marker) (complete : Scope → Bool)
    (excluded : Nat) (row : RawRow) (rest : List RawRow) (cached : Option Scope)
    (skipped : row.insideParent || !row.transfersKey || row.earlierNonrepeatingDeparture = true) :
    sharedScan parent markers complete excluded (row :: rest) cached =
      sharedScan parent markers complete excluded rest cached := by
  have skipValue : (row.insideParent || !row.transfersKey ||
      row.earlierNonrepeatingDeparture) = true := by
    cases inside : row.insideParent <;> cases transfers : row.transfersKey <;>
      cases earlier : row.earlierNonrepeatingDeparture <;> simp_all
  simp [sharedScan, classify, skipValue]

theorem unknown_actors_reject_before_a_cached_range_can_help
    (parent : Nat) (markers : List Marker) (complete : Scope → Bool)
    (excluded : Nat) (row : RawRow) (rest : List RawRow) (cached : Option Scope)
    (outside : row.insideParent = false) (transfer : row.transfersKey = true)
    (notEarlier : row.earlierNonrepeatingDeparture = false) (unknown : row.receiver = none) :
    sharedScan parent markers complete excluded (row :: rest) cached = false := by
  simp [sharedScan, classify, outside, transfer, notEarlier, unknown]

def originalCall (allowLater parentNonempty originalNoRestore : Bool)
    (parent : Nat) (markers : List Marker) (complete : Scope → Bool)
    (excluded : Nat) (rows : List RawRow) : Bool :=
  if allowLater then
    if parentNonempty then originalScan parent markers complete excluded rows else false
  else originalNoRestore

def sharedCall (allowLater parentNonempty originalNoRestore : Bool)
    (parent : Nat) (markers : List Marker) (complete : Scope → Bool)
    (excluded : Nat) (rows : List RawRow) : Bool :=
  if allowLater then
    if parentNonempty then sharedScan parent markers complete excluded rows none else false
  else originalNoRestore

theorem call_local_reuse_preserves_both_original_entry_branches
    (allowLater parentNonempty originalNoRestore : Bool)
    (parent : Nat) (markers : List Marker) (complete : Scope → Bool)
    (excluded : Nat) (rows : List RawRow) :
    sharedCall allowLater parentNonempty originalNoRestore parent markers complete excluded rows =
      originalCall allowLater parentNonempty originalNoRestore parent markers complete excluded rows := by
  simp only [sharedCall, originalCall,
    an_empty_call_local_cache_preserves_all_original_rows]

end Hibana.EPFLaterCertificateReuse
