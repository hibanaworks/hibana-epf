import Hibana.NullableTerminalJoin

set_option autoImplicit false
set_option maxRecDepth 4096

namespace Hibana.EPFOriginalOwnerJoin
open EndpointDelegation NullableEntryCut NullableExpansion NullableExpansionAdapter
open NullableHardOrigins NullableTerminalCut NullableBranchInterval NullableTerminalJoin

private local instance : BEq Selection := ⟨fun left right => decide (left = right)⟩
private local instance : ReflBEq Selection where
  rfl := by intro value; exact decide_eq_true rfl
private local instance : LawfulBEq Selection where
  eq_of_beq := by intro left right equal; exact of_decide_eq_true equal

/- Private, unadopted EPF adapter draft.

The proposed native search enumerates the immutable Route catalogue and
searches both complete original arm intervals. It does not read a selected
arm or history. This model searches literalRows/sourceRoutes/sourceRolls,
then derives Join.check from the successful searches and the individual
Boolean guards below. It does not assume a pre-certified Join.

The decoded-marker and partial original-actor correspondence remain explicit
at the native boundary. Existing NullableTerminalJoin supplies the bridge
from an accepted source certificate to every original normalized Binding.
No extraction, runtime admission, capture acceptance, or search-completeness
claim is made here. The core's predecessor-cut discovery is not required:
the certificate itself permits route.stop <= point.event.
-/

def firstSome {α β : Type} (f : α → Option β) : List α → Option β
  | [] => none
  | item :: rest => match f item with
    | some result => some result
    | none => firstSome f rest

theorem firstSome_success_has_a_real_input
    {α β : Type} {f : α → Option β} {items : List α} {result : β}
    (found : firstSome f items = some result) :
    ∃ item, item ∈ items ∧ f item = some result := by
  induction items generalizing result with
  | nil => simp [firstSome] at found
  | cons item rest ih =>
      cases atItem : f item with
      | none =>
          obtain ⟨earlier, member, checked⟩ :=
            ih (by simpa [firstSome, atItem] using found)
          exact ⟨earlier, List.mem_cons_of_mem item member, checked⟩
      | some actual =>
          have same : actual = result :=
            Option.some.inj (by simpa [firstSome, atItem] using found)
          subst result
          exact ⟨item, by simp, atItem⟩

def firstChecked {α : Type} (test : α → Bool) (items : List α) : Option α :=
  firstSome (fun item => if test item then some item else none) items

theorem firstChecked_success_retains_membership_and_the_exact_test
    {α : Type} {test : α → Bool} {items : List α} {result : α}
    (found : firstChecked test items = some result) :
    result ∈ items ∧ test result = true := by
  obtain ⟨item, member, accepted⟩ := firstSome_success_has_a_real_input found
  cases checked : test item with
  | false => simp [checked] at accepted
  | true =>
      have same : item = result :=
        Option.some.inj (by simpa [checked] using accepted)
      subst result
      exact ⟨member, checked⟩

/-- The native interval lookup must retain the innermost complete Roll,
not merely a Roll with equal numeric start/stop coordinates. -/
def intervalRoll (source : Source) (first stop : Nat) : Option StaticRoll :=
  ((sourceRolls source [] 0).filter fun roll =>
    decide (roll.origin ≤ first ∧ first < stop ∧
      stop ≤ roll.origin + roll.body.eventCount)).getLast?

def pointGate (source : Source) (actors : Nat → Option (Nat × Nat))
    (owner first : Nat) (roll : StaticRoll) (point : LiteralRow) : Bool :=
  decide (roll.origin = first) &&
    decide (point.event < roll.origin + roll.body.eventCount) &&
    decide (roll.origin + roll.body.eventCount ≤ source.eventCount) &&
    decide (point.event < source.eventCount) &&
    realWire point && ownerAt actors owner point.event &&
    decide (innermostRoll source point.event = some roll)

def routeGate (source : Source) (roll : StaticRoll) (point : LiteralRow)
    (route : OriginalRoute) : Bool :=
  decide ((2 :: roll.site).IsSuffix route.site) &&
    decide (roll.origin ≤ route.origin) &&
    decide (route.origin < route.split) && decide (route.split < route.stop) &&
    decide (route.stop ≤ point.event) &&
    decide (intervalRoll source route.origin route.stop = some roll)

/-- Each field is an immutable native source test. In particular the full
arm interval must imply every head requirement; testing only its first row
would incorrectly allow a head hidden inside another optional choice. -/
def headGate (source : Source) (nullable : Address → Bool)
    (actors : Nat → Option (Nat × Nat)) (owner : Nat)
    (roll : StaticRoll) (point : LiteralRow) (route : OriginalRoute)
    (side : RouteArm) (head : LiteralRow) : Bool :=
  let bounds := armBounds route side
  decide (bounds.1 ≤ head.event) && decide (head.event < bounds.2) &&
    decide (head.event < source.eventCount) && realWire head &&
    ownerAt actors owner head.event &&
    decide (innermostRoll source head.event = some roll) &&
    NullableTerminalTarget.sourceHead source roll.origin head.event &&
    decide ((⟨routeScope route, side⟩ : Selection) ∈ head.requirements) &&
    head.requirements.all (rangeRequires bounds.1 bounds.2) &&
    outsideJoinRequired route point head &&
    source.before head.event point.event &&
    sameNullableContext source nullable head.event point.event

theorem a_found_arm_head_supplies_the_existing_head_facts
    {source : Source} {nullable : Address → Bool}
    {actors : Nat → Option (Nat × Nat)} {owner : Nat}
    {join : Join} {side : RouteArm}
    (member : join.head side ∈ literalRows source 0 [])
    (checked : headGate source nullable actors owner join.roll join.point
      join.route side (join.head side) = true) :
    join.headFacts source nullable actors owner side := by
  simpa only [Join.headFacts, headGate, Bool.and_eq_true_iff,
    decide_eq_true_eq, and_assoc] using And.intro member checked

def tryRoute (source : Source) (nullable : Address → Bool)
    (actors : Nat → Option (Nat × Nat)) (owner first : Nat)
    (point : LiteralRow) (roll : StaticRoll) (route : OriginalRoute) : Option Join :=
  if pointGate source actors owner first roll point && routeGate source roll point route then do
    let left ← firstChecked (headGate source nullable actors owner roll point route .left)
      (literalRows source 0 [])
    let right ← firstChecked (headGate source nullable actors owner roll point route .right)
      (literalRows source 0 [])
    some { route := route, roll := roll, point := point, leftHead := left, rightHead := right }
  else none

theorem successful_two_arm_search_constructs_the_complete_join_certificate
    {source : Source} {nullable : Address → Bool}
    {actors : Nat → Option (Nat × Nat)} {owner first : Nat}
    {point : LiteralRow} {roll : StaticRoll} {route : OriginalRoute} {join : Join}
    (pointMember : point ∈ literalRows source 0 [])
    (rollMember : roll ∈ sourceRolls source [] 0)
    (routeMember : route ∈ sourceRoutes source [] 0)
    (found : tryRoute source nullable actors owner first point roll route = some join) :
    join.check source nullable actors owner = true ∧
      join.point = point ∧ join.roll = roll ∧ join.roll.origin = first := by
  cases gates : pointGate source actors owner first roll point &&
      routeGate source roll point route with
  | false => simp [tryRoute, gates] at found
  | true =>
      have foundHeads : (do
          let left ← firstChecked (headGate source nullable actors owner roll point route .left)
            (literalRows source 0 [])
          let right ← firstChecked (headGate source nullable actors owner roll point route .right)
            (literalRows source 0 [])
          some (Join.mk route roll point left right) : Option Join) = some join := by
        simpa only [tryRoute, gates, ↓reduceIte] using found
      obtain ⟨left, leftFound, remaining⟩ := Option.bind_eq_some_iff.mp foundHeads
      obtain ⟨right, rightFound, written⟩ := Option.bind_eq_some_iff.mp remaining
      have same : Join.mk route roll point left right = join := Option.some.inj written
      subst join
      have leftFacts := firstChecked_success_retains_membership_and_the_exact_test leftFound
      have rightFacts := firstChecked_success_retains_membership_and_the_exact_test rightFound
      have splitGates := Bool.and_eq_true_iff.mp gates
      have pointFacts : roll.origin = first ∧
          point.event < roll.origin + roll.body.eventCount ∧
          roll.origin + roll.body.eventCount ≤ source.eventCount ∧
          point.event < source.eventCount ∧ realWire point = true ∧
          ownerAt actors owner point.event = true ∧
          innermostRoll source point.event = some roll := by
        simpa only [pointGate, Bool.and_eq_true_iff, decide_eq_true_eq, and_assoc]
          using splitGates.1
      have routeFacts : (2 :: roll.site).IsSuffix route.site ∧
          roll.origin ≤ route.origin ∧ route.origin < route.split ∧
          route.split < route.stop ∧ route.stop ≤ point.event ∧
          intervalRoll source route.origin route.stop = some roll := by
        simpa only [routeGate, Bool.and_eq_true_iff, decide_eq_true_eq, and_assoc]
          using splitGates.2
      refine ⟨?_, rfl, rfl, pointFacts.1⟩
      apply decide_eq_true
      change Join.facts _ source nullable actors owner
      refine ⟨routeMember, rollMember, routeFacts.1, routeFacts.2.1,
        routeFacts.2.2.1, routeFacts.2.2.2.1, routeFacts.2.2.2.2.1,
        pointFacts.2.1, pointFacts.2.2.2.1, pointMember,
        pointFacts.2.2.2.2.1, pointFacts.2.2.2.2.2.1,
        pointFacts.2.2.2.2.2.2, ?_, ?_⟩
      · exact a_found_arm_head_supplies_the_existing_head_facts leftFacts.1 leftFacts.2
      · exact a_found_arm_head_supplies_the_existing_head_facts rightFacts.1 rightFacts.2

/-- Finite immutable lookup plus Route enumeration. The Roll lookup is the
checked original catalogue's unique innermost result, never an expanded visit.
The native adapter can use its validated marker index for these lookups. -/
def search (source : Source) (nullable : Address → Bool)
    (actors : Nat → Option (Nat × Nat)) (owner first event : Nat) : Option Join := do
  let point ← firstChecked (fun (row : LiteralRow) => decide (row.event = event))
    (literalRows source 0 [])
  let roll ← firstChecked (fun (roll : StaticRoll) =>
    decide (innermostRoll source event = some roll))
    (sourceRolls source [] 0)
  firstSome (tryRoute source nullable actors owner first point roll) (sourceRoutes source [] 0)

theorem successful_original_route_enumeration_keeps_the_full_certificate
    {source : Source} {nullable : Address → Bool}
    {actors : Nat → Option (Nat × Nat)} {owner first event : Nat} {join : Join}
    (found : search source nullable actors owner first event = some join) :
    join.check source nullable actors owner = true ∧
      join.point.event = event ∧ join.roll.origin = first := by
  unfold search at found
  obtain ⟨point, pointFound, remaining⟩ := Option.bind_eq_some_iff.mp found
  obtain ⟨roll, rollFound, routesFound⟩ := Option.bind_eq_some_iff.mp remaining
  obtain ⟨route, routeMember, routeFound⟩ := firstSome_success_has_a_real_input routesFound
  have pointFacts := firstChecked_success_retains_membership_and_the_exact_test pointFound
  have rollFacts := firstChecked_success_retains_membership_and_the_exact_test rollFound
  have fields := successful_two_arm_search_constructs_the_complete_join_certificate
    pointFacts.1 rollFacts.1 routeMember routeFound
  have pointEvent : point.event = event := of_decide_eq_true pointFacts.2
  exact ⟨fields.1, by simpa only [fields.2.1] using pointEvent, fields.2.2.2⟩

theorem a_successful_enumerated_join_has_a_real_root_on_every_original_path
    {source : Source} {nullable : Address → Bool}
    {actors : Nat → Option (Nat × Nat)} {owner first event : Nat} {join : Join}
    {normalized : Normalization} {path : NormalizedPath} {body : Body}
    {catalogueScope : StaticRoll}
    (found : search source nullable actors owner first event = some join)
    (accepted : normalize source = some normalized) (member : path ∈ normalized.paths)
    (agreement : OriginalActorsAgree normalized actors)
    (pointSelected : join.point.selected path.selections = true)
    (bodyFirst : body.first = catalogueScope.origin)
    (bodyStop : body.stop = catalogueScope.origin + catalogueScope.body.eventCount)
    (catalogueFirst : catalogueScope.origin = first)
    (containing : join.roll.origin + join.roll.body.eventCount ≤
      catalogueScope.origin + catalogueScope.body.eventCount) :
    ∃ head,
      head ∈ NullableControlledReceipt.originalHeads source catalogueScope path.bindings ∧
      (headCarrier path.bindings owner head).isSome = true ∧
      checkedWitness (joinedWitness body head join.point.event) source nullable
        path.bindings body owner (.accepted join.point.event) = true := by
  have fields := successful_original_route_enumeration_keeps_the_full_certificate found
  exact a_checked_join_constructs_a_rooted_origin_on_every_actual_normalized_path
    fields.1 accepted member agreement pointSelected bodyFirst bodyStop
    (catalogueFirst.trans fields.2.2.symm) containing

theorem decoded_literal_search_uses_the_existing_partial_actor_bridge
    {source : Source} {nullable : Address → Bool}
    {columns : DecodedProgramColumns} {markers : List DecodedScopeMarker}
    {known : Nat → Nat → Option RouteArm} {owner first event : Nat} {join : Join}
    {normalized : Normalization} {path : NormalizedPath} {body : Body}
    {catalogueScope : StaticRoll}
    (found : search source nullable (decodedLiteralActors columns known)
      owner first event = some join)
    (accepted : normalize source = some normalized) (member : path ∈ normalized.paths)
    (matched : ∀ selected ∈ normalized.paths,
      columns.sourcePathMatches markers selected = true)
    (literalExtension : ∀ selected ∈ normalized.paths, ∀ event binding,
      (event, binding) ∈ selected.bindings → ∀ scope arm,
      known event scope = some arm → sourcePathArm? markers selected scope = some arm)
    (pointSelected : join.point.selected path.selections = true)
    (bodyFirst : body.first = catalogueScope.origin)
    (bodyStop : body.stop = catalogueScope.origin + catalogueScope.body.eventCount)
    (catalogueFirst : catalogueScope.origin = first)
    (containing : join.roll.origin + join.roll.body.eventCount ≤
      catalogueScope.origin + catalogueScope.body.eventCount) :
    ∃ head,
      head ∈ NullableControlledReceipt.originalHeads source catalogueScope path.bindings ∧
      (headCarrier path.bindings owner head).isSome = true ∧
      checkedWitness (joinedWitness body head join.point.event) source nullable
        path.bindings body owner (.accepted join.point.event) = true := by
  have agreement := original_actor_agreement_follows_from_the_existing_decoded_partial_query
    matched literalExtension
  exact a_successful_enumerated_join_has_a_real_root_on_every_original_path
    found accepted member agreement pointSelected bodyFirst bodyStop catalogueFirst containing

/- Executable search regressions reuse the parent's already checked original
source examples. They are not fabricated capture records or EPF fixtures. -/
theorem source_search_finds_both_joined_continuations :
    (search (exampleSource 1 1) (fun _ => true) (exampleActors 1 1) 1 0 2).isSome = true ∧
    (search (exampleSource 1 1) (fun _ => true) (exampleActors 1 1) 1 0 3).isSome = true := by
  decide

theorem source_search_cannot_replace_the_foreign_opposite_head :
    search (exampleSource 1 4) (fun _ => true) (exampleActors 1 4) 1 0 2 = none := by
  decide

theorem source_search_cannot_resolve_an_unknown_suffix_actor :
    search (exampleSource 1 1) (fun _ => true)
      (fun event => if event < 2 then exampleActors 1 1 event else none) 1 0 2 = none := by
  decide

#print axioms firstSome_success_has_a_real_input
#print axioms firstChecked_success_retains_membership_and_the_exact_test
#print axioms a_found_arm_head_supplies_the_existing_head_facts
#print axioms successful_two_arm_search_constructs_the_complete_join_certificate
#print axioms successful_original_route_enumeration_keeps_the_full_certificate
#print axioms a_successful_enumerated_join_has_a_real_root_on_every_original_path
#print axioms decoded_literal_search_uses_the_existing_partial_actor_bridge
#print axioms source_search_finds_both_joined_continuations
#print axioms source_search_cannot_replace_the_foreign_opposite_head
#print axioms source_search_cannot_resolve_an_unknown_suffix_actor

end Hibana.EPFOriginalOwnerJoin
