import Std

set_option autoImplicit false

/-!
Pure, fixed-prefix filter ordering for the independent held-operation scan.
Both input predicates and the unchanged pending-operation computation refer
to one immutable source, path, cut and exact accepted-prefix membership.
This theorem does not assert purity for an arbitrary Rust closure.
-/
namespace Hibana.EPFAcceptedPrefixFilter

def memberFirst {Event : Type} (member accepted pending : Event → Bool)
    (event : Event) : Bool :=
  if !member event || !accepted event then false else pending event

def acceptedFirst {Event : Type} (member accepted pending : Event → Bool)
    (event : Event) : Bool :=
  if !accepted event || !member event then false else pending event

theorem every_event_keeps_its_exact_decision {Event : Type}
    (member accepted pending : Event → Bool) (event : Event) :
    acceptedFirst member accepted pending event =
      memberFirst member accepted pending event := by
  simp [acceptedFirst, memberFirst, Bool.or_comm]

theorem the_entire_query_function_is_unchanged {Event : Type}
    (member accepted pending : Event → Bool) :
    acceptedFirst member accepted pending = memberFirst member accepted pending := by
  funext event
  exact every_event_keeps_its_exact_decision member accepted pending event

theorem the_complete_held_scan_keeps_its_verdict {Event : Type}
    (events : List Event) (member accepted pending : Event → Bool) :
    events.any (acceptedFirst member accepted pending) =
      events.any (memberFirst member accepted pending) := by
  rw [the_entire_query_function_is_unchanged]

theorem the_first_held_witness_is_unchanged {Event : Type}
    (events : List Event) (member accepted pending : Event → Bool) :
    events.find? (acceptedFirst member accepted pending) =
      events.find? (memberFirst member accepted pending) := by
  rw [the_entire_query_function_is_unchanged]

theorem pending_computations_keep_the_same_event_order {Event : Type}
    (events : List Event) (member accepted : Event → Bool) :
    events.filter (fun event => accepted event && member event) =
      events.filter (fun event => member event && accepted event) := by
  simp only [Bool.and_comm]

theorem every_unchanged_consumer_keeps_its_complete_result
    {Event : Type} (Result : Type) (consumer : (Event → Bool) → Result)
    (member accepted pending : Event → Bool) :
    consumer (acceptedFirst member accepted pending) =
      consumer (memberFirst member accepted pending) := by
  rw [the_entire_query_function_is_unchanged]

/-! Missing-predecessor lookup has an Option-valued actor decode before the
membership filter. Moving the immutable membership read ahead of that decode
must preserve both rejected actor cases and the exact remaining call stream. -/

def actorFirstCandidate {Event Actor : Type} [DecidableEq Actor]
    (lookup : Event → Option Actor) (target : Option Actor) (seen : Event → Bool)
    (event : Event) : Option (Event × Actor) :=
  match lookup event with
  | none => none
  | some actor =>
      if some actor = target then
        if seen event then none else some (event, actor)
      else none

def membershipFirstCandidate {Event Actor : Type} [DecidableEq Actor]
    (lookup : Event → Option Actor) (target : Option Actor) (seen : Event → Bool)
    (event : Event) : Option (Event × Actor) :=
  if seen event then none else
    match lookup event with
    | none => none
    | some actor => if some actor = target then some (event, actor) else none

theorem optional_actor_and_membership_keep_the_exact_candidate
    {Event Actor : Type} [DecidableEq Actor]
    (lookup : Event → Option Actor) (target : Option Actor) (seen : Event → Bool)
    (event : Event) :
    membershipFirstCandidate lookup target seen event =
      actorFirstCandidate lookup target seen event := by
  cases actor : lookup event <;> cases present : seen event <;>
    simp [membershipFirstCandidate, actorFirstCandidate, actor, present]

theorem the_complete_required_call_stream_is_unchanged
    {Event Actor : Type} [DecidableEq Actor]
    (events : List Event) (lookup : Event → Option Actor)
    (target : Option Actor) (seen : Event → Bool) :
    events.filterMap (membershipFirstCandidate lookup target seen) =
      events.filterMap (actorFirstCandidate lookup target seen) := by
  have same : membershipFirstCandidate lookup target seen =
      actorFirstCandidate lookup target seen := by
    funext event
    exact optional_actor_and_membership_keep_the_exact_candidate
      lookup target seen event
  rw [same]

theorem the_first_missing_predecessor_is_unchanged
    {Event Actor : Type} [DecidableEq Actor]
    (events : List Event) (lookup : Event → Option Actor)
    (target : Option Actor) (seen : Event → Bool) (required : Event → Actor → Bool) :
    ((events.filterMap (membershipFirstCandidate lookup target seen)).find?
      (fun pair => required pair.1 pair.2)).map Prod.fst =
    ((events.filterMap (actorFirstCandidate lookup target seen)).find?
      (fun pair => required pair.1 pair.2)).map Prod.fst := by
  rw [the_complete_required_call_stream_is_unchanged]

/-- The consumer can encode early termination, its complete state and the
required-call trace. It receives exactly the same ordered candidate stream. -/
theorem every_required_scan_consumer_keeps_its_complete_result
    {Event Actor : Type} [DecidableEq Actor] (Result : Type)
    (consumer : List (Event × Actor) → Result)
    (events : List Event) (lookup : Event → Option Actor)
    (target : Option Actor) (seen : Event → Bool) :
    consumer (events.filterMap (membershipFirstCandidate lookup target seen)) =
      consumer (events.filterMap (actorFirstCandidate lookup target seen)) := by
  rw [the_complete_required_call_stream_is_unchanged]

end Hibana.EPFAcceptedPrefixFilter
