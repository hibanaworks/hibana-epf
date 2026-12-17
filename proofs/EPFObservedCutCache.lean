import EPFOriginalScopeOrder
import SourceCutMaskCache
import Hibana.NullableProposalStorage

set_option autoImplicit false

/-!
Bind the existing exact original-order and complete cut-mask results to the
observed proposal's two pair scans. Selected slots, binding/ownership checks,
checked arithmetic, stable priority and the independent checker are unchanged
consumers. Native source/array correspondence is explicit, not Rust extraction.

The saved proposal is not consumed until successful construction overwrites
every triple. Its scratch can hold the two immutable masks while constructing
the proposal. On failure its dead scratch bytes may differ; no failed snapshot
is consumed. The claim is return/continuation and successful snapshot equality.
-/
namespace Hibana.EPFObservedCutCache

open EndpointDelegation EPFOriginalScopeOrder EPFOriginalOrderIndex
open SourceCutMaskCache NullableProposalStorage

theorem full_original_body_join_is_unchanged
    (source : Source) (bodyLiterals : List Nat) (target : Nat) :
    bodyLiterals.all (fun event => scanOrRaw source event target) =
      bodyLiterals.all (fun event => sourceWalk source event target) := by
  exact unchanged_consumer_keeps_its_result source
    (fun order => bodyLiterals.all (fun event => order event target))

theorem body_join_keeps_all_prior_vetoes
    (source : Source) (bodyLiterals : List Nat) (target : Nat)
    (memberBefore memberAfter sameEnclosing hasOrigin targetRange : Bool) :
    nativeBoundDecision memberBefore memberAfter sameEnclosing hasOrigin targetRange
      (bodyLiterals.all (fun event => scanOrRaw source event target)) =
    nativeBoundDecision memberBefore memberAfter sameEnclosing hasOrigin targetRange
      (bodyLiterals.all (fun event => sourceWalk source event target)) := by
  rw [full_original_body_join_is_unchanged]

def observedEdge (selected : Nat → Bool) (order discharge : Edge) : Edge :=
  fun before after => selected before && selected after && order before after &&
    !discharge before after

theorem every_observed_pair_keeps_the_complete_original_edge
    {Cut Bound : Type} (width : Nat) (cuts : List Cut)
    (bind : Cut → Option Bound) (body tail : Bound → Nat → Bool)
    (anchor : Cut → Nat)
    (anchorBody : ∀ cut bound, bind cut = some bound → body bound (anchor cut) = true)
    (selected : Nat → Bool) (order : Edge) (before after : Nat) :
    observedEdge selected order (cacheOrOriginal width cuts bind body tail anchor)
      before after =
    observedEdge selected order (originalDischarge cuts bind body tail) before after := by
  simp only [observedEdge,
    cached_or_uncapped_fallback_is_exact width cuts bind body tail anchor anchorBody]

theorem both_complete_pair_scans_use_the_same_edge_function
    {Cut Bound : Type} (width : Nat) (cuts : List Cut)
    (bind : Cut → Option Bound) (body tail : Bound → Nat → Bool)
    (anchor : Cut → Nat)
    (anchorBody : ∀ cut bound, bind cut = some bound → body bound (anchor cut) = true)
    (selected : Nat → Bool) (order : Edge) :
    CachedExactly
      (observedEdge selected order (cacheOrOriginal width cuts bind body tail anchor))
      (observedEdge selected order (originalDischarge cuts bind body tail)) := by
  intro before after
  exact every_observed_pair_keeps_the_complete_original_edge
    width cuts bind body tail anchor anchorBody selected order before after

theorem observed_degrees_and_checked_subtraction_are_unchanged
    {Cut Bound : Type} (width : Nat) (cuts : List Cut)
    (bind : Cut → Option Bound) (body tail : Bound → Nat → Bool)
    (anchor : Cut → Nat)
    (anchorBody : ∀ cut bound, bind cut = some bound → body bound (anchor cut) = true)
    (selected : Nat → Bool) (order : Edge)
    (slots before after degree : Nat) (batch : List Nat) :
    let cached := observedEdge selected order (cacheOrOriginal width cuts bind body tail anchor)
    let original := observedEdge selected order (originalDischarge cuts bind body tail)
    indegree slots cached after = indegree slots original after ∧
      decrement cached before after degree = decrement original before after degree ∧
      removeBatch cached batch after degree = removeBatch original batch after degree := by
  exact degree_initialization_and_every_checked_update_are_unchanged _ _
    (both_complete_pair_scans_use_the_same_edge_function
      width cuts bind body tail anchor anchorBody selected order)
    slots before after degree batch

theorem observed_stable_leader_and_tie_order_are_unchanged
    {Cut Bound : Type} (width : Nat) (cuts : List Cut)
    (bind : Cut → Option Bound) (body tail : Bound → Nat → Bool)
    (anchor : Cut → Nat)
    (anchorBody : ∀ cut bound, bind cut = some bound → body bound (anchor cut) = true)
    (selected : Nat → Bool) (order : Edge)
    (slots : Nat) (priority : Nat → Nat) (pending ready : Nat → Bool) :
    leader slots priority pending ready
      (indegree slots (observedEdge selected order
        (cacheOrOriginal width cuts bind body tail anchor))) =
    leader slots priority pending ready
      (indegree slots (observedEdge selected order
        (originalDischarge cuts bind body tail))) := by
  exact replacing_the_cache_keeps_the_stable_leader_and_tie_order _ _
    (both_complete_pair_scans_use_the_same_edge_function
      width cuts bind body tail anchor anchorBody selected order)
    slots priority pending ready

theorem observed_continuation_and_full_independent_checker_are_unchanged
    {Cut Bound State Verdict : Type} (width : Nat) (cuts : List Cut)
    (bind : Cut → Option Bound) (body tail : Bound → Nat → Bool)
    (anchor : Cut → Nat)
    (anchorBody : ∀ cut bound, bind cut = some bound → body bound (anchor cut) = true)
    (selected : Nat → Bool) (order : Edge)
    (step : Edge → State → Option State) (checker : Option State → Verdict)
    (fuel : Nat) (state : State) :
    checker (runFinite step (observedEdge selected order
      (cacheOrOriginal width cuts bind body tail anchor)) fuel state) =
    checker (runFinite step (observedEdge selected order
      (originalDischarge cuts bind body tail)) fuel state) := by
  exact any_finite_unchanged_continuation_and_full_checker_have_the_same_result
    step checker _ _ (both_complete_pair_scans_use_the_same_edge_function
      width cuts bind body tail anchor anchorBody selected order) fuel state

theorem two_complete_masks_fit_existing_saved_scratch
    (count : Nat) (positive : 0 < count) :
    2 * count ≤ 3 * (2 * count - 1) := by
  omega

theorem mask_storage_adds_no_machine_capacity_requirement
    (count maximum : Nat) (positive : 0 < count)
    (existingFits : 3 * (2 * count - 1) ≤ maximum) :
    2 * count ≤ maximum := by
  have fits := two_complete_masks_fit_existing_saved_scratch count positive
  omega

def serializedNodes (rows : List (Nat × Nat × Nat)) : List Nat :=
  rows.flatMap (fun row => [row.1, row.2.1, row.2.2])

theorem serialized_nodes_fill_exactly_three_words_per_node
    (rows : List (Nat × Nat × Nat)) :
    (serializedNodes rows).length = 3 * rows.length := by
  induction rows with
  | nil => rfl
  | cons row rest ih =>
      simp only [serializedNodes, List.flatMap_cons, List.length_append,
        List.length_cons, List.length_nil] at *
      omega

def saveProposal (rows : List (Nat × Nat × Nat)) (scratch : List Nat) : List Nat :=
  serializedNodes rows ++ scratch.drop (serializedNodes rows).length

theorem successful_snapshot_does_not_retain_temporary_masks
    (rows : List (Nat × Nat × Nat)) (scratch : List Nat)
    (full : scratch.length = 3 * rows.length) :
    saveProposal rows scratch = serializedNodes rows := by
  have equal : (serializedNodes rows).length = scratch.length := by
    rw [serialized_nodes_fill_exactly_three_words_per_node, full]
  simp [saveProposal, equal]

theorem failed_proposal_supplies_no_snapshot
    (scratch : List Nat) :
    (none : Option (List (Nat × Nat × Nat))).map
      (fun rows => saveProposal rows scratch) = none := by
  rfl

end Hibana.EPFObservedCutCache

/-!
The observed scheduler intentionally changes candidate geometry. The following
finite model proves its new pending-frontier bound, every original per-append
gate, batch invariants, and progress. It does not claim old/new output equality
or completeness of the heuristic. Native source/array correspondence is reviewed
separately; the complete independent checker remains the acceptance authority.
-/
namespace Hibana.EPFObservedFrontier

def ready (degree : Nat → Nat) (binding : Nat → Bool) (event : Nat) : Bool :=
  decide (degree event = 0) && binding event

def blocked (pending : Nat → Bool) (degree first : Nat → Nat)
    (binding : Nat → Bool) (maximum event : Nat) : Bool :=
  pending event && (decide (degree event ≠ 0) || !binding event) &&
    decide (first event ≠ maximum)

/-- The native min scan, seeded by usize::MAX. No addition or extra array. -/
def scanHorizon (first : Nat → Nat) (isBlocked : Nat → Bool) :
    List Nat → Nat → Nat
  | [], limit => limit
  | event :: rest, limit => scanHorizon first isBlocked rest
      (if isBlocked event then min limit (first event) else limit)

theorem horizon_never_exceeds_its_initial_machine_bound
    (first : Nat → Nat) (isBlocked : Nat → Bool) (events : List Nat) (limit : Nat) :
    scanHorizon first isBlocked events limit ≤ limit := by
  induction events generalizing limit with
  | nil => simp [scanHorizon]
  | cons event rest ih =>
      simp only [scanHorizon]
      split
      · exact Nat.le_trans (ih _) (Nat.min_le_left _ _)
      · exact ih _

theorem every_pending_blocked_first_bounds_the_horizon
    (first : Nat → Nat) (isBlocked : Nat → Bool) (events : List Nat)
    (limit query : Nat) (member : query ∈ events) (waiting : isBlocked query = true) :
    scanHorizon first isBlocked events limit ≤ first query := by
  induction events generalizing limit with
  | nil => simp at member
  | cons event rest ih =>
      rcases List.mem_cons.mp member with equal | member
      · subst event
        simp only [scanHorizon, waiting, ↓reduceIte]
        exact Nat.le_trans
          (horizon_never_exceeds_its_initial_machine_bound _ _ _ _)
          (Nat.min_le_right _ _)
      · simp only [scanHorizon]
        exact ih _ member

theorem absent_blocked_frontier_keeps_the_machine_sentinel
    (first : Nat → Nat) (isBlocked : Nat → Bool) (events : List Nat)
    (limit : Nat) (empty : ∀ event ∈ events, isBlocked event = false) :
    scanHorizon first isBlocked events limit = limit := by
  induction events generalizing limit with
  | nil => rfl
  | cons event rest ih =>
      have head := empty event (by simp)
      simp only [scanHorizon, head, Bool.false_eq_true, ↓reduceIte]
      exact ih _ (fun e h => empty e (by simp [h]))

/-- These are the existing instantaneous append gates, including the fixed
owners/degree snapshot, identity, known interval and every resource conflict. -/
def nativeAppend (pending : Nat → Bool) (degree first last : Nat → Nat)
    (binding : Nat → Bool) (conflict : Nat → Nat → Bool)
    (maximum start finish : Nat) (members : List Nat) (event : Nat) : Bool :=
  pending event && ready degree binding event && !members.contains event &&
    decide (first event ≠ maximum) && decide (first event ≤ finish) &&
    decide (start ≤ last event) && members.all (fun prior => !conflict prior event)

def boundedAppend (pending : Nat → Bool) (degree first last : Nat → Nat)
    (binding : Nat → Bool) (conflict : Nat → Nat → Bool)
    (maximum start finish limit : Nat) (members : List Nat) (event : Nat) : Bool :=
  nativeAppend pending degree first last binding conflict maximum start finish members event &&
    decide (first event ≤ limit)

theorem bounded_append_keeps_each_original_gate
    (pending : Nat → Bool) (degree first last : Nat → Nat)
    (binding : Nat → Bool) (conflict : Nat → Nat → Bool)
    (maximum start finish limit : Nat) (members : List Nat) (event : Nat)
    (admitted : boundedAppend pending degree first last binding conflict
      maximum start finish limit members event = true) :
    pending event = true ∧ degree event = 0 ∧ binding event = true ∧
      event ∉ members ∧ first event ≠ maximum ∧ first event ≤ finish ∧
      start ≤ last event ∧ members.all (fun prior => !conflict prior event) = true ∧
      first event ≤ limit := by
  simpa [boundedAppend, nativeAppend, ready, Bool.and_assoc] using admitted

theorem an_additional_member_cannot_overtake_any_blocked_first
    (first : Nat → Nat) (isBlocked : Nat → Bool) (events : List Nat)
    (maximum query event : Nat) (member : query ∈ events)
    (waiting : isBlocked query = true)
    (bounded : first event ≤ scanHorizon first isBlocked events maximum) :
    first event ≤ first query := by
  exact Nat.le_trans bounded
    (every_pending_blocked_first_bounds_the_horizon _ _ _ _ _ member waiting)

theorem the_measured_late_pattern_cannot_enter_the_profile_waiting_batch
    (first : Nat → Nat) (isBlocked : Nat → Bool) (events : List Nat) (maximum : Nat)
    (member : 135 ∈ events) (waiting : isBlocked 135 = true)
    (profile : first 135 = 1858) (pattern : first 549 = 2253) :
    ¬ first 549 ≤ scanHorizon first isBlocked events maximum := by
  intro admitted
  have bounded := an_additional_member_cannot_overtake_any_blocked_first
    first isBlocked events maximum 135 549 member waiting admitted
  omega

def BatchInvariant (pending : Nat → Bool) (degree : Nat → Nat)
    (binding : Nat → Bool) (conflict : Nat → Nat → Bool)
    (leader : Nat) (members : List Nat) : Prop :=
  leader ∈ members ∧ members.Nodup ∧
    (∀ event ∈ members, pending event = true ∧ degree event = 0 ∧ binding event = true) ∧
    members.Pairwise (fun before after => conflict before after = false)

theorem the_unchanged_leader_starts_a_valid_batch
    (pending : Nat → Bool) (degree : Nat → Nat) (binding : Nat → Bool)
    (conflict : Nat → Nat → Bool) (leader : Nat)
    (waiting : pending leader = true) (zero : degree leader = 0)
    (held : binding leader = true) :
    BatchInvariant pending degree binding conflict leader [leader] := by
  simp [BatchInvariant, waiting, zero, held]

theorem each_bounded_append_preserves_the_batch_invariant
    (pending : Nat → Bool) (degree first last : Nat → Nat)
    (binding : Nat → Bool) (conflict : Nat → Nat → Bool)
    (symmetric : ∀ a b, conflict a b = conflict b a)
    (maximum start finish limit leader event : Nat) (members : List Nat)
    (prior : BatchInvariant pending degree binding conflict leader members)
    (admitted : boundedAppend pending degree first last binding conflict
      maximum start finish limit members event = true) :
    BatchInvariant pending degree binding conflict leader (event :: members) := by
  rcases prior with ⟨leaderPresent, unique, eligible, pairs⟩
  rcases bounded_append_keeps_each_original_gate pending degree first last binding conflict
    maximum start finish limit members event admitted with
    ⟨waiting, zero, held, fresh, _, _, _, compatible, _⟩
  refine ⟨by simp [leaderPresent], List.nodup_cons.mpr ⟨fresh, unique⟩, ?_, ?_⟩
  · intro e member
    rcases List.mem_cons.mp member with equal | member
    · subst e
      exact ⟨waiting, zero, held⟩
    · exact eligible e member
  · apply List.pairwise_cons.mpr
    refine ⟨?_, pairs⟩
    intro other member
    have checked := (List.all_eq_true.mp compatible) other member
    have safe : conflict other event = false := by simpa using checked
    rw [symmetric]
    exact safe

structure BatchState where
  members : List Nat
  finish : Nat

def appendStep (pending : Nat → Bool) (degree first last : Nat → Nat)
    (binding : Nat → Bool) (conflict : Nat → Nat → Bool)
    (maximum start limit : Nat) (state : BatchState) (event : Nat) : BatchState :=
  if boundedAppend pending degree first last binding conflict maximum start state.finish
      limit state.members event then
    ⟨event :: state.members, max state.finish (last event)⟩
  else state

theorem any_finite_append_scan_preserves_every_native_batch_condition
    (pending : Nat → Bool) (degree first last : Nat → Nat)
    (binding : Nat → Bool) (conflict : Nat → Nat → Bool)
    (symmetric : ∀ a b, conflict a b = conflict b a)
    (maximum start limit leader : Nat) (events : List Nat) (state : BatchState)
    (valid : BatchInvariant pending degree binding conflict leader state.members) :
    BatchInvariant pending degree binding conflict leader
      ((events.foldl (appendStep pending degree first last binding conflict
        maximum start limit) state).members) := by
  induction events generalizing state with
  | nil => exact valid
  | cons event rest ih =>
      simp only [List.foldl_cons]
      apply ih
      unfold appendStep
      split
      · exact each_bounded_append_preserves_the_batch_invariant pending degree first last
          binding conflict symmetric maximum start state.finish limit leader event
          state.members valid (by assumption)
      · exact valid

def clearedPending (pending : Nat → Bool) (members : List Nat) (event : Nat) : Bool :=
  if event ∈ members then false else pending event

theorem adding_only_ready_members_cannot_change_the_blocked_frontier
    (pending : Nat → Bool) (degree first : Nat → Nat) (binding : Nat → Bool)
    (maximum : Nat) (members : List Nat)
    (eligible : ∀ event ∈ members, degree event = 0 ∧ binding event = true) :
    blocked (clearedPending pending members) degree first binding maximum =
      blocked pending degree first binding maximum := by
  funext event
  by_cases member : event ∈ members
  · rcases eligible event member with ⟨zero, held⟩
    simp [blocked, clearedPending, member, zero, held]
  · simp [blocked, clearedPending, member]

theorem a_single_batch_horizon_does_not_become_stale
    (pending : Nat → Bool) (degree first : Nat → Nat) (binding : Nat → Bool)
    (maximum : Nat) (events members : List Nat)
    (eligible : ∀ event ∈ members, degree event = 0 ∧ binding event = true) :
    scanHorizon first (blocked (clearedPending pending members) degree first binding maximum)
      events maximum =
    scanHorizon first (blocked pending degree first binding maximum) events maximum := by
  rw [adding_only_ready_members_cannot_change_the_blocked_frontier
    pending degree first binding maximum members eligible]

def remaining (pending members : List Nat) : List Nat :=
  pending.filter (fun event => decide (event ∉ members))

theorem remaining_length_never_increases (pending members : List Nat) :
    (remaining pending members).length ≤ pending.length := by
  induction pending with
  | nil => simp [remaining]
  | cons event rest ih =>
      by_cases member : event ∈ members
      · simp [remaining, member] at *
        omega
      · simpa [remaining, member] using Nat.succ_le_succ ih

theorem processing_the_unchanged_leader_strictly_decreases_pending
    (pending members : List Nat) (leader : Nat)
    (waiting : leader ∈ pending) (included : leader ∈ members) :
    (remaining pending members).length < pending.length := by
  induction pending with
  | nil => simp at waiting
  | cons event rest ih =>
      by_cases member : event ∈ members
      · have bounded := remaining_length_never_increases rest members
        simp [remaining, member] at *
        omega
      · have restMember : leader ∈ rest := by
          rcases List.mem_cons.mp waiting with equal | restMember
          · subst event
            exact False.elim (member included)
          · exact restMember
        have decreased := ih restMember
        simpa [remaining, member] using Nat.succ_lt_succ decreased

/-- A candidate strategy never supplies an accepted audit by itself. -/
theorem a_new_candidate_still_requires_the_same_complete_checker
    {Candidate Audit : Type} (proposal : Option Candidate)
    (check : Candidate → Option Audit) (audit : Audit)
    (accepted : proposal.bind check = some audit) :
    ∃ candidate, proposal = some candidate ∧ check candidate = some audit := by
  cases proposal with
  | none => simp at accepted
  | some candidate => exact ⟨candidate, rfl, accepted⟩

end Hibana.EPFObservedFrontier

namespace Hibana.EPFObservedFrontier

theorem finite_scan_members_are_initial_or_horizon_bounded
    (pending : Nat → Bool) (degree first last : Nat → Nat)
    (binding : Nat → Bool) (conflict : Nat → Nat → Bool)
    (maximum start limit : Nat) (events : List Nat) (state : BatchState) :
    ∀ event ∈ (events.foldl (appendStep pending degree first last binding conflict
      maximum start limit) state).members,
      event ∈ state.members ∨ first event ≤ limit := by
  induction events generalizing state with
  | nil =>
      intro event member
      exact Or.inl member
  | cons next rest ih =>
      simp only [List.foldl_cons]
      intro event member
      have provenance := ih
        (state := appendStep pending degree first last binding conflict
          maximum start limit state next) event member
      rcases provenance with previous | bounded
      · unfold appendStep at previous
        split at previous
        next admitted =>
          change event ∈ next :: state.members at previous
          rcases List.mem_cons.mp previous with equal | previous
          · subst event
            rcases bounded_append_keeps_each_original_gate pending degree first last binding
              conflict maximum start state.finish limit state.members next admitted with
              ⟨_, _, _, _, _, _, _, _, bounded⟩
            exact Or.inr bounded
          · exact Or.inl previous
        next declined => exact Or.inl previous
      · exact Or.inr bounded

theorem final_batch_preserves_the_bound_for_every_additional_member
    (pending : Nat → Bool) (degree first last : Nat → Nat)
    (binding : Nat → Bool) (conflict : Nat → Nat → Bool)
    (isBlocked : Nat → Bool) (maximum start finish leader query event : Nat)
    (candidates domain : List Nat)
    (waiting : query ∈ domain) (blockedQuery : isBlocked query = true)
    (added : event ∈ (candidates.foldl
      (appendStep pending degree first last binding conflict maximum start
        (scanHorizon first isBlocked domain maximum)) ⟨[leader], finish⟩).members)
    (notLeader : event ≠ leader) :
    first event ≤ first query := by
  have provenance := finite_scan_members_are_initial_or_horizon_bounded
    pending degree first last binding conflict maximum start
    (scanHorizon first isBlocked domain maximum) candidates ⟨[leader], finish⟩ event added
  rcases provenance with initial | bounded
  · have equal : event = leader := by simpa using initial
    exact False.elim (notLeader equal)
  · exact an_additional_member_cannot_overtake_any_blocked_first
      first isBlocked domain maximum query event waiting blockedQuery bounded

end Hibana.EPFObservedFrontier
