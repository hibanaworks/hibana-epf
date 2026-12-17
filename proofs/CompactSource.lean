import Hibana.SourceOccurrenceProgress

namespace Hibana.Epf.CompactSource
open EndpointDelegation

private def composedResumptions (first second tail : Message) :
    SourceUnfolding
      (.seq (.par (.roll (.send first)) (.roll (.send second))) (.send tail))
      (.seq (.seq (.seq (.par (.send first) (.send second)) (.send tail)) (.send first))
        (.send second)) :=
  .resumeAfterContinuation (.parRight (.roll (.send first)) .hole)
    (.resumeAfterContinuation (.parLeft .hole (.roll (.send second)))
      (.seq (.par (.rollOnce (.send first)) (.rollOnce (.send second))) (.send tail))
      (.send first))
    (.send second)

theorem composed_resumptions_retain_both_distinct_anchors (first second tail : Message) :
    ((composedResumptions first second tail).resumptions 0).map (·.anchor) =
      [some [1], some [0]] := by rfl

theorem composed_resumptions_preserve_source_identities (first second tail : Message) :
    (composedResumptions first second tail).origins 0 = [0, 1, 2, 0, 1] := by rfl

private def composedInsertions (first second before after : Message) :
    SourceUnfolding
      (.seq (.par (.roll (.send first)) (.roll (.send second)))
        (.seq (.send before) (.send after)))
      (.seq (.par (.send first) (.send second))
        (.seq (.send before) (.par (.send first) (.par (.send second) (.send after))))) :=
  .resumeAlongsideContinuation (.parRight (.roll (.send first)) .hole)
    (.seqRight (.par (.send first) (.send second))
      (.seqRight (.send before) (.parRight (.send first) .hole)))
    (.resumeAlongsideContinuation (.parLeft .hole (.roll (.send second)))
      (.seqRight (.par (.send first) (.send second)) (.seqRight (.send before) .hole))
      (.seq (.par (.rollOnce (.send first)) (.rollOnce (.send second)))
        (.seq (.send before) (.send after)))
      (.rollOnce (.send first)))
    (.rollOnce (.send second))

theorem composed_insertions_keep_both_anchors_and_the_same_continuation
    (first second before after : Message) :
    ((composedInsertions first second before after).resumptions 0).map
      (fun scope => (scope.body, scope.tail, scope.anchor)) =
      [([4], [5], some [1]), ([3], [5], some [0])] := by rfl

theorem composed_insertions_preserve_source_identities (first second before after : Message) :
    (composedInsertions first second before after).origins 0 = [0, 1, 2, 0, 1, 3] := by rfl

private def futureAnchor (first before after : Message) :
    SourceUnfolding (.seq (.roll (.send first)) (.seq (.send before) (.send after)))
      (.seq (.seq (.send first) (.seq (.send before) (.seq (.send first) (.send after))))
        (.send first)) :=
  .resumeBeforeContinuation .hole
    (.seqLeft (.seqRight (.send first) (.seqRight (.send before) .hole)) (.send first))
    (.resumeAfterContinuation .hole
      (.seq (.rollOnce (.send first)) (.seq (.send before) (.send after))) (.send first))
    (.rollOnce (.send first))

theorem a_future_visit_cannot_supply_an_insertion_anchor (first before after : Message) :
    ((futureAnchor first before after).resumptions 0).head?.bind (·.anchor) = none := by rfl

/-- Borrowing an unchanged subtree denotes the existing one-copy unfolding,
not a new rule for enabling or permanently closing a roll. -/
def witness (source : Source) : SourceUnfolding source source.oneCopy :=
  SourceUnfolding.oneCopy source

theorem event_count_is_unchanged (source : Source) :
    source.oneCopy.eventCount = source.eventCount := by
  induction source <;> simp_all [Source.oneCopy, Source.eventCount]

theorem messages_and_source_identities_are_unchanged (source : Source) (start : Nat) :
    source.oneCopy.messageEntries start = source.messageEntries start := by
  induction source generalizing start <;>
    simp_all [Source.oneCopy, Source.messageEntries, event_count_is_unchanged]

theorem sequence_order_is_unchanged (source : Source) (first second : Nat) :
    source.oneCopy.before first second = source.before first second := by
  induction source generalizing first second <;>
    simp_all [Source.oneCopy, Source.before, event_count_is_unchanged]

theorem witness_retains_every_original_occurrence (source : Source) (start : Nat) :
    (witness source).occurrences start = source.messageEntries start := by
  induction source generalizing start
  case roll body ih => exact ih start
  all_goals
    simp_all [witness, SourceUnfolding.oneCopy, SourceUnfolding.occurrences,
      Source.messageEntries]

/-- Mapping an event through the removal of an inserted body. Inserted events
occupy the original focus's side of every enclosing binary subtree. -/
def collapseInsertion (start added event : Nat) : Nat :=
  if event < start then event else start + (event - (start + added))

theorem collapse_before_cut (start added event cut : Nat) (h : cut ≤ start) :
    collapseInsertion start added event < cut ↔ event < cut := by
  unfold collapseInsertion
  split <;> constructor <;> intro bound <;> omega

theorem collapse_after_cut (start added event cut : Nat) (h : start < cut) :
    collapseInsertion start added event < cut ↔ event < cut + added := by
  unfold collapseInsertion
  split <;> constructor <;> intro bound <;> omega

/-- The boundary search used after structural event classification. -/
def splitSearch (cut first last : Nat) : Nat :=
  if h : first < last then
    let middle := first + (last - first) / 2
    if middle < cut then splitSearch cut (middle + 1) last
    else splitSearch cut first middle
  else first
termination_by last - first
decreasing_by all_goals omega

theorem split_search_exact (cut first last : Nat)
    (lower : first ≤ cut) (upper : cut ≤ last) :
    splitSearch cut first last = cut := by
  unfold splitSearch
  split
  next h =>
    dsimp only
    split
    next middle => exact split_search_exact cut _ _ (by omega) upper
    next middle => exact split_search_exact cut _ _ lower (by omega)
  next h => omega
termination_by last - first
decreasing_by all_goals omega

/-- Binary source nodes are indexed by their split between message leaves.
Roll is unary and occupies no binary slot. -/
def binaryBoundaries : Source → Nat → List Nat
  | .send _, _ => []
  | .seq left right, start
  | .par left right, start
  | .route _ left right, start =>
      binaryBoundaries left start ++ [start + left.eventCount] ++
        binaryBoundaries right (start + left.eventCount)
  | .roll body, start => binaryBoundaries body start

theorem source_has_a_message (source : Source) : 0 < source.eventCount := by
  induction source <;> simp_all [Source.eventCount] <;> omega

private theorem join_boundary_ranges (start left right : Nat)
    (positive₁ : 0 < left) (positive₂ : 0 < right) :
    List.range' (start + 1) (left - 1) ++ [start + left] ++
      List.range' (start + left + 1) (right - 1) =
      List.range' (start + 1) (left + right - 1) := by
  have leadingRange : List.range' (start + 1) (left - 1) ++ [start + left] =
      List.range' (start + 1) left := by
    have point : start + left = start + 1 + (left - 1) := by omega
    have size : left - 1 + 1 = left := by omega
    simpa [point, size] using
      (List.range'_concat (s := start + 1) (n := left - 1) (step := 1)).symm
  rw [leadingRange]
  have shifted : start + left + 1 = start + 1 + left := by omega
  rw [shifted, List.range'_append_1]
  congr 1
  omega

theorem binary_boundaries_fill_every_internal_slot (source : Source) (start : Nat) :
    binaryBoundaries source start = List.range' (start + 1) (source.eventCount - 1) := by
  induction source generalizing start with
  | send => simp [binaryBoundaries, Source.eventCount]
  | roll body ih => exact ih start
  | seq left right ih₁ ih₂ | par left right ih₁ ih₂ | route _ left right ih₁ ih₂ =>
      simp only [binaryBoundaries, Source.eventCount, ih₁, ih₂]
      exact join_boundary_ranges start left.eventCount right.eventCount
        (source_has_a_message left) (source_has_a_message right)

theorem binary_boundary_slots_are_unique (source : Source) (start : Nat) :
    (binaryBoundaries source start).Nodup := by
  rw [binary_boundaries_fill_every_internal_slot]
  exact List.nodup_range'

theorem binary_boundary_storage_is_exact (source : Source) (start : Nat) :
    (binaryBoundaries source start).length = source.eventCount - 1 := by
  rw [binary_boundaries_fill_every_internal_slot]
  exact List.length_range'

/-- Only actual route nodes need interval rows. Unary rolls consume no row. -/
def routeCount : Source → Nat
  | .send _ => 0
  | .seq left right | .par left right => routeCount left + routeCount right
  | .route _ left right => 1 + routeCount left + routeCount right
  | .roll body => routeCount body

theorem route_intervals_fit_the_binary_boundary_capacity (source : Source) :
    routeCount source ≤ source.eventCount - 1 := by
  induction source with
  | send => simp [routeCount, Source.eventCount]
  | roll body ih => exact ih
  | seq left right ih₁ ih₂ | par left right ih₁ ih₂ | route _ left right ih₁ ih₂ =>
      have leftPositive := source_has_a_message left
      have rightPositive := source_has_a_message right
      simp only [routeCount, Source.eventCount]
      omega

/-- The visit span and selected side are the only attribution facts that a
later named-choice constraint reads from a read-only choice observation. -/
def routeKey (start split stop event : Nat) : Option ((Nat × Nat) × Bool) :=
  if start ≤ event ∧ event < stop then some ((start, stop), decide (split ≤ event))
  else none

theorem left_arm_attributions_retain_the_same_visit_and_side
    (start split stop first second : Nat)
    (firstInside : start ≤ first ∧ first < split)
    (secondInside : start ≤ second ∧ second < split)
    (bound : split ≤ stop) :
    routeKey start split stop first = routeKey start split stop second := by
  simp [routeKey, show first < stop by omega, show second < stop by omega,
    firstInside.1, secondInside.1, show ¬ split ≤ first by omega,
    show ¬ split ≤ second by omega]

theorem right_arm_attributions_retain_the_same_visit_and_side
    (start split stop first second : Nat)
    (firstInside : split ≤ first ∧ first < stop)
    (secondInside : split ≤ second ∧ second < stop)
    (bound : start ≤ split) :
    routeKey start split stop first = routeKey start split stop second := by
  simp [routeKey, show start ≤ first by omega, show start ≤ second by omega,
    firstInside.1, firstInside.2, secondInside.1, secondInside.2]

/-- Removing a nested same-scope interval preserves the outermost lookup's
coverage. Distinct repeated visits instead occupy disjoint event intervals. -/
theorem an_outer_interval_covers_every_nested_interval
    (start stop innerStart innerStop event : Nat)
    (nested : start ≤ innerStart ∧ innerStop ≤ stop) :
    ((start ≤ event ∧ event < stop) ∨ (innerStart ≤ event ∧ event < innerStop)) ↔
      (start ≤ event ∧ event < stop) := by omega

theorem an_earlier_disjoint_interval_cannot_contain_the_next_event
    (stop nextStart event : Nat) (disjoint : stop ≤ nextStart)
    (next : nextStart ≤ event) : ¬ event < stop := by omega

/-- With no forced branch in a subtree, seq/par require both children and a
route needs a viable child. Leaf constraints are supplied separately. -/
def viable (source : Source) (leaf : Nat → Bool) (start : Nat) : Bool :=
  match source with
  | .send _ => leaf start
  | .seq left right | .par left right =>
      viable left leaf start && viable right leaf (start + left.eventCount)
  | .route _ left right =>
      viable left leaf start || viable right leaf (start + left.eventCount)
  | .roll body => viable body leaf start

theorem an_unconstrained_subtree_is_viable (source : Source) (leaf : Nat → Bool)
    (start : Nat)
    (allowed : ∀ event, start ≤ event → event < start + source.eventCount →
      leaf event = true) : viable source leaf start = true := by
  induction source generalizing start with
  | send => exact allowed start (by omega) (by simp [Source.eventCount])
  | roll body ih => exact ih start allowed
  | seq left right ih₁ ih₂ | par left right ih₁ ih₂ | route _ left right ih₁ ih₂ =>
      have leftAllowed : ∀ event, start ≤ event → event < start + left.eventCount →
          leaf event = true := by
        intro event lower upper
        apply allowed event lower
        simp only [Source.eventCount]
        omega
      have rightAllowed : ∀ event, start + left.eventCount ≤ event →
          event < start + left.eventCount + right.eventCount → leaf event = true := by
        intro event lower upper
        apply allowed event (by omega)
        simpa [Source.eventCount, Nat.add_assoc] using upper
      simp only [viable, ih₁ start leftAllowed, ih₂ (start + left.eventCount) rightAllowed]
      rfl

/-- A live occurrence in a checked selected arm already identifies that arm;
searching its inactive sibling cannot add information. -/
theorem a_live_occurrence_identifies_its_selected_arm
    (start split stop event : Nat) (right : Bool)
    (inside : if right then split ≤ event ∧ event < stop
      else start ≤ event ∧ event < split) :
    decide (split ≤ event) = right := by
  cases right <;> simp_all <;> omega

/-- Independent proof children form cuts in proof-leaf order. Insertion can
permute source positions without splitting these proof-order intervals. -/
def separatedByCut (cuts : Nat → Nat → Nat → Prop) (first second : Nat) : Prop :=
  ∃ left split right, cuts left split right ∧
    left ≤ first ∧ first < split ∧ split ≤ second ∧ second < right

theorem a_cut_separating_endpoints_separates_an_adjacent_subinterval
    (cuts : Nat → Nat → Nat → Prop) {first middle last : Nat}
    (ordered₁ : first < middle) (ordered₂ : middle < last)
    (separated : separatedByCut cuts first last) :
    separatedByCut cuts first middle ∨ separatedByCut cuts middle last := by
  obtain ⟨left, split, right, cut, bounds⟩ := separated
  by_cases side : middle < split
  · right
    exact ⟨left, split, right, cut, by omega⟩
  · left
    exact ⟨left, split, right, cut, by omega⟩

def orderedCompatible (cuts : Nat → Nat → Nat → Prop) (first second : Nat) : Prop :=
  first < second ∧ ¬ separatedByCut cuts first second

theorem ordered_compatibility_is_transitive
    (cuts : Nat → Nat → Nat → Prop) {first middle last : Nat}
    (left : orderedCompatible cuts first middle)
    (right : orderedCompatible cuts middle last) :
    orderedCompatible cuts first last := by
  refine ⟨Nat.lt_trans left.1 right.1, ?_⟩
  intro separated
  rcases a_cut_separating_endpoints_separates_an_adjacent_subinterval
      cuts left.1 right.1 separated with before | after
  · exact left.2 before
  · exact right.2 after

/-- A mathematical adjacent-pair scan, with no protocol state or authority. -/
def adjacent {α : Type} (relation : α → α → Prop) : List α → Prop
  | [] => True
  | [_] => True
  | first :: second :: rest => relation first second ∧ adjacent relation (second :: rest)

theorem adjacent_transitive_checks_cover_every_pair {α : Type}
    (relation : α → α → Prop)
    (transitive : ∀ a b c, relation a b → relation b c → relation a c)
    (positions : List α) : adjacent relation positions → positions.Pairwise relation := by
  induction positions with
  | nil => intro _; exact List.Pairwise.nil
  | cons first rest ih =>
      intro checked
      apply List.pairwise_cons.mpr
      cases rest with
      | nil => exact ⟨by simp, List.Pairwise.nil⟩
      | cons second tail =>
          have parts : relation first second ∧ adjacent relation (second :: tail) := checked
          have remaining := ih parts.2
          have links := (List.pairwise_cons.mp remaining).1
          refine ⟨?_, remaining⟩
          intro last member
          rcases List.mem_cons.mp member with equal | inTail
          · subst last
            exact parts.1
          · exact transitive first second last parts.1 (links last inTail)

theorem every_pair_includes_the_adjacent_checks {α : Type}
    (relation : α → α → Prop) (positions : List α) :
    positions.Pairwise relation → adjacent relation positions := by
  induction positions with
  | nil => intro _; trivial
  | cons first rest ih =>
      intro checked
      cases rest with
      | nil => trivial
      | cons second tail =>
          have parts := List.pairwise_cons.mp checked
          exact ⟨parts.1 second (by simp), ih parts.2⟩

/-- Applied separately to the sorted occurrences of each physical actor, this
permits adjacent checks while retaining every independent-visit exclusion. -/
theorem independent_cuts_require_only_adjacent_actor_occurrences
    (cuts : Nat → Nat → Nat → Prop) (positions : List Nat) :
    positions.Pairwise (orderedCompatible cuts) ↔ adjacent (orderedCompatible cuts) positions := by
  constructor
  · exact every_pair_includes_the_adjacent_checks _ positions
  · exact adjacent_transitive_checks_cover_every_pair (orderedCompatible cuts)
      (fun first middle last a b =>
        ordered_compatibility_is_transitive cuts
          (first := first) (middle := middle) (last := last) a b) positions

/-- Reindex the same transfer/use exclusions from sorted pairs to transfers.
This changes enumeration, not the ownership or source-order predicates. -/
theorem sorted_transfer_pairs_equal_transfer_rows
    (active transfer : Nat → Prop) (uses : Nat → Nat → Prop)
    (unordered : Nat → Nat → Prop) :
    (∃ first second, active first ∧ active second ∧ first < second ∧
      unordered first second ∧
      ((transfer first ∧ uses second first) ∨ (transfer second ∧ uses first second))) ↔
    (∃ loan other, active loan ∧ active other ∧ loan ≠ other ∧
      unordered (min loan other) (max loan other) ∧ transfer loan ∧ uses other loan) := by
  constructor
  · rintro ⟨first, second, a, b, order, before, affected⟩
    rcases affected with left | right
    · exact ⟨first, second, a, b, by omega,
        by simpa [Nat.min_eq_left (Nat.le_of_lt order), Nat.max_eq_right (Nat.le_of_lt order)] using before,
        left⟩
    · exact ⟨second, first, b, a, by omega,
        by simpa [Nat.min_eq_right (Nat.le_of_lt order), Nat.max_eq_left (Nat.le_of_lt order)] using before,
        right⟩
  · rintro ⟨loan, other, a, b, distinct, before, moved, used⟩
    by_cases order : loan < other
    · exact ⟨loan, other, a, b, order,
        by simpa [Nat.min_eq_left (Nat.le_of_lt order), Nat.max_eq_right (Nat.le_of_lt order)] using before,
        Or.inl ⟨moved, used⟩⟩
    · have reverse : other < loan := by omega
      exact ⟨other, loan, b, a, reverse,
        by simpa [Nat.min_eq_right (Nat.le_of_lt reverse), Nat.max_eq_left (Nat.le_of_lt reverse)] using before,
        Or.inr ⟨moved, used⟩⟩

/-- A valid selected subtree cannot disappear: every source constructor keeps
at least one actual message, even when a route chooses the other arm. -/
theorem selected_subtree_has_a_message
    {source : Source} {resources : List EndpointKey} {owners : OwnerMap}
    {path : List Selection} {start : Nat} {run : Elaboration}
    (accepted : elaborate resources owners path source start = some run) :
    run.messageEntries ≠ [] := by
  induction source generalizing owners start run with
  | send message =>
      simp only [elaborate] at accepted
      split at accepted
      next invalid => simp at accepted
      next valid =>
        cases payload : message.payload <;> simp only [payload] at accepted
        all_goals
          have same := Option.some.inj accepted
          subst run
          simp [Elaboration.messageEntries]
  | seq left right leftIH rightIH =>
      change (elaborate resources owners path left start).bind _ = some run at accepted
      obtain ⟨first, firstAt, tail⟩ := Option.bind_eq_some_iff.mp accepted
      obtain ⟨second, secondAt, result⟩ := Option.bind_eq_some_iff.mp tail
      have same := Option.some.inj result
      subst run
      intro empty
      have combined : first.messageEntries ++ second.messageEntries = [] := by
        simpa [Elaboration.messageEntries, List.map_append] using empty
      exact leftIH firstAt (List.append_eq_nil_iff.mp combined).1
  | par left right leftIH rightIH =>
      obtain ⟨first, second, firstAt, secondAt, _, rfl⟩ :=
        accepted_parallel_elaboration_has_separated_children accepted
      intro empty
      have combined : first.messageEntries ++ second.messageEntries = [] := by
        simpa [Elaboration.messageEntries, List.map_append] using empty
      exact leftIH firstAt (List.append_eq_nil_iff.mp combined).1
  | route resolver left right leftIH rightIH =>
      simp only [elaborate] at accepted
      split at accepted
      next invalid => simp at accepted
      next valid =>
        obtain ⟨arm, armAt, selected⟩ := Option.bind_eq_some_iff.mp accepted
        cases arm with
        | left => exact leftIH selected
        | right => exact rightIH selected
  | roll body bodyIH =>
      change (elaborate resources owners path body start).bind _ = some run at accepted
      obtain ⟨inner, innerAt, result⟩ := Option.bind_eq_some_iff.mp accepted
      have same := Option.some.inj result
      subst run
      have inside : inner.messageEntries ≠ [] := bodyIH innerAt
      simpa only [Elaboration.messageEntries] using inside

/-- A source-wide fixed-actor certificate therefore supplies a selected
message too. Rust's prefix pruning additionally checks the sequential span,
the fixed compiled binding and absence of every commit in that span. The
existing source dependency rule then supplies the missing predecessor. This
does not identify the chosen message or replace actor/readiness checking. -/
theorem selected_subtree_retains_a_certified_message
    {source : Source} {resources : List EndpointKey} {owners : OwnerMap}
    {path : List Selection} {start : Nat} {run : Elaboration}
    {certified : (Nat × Message) → Prop}
    (accepted : elaborate resources owners path source start = some run)
    (every : ∀ entry ∈ source.messageEntries start, certified entry) :
    ∃ entry ∈ run.messageEntries, certified entry := by
  have nonempty := selected_subtree_has_a_message accepted
  cases entries : run.messageEntries with
  | nil => exact False.elim (nonempty entries)
  | cons entry rest =>
      have member : entry ∈ run.messageEntries := by simp [entries]
      refine ⟨entry, by simp, ?_⟩
      exact every entry
        ((elaboration_retains_exact_source_message_occurrences accepted).subset member)

/-- A completed earlier child of a left-associated sequence cannot hide an
uncommitted later child. Descent into a sequence's right child preserves a
selected certified message regardless of the left child's history. -/
theorem selected_sequence_right_child_retains_a_certified_message
    {left right : Source} {resources : List EndpointKey} {owners : OwnerMap}
    {path : List Selection} {start : Nat} {run : Elaboration}
    {certified : (Nat × Message) → Prop}
    (accepted : elaborate resources owners path (.seq left right) start = some run)
    (every : ∀ entry ∈ right.messageEntries (start + left.eventCount), certified entry) :
    ∃ entry ∈ run.messageEntries, certified entry := by
  change (elaborate resources owners path left start).bind _ = some run at accepted
  obtain ⟨first, firstAt, tail⟩ := Option.bind_eq_some_iff.mp accepted
  obtain ⟨second, secondAt, result⟩ := Option.bind_eq_some_iff.mp tail
  have same := Option.some.inj result
  subst run
  obtain ⟨entry, member, holds⟩ := selected_subtree_retains_a_certified_message secondAt every
  refine ⟨entry, ?_, holds⟩
  simpa [Elaboration.messageEntries, List.map_append] using
    (List.mem_append_right first.messageEntries member)

/-- Both parallel children remain mandatory. This only supports pruning a
parallel subtree inside an earlier sequential child; it does not add order
between the parallel children. A route's unselected child has no such rule. -/
theorem selected_parallel_right_child_retains_a_certified_message
    {left right : Source} {resources : List EndpointKey} {owners : OwnerMap}
    {path : List Selection} {start : Nat} {run : Elaboration}
    {certified : (Nat × Message) → Prop}
    (accepted : elaborate resources owners path (.par left right) start = some run)
    (every : ∀ entry ∈ right.messageEntries (start + left.eventCount), certified entry) :
    ∃ entry ∈ run.messageEntries, certified entry := by
  obtain ⟨first, second, firstAt, secondAt, _, rfl⟩ :=
    accepted_parallel_elaboration_has_separated_children accepted
  obtain ⟨entry, member, holds⟩ := selected_subtree_retains_a_certified_message secondAt every
  refine ⟨entry, ?_, holds⟩
  simpa [Elaboration.messageEntries, List.map_append] using
    (List.mem_append_right first.messageEntries member)

/-- An independent participant in the right child does not remove a required
message in the left child. The certificate need not cover the other actor. -/
theorem selected_parallel_left_child_retains_a_certified_message
    {left right : Source} {resources : List EndpointKey} {owners : OwnerMap}
    {path : List Selection} {start : Nat} {run : Elaboration}
    {certified : (Nat × Message) → Prop}
    (accepted : elaborate resources owners path (.par left right) start = some run)
    (every : ∀ entry ∈ left.messageEntries start, certified entry) :
    ∃ entry ∈ run.messageEntries, certified entry := by
  obtain ⟨first, second, firstAt, secondAt, _, rfl⟩ :=
    accepted_parallel_elaboration_has_separated_children accepted
  obtain ⟨entry, member, holds⟩ := selected_subtree_retains_a_certified_message firstAt every
  refine ⟨entry, ?_, holds⟩
  simpa [Elaboration.messageEntries, List.map_append] using
    (List.mem_append_left second.messageEntries member)

/-- Original occurrence identities stay inside their source subtree, including
both arms before selection and every retained roll copy after unfolding. -/
theorem source_message_is_within_its_subtree
    {source : Source} {start event : Nat} {message : Message}
    (present : (event, message) ∈ source.messageEntries start) :
    start ≤ event ∧ event < start + source.eventCount := by
  induction source generalizing start with
  | send original =>
      have same : event = start := congrArg Prod.fst (List.mem_singleton.mp present)
      subst event
      simp [Source.eventCount]
  | roll body ih => exact ih present
  | seq left right leftIH rightIH | par left right leftIH rightIH | route resolver left right leftIH rightIH =>
      simp only [Source.messageEntries, List.mem_append] at present
      rcases present with inLeft | inRight
      · have bound := leftIH inLeft
        simp only [Source.eventCount]
        omega
      · have bound := rightIH inRight
        simp only [Source.eventCount]
        omega

/-- The selected left message is a source predecessor of every event in the
same sequence's right child, not only the first rejected query. This supplies
the interval bound used to skip later candidates; a parallel sibling outside
that child is not included. Fixed actors and missing commits are checked by
Rust separately and compared with exhaustive small-source selections. -/
theorem a_certified_left_message_precedes_the_whole_right_child
    {left right : Source} {resources : List EndpointKey} {owners : OwnerMap}
    {path : List Selection} {run : Elaboration}
    {certified : (Nat × Message) → Prop}
    (accepted : elaborate resources owners path left 0 = some run)
    (every : ∀ entry ∈ left.messageEntries 0, certified entry) :
    ∃ entry ∈ run.messageEntries, certified entry ∧
      ∀ event, left.eventCount ≤ event → event < left.eventCount + right.eventCount →
        (Source.seq left right).before entry.1 event = true := by
  obtain ⟨entry, member, holds⟩ := selected_subtree_retains_a_certified_message accepted every
  have original := (elaboration_retains_exact_source_message_occurrences accepted).subset member
  have inside := source_message_is_within_its_subtree original
  have early : entry.1 < left.eventCount := by simpa only [Nat.zero_add] using inside.2
  refine ⟨entry, member, holds, ?_⟩
  intro event lower upper
  simp [Source.before, early, Nat.not_le.mpr early, Nat.not_lt.mpr lower, lower]

/-- A mixed-actor parallel prefix still contributes its certified predecessor
to every later sequential operation. Other participants need no certificate;
their completion is not made a prerequisite of this actor by this claim. -/
theorem a_certified_parallel_child_precedes_the_whole_continuation
    {left right tail : Source} {resources : List EndpointKey} {owners : OwnerMap}
    {path : List Selection} {run : Elaboration}
    {certified : (Nat × Message) → Prop}
    (accepted : elaborate resources owners path (.par left right) 0 = some run)
    (every : ∀ entry ∈ left.messageEntries 0, certified entry) :
    ∃ entry ∈ run.messageEntries, certified entry ∧
      ∀ event, left.eventCount + right.eventCount ≤ event →
        event < left.eventCount + right.eventCount + tail.eventCount →
        (Source.seq (.par left right) tail).before entry.1 event = true := by
  obtain ⟨entry, member, holds⟩ :=
    selected_parallel_left_child_retains_a_certified_message accepted every
  have original := (elaboration_retains_exact_source_message_occurrences accepted).subset member
  have inside := source_message_is_within_its_subtree original
  have early : entry.1 < (Source.par left right).eventCount := by
    simpa only [Nat.zero_add] using inside.2
  refine ⟨entry, member, holds, ?_⟩
  intro event lower upper
  have later : (Source.par left right).eventCount ≤ event := by
    simpa only [Source.eventCount] using lower
  simp [Source.before, early, Nat.not_le.mpr early, Nat.not_lt.mpr later, later]

/-- A source predecessor of a left child's remaining suffix also precedes the
later sequential child. This permits one exclusion for all later roll visits. -/
theorem a_sequence_extends_its_left_child_ordered_suffix
    (left right : Source) (first cut : Nat)
    (early : first < left.eventCount)
    (ordered : ∀ event, cut ≤ event → event < left.eventCount →
      left.before first event = true) :
    ∀ event, cut ≤ event → event < left.eventCount + right.eventCount →
      (Source.seq left right).before first event = true := by
  intro event lower upper
  by_cases inside : event < left.eventCount
  · simpa [Source.before, early, inside] using ordered event lower inside
  · simp [Source.before, early, inside, Nat.not_le.mpr early, Nat.le_of_not_gt inside]

/-- Moving the same interval through an enclosing right sequence child only
adds the left child's occurrence offset. -/
theorem a_sequence_retains_its_right_child_ordered_suffix
    (left right : Source) (first cut : Nat)
    (ordered : ∀ event, cut ≤ event → event < right.eventCount →
      right.before first event = true) :
    ∀ event, left.eventCount + cut ≤ event → event < left.eventCount + right.eventCount →
      (Source.seq left right).before (left.eventCount + first) event = true := by
  intro event lower upper
  have before : left.eventCount ≤ left.eventCount + first := by omega
  have after : left.eventCount ≤ event := by omega
  simpa [Source.before, Nat.not_lt.mpr before, Nat.not_lt.mpr after, before, after] using
    ordered (event - left.eventCount) (by omega) (by omega)

/-- The right parallel child has the same end. Its ordered suffix is retained,
but this claim does not cross from a left child into an independent sibling. -/
theorem a_parallel_retains_its_right_child_ordered_suffix
    (left right : Source) (first cut : Nat)
    (ordered : ∀ event, cut ≤ event → event < right.eventCount →
      right.before first event = true) :
    ∀ event, left.eventCount + cut ≤ event → event < left.eventCount + right.eventCount →
      (Source.par left right).before (left.eventCount + first) event = true := by
  intro event lower upper
  have before : left.eventCount ≤ left.eventCount + first := by omega
  have after : left.eventCount ≤ event := by omega
  simpa [Source.before, Nat.not_lt.mpr before, Nat.not_lt.mpr after, before, after] using
    ordered (event - left.eventCount) (by omega) (by omega)

/-- Any accepted interpretation retaining a committed route message must keep
its arm. Applying this at each choice below a sequential common ancestor
justifies the prefix-forced predecessor pruning. An acceptance-only observation
does not supply this retained-message premise; Rust/Lean conformance is checked
separately from this source lemma. -/
theorem a_retained_route_message_fixes_its_arm
    {left right : Source} {resolver : Option Nat}
    {resources : List EndpointKey} {owners : OwnerMap}
    {path : List Selection} {start event : Nat} {message : Message} {run : Elaboration}
    (accepted : elaborate resources owners path (.route resolver left right) start = some run)
    (retained : (event, message) ∈ run.messageEntries) :
    chosen? path { start, split := start + left.eventCount, stop := start + left.eventCount + right.eventCount } =
        some (if event < start + left.eventCount then .left else .right) := by
  simp only [elaborate] at accepted
  split at accepted
  next invalid => simp at accepted
  next valid =>
    obtain ⟨arm, armAt, selected⟩ := Option.bind_eq_some_iff.mp accepted
    cases arm with
    | left =>
        have original :=
          (elaboration_retains_exact_source_message_occurrences selected).subset retained
        have bound := source_message_is_within_its_subtree original
        simpa only [if_pos bound.2] using armAt
    | right =>
        have original :=
          (elaboration_retains_exact_source_message_occurrences selected).subset retained
        have bound := source_message_is_within_its_subtree original
        have afterSplit : ¬ event < start + left.eventCount := by omega
        simpa only [if_neg afterSplit] using armAt

/-- The closest in-order boundary containing a fixed target. The binary
interval index records each boundary's end and whether it is a sequence. -/
def boundaryOrder (rows : List (Nat × Bool)) (target : Nat) : Bool :=
  match rows.find? (fun row => target < row.1) with
  | some row => row.2
  | none => false

/-- A backwards sweep reuses the suffix result when the current boundary
does not contain the target. Rust stores this bit alongside the query's
existing observation/choice bits; it does not allocate another array. -/
def beforeSweep (rows : List (Nat × Bool)) (target : Nat) : List Bool :=
  match rows with
  | [] => []
  | row :: rest =>
      let tail := beforeSweep rest target
      (if target < row.1 then row.2 else tail.headD false) :: tail

theorem before_sweep_length (rows : List (Nat × Bool)) (target : Nat) :
    (beforeSweep rows target).length = rows.length := by
  induction rows <;> simp_all [beforeSweep]

theorem before_sweep_head (rows : List (Nat × Bool)) (target : Nat) :
    (beforeSweep rows target).headD false = boundaryOrder rows target := by
  induction rows with
  | nil => simp [beforeSweep, boundaryOrder]
  | cons row rest ih =>
      by_cases contains : target < row.1
      · simp [beforeSweep, boundaryOrder, contains]
      · simp [beforeSweep, boundaryOrder, contains] at ih ⊢
        exact ih

/-- Every cached entry equals an independent nearest-containing-boundary
search, for arbitrary binary-boundary data and arbitrary list length. The
Rust tree/index correspondence is additionally checked against recursive
source order and the retained parent-walking implementation. -/
theorem before_sweep_exact (rows : List (Nat × Bool)) (target first : Nat) :
    (beforeSweep rows target)[first]? =
      if first < rows.length then some (boundaryOrder (rows.drop first) target)
      else none := by
  induction rows generalizing first with
  | nil => simp [beforeSweep]
  | cons row rest ih =>
      cases first with
      | zero =>
          have head := before_sweep_head (row :: rest) target
          simpa [beforeSweep] using congrArg some head
      | succ first =>
          simpa [beforeSweep] using ih first

/-- Filling successive ancestor intervals is the transpose of the boundary
lookup. The lower endpoint is the end already covered by earlier ancestors. -/
def afterSweep (rows : List (Nat × Bool)) (lower target : Nat) : Bool :=
  match rows with
  | [] => false
  | row :: rest =>
      if lower ≤ target ∧ target < row.1 then row.2
      else afterSweep rest row.1 target

theorem after_sweep_exact (rows : List (Nat × Bool)) (lower target : Nat)
    (inside : lower ≤ target) :
    afterSweep rows lower target = boundaryOrder rows target := by
  induction rows generalizing lower with
  | nil => simp [afterSweep, boundaryOrder]
  | cons row rest ih =>
      by_cases contains : target < row.1
      · simp [afterSweep, boundaryOrder, inside, contains]
      · simp [afterSweep, boundaryOrder, inside, contains]
        exact ih row.1 (by omega)

/-- A prefix cut of a continuation contains the structural predecessors of
every event it selects. Event membership is independent on either side of
a parallel node. -/
def ContinuationCut (source : Source) (completed : Nat → Bool) : Prop :=
  ∀ before after, before < source.eventCount → after < source.eventCount →
    source.before before after = true → completed after = true → completed before = true

theorem parallel_continuation_cut (left right : Source) (completed : Nat → Bool)
    (leftClosed : ContinuationCut left completed)
    (rightClosed : ContinuationCut right (fun event => completed (left.eventCount + event))) :
    ContinuationCut (.par left right) completed := by
  intro before after beforeBound afterBound edge present
  simp only [Source.eventCount] at beforeBound afterBound
  by_cases beforeLeft : before < left.eventCount
  · by_cases afterLeft : after < left.eventCount
    · exact leftClosed before after beforeLeft afterLeft
        (by simpa [Source.before, beforeLeft, afterLeft] using edge) present
    · simp [Source.before, beforeLeft, afterLeft, Nat.not_le.mpr beforeLeft] at edge
  · have beforeRight : left.eventCount ≤ before := Nat.le_of_not_gt beforeLeft
    by_cases afterLeft : after < left.eventCount
    · simp [Source.before, beforeLeft, afterLeft, Nat.not_le.mpr afterLeft] at edge
    · have afterRight : left.eventCount ≤ after := Nat.le_of_not_gt afterLeft
      have kept := rightClosed (before - left.eventCount) (after - left.eventCount)
        (by omega) (by omega)
        (by simpa [Source.before, beforeLeft, afterLeft, beforeRight, afterRight] using edge)
        (by simpa only [Nat.add_sub_of_le afterRight] using present)
      simpa only [Nat.add_sub_of_le beforeRight] using kept

/-- A single route decision applies to both sides of a continuation cut.
The inactive arm contributes no occurrence to the selected prefix. -/
theorem selected_route_continuation_cut (resolver : Option Nat) (left right : Source)
    (chooseRight : Bool) (completed : Nat → Bool)
    (closed : ContinuationCut (if chooseRight then right else left) completed) :
    ContinuationCut (.route resolver left right)
      (fun event =>
        if event < left.eventCount then !chooseRight && completed event
        else chooseRight && completed (event - left.eventCount)) := by
  change ContinuationCut (.par left right) _
  apply parallel_continuation_cut
  · intro before after beforeBound afterBound edge present
    cases chooseRight <;> simp [beforeBound, afterBound] at present ⊢
    exact closed before after beforeBound afterBound edge present
  · intro before after beforeBound afterBound edge present
    have beforeRight : ¬ left.eventCount + before < left.eventCount := by omega
    have afterRight : ¬ left.eventCount + after < left.eventCount := by omega
    cases chooseRight <;> simp [beforeRight, afterRight] at present ⊢
    exact closed before after beforeBound afterBound edge present

private def restoreOmittedInterval (position width event : Nat) : Nat :=
  if event < position then event else event + width

private theorem context_focus_end_le (context : RollContext) (source : Source) :
    context.offset + source.eventCount ≤ (context.plug source).eventCount := by
  induction context <;>
    simp only [RollContext.offset, RollContext.plug, Source.eventCount] at * <;> omega

private theorem context_preserves_precedence_after_erasing_interval
    (context : RollContext) (original retained : Source) (position width : Nat)
    (inside : position ≤ retained.eventCount)
    (size : original.eventCount = retained.eventCount + width)
    (order : ∀ a b, a < retained.eventCount → b < retained.eventCount →
      original.before (restoreOmittedInterval position width a)
          (restoreOmittedInterval position width b) = retained.before a b) :
    ∀ a b, a < (context.plug retained).eventCount → b < (context.plug retained).eventCount →
      (context.plug original).before
          (restoreOmittedInterval (context.offset + position) width a)
          (restoreOmittedInterval (context.offset + position) width b) =
        (context.plug retained).before a b := by
  induction context with
  | hole =>
    simpa only [RollContext.plug, RollContext.offset, Nat.zero_add] using order
  | roll context ih =>
    simpa only [RollContext.plug, RollContext.offset, Source.before, Source.eventCount] using ih
  | seqLeft context rest ih
  | parLeft context rest ih
  | routeLeft _ context rest ih =>
    intro a b aBound bBound
    simp only [RollContext.plug, RollContext.offset, Source.eventCount] at aBound bBound ⊢
    let cut := context.offset + position
    let map := restoreOmittedInterval cut width
    let short := (context.plug retained).eventCount
    let full := (context.plug original).eventCount
    have size := context.eventCount_plug_add original retained width size
    have within : cut ≤ short := by
      have := context_focus_end_le context retained
      dsimp only [cut, short]
      omega
    have lt_map (event : Nat) : map event < full ↔ event < short := by
      change (if event < cut then event else event + width) < full ↔ event < short
      change full = short + width at size
      split <;> omega
    have le_map (event : Nat) : full ≤ map event ↔ short ≤ event := by
      simpa only [Nat.not_lt] using not_congr (lt_map event)
    have suffix (event : Nat) (later : short ≤ event) : map event - full = event - short := by
      change full = short + width at size
      change (if event < cut then event else event + width) - full = event - short
      simp only [if_neg (show ¬ event < cut by omega)]
      omega
    dsimp only [map, cut, full, short] at lt_map le_map suffix
    simp only [Source.before, ge_iff_le, lt_map, le_map]
    by_cases al : a < (context.plug retained).eventCount
    all_goals by_cases bl : b < (context.plug retained).eventCount
    · simpa [al, bl] using ih a b al bl
    · simp_all
    · simp_all
    · have ap := Nat.le_of_not_gt al
      have bp := Nat.le_of_not_gt bl
      simp_all
  | seqRight rest context ih
  | parRight rest context ih
  | routeRight _ rest context ih =>
    intro a b aBound bBound
    simp only [RollContext.plug, RollContext.offset, Source.eventCount] at aBound bBound ⊢
    let cut := context.offset + position
    let start := rest.eventCount
    let map := restoreOmittedInterval (start + cut) width
    have below (event : Nat) (early : event < start) : map event = event := by
      dsimp only [map, restoreOmittedInterval]
      exact if_pos (by omega)
    have lt_map (event : Nat) : map event < start ↔ event < start := by
      change (if event < start + cut then event else event + width) < start ↔ event < start
      split <;> omega
    have le_map (event : Nat) : start ≤ map event ↔ start ≤ event := by
      simpa only [Nat.not_lt] using not_congr (lt_map event)
    have suffix (event : Nat) (later : start ≤ event) :
        map event - start = restoreOmittedInterval cut width (event - start) := by
      change (if event < start + cut then event else event + width) - start =
        (if event - start < cut then event - start else event - start + width)
      split <;> split <;> omega
    have arithmetic : start + cut = rest.eventCount + context.offset + position := by
      dsimp only [start, cut]
      omega
    rw [← arithmetic]
    dsimp only [map, start, cut] at lt_map le_map below suffix ⊢
    simp only [Source.before, ge_iff_le, lt_map, le_map]
    by_cases al : a < rest.eventCount
    all_goals by_cases bl : b < rest.eventCount
    · simp_all
    · simp_all
      all_goals have notLater : decide (rest.eventCount ≤ a) = false := decide_eq_false (by omega)
      all_goals simp [notLater]
    · simp_all
      all_goals have notLater : decide (rest.eventCount ≤ b) = false := decide_eq_false (by omega)
      all_goals simp [notLater]
    · have ap := Nat.le_of_not_gt al
      have bp := Nat.le_of_not_gt bl
      have h := ih (a - rest.eventCount) (b - rest.eventCount) (by omega) (by omega)
      simp_all

/-- Restricting one route to its selected arm preserves the structural order
of all retained occurrences, including every operation in the surrounding
context. The omitted interval adds no identity to the selected ordering. -/
theorem selected_route_preserves_enclosing_precedence
    (context : RollContext) (resolver : Option Nat) (left right : Source)
    (chooseRight : Bool) :
    let retained := if chooseRight then right else left
    let removedAt := if chooseRight then 0 else left.eventCount
    let removedWidth := if chooseRight then left.eventCount else right.eventCount
    ∀ a b, a < (context.plug retained).eventCount → b < (context.plug retained).eventCount →
      (context.plug (.route resolver left right)).before
          (restoreOmittedInterval (context.offset + removedAt) removedWidth a)
          (restoreOmittedInterval (context.offset + removedAt) removedWidth b) =
        (context.plug retained).before a b := by
  cases chooseRight
  · simp only [Bool.false_eq_true, if_false]
    apply context_preserves_precedence_after_erasing_interval
    · exact Nat.le_refl _
    · rfl
    · intro a b al bl
      simp [Source.before, restoreOmittedInterval, al, bl]
  · simp only [if_true]
    apply context_preserves_precedence_after_erasing_interval
    · exact Nat.zero_le _
    · simp [Source.eventCount, Nat.add_comm]
    · intro a b _ _
      have ap : left.eventCount ≤ a + left.eventCount := by omega
      have bp : left.eventCount ≤ b + left.eventCount := by omega
      have an := Nat.not_lt.mpr ap
      have bn := Nat.not_lt.mpr bp
      simp [Source.before, restoreOmittedInterval, ap, bp, an, bn]

/-- Lifting one fixed choice across an enclosing source context preserves all selected precedence. The sibling's operations
stay in the retained arm, and the inactive arm contributes no operation. -/
theorem lifting_selected_route_preserves_order
    (context : RollContext) (resolver : Option Nat) (left right : Source)
    (chooseRight : Bool) :
    let active := context.plug (if chooseRight then right else left)
    let lifted := if chooseRight then Source.route resolver left (context.plug right)
                  else Source.route resolver (context.plug left) right
    let oldAt := context.offset + (if chooseRight then 0 else left.eventCount)
    let newAt := if chooseRight then 0 else active.eventCount
    let width := if chooseRight then left.eventCount else right.eventCount
    ∀ a b, a < active.eventCount → b < active.eventCount →
      (context.plug (.route resolver left right)).before
          (restoreOmittedInterval oldAt width a)
          (restoreOmittedInterval oldAt width b) =
        lifted.before (restoreOmittedInterval newAt width a)
          (restoreOmittedInterval newAt width b) := by
  dsimp only
  intro a b al bl
  rw [selected_route_preserves_enclosing_precedence context resolver left right chooseRight a b al bl]
  cases chooseRight
  · simpa [RollContext.offset, RollContext.plug] using
      (selected_route_preserves_enclosing_precedence .hole resolver (context.plug left)
      right false a b al bl).symm
  · simpa [RollContext.offset, RollContext.plug] using
      (selected_route_preserves_enclosing_precedence .hole resolver left
      (context.plug right) true a b al bl).symm

/-- Actor references below a route's first decision row can only visit
earlier rows. Updating the route value therefore leaves every lookup on
these decreasing decision chains unchanged. -/
theorem actor_decision_prefix_is_unaffected {α : Type}
    (first cutoff : Nat) (rest : List Nat) (scope : Nat → Nat)
    (original lifted : Nat → α)
    (earlier : first < cutoff)
    (edges : adjacent (fun a b : Nat => b < a) (first :: rest))
    (unaffected : ∀ reference, reference < cutoff → original (scope reference) = lifted (scope reference)) :
    (first :: rest).map (fun reference => original (scope reference)) =
      (first :: rest).map (fun reference => lifted (scope reference)) := by
  have all := adjacent_transitive_checks_cover_every_pair
    (fun a b : Nat => b < a) (fun _ _ _ ab bc => Nat.lt_trans bc ab) (first :: rest) edges
  apply List.map_congr_left
  intro reference member
  apply unaffected
  rcases List.mem_cons.mp member with same | later
  · simpa [same] using earlier
  · exact Nat.lt_trans ((List.pairwise_cons.mp all).1 reference later) earlier

/-- Filtering by the same route decision before or after repartitioning
the continuation yields exactly the same visits in the same order. -/
theorem selection_commutes_with_continuation_partition {α : Type}
    (selected completed : α → Bool) (word : List α) :
    ((word.filter completed) ++ (word.filter (fun event => !completed event))).filter selected =
      ((word.filter selected).filter completed) ++
        ((word.filter selected).filter (fun event => !completed event)) := by
  simp only [List.filter_append, List.filter_filter, Bool.and_comm]

/-- Each occurrence provides one position for every observation kind.
Counting the strongest requirement keeps exactly the cuts that have space
for each kind separately. Apply it independently before and after the cut. -/
theorem strongest_observation_bound_preserves_cut_candidates
    (sends receives localOperations positions : Nat) :
    max sends (max receives localOperations) ≤ positions ↔
      sends ≤ positions ∧ receives ≤ positions ∧ localOperations ≤ positions := by
  simp only [Nat.max_le]

/-- An unfolding's spare copies can be computed from the capture once.
The result is the same budget as subtracting the commits in each direction
independently and keeping the smaller remainder. -/
theorem commit_demand_preserves_occurrence_slack (copies sends receives : Nat) :
    copies - max sends receives = min (copies - sends) (copies - receives) := by
  omega

/-- Restricting the earliest required occurrence ranks to a contiguous
subtree subtracts the earlier ranks and clips at the subtree's count. The
same equation counts the latest ranks by numbering from the other end. -/
theorem occurrence_rank_window
    (earlier count required offset : Nat) (inside : offset < count) :
    offset < min count (required - earlier) ↔ earlier + offset < required := by
  simp only [Nat.lt_min]
  omega

/-- A fixed visit serves one arm and each unresolved visit can fill one
remaining requirement. The two deficits are the exact shared capacity. -/
theorem route_visit_capacity
    (requiredLeft requiredRight fixedLeft fixedRight openVisits : Nat) :
    (∃ openLeft, openLeft ≤ openVisits ∧
      requiredLeft ≤ fixedLeft + openLeft ∧
      requiredRight ≤ fixedRight + (openVisits - openLeft)) ↔
    (requiredLeft - fixedLeft) + (requiredRight - fixedRight) ≤ openVisits := by
  constructor
  · rintro ⟨openLeft, available, left, right⟩
    omega
  · intro enough
    exact ⟨requiredLeft - fixedLeft, by omega, by omega, by omega⟩

/-- Refund only the discarded part whose occurrences were successfully
debited. The remaining capacity agrees with a fresh check of the prefix. -/
theorem refunding_discarded_suffix_preserves_prefix_capacity {α : Type}
    (origin : α → Bool) (budget : Nat) (kept discarded : List α)
    (fits : (kept ++ discarded).countP origin ≤ budget) :
    budget - (kept ++ discarded).countP origin + discarded.countP origin =
      budget - kept.countP origin := by
  simp only [List.countP_append] at fits ⊢
  omega

/-- Placing a visit between the two parts of a checked cut cannot reverse a
dependency of the continuation. The original order within each part and the
closed-cut condition suffice, independently of event counts and branch depth. -/
theorem partition_at_continuation_cut_preserves_order (source : Source) (completed : Nat → Bool)
    (word : List Nat) (closed : ContinuationCut source completed)
    (bounded : ∀ event ∈ word, event < source.eventCount)
    (ordered : word.Pairwise (fun a b => source.before b a = false)) :
    ((word.filter completed) ++ (word.filter (fun event => !completed event))).Pairwise
      (fun a b => source.before b a = false) := by
  apply List.pairwise_append.mpr
  refine ⟨ordered.filter _, ordered.filter _, ?_⟩
  intro a aIn b bIn
  obtain ⟨aIn, aEarly⟩ := List.mem_filter.mp aIn
  obtain ⟨bIn, bLate⟩ := List.mem_filter.mp bIn
  cases backwards : source.before b a with
  | false => rfl
  | true =>
    have bEarly := closed b a (bounded b bIn) (bounded a aIn) backwards aEarly
    simp [bEarly] at bLate

/-- A partition retains exactly the original continuation occurrences. A
visit can add its own occurrences between these parts without copying a
continuation event or discarding one that has already run. -/
theorem partition_at_continuation_cut_keeps_occurrences (completed : Nat → Bool) (word : List Nat) :
    List.Perm ((word.filter completed) ++ (word.filter (fun event => !completed event))) word :=
  List.filter_append_perm completed word

/-- With a complete continuation word, the closure check is also necessary.
A missing predecessor would lie after its successor in the partition. -/
theorem partition_at_continuation_cut_requires_closure (source : Source) (completed : Nat → Bool)
    (word : List Nat) (covers : ∀ event, event < source.eventCount → event ∈ word)
    (ordered : ((word.filter completed) ++ (word.filter (fun event => !completed event))).Pairwise
      (fun a b => source.before b a = false)) :
    ContinuationCut source completed := by
  intro before after beforeBound afterBound edge afterEarly
  cases beforeCut : completed before with
  | true => rfl
  | false =>
    have orderedAcross := (List.pairwise_append.mp ordered).2.2
    have afterIn : after ∈ word.filter completed :=
      List.mem_filter.mpr ⟨covers after afterBound, afterEarly⟩
    have beforeIn : before ∈ word.filter (fun event => !completed event) :=
      List.mem_filter.mpr ⟨covers before beforeBound, by simp [beforeCut]⟩
    have notBefore := orderedAcross after afterIn before beforeIn
    rw [edge] at notBefore
    contradiction

/-- Continuation occurrences required before a resumed visit force their
structural predecessors into the same cut. Addresses are positions in the
expanded continuation, so separate visits of one source event stay distinct. -/
inductive CutRequires (source : Source) (early : Fin source.eventCount → Prop) :
    Fin source.eventCount → Prop where
  | observed {event} : early event → CutRequires source early event
  | predecessor {before after} : source.before before.val after.val = true →
      CutRequires source early after → CutRequires source early before

theorem cut_requires_is_least (source : Source) (early : Fin source.eventCount → Prop)
    (completed : Nat → Bool) (closed : ContinuationCut source completed)
    (contains : ∀ event, early event → completed event.val = true)
    (event : Fin source.eventCount) (needed : CutRequires source early event) :
    completed event.val = true := by
  induction needed with
  | observed required => exact contains _ required
  | @predecessor before after edge _ ih =>
      exact closed before.val after.val before.isLt after.isLt edge ih

/-- A single resumed visit can be ordered between any given early and late
occurrences precisely when the predecessor closure of the early requirements
does not force a late occurrence into the cut. The requirements may come from
different parallel arms. Their extraction and the execution still need
independent checks. -/
theorem continuation_cut_exists_iff (source : Source)
    (early late : Fin source.eventCount → Prop) :
    (∃ completed, ContinuationCut source completed ∧
      (∀ event, early event → completed event.val = true) ∧
      (∀ event, late event → completed event.val = false)) ↔
    (∀ event, late event → ¬ CutRequires source early event) := by
  classical
  constructor
  · rintro ⟨completed, closed, includes, excludes⟩ event later needed
    have present := cut_requires_is_least source early completed closed includes event needed
    rw [excludes event later] at present
    contradiction
  · intro consistent
    let completed := fun index =>
      if bound : index < source.eventCount then
        decide (CutRequires source early ⟨index, bound⟩)
      else false
    refine ⟨completed, ?_, ?_, ?_⟩
    · intro before after beforeBound afterBound edge present
      have needed : CutRequires source early ⟨after, afterBound⟩ := by
        simpa [completed, afterBound] using present
      simpa [completed, beforeBound] using
        (CutRequires.predecessor edge needed : CutRequires source early ⟨before, beforeBound⟩)
    · intro event required
      simpa [completed, event.isLt] using CutRequires.observed required
    · intro event later
      simpa [completed, event.isLt] using consistent event later

private theorem source_before_transitive (source : Source) (a b c : Nat)
    (ab : source.before a b = true) (bc : source.before b c = true) :
    source.before a c = true := by
  induction source generalizing a b c with
  | send _ => simp [Source.before] at ab
  | roll _ ih => exact ih a b c ab bc
  | seq left right leftIH rightIH
  | par left right leftIH rightIH
  | route _ left right leftIH rightIH =>
      by_cases ha : a < left.eventCount <;>
        by_cases hb : b < left.eventCount <;>
        by_cases hc : c < left.eventCount <;>
        simp_all [Source.before, Nat.not_le.mpr, Nat.not_lt.mpr, Nat.le_of_not_gt] <;>
        first | exact leftIH _ _ _ ab bc | exact rightIH _ _ _ ab bc

theorem cut_requires_iff_an_observed_successor (source : Source)
    (early : Fin source.eventCount → Prop) (event : Fin source.eventCount) :
    CutRequires source early event ↔
      ∃ observed, early observed ∧
        (event = observed ∨ source.before event.val observed.val = true) := by
  constructor
  · intro required
    induction required with
    | observed present => exact ⟨_, present, Or.inl rfl⟩
    | @predecessor before after edge _ ih =>
        obtain ⟨finish, present, same | earlier⟩ := ih
        · subst finish
          exact ⟨after, present, Or.inr edge⟩
        · exact ⟨finish, present,
            Or.inr (source_before_transitive source before.val after.val finish.val edge earlier)⟩
  · rintro ⟨observed, present, same | edge⟩
    · subst observed
      exact CutRequires.observed present
    · exact CutRequires.predecessor edge (CutRequires.observed present)

/-- A finite implementation can construct the least cut directly from the
record-backed early occurrence list. It need not enumerate partitions or
saturate repeated predecessor steps. -/
def occurrenceCut (source : Source) (earlier : List (Fin source.eventCount))
    (event : Fin source.eventCount) : Bool :=
  earlier.any (fun observed => (event == observed) || source.before event.val observed.val)

theorem occurrence_cut_exact (source : Source) (earlier : List (Fin source.eventCount))
    (event : Fin source.eventCount) :
    occurrenceCut source earlier event = true ↔
      CutRequires source (· ∈ earlier) event := by
  rw [cut_requires_iff_an_observed_successor]
  simp [occurrenceCut, List.any_eq_true]

/-- Taking the first child of a source sequence never takes a right-side
operation while leaving one of its precedents behind. -/
theorem sequence_prefix_is_closed (first second : Source) :
    ContinuationCut (.seq first second) (fun event => decide (event < first.eventCount)) := by
  intro before after _ _ edge completed
  have afterLeft := of_decide_eq_true completed
  by_cases beforeLeft : before < first.eventCount
  · exact decide_eq_true beforeLeft
  · simp [Source.before, beforeLeft, afterLeft, Nat.not_le.mpr afterLeft] at edge

/-- Exposing a boundary inside nested sequences preserves dependencies.
    Parallel and route operands can remain intact on either side. -/
theorem sequence_association_preserves_precedence (a b c : Source) (x y : Nat) :
    (Source.seq (.seq a b) c).before x y = (Source.seq a (.seq b c)).before x y := by
  simp only [Source.before, Source.eventCount, Nat.sub_sub]
  grind

/-- The two sequential arm prefixes used by a parallel resumption witness
form one closed cut while remaining unordered with each other. -/
theorem two_parallel_prefixes_form_a_cut (leftEarly leftLate rightEarly rightLate : Source) :
    ContinuationCut (.par (.seq leftEarly leftLate) (.seq rightEarly rightLate))
      (fun event =>
        if event < (Source.seq leftEarly leftLate).eventCount then
          decide (event < leftEarly.eventCount)
        else
          decide (event - (Source.seq leftEarly leftLate).eventCount < rightEarly.eventCount)) := by
  apply parallel_continuation_cut
  · intro before after beforeBound afterBound edge completed
    simp only [beforeBound, afterBound, if_true] at completed ⊢
    exact sequence_prefix_is_closed leftEarly leftLate before after beforeBound afterBound
      edge completed
  · intro before after beforeBound afterBound edge completed
    simp only [Nat.not_lt.mpr (Nat.le_add_right _ _), if_false, Nat.add_sub_cancel_left]
      at completed ⊢
    exact sequence_prefix_is_closed rightEarly rightLate before after beforeBound afterBound
      edge completed

/-- Aligning nested parallel branches can take several closed cuts. Each
partition keeps every occurrence and their original structural order. -/
theorem composed_continuation_cuts_preserve_word (source : Source)
    (cuts : List (Nat → Bool)) (word : List Nat)
    (closed : ∀ cut ∈ cuts, ContinuationCut source cut)
    (bounded : ∀ event ∈ word, event < source.eventCount)
    (ordered : word.Pairwise (fun a b => source.before b a = false)) :
    let result := cuts.foldl (fun current cut =>
      current.filter cut ++ current.filter (fun event => !cut event)) word
    List.Perm result word ∧ result.Pairwise (fun a b => source.before b a = false) := by
  induction cuts generalizing word with
  | nil => exact ⟨List.Perm.refl _, ordered⟩
  | cons cut other ih =>
      let current := word.filter cut ++ word.filter (fun event => !cut event)
      have retained : List.Perm current word :=
        partition_at_continuation_cut_keeps_occurrences cut word
      have currentBounded : ∀ event ∈ current, event < source.eventCount := by
        intro event member
        exact bounded event (retained.mem_iff.mp member)
      have currentOrdered : current.Pairwise (fun a b => source.before b a = false) :=
        partition_at_continuation_cut_preserves_order source cut word
          (closed cut (by simp)) bounded ordered
      obtain ⟨perm, order⟩ := ih current
        (fun step member => closed step (List.mem_cons_of_mem _ member))
        currentBounded currentOrdered
      exact ⟨perm.trans retained, order⟩

end Hibana.Epf.CompactSource
namespace Hibana.Epf.RouteVisitQuery
open CompactSource

/-- The existing internal query returns a concrete expanded span and arm. -/
abbrev CheckedVisit := (Nat × Nat) × Bool

/-- The public Rust RouteChoice has precisely these three fields. The original
scope remains the caller's query argument; it is not inferred from this span. -/
structure PublicVisit where
  start : Nat
  stop : Nat
  right : Bool
  deriving DecidableEq

def publish (checked : Option CheckedVisit) : Option PublicVisit :=
  checked.map fun entry => ⟨entry.1.1, entry.1.2, entry.2⟩

def erase (entry : PublicVisit) : CheckedVisit :=
  ((entry.start, entry.stop), entry.right)

/-- Exporting the existing query is lossless, including its None result. This
does not introduce a second scope lookup or a second source interpreter. -/
theorem erase_publish (checked : Option CheckedVisit) :
    (publish checked).map erase = checked := by
  cases checked <;> simp [publish, erase]

theorem publish_is_injective (first second : Option CheckedVisit)
    (same : publish first = publish second) : first = second := by
  have restored := congrArg (Option.map erase) same
  simpa only [erase_publish] using restored

theorem no_absent_visit_is_created (checked : Option CheckedVisit) :
    publish checked = none ↔ checked = none := by
  cases checked <;> simp [publish]

/-- Any consumer of the old query observes exactly the same value after
serialization. No execution/readiness predicate is replaced or weakened. -/
theorem predicates_are_preserved (condition : Option CheckedVisit → Prop)
    (checked : Option CheckedVisit) :
    condition ((publish checked).map erase) ↔ condition checked := by
  rw [erase_publish]

/-- The existing CompactSource theorem supplies the semantic span/arm fact.
Publishing it does not add the incorrect requirement that an attribution be
the first message of its selected arm. -/
theorem left_attributions_share_the_public_visit
    (start split stop first second : Nat)
    (firstInside : start ≤ first ∧ first < split)
    (secondInside : start ≤ second ∧ second < split)
    (bound : split ≤ stop) :
    publish (routeKey start split stop first) =
      publish (routeKey start split stop second) := by
  exact congrArg publish
    (left_arm_attributions_retain_the_same_visit_and_side
      start split stop first second firstInside secondInside bound)

theorem right_attributions_share_the_public_visit
    (start split stop first second : Nat)
    (firstInside : split ≤ first ∧ first < stop)
    (secondInside : split ≤ second ∧ second < stop)
    (bound : start ≤ split) :
    publish (routeKey start split stop first) =
      publish (routeKey start split stop second) := by
  exact congrArg publish
    (right_arm_attributions_retain_the_same_visit_and_side
      start split stop first second firstInside secondInside bound)

/-- Two distinct expanded visit spans cannot collapse merely because they
refer to the same original source route and choose the same arm. -/
theorem distinct_spans_remain_distinct
    (first second : Nat × Nat) (left right : Bool) (different : first ≠ second) :
    publish (some (first, left)) ≠ publish (some (second, right)) := by
  intro same
  have raw := Option.some.inj (publish_is_injective _ _ same)
  exact different (congrArg Prod.fst raw)

/-- Original route identity is part of a serialized observation key, even
when two source scopes happen to share the same expanded boundaries. -/
theorem distinct_scopes_remain_distinct
    (first second : Nat) (visit : Option CheckedVisit) (different : first ≠ second) :
    (first, publish visit) ≠ (second, publish visit) := by
  intro same
  exact different (congrArg Prod.fst same)

example : publish (routeKey 3 6 9 3) = publish (routeKey 3 6 9 5) ∧ 3 ≠ 5 := by
  decide

end Hibana.Epf.RouteVisitQuery

namespace Hibana.Epf.PrefixCutProposal
open EndpointDelegation CompactSource

/-- This flag only controls whether to propose an existing structural cut.
The resulting path and every captured operation still require the independent
source/execution checker. No unobserved suffix is added to the capture. -/
def eligible (allowUnobservedSuffix fits early late : Bool) : Bool :=
  fits && early && (late || allowUnobservedSuffix)

theorem original_proposal_condition_is_unchanged (fits early late : Bool) :
    eligible false fits early late = (fits && early && late) := by
  simp [eligible]

theorem every_original_proposal_remains_eligible (fits early late : Bool)
    (original : eligible false fits early late = true) :
    eligible true fits early late = true := by
  cases fits <;> cases early <;> cases late <;> simp_all [eligible]

theorem a_prefix_only_proposal_still_requires_fit_and_observed_progress
    (fits early late : Bool) (proposed : eligible true fits early late = true) :
    fits = true ∧ early = true := by
  simpa [eligible] using proposed

/-- Zero observed suffix demand does not remove either capacity bound. -/
theorem no_suffix_observation_has_the_same_exact_capacity_bounds
    (total before through : Nat) :
    (before ≤ through ∧ through ≤ total ∧ 0 ≤ total - through) ↔
      before ≤ through ∧ through ≤ total := by
  omega

/-- One arm may have an observed sequential prefix while the other arm is
entirely unobserved. That is still a structural predecessor-closed cut. -/
theorem one_parallel_arm_prefix_is_a_closed_cut (early later other : Source) :
    ContinuationCut (.par (.seq early later) other)
      (fun event => decide (event < early.eventCount)) := by
  apply parallel_continuation_cut
  · exact sequence_prefix_is_closed early later
  · intro before after _ _ _ present
    have impossible := of_decide_eq_true present
    simp only [Source.eventCount] at impossible
    omega

/-- Structural order and occurrence preservation do not require a later
observation. An unobserved continuation remains source syntax, not a commit. -/
theorem closed_cut_preserves_the_exact_word_without_suffix_evidence
    (source : Source) (completed : Nat → Bool) (word : List Nat)
    (closed : ContinuationCut source completed)
    (bounded : ∀ event ∈ word, event < source.eventCount)
    (ordered : word.Pairwise (fun a b => source.before b a = false)) :
    List.Perm (word.filter completed ++ word.filter (fun event => !completed event)) word ∧
      (word.filter completed ++ word.filter (fun event => !completed event)).Pairwise
        (fun a b => source.before b a = false) := by
  exact ⟨partition_at_continuation_cut_keeps_occurrences completed word,
    partition_at_continuation_cut_preserves_order source completed word closed bounded ordered⟩

theorem an_all_early_observation_word_does_not_gain_a_suffix
    {α : Type} (completed : α → Bool) (word : List α)
    (present : ∀ event ∈ word, completed event = true) :
    word.filter (fun event => !completed event) = [] := by
  revert present
  induction word with
  | nil => intro _; rfl
  | cons head tail ih =>
    intro present
    have first : completed head = true := present head (by simp)
    have rest : ∀ event ∈ tail, completed event = true := by
      intro event member
      exact present event (List.mem_cons_of_mem head member)
    simp [first, ih rest]

/-- Abstract only the unchanged final acceptance gate. The checker may include
source shape, route/actor bindings, custody, admission, acceptances and commits;
this search wrapper does not replace or weaken any of those predicates. -/
def firstChecked {α : Type} (check : α → Bool) : List α → Option α
  | [] => none
  | candidate :: rest => if check candidate then some candidate else firstChecked check rest

theorem every_returned_proposal_passes_the_unchanged_checker
    {α : Type} (check : α → Bool) (candidates : List α) (selected : α)
    (accepted : firstChecked check candidates = some selected) :
    check selected = true := by
  induction candidates with
  | nil => simp [firstChecked] at accepted
  | cons candidate rest ih =>
    cases verdict : check candidate with
    | false =>
      exact ih (by simpa [firstChecked, verdict] using accepted)
    | true =>
      have same : candidate = selected := by
        simpa [firstChecked, verdict] using accepted
      simpa [← same] using verdict

theorem every_returned_proposal_is_from_the_supplied_candidates
    {α : Type} (check : α → Bool) (candidates : List α) (selected : α)
    (accepted : firstChecked check candidates = some selected) :
    selected ∈ candidates := by
  induction candidates with
  | nil => simp [firstChecked] at accepted
  | cons candidate rest ih =>
    cases verdict : check candidate with
    | false =>
      exact List.mem_cons_of_mem candidate (ih (by simpa [firstChecked, verdict] using accepted))
    | true =>
      have same : candidate = selected := by
        simpa [firstChecked, verdict] using accepted
      simp [← same]

theorem checking_appended_proposals_keeps_the_first_success
    {α : Type} (check : α → Bool) (earlier later : List α) :
    firstChecked check (earlier ++ later) =
      match firstChecked check earlier with
      | some accepted => some accepted
      | none => firstChecked check later := by
  induction earlier with
  | nil => rfl
  | cons candidate rest ih =>
    cases verdict : check candidate <;> simp [firstChecked, verdict, ih]

theorem a_successful_original_seed_is_not_replaced
    {α : Type} (check : α → Bool) (original extra fallback : List α) (selected : α)
    (accepted : firstChecked check original = some selected) :
    firstChecked check (original ++ extra ++ fallback) = some selected := by
  rw [checking_appended_proposals_keeps_the_first_success,
    checking_appended_proposals_keeps_the_first_success, accepted]

theorem rejected_extra_proposals_leave_the_original_fallback
    {α : Type} (check : α → Bool) (original extra fallback : List α)
    (rejected : firstChecked check extra = none) :
    firstChecked check (original ++ extra ++ fallback) =
      firstChecked check (original ++ fallback) := by
  simp only [checking_appended_proposals_keeps_the_first_success]
  cases firstChecked check original <;> simp [rejected]

end Hibana.Epf.PrefixCutProposal

namespace Hibana.Epf.PrefixOverlapProposal
open EndpointDelegation CompactSource

/-- This uses the existing retained-roll constructor. It is only a source
proposal: the final path, actor, custody and execution checks are unchanged. -/
def proposal {body tail first next ending : Source}
    (initial : SourceUnfolding (.roll body) first)
    (reentries : SourceUnfolding (.roll body) next)
    (continuation : SourceUnfolding tail ending) :
    SourceUnfolding (.seq (.roll body) tail) (.seq first (.par next ending)) :=
  .resumeAlongsideContinuation .hole (.seqRight first .hole)
    (.seq initial continuation) reentries

theorem the_prefix_proposal_uses_the_existing_source_grammar
    {body tail first next ending : Source}
    (initial : SourceUnfolding (.roll body) first)
    (reentries : SourceUnfolding (.roll body) next)
    (continuation : SourceUnfolding tail ending) :
    Nonempty (SourceUnfolding (.seq (.roll body) tail)
      (.seq first (.par next ending))) :=
  ⟨proposal initial reentries continuation⟩

/-- Proposing overlap reuses the same bodies and continuation. It neither
creates another visit nor relies on any later capture record. -/
theorem overlap_and_after_have_identical_occurrence_capacity
    (first next ending : Source) :
    (Source.seq first (.par next ending)).eventCount =
      (Source.seq (.seq first ending) next).eventCount := by
  simp only [Source.eventCount]
  omega

theorem overlap_adds_no_order_from_a_reentry_to_the_continuation
    (next ending : Source) (before after : Nat)
    (inReentry : before < next.eventCount) :
    (Source.par next ending).before before (next.eventCount + after) = false := by
  exact independent_parallel_siblings_have_no_local_order next ending
    inReentry (by omega)

theorem overlap_adds_no_order_from_the_continuation_to_a_reentry
    (next ending : Source) (before after : Nat)
    (inReentry : before < next.eventCount) :
    (Source.par next ending).before (next.eventCount + after) before = false := by
  simp only [Source.before]
  have left : ¬ next.eventCount + after < next.eventCount := by omega
  have right : ¬ next.eventCount ≤ before := by omega
  simp [left, right]

theorem the_original_prefix_still_precedes_every_proposed_later_occurrence
    (first next ending : Source) (before after : Nat)
    (inPrefix : before < first.eventCount) :
    (Source.seq first (.par next ending)).before before (first.eventCount + after) = true := by
  exact sequential_actor_work_precedes_its_continuation first (.par next ending)
    inPrefix (by omega)

/- PrefixCutProposal already proves that appending a candidate preserves the
original first success, rejects unchecked candidates, and preserves fallback.
Those theorems quantify over the complete unchanged checker, so they also
apply to this existing source constructor without adding an acceptance rule. -/
end Hibana.Epf.PrefixOverlapProposal

