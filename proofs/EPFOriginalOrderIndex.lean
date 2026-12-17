import Std
import Hibana.EndpointOwnership

set_option autoImplicit false

/-!
Finite constructor and original-query model for the regular source grammar.
Special constructors retain the unchanged raw query. No Rust extraction or
complete consumer qualification is claimed. LayoutCut calls the unchanged
original relation and is never assigned Sequence semantics. Execution and
audit status are recorded separately from this mathematical source.
-/
namespace Hibana.EPFOriginalOrderIndex

inductive Kind where
  | sequence | parallel | choice | layoutCut
  deriving DecidableEq, Repr

inductive Layout where
  | leaf
  | branch (kind : Kind) (left right : Layout)
  deriving DecidableEq, Repr

def width : Layout → Nat
  | .leaf => 1
  | .branch _ left right => width left + width right

theorem width_positive (tree : Layout) : 0 < width tree := by
  induction tree with
  | leaf => decide
  | branch kind left right leftIH rightIH => simp only [width]; omega

structure Row where
  parent : Option Nat
  stop : Nat
  kind : Kind
  deriving DecidableEq, Repr

structure Entry where
  slot : Nat
  row : Row
  deriving DecidableEq, Repr

def rootEntry (kind : Kind) (left right : Layout) (base : Nat)
    (parent : Option Nat) : Entry :=
  ⟨base + width left - 1, ⟨parent, base + width left + width right, kind⟩⟩

/-- The actual split-minus-one assignment; both complete children retain
their literal slots and receive the root boundary as their parent. -/
def rowAt : Layout → Nat → Option Nat → Nat → Option Row
  | .leaf, _, _, _ => none
  | .branch kind left right, base, parent, slot =>
      let root := rootEntry kind left right base parent
      if slot < root.slot then rowAt left base (some root.slot) slot
      else if root.slot < slot then
        rowAt right (base + width left) (some root.slot) slot
      else some root.row

/-- Generated boundary ancestors, innermost first. The start is boundary
`first`, not a substituted parent of a leaf. -/
def ancestors : Layout → Nat → Option Nat → Nat → List Entry
  | .leaf, _, _, _ => []
  | .branch kind left right, base, parent, slot =>
      let root := rootEntry kind left right base parent
      if slot < root.slot then
        ancestors left base (some root.slot) slot ++ [root]
      else if root.slot < slot then
        ancestors right (base + width left) (some root.slot) slot ++ [root]
      else [root]

inductive ParentChain : Option Nat → Option Nat → List Entry → Prop where
  | nil (finish : Option Nat) : ParentChain finish finish []
  | cons (entry : Entry) {finish : Option Nat} {rest : List Entry} :
      ParentChain entry.row.parent finish rest →
      ParentChain (some entry.slot) finish (entry :: rest)

theorem ParentChain.append {start middle finish : Option Nat}
    {first rest : List Entry} (one : ParentChain start middle first)
    (two : ParentChain middle finish rest) :
    ParentChain start finish (first ++ rest) := by
  induction one with
  | nil => exact two
  | cons entry next ih => exact .cons entry (ih two)

theorem root_bounds (kind : Kind) (left right : Layout) (base : Nat)
    (parent : Option Nat) :
    base ≤ (rootEntry kind left right base parent).slot ∧
    (rootEntry kind left right base parent).slot + 1 <
      base + width (.branch kind left right) ∧
    (rootEntry kind left right base parent).row.stop ≤
      base + width (.branch kind left right) := by
  have leftPositive := width_positive left
  have rightPositive := width_positive right
  simp only [rootEntry, width]
  omega

theorem generated_parent_links (tree : Layout) (base slot : Nat)
    (parent : Option Nat) (inside : base ≤ slot ∧ slot + 1 < base + width tree) :
    ParentChain (some slot) parent (ancestors tree base parent slot) := by
  induction tree generalizing base parent slot with
  | leaf => simp only [width] at inside; omega
  | branch kind left right leftIH rightIH =>
      let root := rootEntry kind left right base parent
      have leftPositive := width_positive left
      have rightPositive := width_positive right
      by_cases leftOf : slot < root.slot
      · have childInside : base ≤ slot ∧ slot + 1 < base + width left := by
          dsimp [root, rootEntry] at leftOf
          omega
        have joined := ParentChain.append
          (leftIH base slot (some root.slot) childInside)
          (ParentChain.cons root (ParentChain.nil parent))
        simpa only [ancestors, if_pos leftOf, root] using joined
      · by_cases rightOf : root.slot < slot
        · have childInside : base + width left ≤ slot ∧
              slot + 1 < base + width left + width right := by
            simp only [width] at inside
            dsimp [root, rootEntry] at rightOf
            omega
          have joined := ParentChain.append
            (rightIH (base + width left) slot (some root.slot) childInside)
            (ParentChain.cons root (ParentChain.nil parent))
          simpa only [ancestors, if_neg leftOf, if_pos rightOf, root] using joined
        · have same : slot = root.slot := by omega
          subst slot
          simpa only [ancestors, root, Nat.lt_irrefl, if_false] using
            (ParentChain.cons root (ParentChain.nil parent))

def value (kind : Kind) (raw : Nat → Nat → Bool) (first second : Nat) : Bool :=
  match kind with
  | .sequence => true
  | .parallel | .choice => false
  | .layoutCut => raw first second

/-- Mathematical fuel proves the finite parent bound; it is not a proposed
native cutoff or a change to the original search budget. -/
def parentBoundary (rows : Nat → Option Row) (second : Nat) :
    Nat → Option Nat → Option Entry
  | 0, _ => none
  | _ + 1, none => none
  | fuel + 1, some slot =>
      match rows slot with
      | none => none
      | some row =>
          if second < row.stop then some ⟨slot, row⟩
          else parentBoundary rows second fuel row.parent

def scanBoundary (second : Nat) : List Entry → Option Entry
  | [] => none
  | entry :: rest =>
      if second < entry.row.stop then some entry else scanBoundary second rest

def parentWalk (rows : Nat → Option Row) (raw : Nat → Nat → Bool)
    (first second fuel : Nat) (cursor : Option Nat) : Bool :=
  ((parentBoundary rows second fuel cursor).map
    (fun entry => value entry.row.kind raw first second)).getD false

def scan (raw : Nat → Nat → Bool) (first second : Nat) : List Entry → Bool
  | [] => false
  | entry :: rest =>
      if second < entry.row.stop then value entry.row.kind raw first second
      else scan raw first second rest

/-- Within a LayoutCut child ordinary subtree structure remains usable;
across its split the complete original relation uses unchanged coordinates. -/
def reference : Layout → (Nat → Nat → Bool) → Nat → Nat → Nat → Bool
  | .leaf, _, _, _, _ => false
  | .branch kind left right, raw, base, first, second =>
      if second < base + width left then reference left raw base first second
      else if base + width left ≤ first then
        reference right raw (base + width left) first second
      else value kind raw first second

def query (tree : Layout) (raw : Nat → Nat → Bool) (base first second : Nat) : Bool :=
  if base ≤ first ∧ first < second ∧ second < base + width tree then
    parentWalk (rowAt tree base none) raw first second (width tree) (some first)
  else false

def referenceQuery (tree : Layout) (raw : Nat → Nat → Bool)
    (base first second : Nat) : Bool :=
  if base ≤ first ∧ first < second ∧ second < base + width tree then
    reference tree raw base first second
  else false

theorem generated_rows_are_exact (tree : Layout) (base slot : Nat)
    (parent : Option Nat) (entry : Entry)
    (member : entry ∈ ancestors tree base parent slot) :
    base ≤ entry.slot ∧ entry.slot + 1 < base + width tree ∧
    entry.row.stop ≤ base + width tree ∧
    rowAt tree base parent entry.slot = some entry.row := by
  induction tree generalizing base parent slot with
  | leaf => simp [ancestors] at member
  | branch kind left right leftIH rightIH =>
      let root := rootEntry kind left right base parent
      have leftPositive := width_positive left
      have rightPositive := width_positive right
      have rootFacts : base ≤ root.slot ∧
          root.slot + 1 < base + width (.branch kind left right) ∧
          root.row.stop ≤ base + width (.branch kind left right) ∧
          rowAt (.branch kind left right) base parent root.slot = some root.row := by
        obtain ⟨lower, upper, stop⟩ := root_bounds kind left right base parent
        refine ⟨lower, upper, stop, ?_⟩
        simp only [rowAt, root, Nat.lt_irrefl, if_false]
      by_cases leftOf : slot < root.slot
      · have members : entry ∈ ancestors left base (some root.slot) slot ∨ entry = root := by
          simpa only [ancestors, if_pos leftOf, List.mem_append,
            List.mem_singleton, root] using member
        rcases members with child | same
        · obtain ⟨lower, upper, stop, lookup⟩ := leftIH base slot (some root.slot) child
          have below : entry.slot < root.slot := by
            dsimp [root, rootEntry]
            omega
          refine ⟨lower, ?_, ?_, ?_⟩
          · simp only [width]; omega
          · simp only [width]; omega
          · simpa only [rowAt, if_pos below, root] using lookup
        · subst entry; exact rootFacts
      · by_cases rightOf : root.slot < slot
        · have members : entry ∈ ancestors right (base + width left) (some root.slot) slot ∨
              entry = root := by
            simpa only [ancestors, if_neg leftOf, if_pos rightOf,
              List.mem_append, List.mem_singleton, root] using member
          rcases members with child | same
          · obtain ⟨lower, upper, stop, lookup⟩ :=
              rightIH (base + width left) slot (some root.slot) child
            have above : root.slot < entry.slot := by
              dsimp [root, rootEntry]
              omega
            have notBelow : ¬ entry.slot < root.slot := by omega
            refine ⟨by omega, ?_, ?_, ?_⟩
            · simpa only [width, Nat.add_assoc] using upper
            · simpa only [width, Nat.add_assoc] using stop
            · simpa only [rowAt, if_neg notBelow, if_pos above, root] using lookup
          · subst entry; exact rootFacts
        · have same : entry = root := by
            simpa only [ancestors, if_neg leftOf, if_neg rightOf,
              List.mem_singleton, root] using member
          subst entry
          exact rootFacts

theorem ancestors_fit_the_existing_boundaries (tree : Layout) (base slot : Nat)
    (parent : Option Nat) :
    (ancestors tree base parent slot).length < width tree := by
  induction tree generalizing base parent slot with
  | leaf => simp [ancestors, width]
  | branch kind left right leftIH rightIH =>
      have leftPositive := width_positive left
      have rightPositive := width_positive right
      have leftLength := leftIH base slot (some (base + width left - 1))
      have rightLength := rightIH (base + width left) slot (some (base + width left - 1))
      simp only [ancestors, rootEntry, width]
      split <;> try split
      all_goals simp only [List.length_append, List.length_singleton]
      all_goals omega

theorem parent_boundary_matches_generated_chain
    (rows : Nat → Option Row) (second : Nat) (entries : List Entry)
    (cursor : Option Nat) (fuel : Nat)
    (chain : ParentChain cursor none entries)
    (stored : ∀ entry ∈ entries, rows entry.slot = some entry.row)
    (enough : entries.length ≤ fuel) :
    parentBoundary rows second fuel cursor = scanBoundary second entries := by
  induction entries generalizing cursor fuel with
  | nil =>
      cases chain
      cases fuel <;> rfl
  | cons entry rest ih =>
      cases chain with
      | cons _ next =>
          cases fuel with
          | zero => simp only [List.length_cons] at enough; omega
          | succ fuel =>
              have here := stored entry (by simp)
              have tailStored : ∀ other ∈ rest, rows other.slot = some other.row := by
                intro other member
                exact stored other (by simp only [List.mem_cons]; exact Or.inr member)
              have tailEnough : rest.length ≤ fuel := by
                simp only [List.length_cons] at enough
                omega
              by_cases contains : second < entry.row.stop
              · simp only [parentBoundary, here, scanBoundary, if_pos contains]
              · simp only [parentBoundary, here, scanBoundary, if_neg contains]
                exact ih entry.row.parent fuel next tailStored tailEnough

theorem scan_keeps_a_false_hit_separate_from_exhaustion
    (raw : Nat → Nat → Bool) (first second : Nat) (entries : List Entry) :
    scan raw first second entries =
      ((scanBoundary second entries).map
        (fun entry => value entry.row.kind raw first second)).getD false := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      by_cases contains : second < entry.row.stop
      · simp only [scan, scanBoundary, if_pos contains, Option.map_some, Option.getD_some]
      · simpa only [scan, scanBoundary, if_neg contains] using ih

theorem scan_skips_only_rows_whose_end_is_reached
    (raw : Nat → Nat → Bool) (first second : Nat) (rows tail : List Entry)
    (outside : ∀ entry ∈ rows, entry.row.stop ≤ second) :
    scan raw first second (rows ++ tail) = scan raw first second tail := by
  induction rows with
  | nil => rfl
  | cons entry rest ih =>
      have notHere : ¬ second < entry.row.stop := by
        have bound := outside entry (by simp)
        omega
      have restOutside : ∀ other ∈ rest, other.row.stop ≤ second := by
        intro other member
        exact outside other (by simp only [List.mem_cons]; exact Or.inr member)
      simpa only [List.cons_append, scan, if_neg notHere] using ih restOutside

theorem generated_chain_finds_the_exact_separating_subtree
    (tree : Layout) (raw : Nat → Nat → Bool) (base first second : Nat)
    (parent : Option Nat) (tail : List Entry)
    (inside : base ≤ first ∧ first < second ∧ second < base + width tree) :
    scan raw first second (ancestors tree base parent first ++ tail) =
      reference tree raw base first second := by
  induction tree generalizing base parent tail first second with
  | leaf => simp only [width] at inside; omega
  | branch kind left right leftIH rightIH =>
      let root := rootEntry kind left right base parent
      have leftPositive := width_positive left
      have rightPositive := width_positive right
      have stop : second < root.row.stop := by
        simpa only [root, rootEntry, width, Nat.add_assoc] using inside.2.2
      by_cases secondLeft : second < base + width left
      · have firstLeft : first < root.slot := by
          dsimp [root, rootEntry]
          omega
        have child := leftIH base first second (some root.slot) (root :: tail)
          ⟨inside.1, inside.2.1, secondLeft⟩
        simpa only [ancestors, if_pos firstLeft, reference, if_pos secondLeft,
          List.append_assoc, List.singleton_append, root] using child
      · by_cases firstRight : base + width left ≤ first
        · have firstAbove : root.slot < first := by
            dsimp [root, rootEntry]
            omega
          have firstNotLeft : ¬ first < root.slot := by omega
          have childInside : base + width left ≤ first ∧ first < second ∧
              second < base + width left + width right := by
            simp only [width] at inside
            exact ⟨firstRight, inside.2.1, by omega⟩
          have child := rightIH (base + width left) first second (some root.slot)
            (root :: tail) childInside
          simpa only [ancestors, if_neg firstNotLeft, if_pos firstAbove,
            reference, if_neg secondLeft, if_pos firstRight,
            List.append_assoc, List.singleton_append, root] using child
        · have rootResult : scan raw first second (root :: tail) = value kind raw first second := by
            simp only [scan, if_pos stop] <;> rfl
          simp only [reference, if_neg secondLeft, if_neg firstRight]
          by_cases firstLeft : first < root.slot
          · have outside : ∀ entry ∈ ancestors left base (some root.slot) first,
                entry.row.stop ≤ second := by
              intro entry member
              have bounds := generated_rows_are_exact left base first (some root.slot) entry member
              omega
            have skip := scan_skips_only_rows_whose_end_is_reached raw first second
              (ancestors left base (some root.slot) first) (root :: tail) outside
            simpa only [ancestors, if_pos firstLeft, List.append_assoc,
              List.singleton_append, root] using skip.trans rootResult
          · have same : first = root.slot := by
              dsimp [root, rootEntry] at firstLeft ⊢
              omega
            have notAbove : ¬ root.slot < first := by omega
            simpa only [ancestors, if_neg firstLeft, if_neg notAbove,
              List.singleton_append, root] using rootResult

/-- Constructor-derived equality; no query-equivalence premise is accepted. -/
theorem original_index_query_equals_recursive_reference
    (tree : Layout) (raw : Nat → Nat → Bool) (base first second : Nat) :
    query tree raw base first second = referenceQuery tree raw base first second := by
  by_cases inside : base ≤ first ∧ first < second ∧ second < base + width tree
  · have boundaryInside : base ≤ first ∧ first + 1 < base + width tree := by omega
    have links := generated_parent_links tree base first none boundaryInside
    have stored : ∀ entry ∈ ancestors tree base none first,
        rowAt tree base none entry.slot = some entry.row := by
      intro entry member
      exact (generated_rows_are_exact tree base first none entry member).2.2.2
    have enough : (ancestors tree base none first).length ≤ width tree :=
      Nat.le_of_lt (ancestors_fit_the_existing_boundaries tree base first none)
    have walk := parent_boundary_matches_generated_chain (rowAt tree base none) second
      (ancestors tree base none first) (some first) (width tree) links stored enough
    have exactScan := generated_chain_finds_the_exact_separating_subtree
      tree raw base first second none [] inside
    simp only [query, referenceQuery, if_pos inside, parentWalk, walk]
    rw [← scan_keeps_a_false_hit_separate_from_exhaustion]
    simpa only [List.append_nil] using exactScan
  · simp only [query, referenceQuery, if_neg inside]

/-! The regular family is a deliberately smaller constructive bridge. A
special constructor is never assigned ordinary binary semantics below. -/

open EndpointDelegation

def sourceLayout : Source → Layout
  | .send _ => .leaf
  | .seq left right => .branch .sequence (sourceLayout left) (sourceLayout right)
  | .par left right => .branch .parallel (sourceLayout left) (sourceLayout right)
  | .route _ left right => .branch .choice (sourceLayout left) (sourceLayout right)
  | .roll body => sourceLayout body

theorem source_layout_has_every_original_literal (source : Source) :
    width (sourceLayout source) = source.eventCount := by
  induction source <;> simp_all [sourceLayout, width, Source.eventCount]

/-- The literal local-coordinate recurrence of Layout::source_before. The
outer Unfolded query supplies strict in-range coordinates. Roll consumes no
new layout position, and Dormant uses this same complete source skeleton. -/
def sourceWalk : Source → Nat → Nat → Bool
  | .send _, _, _ => false
  | .seq left right, first, second =>
      if second < left.eventCount then sourceWalk left first second
      else if left.eventCount ≤ first then
        sourceWalk right (first - left.eventCount) (second - left.eventCount)
      else true
  | .par left right, first, second | .route _ left right, first, second =>
      if second < left.eventCount then sourceWalk left first second
      else if left.eventCount ≤ first then
        sourceWalk right (first - left.eventCount) (second - left.eventCount)
      else false
  | .roll body, first, second => sourceWalk body first second

theorem literal_source_walk_is_existing_source_before
    (source : Source) (first second : Nat) (ordered : first < second) :
    sourceWalk source first second = source.before first second := by
  induction source generalizing first second with
  | send message => rfl
  | roll body ih => exact ih first second ordered
  | seq left right leftIH rightIH
  | par left right leftIH rightIH
  | route resolver left right leftIH rightIH =>
      by_cases secondLeft : second < left.eventCount
      · have firstLeft : first < left.eventCount := by omega
        simpa [sourceWalk, Source.before, secondLeft, firstLeft] using
          leftIH first second ordered
      · by_cases firstRight : left.eventCount ≤ first
        · have secondRight : left.eventCount ≤ second := by omega
          have firstNotLeft : ¬ first < left.eventCount := by omega
          have smaller : first - left.eventCount < second - left.eventCount := by omega
          simpa [sourceWalk, Source.before, secondLeft, firstRight,
            firstNotLeft, secondRight] using
              rightIH (first - left.eventCount) (second - left.eventCount) smaller
        · have firstLeft : first < left.eventCount := by omega
          have secondRight : left.eventCount ≤ second := by omega
          simp [sourceWalk, Source.before, secondLeft, firstRight, firstLeft, secondRight]

theorem source_constructor_derives_exact_reference
    (source : Source) (raw : Nat → Nat → Bool) (base first second : Nat)
    (ordered : first < second) :
    reference (sourceLayout source) raw base (base + first) (base + second) =
      sourceWalk source first second := by
  induction source generalizing base first second with
  | send message => rfl
  | roll body ih => exact ih base first second ordered
  | seq left right leftIH rightIH
  | par left right leftIH rightIH
  | route resolver left right leftIH rightIH =>
      by_cases secondLeft : second < left.eventCount
      · have translated : base + second < base + width (sourceLayout left) := by
          rw [source_layout_has_every_original_literal]
          omega
        simpa only [sourceLayout, reference, if_pos translated, sourceWalk,
          if_pos secondLeft] using leftIH base first second ordered
      · have translated : ¬ base + second < base + width (sourceLayout left) := by
          rw [source_layout_has_every_original_literal]
          omega
        by_cases firstRight : left.eventCount ≤ first
        · have rightTranslated : base + width (sourceLayout left) ≤ base + first := by
            rw [source_layout_has_every_original_literal]
            omega
          have secondRight : left.eventCount ≤ second := by omega
          have smaller : first - left.eventCount < second - left.eventCount := by omega
          have firstShift : base + first =
              (base + left.eventCount) + (first - left.eventCount) := by omega
          have secondShift : base + second =
              (base + left.eventCount) + (second - left.eventCount) := by omega
          simp only [sourceLayout, reference]
          rw [if_neg translated, if_pos rightTranslated]
          simp only [sourceWalk, if_neg secondLeft, if_pos firstRight]
          rw [source_layout_has_every_original_literal, firstShift, secondShift]
          exact rightIH (base + left.eventCount) (first - left.eventCount)
            (second - left.eventCount) smaller
        · have rightTranslated : ¬ base + width (sourceLayout left) ≤ base + first := by
            rw [source_layout_has_every_original_literal]
            omega
          simp only [sourceLayout, reference, if_neg translated, if_neg rightTranslated,
            sourceWalk, if_neg secondLeft, if_neg firstRight, value]

inductive BinaryConstructor where
  | sequence | more | after | parallel | choice | independent
  deriving DecidableEq, Repr

def BinaryConstructor.kind : BinaryConstructor → Kind
  | .sequence | .more | .after => .sequence
  | .parallel | .independent => .parallel
  | .choice => .choice

def BinaryConstructor.cross : BinaryConstructor → Bool
  | .sequence | .more | .after => true
  | .parallel | .choice | .independent => false

inductive SpecialConstructor where
  | before | alongside | between | liftChoice
  deriving DecidableEq, Repr

/-- A tree view of a finite checked original derivation. `special` retains the
whole original order operation as an opaque value: no special-coordinate
theorem is claimed or needed when the entire query takes the raw fallback. -/
inductive Expanded where
  | source (dormant : Bool) (original : Source)
  | once (body : Expanded)
  | binary (constructor : BinaryConstructor) (left right : Expanded)
  | special (constructor : SpecialConstructor) (slots : Nat)
      (originalBefore : Nat → Nat → Bool)

def Expanded.count : Expanded → Nat
  | .source _ original => original.eventCount
  | .once body => body.count
  | .binary _ left right => left.count + right.count
  | .special _ slots _ => slots

/-- This reproduces the original raw recurrence before its root range guard.
It is independent of selected actors and of any optional woven order. -/
def Expanded.rawCore : Expanded → Nat → Nat → Bool
  | .source _ original, first, second => sourceWalk original first second
  | .once body, first, second => body.rawCore first second
  | .binary constructor left right, first, second =>
      if second < left.count then left.rawCore first second
      else if left.count ≤ first then
        right.rawCore (first - left.count) (second - left.count)
      else constructor.cross
  | .special _ _ originalBefore, first, second => originalBefore first second

def Expanded.rawQuery (expanded : Expanded) (first second : Nat) : Bool :=
  if first < second ∧ second < expanded.count then expanded.rawCore first second
  else false

/-- Constructive erasure of only the ordinary original grammar. Both dormant
and inactive choice layouts retain every literal. No special case is recast
as Sequence, Parallel, Choice or an assumed faithful BoundaryFacts value. -/
def Expanded.layout? : Expanded → Option Layout
  | .source _ original => some (sourceLayout original)
  | .once body => body.layout?
  | .binary constructor left right =>
      match left.layout?, right.layout? with
      | some one, some two => some (.branch constructor.kind one two)
      | _, _ => none
  | .special _ _ _ => none

theorem constructed_regular_layout_count (expanded : Expanded) (layout : Layout)
    (built : expanded.layout? = some layout) : width layout = expanded.count := by
  induction expanded generalizing layout with
  | source dormant original =>
      have same : sourceLayout original = layout := Option.some.inj built
      subst layout
      exact source_layout_has_every_original_literal original
  | once body ih => exact ih layout built
  | special constructor slots originalBefore => simp [Expanded.layout?] at built
  | binary constructor left right leftIH rightIH =>
      cases one : left.layout? with
      | none => simp [Expanded.layout?, one] at built
      | some oneLayout =>
          cases two : right.layout? with
          | none => simp [Expanded.layout?, one, two] at built
          | some twoLayout =>
              have same : Layout.branch constructor.kind oneLayout twoLayout = layout := by
                simpa only [Expanded.layout?, one, two, Option.some.injEq] using built
              subst layout
              simp only [width, Expanded.count, leftIH oneLayout one, rightIH twoLayout two]

theorem ordinary_constructors_derive_raw_reference
    (expanded : Expanded) (layout : Layout) (built : expanded.layout? = some layout)
    (raw : Nat → Nat → Bool) (base first second : Nat) (ordered : first < second) :
    reference layout raw base (base + first) (base + second) =
      expanded.rawCore first second := by
  induction expanded generalizing layout base first second with
  | source dormant original =>
      have same : sourceLayout original = layout := Option.some.inj built
      subst layout
      exact source_constructor_derives_exact_reference original raw base first second ordered
  | once body ih => exact ih layout built base first second ordered
  | special constructor slots originalBefore => simp [Expanded.layout?] at built
  | binary constructor left right leftIH rightIH =>
      cases one : left.layout? with
      | none => simp [Expanded.layout?, one] at built
      | some oneLayout =>
          cases two : right.layout? with
          | none => simp [Expanded.layout?, one, two] at built
          | some twoLayout =>
              have same : Layout.branch constructor.kind oneLayout twoLayout = layout := by
                simpa only [Expanded.layout?, one, two, Option.some.injEq] using built
              subst layout
              have leftCount := constructed_regular_layout_count left oneLayout one
              by_cases secondLeft : second < left.count
              · have translated : base + second < base + width oneLayout := by omega
                simpa only [reference, if_pos translated, Expanded.rawCore,
                  if_pos secondLeft] using leftIH oneLayout one base first second ordered
              · have translated : ¬ base + second < base + width oneLayout := by omega
                by_cases firstRight : left.count ≤ first
                · have rightTranslated : base + width oneLayout ≤ base + first := by omega
                  have smaller : first - left.count < second - left.count := by omega
                  have firstShift : base + first =
                      (base + left.count) + (first - left.count) := by omega
                  have secondShift : base + second =
                      (base + left.count) + (second - left.count) := by omega
                  simp only [reference]
                  rw [if_neg translated, if_pos rightTranslated]
                  simp only [Expanded.rawCore, if_neg secondLeft, if_pos firstRight]
                  rw [leftCount, firstShift, secondShift]
                  exact rightIH twoLayout two (base + left.count)
                    (first - left.count) (second - left.count) smaller
                · have rightTranslated : ¬ base + width oneLayout ≤ base + first := by omega
                  simp only [reference, if_neg translated, if_neg rightTranslated,
                    Expanded.rawCore, if_neg secondLeft, if_neg firstRight]
                  cases constructor <;> rfl

def Expanded.indexOrOriginal (expanded : Expanded) (first second : Nat) : Bool :=
  match expanded.layout? with
  | none => expanded.rawQuery first second
  | some layout => query layout expanded.rawQuery 0 first second

/-- Equality is derived from the actual regular constructors and split-minus-one
index, while every unsupported grammar follows the unchanged raw query. There
is no assumed indexed-versus-original equality or special BoundaryFacts. -/
theorem complete_regular_dispatch_preserves_every_original_query
    (expanded : Expanded) (first second : Nat) :
    expanded.indexOrOriginal first second = expanded.rawQuery first second := by
  cases built : expanded.layout? with
  | none => simp only [Expanded.indexOrOriginal, built]
  | some layout =>
      have sameCount := constructed_regular_layout_count expanded layout built
      simp only [Expanded.indexOrOriginal, built]
      rw [original_index_query_equals_recursive_reference]
      by_cases valid : first < second ∧ second < expanded.count
      · have indexedValid : 0 ≤ first ∧ first < second ∧ second < 0 + width layout := by
          omega
        simp only [referenceQuery, if_pos indexedValid, Expanded.rawQuery, if_pos valid]
        simpa only [Nat.zero_add] using
          ordinary_constructors_derive_raw_reference expanded layout built
            expanded.rawQuery 0 first second valid.1
      · have indexedInvalid : ¬ (0 ≤ first ∧ first < second ∧ second < 0 + width layout) := by
          omega
        simp only [referenceQuery, if_neg indexedInvalid, Expanded.rawQuery, if_neg valid]

/-- The flat original postorder metadata. Source/Dormant retain the checked
compiled source region, while unsupported steps keep their exact raw result. -/
inductive MetadataStep where
  | source (dormant : Bool) (original : Source)
  | once (body : Nat)
  | binary (constructor : BinaryConstructor) (left right : Nat)
  | special (constructor : SpecialConstructor) (slots : Nat)
      (originalBefore : Nat → Nat → Bool)

def MetadataStep.regular : MetadataStep → Bool
  | .special _ _ _ => false
  | _ => true

/-- Actual child references reconstruct the tree. The relation records only
constructor/index readback and descending references, never an order-query
equivalence. Unreachable flat entries may conservatively disable indexing. -/
inductive ReadsDerivation (code : List MetadataStep) : Nat → Expanded → Prop where
  | source (nodeAt : Nat) (dormant : Bool) (original : Source)
      (stored : code[nodeAt]? = some (.source dormant original)) :
      ReadsDerivation code nodeAt (.source dormant original)
  | once (nodeAt child : Nat) (body : Expanded)
      (stored : code[nodeAt]? = some (.once child)) (earlier : child < nodeAt)
      (read : ReadsDerivation code child body) :
      ReadsDerivation code nodeAt (.once body)
  | binary (nodeAt first second : Nat) (constructor : BinaryConstructor)
      (left right : Expanded)
      (stored : code[nodeAt]? = some (.binary constructor first second))
      (firstEarlier : first < nodeAt) (secondEarlier : second < nodeAt)
      (one : ReadsDerivation code first left) (two : ReadsDerivation code second right) :
      ReadsDerivation code nodeAt (.binary constructor left right)
  | special (nodeAt : Nat) (constructor : SpecialConstructor) (slots : Nat)
      (originalBefore : Nat → Nat → Bool)
      (stored : code[nodeAt]? = some (.special constructor slots originalBefore)) :
      ReadsDerivation code nodeAt (.special constructor slots originalBefore)

theorem successful_flat_classification_covers_each_actual_lookup
    (code : List MetadataStep) (nodeAt : Nat) (step : MetadataStep)
    (allRegular : code.all MetadataStep.regular = true)
    (stored : code[nodeAt]? = some step) : step.regular = true := by
  induction code generalizing nodeAt with
  | nil => simp at stored
  | cons head rest ih =>
      have both : head.regular = true ∧ rest.all MetadataStep.regular = true :=
        Bool.and_eq_true_iff.mp allRegular
      cases nodeAt with
      | zero =>
          have same : head = step := Option.some.inj stored
          subst step
          exact both.1
      | succ nodeAt => exact ih nodeAt both.2 stored

theorem actual_flat_classifier_constructs_a_regular_layout
    (code : List MetadataStep) (nodeAt : Nat) (expanded : Expanded)
    (read : ReadsDerivation code nodeAt expanded)
    (allRegular : code.all MetadataStep.regular = true) :
    ∃ layout, expanded.layout? = some layout := by
  induction read with
  | source nodeAt dormant original stored => exact ⟨sourceLayout original, rfl⟩
  | once nodeAt child body stored earlier read ih => exact ih
  | binary nodeAt first second constructor left right stored firstEarlier secondEarlier one two
      leftIH rightIH =>
      obtain ⟨oneLayout, oneBuilt⟩ := leftIH
      obtain ⟨twoLayout, twoBuilt⟩ := rightIH
      exact ⟨.branch constructor.kind oneLayout twoLayout,
        by simp only [Expanded.layout?, oneBuilt, twoBuilt]⟩
  | special nodeAt constructor slots originalBefore stored =>
      have impossible := successful_flat_classification_covers_each_actual_lookup
        code nodeAt (.special constructor slots originalBefore) allRegular stored
      simp [MetadataStep.regular] at impossible

theorem regular_metadata_uses_a_constructed_exact_original_index
    (code : List MetadataStep) (nodeAt : Nat) (expanded : Expanded)
    (read : ReadsDerivation code nodeAt expanded)
    (allRegular : code.all MetadataStep.regular = true) :
    ∃ layout, expanded.layout? = some layout ∧ width layout = expanded.count ∧
      ∀ first second,
        query layout expanded.rawQuery 0 first second = expanded.rawQuery first second := by
  obtain ⟨layout, built⟩ := actual_flat_classifier_constructs_a_regular_layout
    code nodeAt expanded read allRegular
  refine ⟨layout, built, constructed_regular_layout_count expanded layout built, ?_⟩
  intro first second
  simpa only [Expanded.indexOrOriginal, built] using
    complete_regular_dispatch_preserves_every_original_query expanded first second

/-- The optimized operation can be substituted into any unchanged finite
consumer. This includes results carrying errors, counts and call traces;
no history, selection or woven relation is an input to the order operation. -/
theorem unchanged_consumer_keeps_its_complete_result
    (Result : Type) (consumer : (Nat → Nat → Bool) → Result) (expanded : Expanded) :
    consumer expanded.indexOrOriginal = consumer expanded.rawQuery := by
  apply congrArg consumer
  funext first second
  exact complete_regular_dispatch_preserves_every_original_query expanded first second

theorem scan_finds_an_actual_containing_entry
    (entries : List Entry) (second : Nat) (witness : Entry)
    (member : witness ∈ entries) (contains : second < witness.row.stop) :
    ∃ entry, scanBoundary second entries = some entry ∧ entry ∈ entries ∧
      second < entry.row.stop := by
  induction entries with
  | nil => simp at member
  | cons head rest ih =>
      by_cases here : second < head.row.stop
      · exact ⟨head, by simp only [scanBoundary, if_pos here], by simp, here⟩
      · have later : witness ∈ rest := by
          rcases List.mem_cons.mp member with same | later
          · subst witness; exact False.elim (here contains)
          · exact later
        obtain ⟨entry, found, inRest, bound⟩ := ih later
        refine ⟨entry, ?_, List.mem_cons_of_mem head inRest, bound⟩
        simpa only [scanBoundary, if_neg here] using found

/-- A valid ordered query hits a real generated row before the root's absent
parent. The native loop needs no runtime fuel or MAX-parent array access. -/
theorem valid_query_stops_at_a_stored_boundary_before_the_sentinel
    (tree : Layout) (first second : Nat)
    (valid : first < second ∧ second < width tree) :
    ∃ entry,
      parentBoundary (rowAt tree 0 none) second (width tree) (some first) = some entry ∧
      rowAt tree 0 none entry.slot = some entry.row ∧
      entry.slot + 1 < width tree ∧ second < entry.row.stop := by
  have boundaryInside : 0 ≤ first ∧ first + 1 < 0 + width tree := by omega
  have links := generated_parent_links tree 0 first none boundaryInside
  have stored : ∀ entry ∈ ancestors tree 0 none first,
      rowAt tree 0 none entry.slot = some entry.row := by
    intro entry member
    exact (generated_rows_are_exact tree 0 first none entry member).2.2.2
  have enough : (ancestors tree 0 none first).length ≤ width tree :=
    Nat.le_of_lt (ancestors_fit_the_existing_boundaries tree 0 first none)
  have walk := parent_boundary_matches_generated_chain (rowAt tree 0 none) second
    (ancestors tree 0 none first) (some first) (width tree) links stored enough
  have hit : ∃ entry, scanBoundary second (ancestors tree 0 none first) = some entry ∧
      entry ∈ ancestors tree 0 none first ∧ second < entry.row.stop := by
    cases tree with
    | leaf => simp only [width] at valid; omega
    | branch kind left right =>
        let root := rootEntry kind left right 0 none
        have rootMember : root ∈ ancestors (.branch kind left right) 0 none first := by
          simp only [ancestors, root]
          split <;> try split
          all_goals simp
        have rootContains : second < root.row.stop := by
          simpa only [root, rootEntry, width, Nat.zero_add] using valid.2
        exact scan_finds_an_actual_containing_entry _ second root rootMember rootContains
  obtain ⟨entry, found, member, contains⟩ := hit
  have entryBounds := generated_rows_are_exact tree 0 first none entry member
  refine ⟨entry, walk.trans found, stored entry member, ?_, contains⟩
  simpa only [Nat.zero_add] using entryBounds.2.1

/-- The three-word row lies in the existing checked binary segment. `limit`
is the machine maximum already enforced by checked_mul/path_workspace_len;
this is arithmetic correspondence, not a larger allocation or runtime cutoff. -/
theorem generated_row_fits_checked_native_word_indices
    (tree : Layout) (first : Nat) (entry : Entry) (limit : Nat)
    (member : entry ∈ ancestors tree 0 none first)
    (fits : 3 * (width tree - 1) ≤ limit) :
    3 * entry.slot + 2 < 3 * (width tree - 1) ∧
      3 * entry.slot + 3 ≤ limit := by
  have bounds := generated_rows_are_exact tree 0 first none entry member
  have positive := width_positive tree
  simp only [Nat.zero_add] at bounds
  omega

/-- A finite execution of the actual no-fuel parent loop. A continue step
requires an actual parent slot; it cannot follow the absent root sentinel. -/
inductive NativeParentRun (rows : Nat → Option Row) (second : Nat) :
    Nat → Entry → List Entry → Prop where
  | hit (entry : Entry) (stored : rows entry.slot = some entry.row)
      (contains : second < entry.row.stop) :
      NativeParentRun rows second entry.slot entry [entry]
  | next (entry : Entry) (parent : Nat) (result : Entry) (visited : List Entry)
      (stored : rows entry.slot = some entry.row)
      (outside : ¬ second < entry.row.stop)
      (parentAt : entry.row.parent = some parent)
      (rest : NativeParentRun rows second parent result visited) :
      NativeParentRun rows second entry.slot result (entry :: visited)

theorem generated_chain_success_executes_the_no_fuel_native_loop
    (rows : Nat → Option Row) (second : Nat) (entries : List Entry)
    (cursor : Option Nat) (result : Entry) (chain : ParentChain cursor none entries)
    (stored : ∀ entry ∈ entries, rows entry.slot = some entry.row)
    (found : scanBoundary second entries = some result) :
    ∃ start visited, cursor = some start ∧ NativeParentRun rows second start result visited ∧
      visited.length ≤ entries.length ∧ (∀ entry ∈ visited, entry ∈ entries) := by
  induction entries generalizing cursor with
  | nil => simp [scanBoundary] at found
  | cons entry rest ih =>
      cases chain with
      | cons _ tailChain =>
          have here := stored entry (by simp)
          by_cases contains : second < entry.row.stop
          · have same : entry = result := by
              simpa only [scanBoundary, if_pos contains, Option.some.injEq] using found
            subst result
            refine ⟨entry.slot, [entry], rfl, .hit entry here contains, ?_, ?_⟩
            · simp
            · intro visited member
              have same : visited = entry := by simpa using member
              subst visited
              simp
          · have nextFound : scanBoundary second rest = some result := by
              simpa only [scanBoundary, if_neg contains] using found
            have tailStored : ∀ other ∈ rest, rows other.slot = some other.row := by
              intro other member
              exact stored other (List.mem_cons_of_mem entry member)
            obtain ⟨parent, visited, parentAt, run, length, members⟩ :=
              ih entry.row.parent tailChain tailStored nextFound
            refine ⟨entry.slot, entry :: visited, rfl,
              .next entry parent result visited here contains parentAt run, ?_, ?_⟩
            · simpa only [List.length_cons] using Nat.add_le_add_right length 1
            · intro other member
              rcases List.mem_cons.mp member with same | inTail
              · exact List.mem_cons.mpr (Or.inl same)
              · exact List.mem_cons_of_mem entry (members other inTail)

theorem every_valid_query_has_a_bounded_no_sentinel_native_execution
    (tree : Layout) (first second : Nat)
    (valid : first < second ∧ second < width tree) :
    ∃ result visited,
      NativeParentRun (rowAt tree 0 none) second first result visited ∧
      visited.length < width tree ∧
      (∀ entry ∈ visited, entry.slot + 1 < width tree ∧
        rowAt tree 0 none entry.slot = some entry.row) ∧
      second < result.row.stop := by
  have boundaryInside : 0 ≤ first ∧ first + 1 < 0 + width tree := by omega
  have links := generated_parent_links tree 0 first none boundaryInside
  have stored : ∀ entry ∈ ancestors tree 0 none first,
      rowAt tree 0 none entry.slot = some entry.row := by
    intro entry member
    exact (generated_rows_are_exact tree 0 first none entry member).2.2.2
  obtain ⟨result, found, resultStored, resultBound, resultContains⟩ :=
    valid_query_stops_at_a_stored_boundary_before_the_sentinel tree first second valid
  have bounded := ancestors_fit_the_existing_boundaries tree 0 first none
  have walk := parent_boundary_matches_generated_chain (rowAt tree 0 none) second
    (ancestors tree 0 none first) (some first) (width tree) links stored (Nat.le_of_lt bounded)
  have scanFound : scanBoundary second (ancestors tree 0 none first) = some result :=
    walk.symm.trans found
  obtain ⟨start, visited, startAt, run, length, members⟩ :=
    generated_chain_success_executes_the_no_fuel_native_loop (rowAt tree 0 none) second
      (ancestors tree 0 none first) (some first) result links stored scanFound
  have same : first = start := Option.some.inj startAt
  subst start
  refine ⟨result, visited, run, Nat.lt_of_le_of_lt length bounded, ?_, resultContains⟩
  intro entry member
  have bounds := generated_rows_are_exact tree 0 first none entry (members entry member)
  exact ⟨by simpa only [Nat.zero_add] using bounds.2.1, bounds.2.2.2⟩

end Hibana.EPFOriginalOrderIndex
