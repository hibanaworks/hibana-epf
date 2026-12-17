import Hibana.SourceBatchRefinement
import Init.Data.BitVec.Lemmas

set_option autoImplicit false

/-!
Exact source-sized caching of the existing native BoundCut discharge.
After body membership of `before`, every remaining test depends only on the
fixed bound cut and `after`. Its own anchor supplies the exact target bit.
All literal IDs participate. The finite-word representation is used only
when every cut index fits; otherwise the entire original predicate remains.
Native array decoding and source-predicate correspondence stay explicit.
-/
namespace Hibana.SourceCutMaskCache

def nativeBoundDecision
    (bodyBefore bodyAfter sameEnclosing hasOrigin targetRange allBodyBefore : Bool) : Bool :=
  if !bodyBefore || bodyAfter || !sameEnclosing then false
  else if !hasOrigin || !targetRange then false
  else allBodyBefore

theorem native_bound_tail_is_independent_of_first_literal
    (bodyBefore bodyAfter sameEnclosing hasOrigin targetRange allBodyBefore : Bool) :
    nativeBoundDecision bodyBefore bodyAfter sameEnclosing hasOrigin targetRange allBodyBefore =
      (bodyBefore && (!bodyAfter && sameEnclosing && hasOrigin && targetRange && allBodyBefore)) := by
  cases bodyBefore <;> cases bodyAfter <;> cases sameEnclosing <;>
    cases hasOrigin <;> cases targetRange <;> cases allBodyBefore <;> rfl

theorem the_bound_anchor_belongs_to_its_own_invocation
    {Event Invocation : Type} [DecidableEq Invocation]
    (invocation : Event → Option Invocation) (anchor : Event) (bound : Invocation)
    (boundAtAnchor : invocation anchor = some bound) :
    decide (invocation anchor = some bound) = true := by
  simp [boundAtAnchor]

def memberBit {Cut Bound Event : Type} (bind : Cut → Option Bound)
    (body : Bound → Event → Bool) (cut : Cut) (event : Event) : Bool :=
  match bind cut with
  | none => false
  | some bound => body bound event

def singletonDischarge {Cut Bound Event : Type} (bind : Cut → Option Bound)
    (body tail : Bound → Event → Bool) (cut : Cut) (first second : Event) : Bool :=
  match bind cut with
  | none => false
  | some bound => body bound first && tail bound second

def originalDischarge {Cut Bound Event : Type} (cuts : List Cut)
    (bind : Cut → Option Bound) (body tail : Bound → Event → Bool)
    (first second : Event) : Bool :=
  cuts.any fun cut => singletonDischarge bind body tail cut first second

theorem exact_singleton_anchor_factorization
    {Cut Bound Event : Type} (bind : Cut → Option Bound)
    (body tail : Bound → Event → Bool) (anchor : Cut → Event)
    (anchorBody : ∀ cut bound, bind cut = some bound → body bound (anchor cut) = true)
    (cut : Cut) (first second : Event) :
    singletonDischarge bind body tail cut first second =
      (memberBit bind body cut first &&
        singletonDischarge bind body tail cut (anchor cut) second) := by
  cases found : bind cut with
  | none => simp [singletonDischarge, memberBit, found]
  | some bound =>
      simp [singletonDischarge, memberBit, found, anchorBody cut bound found]

theorem exact_union_of_anchored_singletons
    {Cut Bound Event : Type} (cuts : List Cut) (bind : Cut → Option Bound)
    (body tail : Bound → Event → Bool) (anchor : Cut → Event)
    (anchorBody : ∀ cut bound, bind cut = some bound → body bound (anchor cut) = true)
    (first second : Event) :
    originalDischarge cuts bind body tail first second =
      cuts.any (fun cut => memberBit bind body cut first &&
        singletonDischarge bind body tail cut (anchor cut) second) := by
  unfold originalDischarge
  apply congrArg (fun predicate : Cut → Bool => cuts.any predicate)
  funext cut
  exact exact_singleton_anchor_factorization bind body tail anchor anchorBody cut first second

/-- Little-endian cut bits, padded with zeroes to the native word width. -/
def pack (width : Nat) (bits : List Bool) : BitVec width :=
  (BitVec.ofBoolListLE bits).setWidth width

private theorem getD_map_and {Cut : Type} (cuts : List Cut)
    (left right : Cut → Bool) (index : Nat) :
    ((cuts.map left).getD index false && (cuts.map right).getD index false) =
      (cuts.map fun cut => left cut && right cut).getD index false := by
  induction cuts generalizing index with
  | nil => simp
  | cons cut rest ih =>
      cases index with
      | zero => rfl
      | succ index =>
          simpa only [List.map_cons, List.getD_cons_succ] using ih index

theorem packed_intersection_is_pointwise_conjunction
    {Cut : Type} (width : Nat) (cuts : List Cut) (left right : Cut → Bool) :
    (pack width (cuts.map left) &&& pack width (cuts.map right)) =
      pack width (cuts.map fun cut => left cut && right cut) := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index inside
  simpa only [pack, BitVec.getLsbD_and, BitVec.getLsbD_setWidth,
    BitVec.getLsbD_ofBoolListLE, inside, decide_true, Bool.true_and] using
      getD_map_and cuts left right index

private theorem nonzero_iff_true_bit (width : Nat) (word : BitVec width) :
    word ≠ 0 ↔ ∃ index, index < width ∧ word.getLsbD index = true := by
  constructor
  · intro nonzero
    cases decision : (List.range width).any (fun index => word.getLsbD index) with
    | true =>
        obtain ⟨index, member, selected⟩ := List.any_eq_true.mp decision
        exact ⟨index, List.mem_range.mp member, selected⟩
    | false =>
        apply False.elim
        apply nonzero
        apply BitVec.eq_of_getLsbD_eq_iff.mpr
        intro index inside
        have absent := List.any_eq_false.mp decision index (List.mem_range.mpr inside)
        cases selected : word.getLsbD index with
        | false => simp
        | true => exact False.elim (absent selected)
  · rintro ⟨index, _, selected⟩ zero
    have same := congrArg (fun bits : BitVec width => bits.getLsbD index) zero
    simp [selected] at same

private theorem getD_true_iff (bits : List Bool) (index : Nat) :
    bits.getD index false = true ↔
      ∃ inside : index < bits.length, bits[index]'inside = true := by
  rw [List.getD_eq_getElem?_getD]
  have same : (bits[index]?).getD false = true ↔ bits[index]? = some true := by
    cases bits[index]? <;> simp
  exact same.trans List.getElem?_eq_some_iff

theorem packed_nonzero_is_exact_any
    (width : Nat) (bits : List Bool) (fits : bits.length ≤ width) :
    pack width bits ≠ 0 ↔ bits.any (fun bit => bit) = true := by
  rw [nonzero_iff_true_bit]
  constructor
  · rintro ⟨index, inside, selected⟩
    have actual : bits.getD index false = true := by
      simpa [pack, inside] using selected
    obtain ⟨inList, actual⟩ := (getD_true_iff bits index).mp actual
    apply List.any_eq_true.mpr
    exact ⟨true, List.mem_of_getElem actual, rfl⟩
  · intro selected
    obtain ⟨bit, member, enabled⟩ := List.any_eq_true.mp selected
    change bit = true at enabled
    subst bit
    obtain ⟨index, inList, actual⟩ := List.mem_iff_getElem.mp member
    have inside : index < width := Nat.lt_of_lt_of_le inList fits
    refine ⟨index, inside, ?_⟩
    have present := (getD_true_iff bits index).mpr ⟨inList, actual⟩
    simpa [pack, inside] using present

theorem exact_packed_intersection
    {Cut : Type} (width : Nat) (cuts : List Cut) (fits : cuts.length ≤ width)
    (left right : Cut → Bool) :
    (pack width (cuts.map left) &&& pack width (cuts.map right)) ≠ 0 ↔
      cuts.any (fun cut => left cut && right cut) = true := by
  rw [packed_intersection_is_pointwise_conjunction]
  have lengthFits : (cuts.map fun cut => left cut && right cut).length ≤ width := by
    simpa using fits
  simpa using packed_nonzero_is_exact_any width
    (cuts.map fun cut => left cut && right cut) lengthFits

/-- Exact effect of the native `word |= 1usize << cut_index` step. -/
theorem setting_one_native_bit
    (width : Nat) (word : BitVec width) (cutIndex bitIndex : Nat)
    (fits : cutIndex < width) :
    (word ||| ((1 : BitVec width) <<< cutIndex)).getLsbD bitIndex =
      (word.getLsbD bitIndex || decide (cutIndex = bitIndex)) := by
  change (word ||| BitVec.twoPow width cutIndex).getLsbD bitIndex = _
  simp [BitVec.getLsbD_or, BitVec.getLsbD_twoPow, fits]

def wordDischarge {Cut Bound Event : Type} (width : Nat) (cuts : List Cut)
    (bind : Cut → Option Bound) (body tail : Bound → Event → Bool)
    (anchor : Cut → Event) (first second : Event) : Bool :=
  decide ((pack width (cuts.map fun cut => memberBit bind body cut first) &&&
    pack width (cuts.map fun cut =>
      singletonDischarge bind body tail cut (anchor cut) second)) ≠ 0)

theorem cached_word_discharge_is_the_exact_original_predicate
    {Cut Bound Event : Type} (width : Nat) (cuts : List Cut)
    (fits : cuts.length ≤ width) (bind : Cut → Option Bound)
    (body tail : Bound → Event → Bool) (anchor : Cut → Event)
    (anchorBody : ∀ cut bound, bind cut = some bound → body bound (anchor cut) = true)
    (first second : Event) :
    wordDischarge width cuts bind body tail anchor first second =
      originalDischarge cuts bind body tail first second := by
  apply Bool.eq_iff_iff.mpr
  change decide (_ ≠ 0) = true ↔ _ = true
  rw [decide_eq_true_eq, exact_packed_intersection width cuts fits]
  rw [exact_union_of_anchored_singletons cuts bind body tail anchor anchorBody]

/-- A representation miss selects the entire original predicate, without truncation. -/
def cacheOrOriginal {Cut Bound Event : Type} (width : Nat) (cuts : List Cut)
    (bind : Cut → Option Bound) (body tail : Bound → Event → Bool)
    (anchor : Cut → Event) (first second : Event) : Bool :=
  if cuts.length ≤ width then wordDischarge width cuts bind body tail anchor first second
  else originalDischarge cuts bind body tail first second

theorem cached_or_uncapped_fallback_is_exact
    {Cut Bound Event : Type} (width : Nat) (cuts : List Cut)
    (bind : Cut → Option Bound) (body tail : Bound → Event → Bool)
    (anchor : Cut → Event)
    (anchorBody : ∀ cut bound, bind cut = some bound → body bound (anchor cut) = true)
    (first second : Event) :
    cacheOrOriginal width cuts bind body tail anchor first second =
      originalDischarge cuts bind body tail first second := by
  unfold cacheOrOriginal
  split
  next fits =>
    exact cached_word_discharge_is_the_exact_original_predicate
      width cuts fits bind body tail anchor anchorBody first second
  next _ => rfl

theorem membership_mask_is_the_exact_existing_body_prefilter
    {Cut Bound Event : Type} (width : Nat) (cuts : List Cut)
    (fits : cuts.length ≤ width) (bind : Cut → Option Bound)
    (body : Bound → Event → Bool) (first : Event) :
    pack width (cuts.map fun cut => memberBit bind body cut first) ≠ 0 ↔
      cuts.any (fun cut => memberBit bind body cut first) = true := by
  have lengthFits : (cuts.map fun cut => memberBit bind body cut first).length ≤ width := by
    simpa using fits
  simpa using packed_nonzero_is_exact_any width
    (cuts.map fun cut => memberBit bind body cut first) lengthFits

theorem forward_reverse_unknown_origin_and_conflict_guards_are_unchanged
    (source knownFirst knownSecond selectedFirst selectedSecond conflict : Bool)
    (original cached : Bool) (exact : cached = original) :
    ((source && !cached) || !knownFirst || !knownSecond ||
      (selectedFirst && selectedSecond && conflict)) =
    ((source && !original) || !knownFirst || !knownSecond ||
      (selectedFirst && selectedSecond && conflict)) := by
  rw [exact]

theorem prepared_cache_fits_existing_observation_scratch (count : Nat) (positive : 0 < count) :
    (2 * count - 1) + count + count ≤ 4 * count := by
  omega

/-- The cached discharge can decide the source guard before evaluating the
pure source-order query. Every later unknown-origin and selected-conflict veto
is unchanged. `exact` is supplied by the existing complete cut-mask theorem;
neither an observed selection nor a truncated catalogue can supply it.
Native callers must also retain their all-literal/index-range validation before
the earlier mask read. This result concerns judgments, not instrumentation
counts, and makes no assertion about arbitrary stateful source callbacks. -/
theorem mask_first_source_guard_preserves_every_later_veto
    (source knownFirst knownSecond selectedFirst selectedSecond conflict : Bool)
    (original cached : Bool) (exact : cached = original) :
    ((!cached && source) || !knownFirst || !knownSecond ||
      (selectedFirst && selectedSecond && conflict)) =
    ((source && !original) || !knownFirst || !knownSecond ||
      (selectedFirst && selectedSecond && conflict)) := by
  rw [exact]
  cases source <;> cases original <;> rfl

#print axioms native_bound_tail_is_independent_of_first_literal
#print axioms the_bound_anchor_belongs_to_its_own_invocation
#print axioms exact_singleton_anchor_factorization
#print axioms exact_union_of_anchored_singletons
#print axioms packed_intersection_is_pointwise_conjunction
#print axioms packed_nonzero_is_exact_any
#print axioms exact_packed_intersection
#print axioms setting_one_native_bit
#print axioms cached_word_discharge_is_the_exact_original_predicate
#print axioms cached_or_uncapped_fallback_is_exact
#print axioms membership_mask_is_the_exact_existing_body_prefilter
#print axioms forward_reverse_unknown_origin_and_conflict_guards_are_unchanged
#print axioms prepared_cache_fits_existing_observation_scratch
#print axioms mask_first_source_guard_preserves_every_later_veto

end Hibana.SourceCutMaskCache
