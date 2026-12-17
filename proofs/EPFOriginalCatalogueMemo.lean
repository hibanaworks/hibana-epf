import Hibana.NullableCrossPathHeads

set_option autoImplicit false
set_option maxRecDepth 16384
set_option maxHeartbeats 4000000

namespace Hibana.EPFOriginalCatalogueMemo

/- A private memo lives inside one immutable Protocol borrowing lifetime.
Both fat-slice identities include their lengths. A different source always
uses the original predicate and cannot populate this memo. These definitions
model returned values, not callback counts, logs, timing, or Rust extraction.
The source-only factorization and native correspondence are explicit below. -/

structure SourceIdentity where
  recordsAddress : Nat
  recordsLength : Nat
  scopeIndexAddress : Nat
  scopeIndexLength : Nat
  deriving DecidableEq, Repr

structure Key where
  scope : UInt16
  owner : UInt8
  deriving DecidableEq, Repr

structure Memo where
  source : SourceIdentity
  first : Option Key
  second : Option Key
  deriving DecidableEq, Repr

abbrev Raw := SourceIdentity → Key → Bool

def empty (source : SourceIdentity) : Memo := ⟨source, none, none⟩

def EntrySound (raw : Raw) (source : SourceIdentity) (entry : Option Key) : Prop :=
  ∀ key, entry = some key → raw source key = true

def Sound (raw : Raw) (memo : Memo) : Prop :=
  EntrySound raw memo.source memo.first ∧ EntrySound raw memo.source memo.second

def hit (memo : Memo) (key : Key) : Bool :=
  decide (memo.first = some key ∨ memo.second = some key)

theorem empty_is_sound (raw : Raw) (source : SourceIdentity) :
    Sound raw (empty source) := by
  simp [Sound, EntrySound, empty]

theorem hit_iff_exact_key (memo : Memo) (key : Key) :
    hit memo key = true ↔ memo.first = some key ∨ memo.second = some key := by
  simp [hit]

theorem sound_hit_is_original_success (raw : Raw) (memo : Memo) (key : Key)
    (sound : Sound raw memo) (found : hit memo key = true) :
    raw memo.source key = true := by
  rcases (hit_iff_exact_key memo key).mp found with first | second
  · exact sound.1 key first
  · exact sound.2 key second

/- Any replacement of one slot by this exact newly successful key is sound.
The source span used to choose a slot has no authority to answer a query. -/
inductive Replacement where
  | keep
  | first
  | second
  deriving DecidableEq, Repr

def replace (memo : Memo) (key : Key) : Replacement → Memo
  | .keep => memo
  | .first => { memo with first := some key }
  | .second => { memo with second := some key }

theorem replace_keeps_bound_source (memo : Memo) (key : Key) (where_ : Replacement) :
    (replace memo key where_).source = memo.source := by
  cases where_ <;> rfl

theorem successful_replacement_preserves_soundness (raw : Raw) (memo : Memo)
    (key : Key) (where_ : Replacement) (sound : Sound raw memo)
    (success : raw memo.source key = true) :
    Sound raw (replace memo key where_) := by
  cases where_ with
  | keep => exact sound
  | first =>
      refine ⟨?_, sound.2⟩
      intro other equal
      have same : key = other := Option.some.inj equal
      subst other
      exact success
  | second =>
      refine ⟨sound.1, ?_⟩
      intro other equal
      have same : key = other := Option.some.inj equal
      subst other
      exact success

abbrev Choose := Memo → Key → Replacement

def step (raw : Raw) (choose : Choose) (memo : Memo)
    (source : SourceIdentity) (key : Key) : Bool × Memo :=
  if source = memo.source then
    if hit memo key then (true, memo)
    else if raw source key then (true, replace memo key (choose memo key))
    else (false, memo)
  else (raw source key, memo)

theorem different_source_uses_raw_without_mutation (raw : Raw) (choose : Choose)
    (memo : Memo) (source : SourceIdentity) (key : Key)
    (different : source ≠ memo.source) :
    step raw choose memo source key = (raw source key, memo) := by
  simp [step, different]

theorem same_source_hit_is_unchanged (raw : Raw) (choose : Choose)
    (memo : Memo) (key : Key) (found : hit memo key = true) :
    step raw choose memo memo.source key = (true, memo) := by
  simp [step, found]

theorem unsuccessful_miss_is_not_retained (raw : Raw) (choose : Choose)
    (memo : Memo) (key : Key) (missing : hit memo key = false)
    (failure : raw memo.source key = false) :
    step raw choose memo memo.source key = (false, memo) := by
  simp [step, missing, failure]

theorem successful_miss_uses_only_successful_replacement (raw : Raw) (choose : Choose)
    (memo : Memo) (key : Key) (missing : hit memo key = false)
    (success : raw memo.source key = true) :
    step raw choose memo memo.source key =
      (true, replace memo key (choose memo key)) := by
  simp [step, missing, success]

theorem step_preserves_exact_original_answer_and_soundness (raw : Raw)
    (choose : Choose) (memo : Memo) (source : SourceIdentity) (key : Key)
    (sound : Sound raw memo) :
    (step raw choose memo source key).1 = raw source key ∧
      Sound raw (step raw choose memo source key).2 ∧
      (step raw choose memo source key).2.source = memo.source := by
  by_cases same : source = memo.source
  · subst source
    cases found : hit memo key with
    | false =>
        cases answer : raw memo.source key with
        | false =>
            simpa [step, found, answer] using sound
        | true =>
            have retained := successful_replacement_preserves_soundness
              raw memo key (choose memo key) sound answer
            have bound := replace_keeps_bound_source memo key (choose memo key)
            simpa [step, found, answer] using And.intro retained bound
    | true =>
        have success := sound_hit_is_original_success raw memo key sound found
        simpa [step, found, success] using sound
  · simpa [step, same] using sound

theorem original_failure_cannot_mutate_a_sound_memo (raw : Raw) (choose : Choose)
    (memo : Memo) (source : SourceIdentity) (key : Key)
    (sound : Sound raw memo) (failure : raw source key = false) :
    step raw choose memo source key = (false, memo) := by
  by_cases same : source = memo.source
  · subst source
    have missing : hit memo key = false := by
      cases found : hit memo key with
      | false => rfl
      | true =>
          have success := sound_hit_is_original_success raw memo key sound found
          rw [failure] at success
          contradiction
    exact unsuccessful_miss_is_not_retained raw choose memo key missing failure
  · simp [step, same, failure]

/- This concrete two-slot policy fills empties, then retains the two largest
successful raw spans. Ties keep the earlier entries. No range containment or
owner substitution occurs in `hit`; the generic replacement proof applies. -/
def retainLargest (span : Key → Nat) (memo : Memo) (key : Key) : Replacement :=
  match memo.first, memo.second with
  | none, _ => .first
  | some _, none => .second
  | some first, some second =>
      if span first ≤ span second then
        if span first < span key then .first else .keep
      else if span second < span key then .second else .keep

theorem two_optional_entries_with_span_retention_are_exact (raw : Raw)
    (span : Key → Nat) (memo : Memo) (source : SourceIdentity) (key : Key)
    (sound : Sound raw memo) :
    (step raw (retainLargest span) memo source key).1 = raw source key ∧
      Sound raw (step raw (retainLargest span) memo source key).2 ∧
      (step raw (retainLargest span) memo source key).2.source = memo.source := by
  exact step_preserves_exact_original_answer_and_soundness
    raw (retainLargest span) memo source key sound

structure Query where
  source : SourceIdentity
  key : Key
  deriving DecidableEq, Repr

def run (raw : Raw) (choose : Choose) (memo : Memo) : List Query → List Bool × Memo
  | [] => ([], memo)
  | query :: rest =>
      let next := step raw choose memo query.source query.key
      let later := run raw choose next.2 rest
      (next.1 :: later.1, later.2)

def rawAnswers (raw : Raw) (queries : List Query) : List Bool :=
  queries.map fun query => raw query.source query.key

theorem every_query_sequence_preserves_all_original_answers (raw : Raw)
    (choose : Choose) (queries : List Query) (memo : Memo)
    (sound : Sound raw memo) :
    (run raw choose memo queries).1 = rawAnswers raw queries ∧
      Sound raw (run raw choose memo queries).2 ∧
      (run raw choose memo queries).2.source = memo.source := by
  induction queries generalizing memo with
  | nil => exact ⟨rfl, sound, rfl⟩
  | cons query rest ih =>
      have one := step_preserves_exact_original_answer_and_soundness
        raw choose memo query.source query.key sound
      have later := ih (step raw choose memo query.source query.key).2 one.2.1
      refine ⟨?_, later.2.1, later.2.2.trans one.2.2⟩
      change (step raw choose memo query.source query.key).1 ::
        (run raw choose (step raw choose memo query.source query.key).2 rest).1 =
        raw query.source query.key :: rawAnswers raw rest
      rw [one.1, later.1]

theorem empty_two_slot_run_is_exact (raw : Raw) (span : Key → Nat)
    (source : SourceIdentity) (queries : List Query) :
    (run raw (retainLargest span) (empty source) queries).1 = rawAnswers raw queries ∧
      Sound raw (run raw (retainLargest span) (empty source) queries).2 ∧
      (run raw (retainLargest span) (empty source) queries).2.source = source := by
  exact every_query_sequence_preserves_all_original_answers raw (retainLargest span)
    queries (empty source) (empty_is_sound raw source)

/- Original records and their validated scope index are immutable contents.
The raw catalogue may inspect every source row, route, binding, nullable scope
and owner-join condition. It has no history, selected-arm or progress input.
For Rust correspondence, its actual helper closure must factor through this
readSource projection; that fact is reviewed separately, not extracted here.
The fixed `contents` function represents one valid borrowing lifetime and
excludes recycling the same pointer identity for changed source contents. -/
structure SourceContents where
  records : List (Nat × Nat × Nat × Nat × Nat)
  scopeIndex : List Nat

def originalRaw (contents : SourceIdentity → SourceContents)
    (catalogue : SourceContents → Key → Bool) : Raw :=
  fun source key => catalogue (contents source) key

def contextRaw {Context : Type} (readSource : Context → SourceContents)
    (catalogue : SourceContents → Key → Bool) (context : Context) (key : Key) : Bool :=
  catalogue (readSource context) key

def FixedOriginalSource {Context : Type} (sourceOf : Context → SourceIdentity)
    (readSource : Context → SourceContents) (contents : SourceIdentity → SourceContents) : Prop :=
  ∀ context, readSource context = contents (sourceOf context)

theorem original_only_factorization {Context : Type}
    (sourceOf : Context → SourceIdentity) (readSource : Context → SourceContents)
    (contents : SourceIdentity → SourceContents) (catalogue : SourceContents → Key → Bool)
    (fixed : FixedOriginalSource sourceOf readSource contents)
    (context : Context) (key : Key) :
    contextRaw readSource catalogue context key =
      originalRaw contents catalogue (sourceOf context) key := by
  unfold contextRaw originalRaw
  rw [fixed context]

theorem different_dynamic_context_same_original_has_same_raw_answer {Context : Type}
    (sourceOf : Context → SourceIdentity) (readSource : Context → SourceContents)
    (contents : SourceIdentity → SourceContents) (catalogue : SourceContents → Key → Bool)
    (fixed : FixedOriginalSource sourceOf readSource contents)
    (first second : Context) (key : Key) (same : sourceOf first = sourceOf second) :
    contextRaw readSource catalogue first key = contextRaw readSource catalogue second key := by
  rw [original_only_factorization sourceOf readSource contents catalogue fixed first key,
    original_only_factorization sourceOf readSource contents catalogue fixed second key, same]

def contextQueries {Context : Type} (sourceOf : Context → SourceIdentity)
    (queries : List (Context × Key)) : List Query :=
  queries.map fun query => ⟨sourceOf query.1, query.2⟩

theorem context_sequence_factorization {Context : Type}
    (sourceOf : Context → SourceIdentity) (readSource : Context → SourceContents)
    (contents : SourceIdentity → SourceContents) (catalogue : SourceContents → Key → Bool)
    (fixed : FixedOriginalSource sourceOf readSource contents)
    (queries : List (Context × Key)) :
    rawAnswers (originalRaw contents catalogue) (contextQueries sourceOf queries) =
      queries.map (fun query => contextRaw readSource catalogue query.1 query.2) := by
  induction queries with
  | nil => rfl
  | cons query rest ih =>
      change originalRaw contents catalogue (sourceOf query.1) query.2 ::
        rawAnswers (originalRaw contents catalogue) (contextQueries sourceOf rest) =
        contextRaw readSource catalogue query.1 query.2 ::
        rest.map (fun query => contextRaw readSource catalogue query.1 query.2)
      rw [ih, original_only_factorization sourceOf readSource contents catalogue fixed]

theorem every_fixed_original_context_sequence_is_exact {Context : Type}
    (sourceOf : Context → SourceIdentity) (readSource : Context → SourceContents)
    (contents : SourceIdentity → SourceContents) (catalogue : SourceContents → Key → Bool)
    (fixed : FixedOriginalSource sourceOf readSource contents)
    (queries : List (Context × Key)) (span : Key → Nat) (source : SourceIdentity) :
    (run (originalRaw contents catalogue) (retainLargest span) (empty source)
      (contextQueries sourceOf queries)).1 =
        queries.map (fun query => contextRaw readSource catalogue query.1 query.2) := by
  rw [(empty_two_slot_run_is_exact (originalRaw contents catalogue) span source
    (contextQueries sourceOf queries)).1]
  exact context_sequence_factorization sourceOf readSource contents catalogue fixed queries

end Hibana.EPFOriginalCatalogueMemo
