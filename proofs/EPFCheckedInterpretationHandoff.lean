import Std

/-!
Exact immutable-input handoff model, conditional on the explicit scratch premise.
No mechanical Rust extraction or native qualification is asserted.
The immutable input is a literal value tuple, not an identity hash or success
flag. Scratch includes every mutable validation/prospective buffer. The finite
search model preserves its actual post-check scratch on the rejection path.
The adequate-scratch factorization at the end is an explicit hypothesis.
-/
namespace Hibana.EPFCheckedInterpretationHandoff

structure RecordId where
  producer : Nat
  ordinal : Nat
  deriving DecidableEq, Repr

structure Acceptance where
  firstPoll : RecordId
  before : Nat
  deriving DecidableEq, Repr

structure Witness where
  session : UInt32
  order : List RecordId
  occurrences : List (Option Nat)
  acceptances : List Acceptance
  deriving DecidableEq, Repr

/-- Path includes the complete original/expanded/selected/woven path value.
Capture includes its complete immutable evidence; neither is replaced by an ID.
The abstractions do not assert that arbitrary native borrows are immutable. -/
structure Inputs (Path Capture : Type) where
  path : Path
  captures : List Capture
  witness : Witness

inductive CheckError (Semantic : Type) where
  | workspace (required actual : Nat)
  | overflow
  | semantic (detail : Semantic)

/-- The returned Scratch is the actual post-check temporary state. -/
abbrev Validator (Path Capture Scratch Semantic : Type) :=
  Inputs Path Capture → Scratch → (Except (CheckError Semantic) Unit × Scratch)

variable {Path Capture Scratch Semantic State Problem Input A B : Type}

/-- Logical checked value. The native counterpart must be private, non-Copy and
non-Clone, and constructed only in the actual Ok arm. Lean is not an affine
language: this declaration does not establish Rust move/privacy properties. -/
structure Sealed (validate : Validator Path Capture Scratch Semantic) where
  input : Inputs Path Capture
  actualSuccess : ∃ initial, (validate input initial).1 = .ok ()

def sealAfterActualOk (validate : Validator Path Capture Scratch Semantic)
    (input : Inputs Path Capture) (initial : Scratch)
    (success : (validate input initial).1 = .ok ()) : Sealed validate :=
  ⟨input, initial, success⟩

/-- Both result and temporary-state behavior are retained on every outcome. -/
def attemptSeal (validate : Validator Path Capture Scratch Semantic)
    (input : Inputs Path Capture) (initial : Scratch) :
    Except (CheckError Semantic) (Sealed validate) × Scratch :=
  let actual := validate input initial
  match success : actual.1 with
  | .ok () => (.ok (sealAfterActualOk validate input initial success), actual.2)
  | .error error => (.error error, actual.2)

structure Audit (Path : Type) where
  path : Path
  witness : Witness

/-- No alternate path, capture, session, order, attribution or acceptance input
is accepted by promotion. Native consuming ownership is a separate obligation. -/
def promote {validate : Validator Path Capture Scratch Semantic}
    (checked : Sealed validate) : Audit Path :=
  ⟨checked.input.path, checked.input.witness⟩

def projectWitness {validate : Validator Path Capture Scratch Semantic}
    (checked : Sealed validate) : Witness :=
  checked.input.witness

def Audit.withCaptures (audit : Audit Path) (captures : List Capture) :
    Inputs Path Capture :=
  ⟨audit.path, captures, audit.witness⟩

theorem actual_seal_preserves_public_result_and_postcheck_scratch
    (validate : Validator Path Capture Scratch Semantic)
    (input : Inputs Path Capture) (initial : Scratch) :
    ((attemptSeal validate input initial).1.map projectWitness,
      (attemptSeal validate input initial).2) =
    ((validate input initial).1.map (fun _ => input.witness),
      (validate input initial).2) := by
  unfold attemptSeal
  dsimp only
  repeat' first
    | (solve | dsimp only [sealAfterActualOk, projectWitness, Except.map] <;> simp_all)
    | (split <;> try simp_all)

theorem promotion_preserves_the_literal_checked_tuple
    {validate : Validator Path Capture Scratch Semantic}
    (checked : Sealed validate) :
    (promote checked).withCaptures checked.input.captures = checked.input ∧
    projectWitness checked = (promote checked).witness ∧
    ∃ initial,
      (validate ((promote checked).withCaptures checked.input.captures) initial).1 =
        .ok () := by
  refine ⟨rfl, rfl, ?_⟩
  exact checked.actualSuccess

/-! A finite prefix semantics for the unchanged search controller. Fuel is a
proof index, never a proposed native search limit. A pending prefix yields no
certificate. The theorem concerns every finite terminating search and every
finite unsuccessful prefix, without asserting search completeness.
Problem includes unchanged ordinary stopping errors and restore-prefix errors.
Semantic rejection uses actual returned scratch, restore, then backtracking. -/
inductive Stop (Problem : Type) where
  | ordinary (problem : Problem)
  | workspace (required actual : Nat)
  | overflow

inductive Instruction (State Input Scratch Problem : Type) where
  | stop (reason : Stop Problem)
  | advance (next : State)
  | trial (input : Input) (initial : Scratch)

structure Machine (State Input Scratch Problem : Type) where
  instruction : State → Instruction State Input Scratch Problem
  restore : State → Input → Scratch → Except (Stop Problem) State
  backtrack : State → State

inductive Event (State Input Scratch Semantic Problem : Type) where
  | advance (next : State)
  | checked (input : Input) (result : Except (CheckError Semantic) Unit)
      (afterCheck : Scratch)
  | restoreFailed (reason : Stop Problem)
  | restored (state : State)
  | backtracked (state : State)
  | stopped (reason : Stop Problem)

inductive Outcome (State Problem A : Type) where
  | pending (state : State)
  | failure (reason : Stop Problem)
  | success (value : A)

def Outcome.map (f : A → B) : Outcome State Problem A → Outcome State Problem B
  | .pending state => .pending state
  | .failure reason => .failure reason
  | .success value => .success (f value)

structure Run (State Input Scratch Semantic Problem A : Type) where
  trace : List (Event State Input Scratch Semantic Problem)
  outcome : Outcome State Problem A

def Run.map (f : A → B) (run : Run State Input Scratch Semantic Problem A) :
    Run State Input Scratch Semantic Problem B :=
  ⟨run.trace, run.outcome.map f⟩

def prepend (events : List (Event State Input Scratch Semantic Problem))
    (run : Run State Input Scratch Semantic Problem A) :
    Run State Input Scratch Semantic Problem A :=
  ⟨events ++ run.trace, run.outcome⟩

theorem map_prepend (f : A → B)
    (events : List (Event State Input Scratch Semantic Problem))
    (run : Run State Input Scratch Semantic Problem A) :
    (prepend events run).map f = prepend events (run.map f) := rfl

def search (validate : Validator Path Capture Scratch Semantic)
    (machine : Machine State (Inputs Path Capture) Scratch Problem)
    (finish : ∀ input initial,
      (validate input initial).1 = .ok () → A) :
    Nat → State → Run State (Inputs Path Capture) Scratch Semantic Problem A
  | 0, state => ⟨[], .pending state⟩
  | fuel + 1, state =>
      match machine.instruction state with
      | .stop reason => ⟨[.stopped reason], .failure reason⟩
      | .advance next =>
          prepend [.advance next] (search validate machine finish fuel next)
      | .trial input initial =>
          let actual := validate input initial
          match success : actual.1 with
          | .ok () =>
              ⟨[.checked input (.ok ()) actual.2],
                .success (finish input initial success)⟩
          | .error error =>
              let observed := Event.checked input (.error error) actual.2
              match error with
              | .workspace required available =>
                  ⟨[observed], .failure (.workspace required available)⟩
              | .overflow => ⟨[observed], .failure .overflow⟩
              | .semantic _ =>
                  match machine.restore state input actual.2 with
                  | .error reason =>
                      ⟨[observed, .restoreFailed reason], .failure reason⟩
                  | .ok restored =>
                      let next := machine.backtrack restored
                      prepend [observed, .restored restored, .backtracked next]
                        (search validate machine finish fuel next)

/-- The success payload alone changes. Pending states, every fatal/stopping
error, actual post-check scratch, restore failures, restored states,
backtracking states and the complete execution trace are preserved. -/
theorem search_preserves_all_transitions_under_success_projection
    (validate : Validator Path Capture Scratch Semantic)
    (machine : Machine State (Inputs Path Capture) Scratch Problem)
    (finishA : ∀ input initial, (validate input initial).1 = .ok () → A)
    (finishB : ∀ input initial, (validate input initial).1 = .ok () → B)
    (project : A → B)
    (same : ∀ input initial success,
      project (finishA input initial success) = finishB input initial success)
    (fuel : Nat) (state : State) :
    (search validate machine finishA fuel state).map project =
      search validate machine finishB fuel state := by
  induction fuel generalizing state with
  | zero => rfl
  | succ fuel ih =>
      cases step : machine.instruction state with
      | stop reason => simp [search, step, Run.map, Outcome.map]
      | advance next =>
          simp only [search, step, map_prepend]
          rw [ih]
      | trial input initial =>
          simp only [search, step]
          repeat' first
            | (solve | rw [map_prepend, ih])
            | (solve | dsimp only [Run.map, Outcome.map] <;> simp_all)
            | (split <;> try simp_all)

def oldInterpret (validate : Validator Path Capture Scratch Semantic)
    (machine : Machine State (Inputs Path Capture) Scratch Problem)
    (fuel : Nat) (state : State) :=
  search validate machine (fun input _ _ => input.witness) fuel state

def checkedInterpret (validate : Validator Path Capture Scratch Semantic)
    (machine : Machine State (Inputs Path Capture) Scratch Problem)
    (fuel : Nat) (state : State) :=
  search validate machine (sealAfterActualOk validate) fuel state

theorem public_witness_projection_keeps_the_entire_finite_search
    (validate : Validator Path Capture Scratch Semantic)
    (machine : Machine State (Inputs Path Capture) Scratch Problem)
    (fuel : Nat) (state : State) :
    (checkedInterpret validate machine fuel state).map projectWitness =
      oldInterpret validate machine fuel state := by
  apply search_preserves_all_transitions_under_success_projection
  intro input initial success
  rfl

/-- Explicit native correspondence premises, NOT theorems about Rust scratch.
The logical result may depend on every immutable input field. Post-check scratch
need not be equal. Successful-call adequacy and adequate-scratch factorization
require concrete source correspondence before any native adoption. -/
structure ScratchContract (validate : Validator Path Capture Scratch Semantic) where
  adequate : Inputs Path Capture → Scratch → Prop
  logicalResult : Inputs Path Capture → Except (CheckError Semantic) Unit
  successful_is_adequate : ∀ input initial,
    (validate input initial).1 = .ok () → adequate input initial
  factors : ∀ input initial, adequate input initial →
    (validate input initial).1 = logicalResult input

/-- The old immediate checker receives the exact sealed inputs and possibly
different temporary state. This is NOT the later reconstructed-winner gate. -/
def immediateReplay (validate : Validator Path Capture Scratch Semantic)
    (checked : Sealed validate) (initial : Scratch) :
    Except (CheckError Semantic) (Audit Path) :=
  (validate checked.input initial).1.map (fun _ => promote checked)

theorem promotion_matches_the_adequate_immediate_replay
    (validate : Validator Path Capture Scratch Semantic)
    (contract : ScratchContract validate)
    (checked : Sealed validate) (second : Scratch)
    (enough : contract.adequate checked.input second) :
    (validate checked.input second).1 = .ok () ∧
    immediateReplay validate checked second = .ok (promote checked) := by
  obtain ⟨first, accepted⟩ := checked.actualSuccess
  have firstEnough := contract.successful_is_adequate checked.input first accepted
  have secondAccepted : (validate checked.input second).1 = .ok () := by
    calc
      (validate checked.input second).1 = contract.logicalResult checked.input :=
        contract.factors checked.input second enough
      _ = (validate checked.input first).1 :=
        (contract.factors checked.input first firstEnough).symm
      _ = .ok () := accepted
  exact ⟨secondAccepted, by simp [immediateReplay, secondAccepted, Except.map]⟩

end Hibana.EPFCheckedInterpretationHandoff
