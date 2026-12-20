/-! Exact catalogue for the roll study. `feasible` screens designs, `cost` stores
the numerator and denominator in common units, and `unique_best` verifies the
optimum. `ranking` identifies the next feasible score and tests an omitted size. -/

namespace Roll

structure Design where
  core : Nat
  outer : Nat
  gauge : Nat
  pitch : Nat
  brake : Nat
  deriving DecidableEq, Repr

def catalogue : List Design :=
  [16, 20, 24].flatMap fun core =>
  [44, 48, 52, 56, 60, 64, 68, 72, 76].flatMap fun outer =>
  [200, 250, 300].flatMap fun gauge =>
  [80, 90, 100, 110, 120].flatMap fun pitch =>
  [4, 6, 8, 10, 12, 14, 16].map fun brake =>
  ⟨core, outer, gauge, pitch, brake⟩

namespace Design

def usable (roll : Design) :=
  15708 * (roll.outer ^ 2 - roll.core ^ 2) / (5 * roll.gauge * roll.pitch) * roll.pitch

def inertia625 (roll : Design) (radius : Nat) :=
  375000 * roll.core ^ 3 + 11781 * (radius ^ 4 - roll.core ^ 4)

def pullOK (roll : Design) (radius : Nat) : Bool :=
  1100000 * 625 * roll.brake * radius + 6 * roll.inertia625 radius ≤
    min (3000 * roll.gauge) 880000 * 625 * radius ^ 2

def coast (roll : Design) : Nat × Nat :=
  let inner := roll.inertia625 roll.core
  let full := roll.inertia625 roll.outer
  let scale := 625 * 5000 * roll.brake
  if inner * roll.outer ≤ full * roll.core then (full, scale * roll.outer)
  else (inner, scale * roll.core)

def feasible (roll : Design) : Bool :=
  6 * roll.gauge ≤ 1650 && 24000 ≤ roll.usable &&
    roll.pullOK roll.core && roll.pullOK roll.outer &&
    roll.coast.1 ≤ roll.pitch * roll.coast.2

def request300 (pitch : Nat) :=
  pitch * ((List.range 6).map fun index => 480 - max 180 (index * pitch)).sum

def weighted (roll : Design) (num den : Nat) : Nat × Nat :=
  let mass := 375000 * roll.core + 23562 * (roll.outer ^ 2 - roll.core ^ 2)
  let drift := roll.coast
  (mass * (request300 roll.pitch * drift.2 * den + 300 * num * drift.1),
    625 * 300 * roll.usable * drift.2 * den)

def cost (roll : Design) := roll.weighted 1 4

end Design

def best : Design := ⟨16, 48, 200, 80, 6⟩

def compact : Design := ⟨16, 44, 200, 80, 6⟩

def runnerUp : Design := ⟨20, 52, 200, 80, 8⟩

def betweenSizes : Design := { best with outer := 50 }

def compares (left right : Design) (num den : Nat) : Bool :=
  let first := left.weighted num den
  let second := right.weighted num den
  first.1 * second.2 ≤ second.1 * first.2

def breakpoint (roll : Design) : Bool :=
  !roll.feasible || (compares best roll 0 1 && compares compact roll 1 1 &&
    compares best roll 25509752812500 37615809744067 &&
    compares compact roll 25509752812500 37615809744067)

set_option maxHeartbeats 0 in
set_option maxRecDepth 12000 in
theorem weight_endpoints : compact ∈ catalogue ∧ compact.feasible = true ∧
    catalogue.all breakpoint = true := by decide +kernel

def certified (roll : Design) : Bool :=
  !roll.feasible || (0 < roll.cost.2 && (roll == best ||
    best.cost.1 * roll.cost.2 < roll.cost.1 * best.cost.2))

set_option maxHeartbeats 0 in
set_option maxRecDepth 12000 in
theorem exhaustive : catalogue.all certified = true := by decide +kernel

set_option maxHeartbeats 0 in
set_option maxRecDepth 12000 in
theorem counts : catalogue.length = 2835 ∧ (catalogue.filter Design.feasible).length = 293 := by
  decide +kernel

theorem best_valid : best ∈ catalogue ∧ best.feasible = true ∧ 0 < best.cost.2 := by
  decide +kernel

set_option maxHeartbeats 0 in
set_option maxRecDepth 12000 in
theorem ranking : runnerUp ∈ catalogue ∧ runnerUp ≠ best ∧ runnerUp.feasible = true ∧
    betweenSizes ∉ catalogue ∧ betweenSizes.feasible = true ∧
    catalogue.all (fun roll => !roll.feasible || roll == best || compares runnerUp roll 1 4) = true := by
  decide +kernel

theorem unique_best (roll : Design) (listed : roll ∈ catalogue)
    (valid : roll.feasible = true) (other : roll ≠ best) :
    0 < roll.cost.2 ∧ best.cost.1 * roll.cost.2 < roll.cost.1 * best.cost.2 := by
  have check := List.all_eq_true.mp exhaustive roll listed
  simpa [certified, valid, other] using check

end Roll
