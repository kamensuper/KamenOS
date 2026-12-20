import Mathlib.Analysis.Convex.Mul
import Mathlib.Analysis.Convex.Jensen
import Mathlib.Analysis.Calculus.Deriv.MeanValue
import Mathlib.Analysis.Calculus.Deriv.Pow
import Mathlib.Tactic.FieldSimp
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Positivity
import Mathlib.Tactic.Ring

/-! Continuous results for the roll study. The balance laws are hypotheses, not
axioms. `coast_bound` bounds travel, and the endpoint theorems remove fill level
from the robust design problem. All quantities use consistent units. -/

namespace Roll
open Set

theorem capacity {areaFactor gauge core radius length : ℝ} (positive : 0 < gauge)
    (packing : gauge * length = areaFactor * (radius ^ 2 - core ^ 2)) :
    length = areaFactor * (radius ^ 2 - core ^ 2) / gauge := by
  rw [eq_div_iff positive.ne', mul_comm, packing]

def inertia (density offset radius : ℝ) := density * radius ^ 4 + offset

theorem annulus {density offset core radius : ℝ} :
    density * core ^ 4 + offset +
        (2 * density * (radius ^ 2 - core ^ 2)) * (radius ^ 2 + core ^ 2) / 2 =
      inertia density offset radius := by unfold inertia; ring

theorem inertia_slope {density offset loss point : ℝ} {radius : ℝ → ℝ}
    (slope : HasDerivAt radius loss point) :
    HasDerivAt (fun pos => inertia density offset (radius pos))
      (4 * density * radius point ^ 3 * loss) point := by
  convert ((slope.pow 4).const_mul density).add_const offset using 1
  norm_num; ring

theorem flux_balance {massRate radius moment momentRate spin alpha applied brake : ℝ}
    (outflow : momentRate = -massRate * radius ^ 2)
    (balance : momentRate * spin + moment * alpha =
      radius * applied - brake - massRate * radius ^ 2 * spin) :
    moment * alpha = radius * applied - brake := by
  rw [outflow] at balance
  linarith

theorem pull_force {moment radius applied brake accel loss speed alpha : ℝ}
    (positive : 0 < radius) (torque : moment * alpha = radius * applied - brake)
    (kinematics : accel = -loss * speed / radius * (speed / radius) + radius * alpha) :
    applied = brake / radius + (accel + loss * speed ^ 2 / radius ^ 2) *
      moment / radius ^ 2 := by
  rw [kinematics]
  field_simp
  linear_combination -radius ^ 3 * torque

theorem product_bound {density offset radius full : ℝ} (packed : 0 ≤ density)
    (hub : 0 ≤ offset) (positive : 0 < radius) (below : radius ≤ full) :
    0 ≤ inertia density offset radius * radius ∧
    inertia density offset radius * radius ≤ inertia density offset full * full := by
  unfold inertia
  have grow := mul_le_mul_of_nonneg_left (pow_le_pow_left₀ positive.le below 4) packed
  exact ⟨by positivity, mul_le_mul (add_le_add grow le_rfl) below positive.le (by positivity)⟩

theorem coast_law {spin radius moment brake alpha : ℝ}
    (turning : 0 < spin) (positive : 0 < radius) (inertial : 0 < moment)
    (drag : moment * alpha = -brake) :
    2 * spin * alpha / (radius * spin) = -2 * brake / (moment * radius) := by
  field_simp
  linarith

theorem coast_bound {travel brake start speed : ℝ} {spinSq product : ℝ → ℝ}
    (motion : 0 < travel) (drag : 0 < brake) (positive : 0 < start)
    (initial : spinSq 0 = (speed / start) ^ 2) (final : 0 ≤ spinSq travel)
    (regular : ContinuousOn spinSq (Icc 0 travel))
    (law : ∀ pos ∈ Ioo 0 travel, HasDerivAt spinSq (-2 * brake / product pos) pos)
    (shrink : ∀ pos ∈ Ioo 0 travel, 0 < product pos ∧ product pos ≤ product 0) :
    travel ≤ (product 0 / start) * speed ^ 2 / (2 * brake * start) := by
  obtain ⟨pos, inside, slope⟩ := exists_hasDerivAt_eq_slope spinSq
    (fun distance => -2 * brake / product distance) motion regular law
  obtain ⟨nonzero, smaller⟩ := shrink pos inside
  rw [initial, sub_zero, div_eq_div_iff nonzero.ne' motion.ne'] at slope
  have limit : 2 * brake * travel ≤ (speed / start) ^ 2 * product 0 := by
    nlinarith only [slope, mul_nonneg final nonzero.le,
      mul_le_mul_of_nonneg_left smaller (sq_nonneg (speed / start))]
  field_simp at limit ⊢
  linarith

noncomputable def pull (density offset drag accel radius : ℝ) :=
  drag / radius + accel * inertia density offset radius / radius ^ 2

theorem pull_endpoint {density offset drag accel core full radius : ℝ}
    (packed : 0 ≤ density) (hub : 0 ≤ offset) (resist : 0 ≤ drag) (drive : 0 ≤ accel)
    (positive : 0 < core) (inside : radius ∈ Icc core full) :
    pull density offset drag accel radius ≤
      max (pull density offset drag accel core) (pull density offset drag accel full) := by
  have shape : ConvexOn ℝ (Ioi 0) (pull density offset drag accel) := by
    have form := ((convexOn_zpow (𝕜 := ℝ) (-1)).smul resist).add
      (((convexOn_zpow (𝕜 := ℝ) 2).smul (mul_nonneg drive packed)).add
       ((convexOn_zpow (𝕜 := ℝ) (-2)).smul (mul_nonneg drive hub)))
    refine form.congr ?_
    intro point greater
    change 0 < point at greater
    norm_num [pull, inertia, smul_eq_mul, zpow_neg]
    field_simp
  exact shape.le_max_of_mem_Icc positive (positive.trans_le (inside.1.trans inside.2)) inside

theorem coast_endpoint {density offset core full radius : ℝ}
    (packed : 0 ≤ density) (hub : 0 ≤ offset) (positive : 0 < core)
    (inside : radius ∈ Icc core full) :
    inertia density offset radius / radius ≤
      max (inertia density offset core / core) (inertia density offset full / full) := by
  have shape : ConvexOn ℝ (Ioi 0) (fun point => inertia density offset point / point) := by
    have form := ((convexOn_zpow (𝕜 := ℝ) 3).smul packed).add
      ((convexOn_zpow (𝕜 := ℝ) (-1)).smul hub)
    refine form.congr ?_
    intro point greater
    change 0 < point at greater
    norm_num [inertia, smul_eq_mul, zpow_neg]
    field_simp
  exact shape.le_max_of_mem_Icc positive (positive.trans_le (inside.1.trans inside.2)) inside

theorem brake_window {energy allowance effort slope limit brake : ℝ}
    (budget : 0 < allowance) (rate : 0 < slope) (positive : 0 < brake) :
    (energy / brake ≤ allowance ∧ slope * brake + effort ≤ limit) ↔
    (energy / allowance ≤ brake ∧ brake ≤ (limit - effort) / slope) := by
  rw [div_le_iff₀ positive, div_le_iff₀ budget, le_div_iff₀ rate, mul_comm allowance,
    mul_comm slope, le_sub_iff_add_le]

theorem weight_interpolation {base slope rivalBase rivalSlope lower upper weight : ℝ}
    (left : base + lower * slope ≤ rivalBase + lower * rivalSlope)
    (right : base + upper * slope ≤ rivalBase + upper * rivalSlope)
    (inside : weight ∈ Icc lower upper) :
    base + weight * slope ≤ rivalBase + weight * rivalSlope := by
  rcases le_total slope rivalSlope with slower | faster
  · nlinarith only [left, mul_nonneg (sub_nonneg.mpr inside.1) (sub_nonneg.mpr slower)]
  · nlinarith only [right, mul_nonneg (sub_nonneg.mpr inside.2) (sub_nonneg.mpr faster)]

theorem plateau_order {smallMass largeMass early late request loss usable : ℝ}
    (mass : 0 < smallMass) (grow : smallMass < largeMass) (travel : 0 ≤ early)
    (coast : early ≤ late) (need : 0 < request) (discard : 0 ≤ loss) (capacity : 0 < usable) :
    smallMass * (request + loss * early) / usable <
      largeMass * (request + loss * late) / usable := by
  apply div_lt_div_of_pos_right _ capacity
  exact (mul_lt_mul_of_pos_right grow (by positivity : 0 < request + loss * early)).trans_le
    (mul_le_mul_of_nonneg_left (add_le_add le_rfl (mul_le_mul_of_nonneg_left coast discard))
      (mass.trans grow).le)

end Roll
