import Roll.Mechanics
import Roll.Catalogue

/-! Entry point for the study. `optimum` orders real mass scores, `margin`
quantifies the smallest gap, and `off_grid` refutes unrestricted optimality. -/

namespace Roll

noncomputable def score (roll : Design) : ℝ := (roll.cost.1 : ℝ) / (roll.cost.2 : ℝ)

theorem optimum : best ∈ catalogue ∧ best.feasible = true ∧
    ∀ roll ∈ catalogue, roll.feasible = true → roll ≠ best → score best < score roll := by
  refine ⟨best_valid.1, best_valid.2.1, ?_⟩
  intro roll listed valid other
  obtain ⟨positive, cheaper⟩ := unique_best roll listed valid other
  have bestPos : (0 : ℝ) < best.cost.2 := by exact_mod_cast best_valid.2.2
  have otherPos : (0 : ℝ) < roll.cost.2 := by exact_mod_cast positive
  exact (div_lt_div_iff₀ bestPos otherPos).mpr (by exact_mod_cast cheaper)

theorem exact_score (roll : Design) (num den : ℕ) (positive : 0 < roll.cost.2)
    (denPos : 0 < den) (same : roll.cost.1 * den = num * roll.cost.2) :
    score roll = (num : ℝ) / den := by
  have costPos : (0 : ℝ) < roll.cost.2 := by exact_mod_cast positive
  have denReal : (0 : ℝ) < den := by exact_mod_cast denPos
  exact (div_eq_div_iff costPos.ne' denReal.ne').mpr (by exact_mod_cast same)

theorem best_score : score best = 51073853034688 / 49072265625 := by
  simpa using exact_score best 51073853034688 49072265625 best_valid.2.2
    (by decide) (by decide +kernel)

theorem margin (roll : Design) (listed : roll ∈ catalogue)
    (valid : roll.feasible = true) (other : roll ≠ best) :
    score best + 1117 / 100 < score runnerUp ∧ score runnerUp ≤ score roll := by
  have check := List.all_eq_true.mp ranking.2.2.2.2.2 roll listed
  have bound : runnerUp.cost.1 * roll.cost.2 ≤ roll.cost.1 * runnerUp.cost.2 := by
    simpa [valid, other, compares, Design.cost] using check
  have runnerPos : 0 < runnerUp.cost.2 := by decide +kernel
  have rollPos := (unique_best roll listed valid other).1
  constructor
  · rw [best_score, exact_score runnerUp 7545557361035337 7172851562500 runnerPos
      (by decide) (by decide +kernel)]
    norm_num
  · have left : (0 : ℝ) < runnerUp.cost.2 := by exact_mod_cast runnerPos
    have right : (0 : ℝ) < roll.cost.2 := by exact_mod_cast rollPos
    exact (div_le_div_iff₀ left right).mpr (by exact_mod_cast bound)

theorem off_grid : betweenSizes ∉ catalogue ∧ betweenSizes.feasible = true ∧
    score betweenSizes < score best := by
  refine ⟨ranking.2.2.2.1, ranking.2.2.2.2.1, ?_⟩
  rw [best_score, exact_score betweenSizes 222981231845310003 214843750000000
    (by decide +kernel) (by decide) (by decide +kernel)]
  norm_num

end Roll
