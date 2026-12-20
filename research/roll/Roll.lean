import Roll.Mechanics
import Roll.Catalogue

/-! Entry point for the study. Converts the kernel-checked cross products into
strict real inequalities between mass scores for every feasible rival. -/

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

end Roll
