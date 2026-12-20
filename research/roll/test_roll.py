"""Regression checks for the independent implementations in the roll study.
Run unittest to check the design screen, plateau reduction and ODE solvers.
"""

import math
import unittest
from fractions import Fraction

from design import Design, catalogue, continuous, evaluate, frontier, loss_range, mean_request
from dynamics import coast_space, coast_time, sample
from study import cross_check


class RollTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = catalogue()
        cls.good = [row for row in cls.rows if row.feasible]
        cls.winner = cls.good[0]

    def test_exact_catalogue(self):
        self.assertEqual(len(set(row.design for row in self.rows)), 2835)
        self.assertEqual(len(self.good), 293)
        self.assertEqual(self.winner.design, Design(16, 48, 200, 80, 6))
        self.assertEqual(self.winner.score, Fraction(51073853034688, 49072265625))
        self.assertGreater(self.good[1].score, self.winner.score)
        self.assertEqual(self.winner.usable, 402 * 80)
        self.assertEqual(self.winner.pull, Fraction(4701, 8000))

    def test_preferences(self):
        self.assertEqual(loss_range(self.good, self.winner),
                         (0, Fraction(25509752812500, 37615809744067)))
        self.assertEqual(len(frontier(self.good)), 47)
        for pitch in range(80, 121):
            midpoint = sum(pitch * math.ceil((index + .5) / pitch) for index in range(180, 480))
            self.assertEqual(mean_request(pitch, 180, 480), Fraction(midpoint, 300))

    def test_continuous(self):
        winner = min(continuous(), key=lambda row: row.score)
        self.assertAlmostEqual(winner.design.outer, 54.967898125)
        self.assertAlmostEqual(winner.pull, float(winner.gate))
        self.assertAlmostEqual(winner.score, 1016.897159507)
        self.assertEqual(winner.usable, 543 * 80)
        self.assertLess(winner.score, self.winner.score)

    def test_endpoint_screen(self):
        for row in self.rows:
            roll = row.design
            for step in range(21):
                radius = roll.core + step * (roll.outer - roll.core) / 20
                moment = 600 * roll.core**3 + 18.8496 * (radius**4 - roll.core**4)
                pull = 1.25 * (1.1 * roll.brake / radius + 6e-6 * moment / radius**2)
                self.assertLessEqual(pull, float(row.pull) + 1e-12)
                self.assertLessEqual(moment / (5000 * radius * roll.brake), float(row.coast) + 1e-10)

    def test_independent_integrators(self):
        checks = cross_check(self.winner.design)
        self.assertTrue(any(row['empty'] for row in checks))
        self.assertTrue(any(not row['empty'] for row in checks))
        for row in checks:
            self.assertLess(row['difference_m'], 1e-9)
            self.assertLessEqual(row['space_m'], row['bound_m'])
        for row in self.good[::13]:
            roll = row.design
            start = roll.outer / 1000
            spatial, bound = coast_space(roll, start, .6, .9)
            self.assertLessEqual(bound * 1000, float(evaluate(roll).coast))
            self.assertAlmostEqual(spatial, coast_time(roll, start, .6, .9)[1], places=9)

    def test_synthetic(self):
        safe = sample(self.winner.design, size=2048)
        stress = sample(self.winner.design, size=2048, stress=True)
        self.assertEqual((safe['over'], safe['unsafe']), (0, 0))
        self.assertGreater(stress['over'], 0)
