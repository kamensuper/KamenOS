"""Post-build check for make check. Compare the printed appendix's figure,
pitch-only result and radius table with the study's comparison export.
"""

import csv
from fractions import Fraction
from pathlib import Path
import subprocess
import unittest


class AppendixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paper = subprocess.check_output(['pdftotext', '-layout', 'out/paper.pdf', '-'], encoding='utf-8')
        cls.appendix = ' '.join(paper.split()).partition('Why does the winner look like a normal roll?')[2]
        with Path('out/comparison.csv').open(newline='') as source:
            cls.rows = {row['case']: row for row in csv.DictReader(source)}

    def test_pitch_comparison(self):
        longer, winner = self.rows['pitch only'], self.rows['winner']
        for row in (longer, winner):
            length = 4 * Fraction(row['pitch'])
            self.assertIn(f'4 sheets / {length} mm', self.appendix)
            self.assertIn(f'+{length - 300} mm', self.appendix)
        saving = 1 - Fraction(winner['exact_mg']) / Fraction(longer['exact_mg'])
        self.assertIn(f'({float(saving):.2%})', self.appendix)
        self.assertIn('not measured savings versus Tork', self.appendix)

    def test_radius_table(self):
        for case in ('radius 44', 'winner', 'radius 50', 'radius 52'):
            with self.subTest(case=case):
                row = self.rows[case]
                values = (f"{row['outer']} {int(row['usable_mm']) / 1000:.2f} "
                          f"{float(row['coast_mm']):.2f} {float(Fraction(row['exact_mg'])):,.2f}")
                self.assertIn(values, self.appendix)
                if row['feasible'] == 'False':
                    self.assertIn(f"{values} Fails {row['pitch']} mm coast limit", self.appendix)


if __name__ == '__main__':
    unittest.main()
