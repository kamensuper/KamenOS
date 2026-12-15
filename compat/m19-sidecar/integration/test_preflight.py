"""Negative-only host checks. No replacement Firefox files or emulator."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import preflight


class GateTests(unittest.TestCase):
    def test_pinned_verifier(self):
        module = preflight.pinned_verifier()
        self.assertEqual(len(module.LAUNCHER_CLOSURE), 5)
        self.assertNotIn("xul.dll", module.LAUNCHER_CLOSURE)
        self.assertEqual(module.XUL, "f03eff796427769e02711488eae56fb7fd45a82f408ac84ef013ff79f9f19a17")

    def test_untrusted_verifier_not_loaded(self):
        with patch.object(preflight, "VERIFIER", Path(__file__).resolve()):
            with self.assertRaisesRegex(ValueError, "pinned M18"):
                preflight.pinned_verifier()

    def test_explicit_blockers(self):
        with patch.object(preflight.shutil, "which", return_value=None):
            issues = preflight.check(None)
        self.assertIn("--release", issues[0])
        self.assertIn("missing replay tool: qemu-system-x86_64", issues)
        self.assertIn("missing replay tool: gpg", issues)
        self.assertIn("missing build tool: xorriso", issues)

    def test_incomplete_inputs(self):
        with tempfile.TemporaryDirectory() as td:
            empty = Path(td)
            issues = preflight.check(empty, empty / "absent.iso", empty)
            self.assertIn("SHA512SUMS.asc", issues[0])
            self.assertTrue(any("input verification failed" in issue for issue in issues))
            self.assertTrue(any("regular image" in issue for issue in issues))
            self.assertFalse(any("build tool" in issue for issue in issues))
            self.assertEqual(list(empty.iterdir()), [])

    def test_pairing(self):
        with self.assertRaisesRegex(ValueError, "--iso and --inputs"):
            preflight.check(None, Path("unused"))
        with self.assertRaisesRegex(ValueError, "--iso and --inputs"):
            preflight.check(None, inputs=Path("unused"))


if __name__ == "__main__":
    unittest.main()
