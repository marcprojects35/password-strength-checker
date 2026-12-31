import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from password_strength_checker import analyze, normalize  # noqa: E402

SCRIPT = Path(__file__).resolve().parent.parent / "password_strength_checker.py"


class TestAnalyze(unittest.TestCase):
    def test_common_password_is_very_weak(self):
        report = analyze("senha123")
        self.assertEqual(report.level, "muito fraca")
        self.assertTrue(any(f.code == "common" for f in report.findings))

    def test_leetspeak_and_year_do_not_save_common_word(self):
        report = analyze("P@ssw0rd2024!")
        codes = {f.code for f in report.findings}
        self.assertIn("common", codes)
        self.assertIn("year", codes)
        # A conta ingênua diria forte; a efetiva, não.
        self.assertGreater(report.base_entropy_bits, 70)
        self.assertLess(report.effective_entropy_bits, 40)

    def test_passphrase_beats_short_complex(self):
        passphrase = analyze("cavalo-bateria-grampo-correto-42")
        short = analyze("Tr0ub4dor&3")
        self.assertGreater(passphrase.score, short.score)
        self.assertIn(passphrase.level, ("forte", "muito forte"))

    def test_random_long_password_is_very_strong(self):
        report = analyze("xK9#mQ2$vL8!pR4&zN7@")
        self.assertEqual(report.level, "muito forte")
        self.assertGreaterEqual(report.score, 80)

    def test_sequence_and_keyboard_walk_are_penalized(self):
        report = analyze("qwertyuiop")
        self.assertTrue(any(f.code == "sequence" for f in report.findings))
        self.assertLess(report.effective_entropy_bits,
                        report.base_entropy_bits)

    def test_context_word_is_penalized(self):
        with_context = analyze("Marco!2026#uber", context=["marco"])
        without = analyze("Marco!2026#uber")
        self.assertTrue(any(f.code == "context"
                            for f in with_context.findings))
        self.assertLess(with_context.effective_entropy_bits,
                        without.effective_entropy_bits)

    def test_repeated_block_is_penalized(self):
        report = analyze("abcabcabcabc")
        self.assertTrue(any(f.code == "repeat-block"
                            for f in report.findings))

    def test_normalize_undoes_leetspeak(self):
        self.assertEqual(normalize("P@ssw0rd"), "password")

    def test_empty_password_raises(self):
        with self.assertRaises(ValueError):
            analyze("")


class TestCli(unittest.TestCase):
    def run_cli(self, password, *extra):
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--stdin", *extra],
            input=password + "\n", capture_output=True, text=True)

    def test_weak_password_exits_1_and_never_echoes(self):
        result = self.run_cli("senha123")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("senha123", result.stdout)

    def test_strong_password_exits_0_json_without_password(self):
        secret = "cavalo-bateria-grampo-correto-42"
        result = self.run_cli(secret, "--json")
        self.assertEqual(result.returncode, 0)
        self.assertNotIn(secret, result.stdout)
        data = json.loads(result.stdout)
        self.assertGreaterEqual(data["score"], 60)
        self.assertIn("offline, hash rápido em GPU (10 bilhões/s)",
                      data["crack_times"])

    def test_env_input(self):
        env = {**os.environ, "MINHA_SENHA": "xK9#mQ2$vL8!pR4&zN7@"}
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--env", "MINHA_SENHA"],
            capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
