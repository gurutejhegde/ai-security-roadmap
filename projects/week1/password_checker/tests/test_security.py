import unittest
import time
from core.entropy import calculate_shannon_entropy, calculate_pool_size
from core.analyzer import audit_password, detect_keyboard_patterns, detect_sequences, detect_repetitions, detect_template
from core.generator import generate_random_password, generate_passphrase

class TestSecurePassAI(unittest.TestCase):
    
    def test_empty_password(self):
        """
        Verify empty password handles gracefully and returns a zero score report.
        """
        report = audit_password("")
        self.assertEqual(report.raw_password_len, 0)
        self.assertEqual(report.score, 0)
        self.assertEqual(report.raw_entropy, 0.0)
        self.assertEqual(report.effective_entropy, 0.0)
        self.assertIn("Password is empty", report.warnings)
        
    def test_newline_and_whitespace_sanitization(self):
        """
        Verify that newlines are sanitized but valid whitespaces are preserved.
        """
        # Test trailing newline
        report1 = audit_password("admin123\n")
        self.assertEqual(report1.raw_password_len, 8)  # Should strip '\n'
        
        # Test spaces (spaces are valid characters and should be preserved)
        report2 = audit_password("hello world")
        self.assertEqual(report2.raw_password_len, 11)  # Length is preserved
        self.assertFalse(any("empty" in w.lower() for w in report2.warnings))

    def test_unicode_passwords(self):
        """
        Verify that unicode (Russian, Chinese, etc.) characters are processed correctly.
        """
        # Cyrillic password
        report_cyrillic = audit_password("пароль123")
        self.assertTrue(report_cyrillic.raw_password_len >= 9)
        self.assertGreater(report_cyrillic.raw_entropy, 0)
        
        # Chinese password
        report_chinese = audit_password("密码123")
        self.assertTrue(report_chinese.raw_password_len >= 5)
        self.assertGreater(report_chinese.raw_entropy, 0)

    def test_extremely_long_password(self):
        """
        Verify that extremely long passwords (length = 500) do not cause hangs or crashes
        and execute efficiently.
        """
        long_pwd = "a" * 500
        
        start_time = time.time()
        report = audit_password(long_pwd)
        end_time = time.time()
        
        elapsed = end_time - start_time
        
        # Ensure it returns in less than 1.5 seconds (prevents regex backtracks or heavy substring scans)
        self.assertLess(elapsed, 1.5)
        self.assertEqual(report.raw_password_len, 500)
        self.assertGreater(report.raw_entropy, 0.0)
        
    def test_pattern_detection(self):
        """
        Verify detection of keyboard walks, sequences, repetitions, and templates.
        """
        # Keyboard walk
        kb_matches = detect_keyboard_patterns("qwerty")
        self.assertTrue(len(kb_matches) > 0)
        self.assertEqual(kb_matches[0][2].lower(), "qwerty")
        
        # Numerical sequence
        seq_matches = detect_sequences("abc123xyz")
        self.assertEqual(len(seq_matches), 3)  # Should detect "abc", "123", and "xyz"
        
        # Repetition
        rep_matches = detect_repetitions("111aaa!!!")
        self.assertEqual(len(rep_matches), 3)  # Should detect "111", "aaa", and "!!!"
        
        # Template
        has_tpl, tpl_type = detect_template("Gurutej@123")
        self.assertTrue(has_tpl)
        self.assertEqual(tpl_type, "Word + Symbol + Numbers")

    def test_entropy_calibrations(self):
        """
        Verify raw and effective entropy formulas.
        """
        # For 'password123', the effective entropy must be penalized
        report = audit_password("password123")
        self.assertGreater(report.raw_entropy, report.effective_entropy)
        
        # A random password should maintain a close raw and effective entropy
        rand_pwd = "k$9P@m2Xz9!qR"
        report_rand = audit_password(rand_pwd)
        self.assertAlmostEqual(report_rand.raw_entropy, report_rand.effective_entropy, delta=5.0)

    def test_generators(self):
        """
        Verify password and passphrase generators conform to requested configurations.
        """
        # Random generator length
        pwd = generate_random_password(length=20)
        self.assertEqual(len(pwd), 20)
        
        # Passphrase word counts
        phrase = generate_passphrase(num_words=5, separator="-", add_number=False)
        words = phrase.split("-")
        self.assertEqual(len(words), 5)
        
        phrase_with_num = generate_passphrase(num_words=3, separator="-", add_number=True)
        parts = phrase_with_num.split("-")
        self.assertEqual(len(parts), 4)  # 3 words + 1 number
        self.assertTrue(parts[-1].isdigit())

if __name__ == "__main__":
    unittest.main()
