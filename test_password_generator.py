import string
import unittest

from password_generator import (
    check_policy,
    entropy,
    generate,
    strength,
    strength_label,
)


class CommonWeakTests(unittest.TestCase):
    def test_known_weak_passwords_are_detected(self):
        from password_generator import COMMON_WEAK, is_common_weak

        for password in COMMON_WEAK:
            self.assertTrue(is_common_weak(password))

    def test_detection_ignores_case(self):
        from password_generator import is_common_weak

        self.assertTrue(is_common_weak("PaSsWoRd"))
        self.assertTrue(is_common_weak("QWERTY"))

    def test_strong_password_is_not_weak(self):
        from password_generator import is_common_weak

        self.assertFalse(is_common_weak("aB3!aB3!aB3!aB3!"))


class PasswordTests(unittest.TestCase):
    def test_default_length(self):
        self.assertEqual(len(generate()), 16)

    def test_requested_length(self):
        self.assertEqual(len(generate(40)), 40)

    def test_uses_every_enabled_character_set(self):
        password = generate(64, upper=True, lower=True, digits=True, symbols=True)
        self.assertTrue(any(char in string.ascii_lowercase for char in password))
        self.assertTrue(any(char in string.ascii_uppercase for char in password))
        self.assertTrue(any(char in string.digits for char in password))
        self.assertTrue(
            any(char not in string.ascii_letters + string.digits for char in password)
        )

    def test_rejects_short_passwords(self):
        with self.assertRaises(ValueError):
            generate(3)

    def test_rejects_empty_character_sets(self):
        with self.assertRaises(ValueError):
            generate(8, upper=False, lower=False, digits=False, symbols=False)

    def test_strength_increases_with_variety(self):
        self.assertLess(strength("aaaaaaaa"), strength("aA1!aA1!"))


class PinTests(unittest.TestCase):
    def test_default_length(self):
        from password_generator import generate_pin

        self.assertEqual(len(generate_pin()), 6)

    def test_custom_length(self):
        from password_generator import generate_pin

        self.assertEqual(len(generate_pin(10)), 10)

    def test_digits_only(self):
        from password_generator import generate_pin

        self.assertTrue(generate_pin(8).isdigit())

    def test_rejects_short_pin(self):
        from password_generator import generate_pin

        with self.assertRaises(ValueError):
            generate_pin(3)


class EntropyTests(unittest.TestCase):
    def test_empty_password_has_zero_entropy(self):
        self.assertEqual(entropy(""), 0.0)

    def test_lowercase_only_entropy(self):
        self.assertAlmostEqual(entropy("abcdefgh"), 37.6, places=1)

    def test_more_variety_increases_entropy(self):
        self.assertLess(entropy("abcdefgh"), entropy("aBcD1234"))

    def test_longer_password_beats_shorter(self):
        self.assertLess(entropy("abcdefgh"), entropy("abcdefghijklmnop"))


class StrengthLabelTests(unittest.TestCase):
    def test_empty_password_is_weak(self):
        self.assertEqual(strength_label(""), "weak")

    def test_low_entropy_is_weak(self):
        self.assertEqual(strength_label("abcdefgh"), "weak")

    def test_medium_entropy_is_strong(self):
        self.assertEqual(strength_label("abcdefghijkl"), "strong")

    def test_high_entropy_is_very_strong(self):
        self.assertEqual(strength_label("aB3!aB3!aB3!aB3!"), "very strong")

    def test_labels_are_ordered_by_entropy(self):
        passwords = ["abcdefgh", "abcdefghijkl", "aB3!aB3!aB3!aB3!"]
        labels = ["weak", "strong", "very strong"]
        entropies = [entropy(password) for password in passwords]
        self.assertEqual(entropies, sorted(entropies))
        self.assertEqual([strength_label(password) for password in passwords], labels)


class PassphraseTests(unittest.TestCase):
    def test_passphrase_word_count(self):
        from password_generator import generate_passphrase

        passphrase = generate_passphrase(words=5, separator="-", capitalize=False)
        self.assertEqual(len(passphrase.split("-")), 5)

    def test_passphrase_requires_three_words(self):
        from password_generator import generate_passphrase

        with self.assertRaises(ValueError):
            generate_passphrase(words=2)

    def test_passphrase_capitalizes_words(self):
        from password_generator import generate_passphrase

        for word in generate_passphrase(words=4, capitalize=True).split("-"):
            self.assertEqual(word, word.capitalize())


class PolicyTests(unittest.TestCase):
    def test_strong_password_passes(self):
        result = check_policy("aB3!aB3!aB3!")
        self.assertEqual(result["length"], 12)
        self.assertEqual(result["classes"], 4)
        self.assertTrue(result["long_enough"])
        self.assertTrue(result["enough_classes"])
        self.assertTrue(result["passed"])

    def test_short_password_fails(self):
        result = check_policy("aB3!")
        self.assertFalse(result["long_enough"])
        self.assertFalse(result["passed"])

    def test_few_classes_fails(self):
        result = check_policy("abcdefghijkl")
        self.assertEqual(result["classes"], 1)
        self.assertFalse(result["enough_classes"])
        self.assertFalse(result["passed"])

    def test_custom_thresholds(self):
        self.assertTrue(check_policy("aB3!", min_length=4, min_classes=4)["passed"])
        result = check_policy("aB3!", min_length=5, min_classes=2)
        self.assertFalse(result["long_enough"])
        self.assertTrue(result["enough_classes"])
        self.assertFalse(result["passed"])

    def test_common_weak_password_fails(self):
        result = check_policy("password", min_length=1, min_classes=1)
        self.assertTrue(result["long_enough"])
        self.assertTrue(result["enough_classes"])
        self.assertFalse(result["passed"])

    def test_invalid_thresholds(self):
        with self.assertRaises(ValueError):
            check_policy("aB3!aB3!aB3!", min_length=0)
        with self.assertRaises(ValueError):
            check_policy("aB3!aB3!aB3!", min_classes=0)
        with self.assertRaises(ValueError):
            check_policy("aB3!aB3!aB3!", min_classes=5)


class AssessTests(unittest.TestCase):
    def test_flags_common_password(self):
        from password_generator import assess

        result = assess("password")
        self.assertTrue(result["common"])
        self.assertEqual(result["label"], "weak")

    def test_empty_password(self):
        from password_generator import assess

        self.assertEqual(assess("")["entropy"], 0.0)


if __name__ == "__main__":
    unittest.main()
