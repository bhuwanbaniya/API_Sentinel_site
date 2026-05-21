"""Tests for the scan-profile presets."""
import unittest

from scanner.profiles import PROFILES, resolve_profile, list_profiles


class ProfileTests(unittest.TestCase):
    def test_known_profiles_exist(self):
        for name in ("passive", "quick", "standard", "deep"):
            self.assertIn(name, PROFILES)

    def test_resolve_returns_dict_with_all_required_keys(self):
        for name in PROFILES:
            opts = resolve_profile(name)
            # Every profile must define these so the scan engine knows what to run
            for key in ("debug", "auth", "bola", "injection", "ratelimit", "jwt",
                        "confidence_threshold"):
                self.assertIn(key, opts, f"{name} missing {key}")

    def test_unknown_profile_falls_back_to_standard(self):
        opts = resolve_profile("nonsense")
        std = resolve_profile("standard")
        self.assertEqual(opts, std)

    def test_overrides_apply(self):
        opts = resolve_profile("standard", overrides={"confidence_threshold": 99})
        self.assertEqual(opts["confidence_threshold"], 99)

    def test_passive_does_not_send_payloads(self):
        opts = resolve_profile("passive")
        for risky in ("injection", "bola", "xxe", "mass_assignment"):
            self.assertFalse(opts[risky], f"passive profile must not enable {risky}")

    def test_deep_enables_jwt_attacks(self):
        opts = resolve_profile("deep")
        self.assertTrue(opts.get("jwt_attacks"))

    def test_list_profiles_returns_descriptions(self):
        lst = list_profiles()
        self.assertEqual({name for name, _ in lst}, set(PROFILES.keys()))
        for _, desc in lst:
            self.assertTrue(desc, "every profile needs a description")


if __name__ == "__main__":
    unittest.main()
