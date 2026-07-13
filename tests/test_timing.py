"""Unit tests for scanner.timing."""

from __future__ import annotations

import unittest

from scanner.timing import TIMING_PROFILES, get_timing_profile


class TestGetTimingProfile(unittest.TestCase):
    """Tests for get_timing_profile."""

    def test_all_six_levels_exist(self) -> None:
        self.assertEqual(len(TIMING_PROFILES), 6)

    def test_paranoid_is_slowest_and_most_restrictive(self) -> None:
        profile = get_timing_profile(0)
        self.assertEqual(profile.name, "paranoid")
        self.assertEqual(profile.max_threads, 1)
        self.assertGreater(profile.delay_seconds, 0)

    def test_insane_has_no_delay(self) -> None:
        profile = get_timing_profile(5)
        self.assertEqual(profile.name, "insane")
        self.assertEqual(profile.delay_seconds, 0.0)

    def test_normal_is_balanced_default(self) -> None:
        profile = get_timing_profile(3)
        self.assertEqual(profile.name, "normal")

    def test_invalid_level_raises(self) -> None:
        with self.assertRaises(ValueError):
            get_timing_profile(9)

    def test_thread_ceiling_increases_with_level(self) -> None:
        thread_counts = [get_timing_profile(level).max_threads for level in range(6)]
        self.assertEqual(thread_counts, sorted(thread_counts))


if __name__ == "__main__":
    unittest.main()
