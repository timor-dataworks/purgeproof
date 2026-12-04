"""Unit tests for Iceberg truncate(N) Unicode bounds matching and subject hashing."""

from __future__ import annotations

import unittest

from purgeproof.matcher import (
    bound_leaks_truncated_subject,
    iceberg_truncate_lower,
    iceberg_truncate_upper,
    string_may_exist_in_iceberg_bounds,
    subject_set_digest_hex,
)


class TestMatcher(unittest.TestCase):
    def test_iceberg_truncate16_matches_and_detects_leaked_bounds(self) -> None:
        email = "anna.mueller.test001@example.invalid"
        lb = iceberg_truncate_lower(email, 16)
        ub = iceberg_truncate_upper(email, 16)

        self.assertEqual(lb, "anna.mueller.tes")
        self.assertEqual(ub, "anna.mueller.tet")
        self.assertTrue(string_may_exist_in_iceberg_bounds(email, lb, ub))
        self.assertTrue(bound_leaks_truncated_subject(email, lb, 16))
        self.assertTrue(bound_leaks_truncated_subject(email, ub or "", 16))
        self.assertFalse(string_may_exist_in_iceberg_bounds("zoe.schmidt@example.invalid", lb, ub))

    def test_missing_bounds_never_cause_false_negatives(self) -> None:
        self.assertTrue(string_may_exist_in_iceberg_bounds("user@example.invalid", None, None))

    def test_subject_set_digest_is_order_independent(self) -> None:
        a = subject_set_digest_hex(["b@example.invalid", "a@example.invalid"])
        b = subject_set_digest_hex(["a@example.invalid", "b@example.invalid"])
        self.assertEqual(a, b)
        self.assertEqual(len(a), 64)


if __name__ == "__main__":
    unittest.main()
