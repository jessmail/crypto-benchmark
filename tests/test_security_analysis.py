#!/usr/bin/env python3
"""
Unit tests for the security analysis module.

Author: Jalal Essmail
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.security_analysis import (
    SecurityProfile,
    get_security_profiles,
    generate_comparison_matrix,
)


class TestSecurityProfiles(unittest.TestCase):
    """Tests for security profile data integrity."""

    def setUp(self) -> None:
        self.profiles = get_security_profiles()

    def test_seven_algorithms(self) -> None:
        self.assertEqual(len(self.profiles), 7)

    def test_expected_algorithms_present(self) -> None:
        names = {p.name for p in self.profiles}
        expected = {"SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-512", "BLAKE2b", "BLAKE2s"}
        self.assertEqual(names, expected)

    def test_collision_resistance_at_least_128(self) -> None:
        for p in self.profiles:
            with self.subTest(name=p.name):
                self.assertGreaterEqual(p.collision_resistance_bits, 128)

    def test_preimage_resistance_at_least_output_bits(self) -> None:
        for p in self.profiles:
            with self.subTest(name=p.name):
                self.assertGreaterEqual(p.preimage_resistance_bits, p.output_bits)

    def test_collision_resistance_is_half_output(self) -> None:
        """Birthday bound: collision resistance = output_bits / 2."""
        for p in self.profiles:
            with self.subTest(name=p.name):
                self.assertEqual(p.collision_resistance_bits, p.output_bits // 2)

    def test_sha2_family(self) -> None:
        sha2 = [p for p in self.profiles if p.family == "SHA-2"]
        self.assertEqual(len(sha2), 3)
        for p in sha2:
            self.assertEqual(p.construction, "Merkle-Damgard")
            self.assertTrue(p.nist_approved)

    def test_sha3_family(self) -> None:
        sha3 = [p for p in self.profiles if p.family == "SHA-3"]
        self.assertEqual(len(sha3), 2)
        for p in sha3:
            self.assertIn("Sponge", p.construction)
            self.assertTrue(p.nist_approved)
            self.assertFalse(p.length_extension_vulnerable)

    def test_blake2_family(self) -> None:
        blake2 = [p for p in self.profiles if p.family == "BLAKE2"]
        self.assertEqual(len(blake2), 2)
        for p in blake2:
            self.assertIn("HAIFA", p.construction)
            self.assertFalse(p.nist_approved)
            self.assertFalse(p.length_extension_vulnerable)

    def test_sha256_length_extension(self) -> None:
        sha256 = next(p for p in self.profiles if p.name == "SHA-256")
        self.assertTrue(sha256.length_extension_vulnerable)

    def test_sha384_not_length_extension(self) -> None:
        """SHA-384 is truncated from SHA-512, so not vulnerable."""
        sha384 = next(p for p in self.profiles if p.name == "SHA-384")
        self.assertFalse(sha384.length_extension_vulnerable)

    def test_quantum_collision_less_than_classical(self) -> None:
        for p in self.profiles:
            with self.subTest(name=p.name):
                self.assertLess(
                    p.quantum_collision_bits,
                    p.collision_resistance_bits,
                )

    def test_quantum_preimage_less_than_classical(self) -> None:
        for p in self.profiles:
            with self.subTest(name=p.name):
                self.assertLess(
                    p.quantum_preimage_bits,
                    p.preimage_resistance_bits,
                )

    def test_all_have_notes(self) -> None:
        for p in self.profiles:
            with self.subTest(name=p.name):
                self.assertGreater(len(p.notes), 0)

    def test_output_bits_valid(self) -> None:
        valid_sizes = {256, 384, 512}
        for p in self.profiles:
            with self.subTest(name=p.name):
                self.assertIn(p.output_bits, valid_sizes)


class TestComparisonMatrix(unittest.TestCase):
    """Tests for the comparison matrix generator."""

    def setUp(self) -> None:
        self.matrix = generate_comparison_matrix()

    def test_has_required_keys(self) -> None:
        self.assertIn("algorithms", self.matrix)
        self.assertIn("comparison", self.matrix)
        self.assertIn("recommendations", self.matrix)

    def test_seven_algorithms_in_matrix(self) -> None:
        self.assertEqual(len(self.matrix["algorithms"]), 7)

    def test_comparison_categories(self) -> None:
        comp = self.matrix["comparison"]
        expected_keys = {
            "collision_resistance",
            "preimage_resistance",
            "length_extension_safe",
            "nist_approved",
            "quantum_collision_resistance",
            "construction_type",
        }
        self.assertEqual(set(comp.keys()), expected_keys)

    def test_recommendations_present(self) -> None:
        recs = self.matrix["recommendations"]
        self.assertIn("compliance_critical", recs)
        self.assertIn("maximum_security", recs)
        self.assertIn("maximum_performance", recs)
        self.assertIn("embedded_32bit", recs)

    def test_nist_approved_consistent(self) -> None:
        nist_map = self.matrix["comparison"]["nist_approved"]
        self.assertTrue(nist_map["SHA-256"])
        self.assertTrue(nist_map["SHA3-256"])
        self.assertFalse(nist_map["BLAKE2b"])
        self.assertFalse(nist_map["BLAKE2s"])


class TestSecurityProfileSerialization(unittest.TestCase):
    """Tests for to_dict serialization."""

    def test_to_dict_has_all_fields(self) -> None:
        profiles = get_security_profiles()
        for p in profiles:
            d = p.to_dict()
            with self.subTest(name=p.name):
                self.assertIn("name", d)
                self.assertIn("family", d)
                self.assertIn("output_bits", d)
                self.assertIn("construction", d)
                self.assertIn("collision_resistance_bits", d)
                self.assertIn("nist_approved", d)
                self.assertIn("quantum_collision_bits", d)
                self.assertIn("notes", d)

    def test_to_dict_values_match(self) -> None:
        p = get_security_profiles()[0]  # SHA-256
        d = p.to_dict()
        self.assertEqual(d["name"], p.name)
        self.assertEqual(d["output_bits"], p.output_bits)
        self.assertEqual(d["nist_approved"], p.nist_approved)


if __name__ == "__main__":
    unittest.main()
