#!/usr/bin/env python3
"""
Unit tests for the benchmark module.

Author: Jalal Essmail
"""

import hashlib
import json
import sys
import unittest
from pathlib import Path

# Ensure project root is importable
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.benchmark import (
    ALGORITHMS,
    DISPLAY_NAMES,
    DATA_SIZES,
    AlgorithmResult,
    SingleRunResult,
    benchmark_single,
    run_benchmark,
    results_to_json,
)


class TestSingleRun(unittest.TestCase):
    """Tests for individual hash benchmark runs."""

    def test_sha256_produces_correct_digest(self) -> None:
        data = b"hello world"
        expected = hashlib.sha256(data).hexdigest()
        result = benchmark_single("sha256", data, track_memory=False)
        self.assertEqual(result.digest_hex, expected)

    def test_sha3_256_produces_correct_digest(self) -> None:
        data = b"test data for sha3"
        expected = hashlib.sha3_256(data).hexdigest()
        result = benchmark_single("sha3_256", data, track_memory=False)
        self.assertEqual(result.digest_hex, expected)

    def test_blake2b_produces_correct_digest(self) -> None:
        data = b"blake2b test"
        expected = hashlib.blake2b(data).hexdigest()
        result = benchmark_single("blake2b", data, track_memory=False)
        self.assertEqual(result.digest_hex, expected)

    def test_blake2s_produces_correct_digest(self) -> None:
        data = b"blake2s test"
        expected = hashlib.blake2s(data).hexdigest()
        result = benchmark_single("blake2s", data, track_memory=False)
        self.assertEqual(result.digest_hex, expected)

    def test_elapsed_time_is_positive(self) -> None:
        data = b"x" * 1024
        for algo in ALGORITHMS:
            with self.subTest(algo=algo):
                result = benchmark_single(algo, data, track_memory=False)
                self.assertGreater(result.elapsed_ns, 0)

    def test_memory_tracking(self) -> None:
        data = b"x" * 1024
        result = benchmark_single("sha256", data, track_memory=True)
        self.assertGreaterEqual(result.peak_memory_bytes, 0)

    def test_empty_data(self) -> None:
        data = b""
        for algo in ALGORITHMS:
            with self.subTest(algo=algo):
                result = benchmark_single(algo, data, track_memory=False)
                self.assertTrue(len(result.digest_hex) > 0)


class TestRunBenchmark(unittest.TestCase):
    """Tests for the full benchmark suite."""

    def test_returns_correct_number_of_results(self) -> None:
        small_sizes = {"1KB": 1024}
        results = run_benchmark(
            algorithms=["sha256", "blake2b"],
            data_sizes=small_sizes,
            iterations=5,
            track_memory=False,
            show_progress=False,
        )
        self.assertEqual(len(results), 2)  # 2 algos * 1 size

    def test_all_algorithms_run(self) -> None:
        small_sizes = {"1KB": 1024}
        results = run_benchmark(
            data_sizes=small_sizes,
            iterations=3,
            track_memory=False,
            show_progress=False,
        )
        algo_names = {r.algorithm for r in results}
        self.assertEqual(algo_names, set(ALGORITHMS))

    def test_iterations_are_recorded(self) -> None:
        results = run_benchmark(
            algorithms=["sha256"],
            data_sizes={"1KB": 1024},
            iterations=10,
            track_memory=False,
            show_progress=False,
        )
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].iterations, 10)
        self.assertEqual(len(results[0].times_ns), 10)


class TestAlgorithmResult(unittest.TestCase):
    """Tests for AlgorithmResult statistics."""

    def _make_result(self, times_ns: list[int]) -> AlgorithmResult:
        return AlgorithmResult(
            algorithm="sha256",
            display_name="SHA-256",
            data_size_label="1KB",
            data_size_bytes=1024,
            iterations=len(times_ns),
            times_ns=times_ns,
            peak_memory_bytes=[100] * len(times_ns),
        )

    def test_median(self) -> None:
        r = self._make_result([100, 200, 300])
        self.assertEqual(r.median_ns, 200)

    def test_mean(self) -> None:
        r = self._make_result([100, 200, 300])
        self.assertAlmostEqual(r.mean_ns, 200.0)

    def test_throughput_positive(self) -> None:
        r = self._make_result([1000] * 10)
        self.assertGreater(r.throughput_mbps, 0)

    def test_min_max(self) -> None:
        r = self._make_result([50, 100, 150])
        self.assertEqual(r.min_ns, 50)
        self.assertEqual(r.max_ns, 150)

    def test_to_dict(self) -> None:
        r = self._make_result([1000, 2000, 3000])
        d = r.to_dict()
        self.assertIn("algorithm", d)
        self.assertIn("median_ns", d)
        self.assertIn("throughput_mbps", d)
        self.assertEqual(d["algorithm"], "sha256")


class TestJsonSerialization(unittest.TestCase):
    """Tests for JSON output."""

    def test_valid_json(self) -> None:
        results = run_benchmark(
            algorithms=["sha256"],
            data_sizes={"1KB": 1024},
            iterations=3,
            track_memory=False,
            show_progress=False,
        )
        json_str = results_to_json(results)
        parsed = json.loads(json_str)
        self.assertIn("platform", parsed)
        self.assertIn("results", parsed)
        self.assertEqual(len(parsed["results"]), 1)


class TestDisplayNames(unittest.TestCase):
    """Tests for algorithm name mappings."""

    def test_all_algorithms_have_display_names(self) -> None:
        for algo in ALGORITHMS:
            self.assertIn(algo, DISPLAY_NAMES)

    def test_display_names_are_strings(self) -> None:
        for algo, name in DISPLAY_NAMES.items():
            self.assertIsInstance(name, str)
            self.assertTrue(len(name) > 0)


if __name__ == "__main__":
    unittest.main()
