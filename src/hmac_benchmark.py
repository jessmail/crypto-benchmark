#!/usr/bin/env python3
"""
HMAC and keyed hashing benchmark.

Compares HMAC-SHA256, HMAC-SHA3-256, and BLAKE2 keyed hashing performance.
Relevant for firmware signature verification and message authentication
in embedded systems.

Author: Jalal Essmail
"""

from __future__ import annotations

import hashlib
import hmac
import os
import statistics
import sys
import time
import tracemalloc
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

try:
    from rich.console import Console
    from rich.table import Table
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

HMAC_ALGORITHMS = [
    ("HMAC-SHA256", "sha256"),
    ("HMAC-SHA3-256", "sha3_256"),
    ("HMAC-SHA512", "sha512"),
    ("BLAKE2b-keyed", "blake2b"),
    ("BLAKE2s-keyed", "blake2s"),
]

DATA_SIZES: dict[str, int] = {
    "256B": 256,         # typical firmware block
    "1KB": 1_024,
    "4KB": 4_096,        # common flash page size
    "64KB": 65_536,      # typical firmware chunk
    "1MB": 1_048_576,    # full firmware image
}

DEFAULT_ITERATIONS: int = 100
KEY_SIZE: int = 32  # 256-bit key


# ---------------------------------------------------------------------------
# Result data class
# ---------------------------------------------------------------------------

@dataclass
class HmacResult:
    """Results for one HMAC algorithm at one data size."""
    algorithm: str
    data_size_label: str
    data_size_bytes: int
    iterations: int
    times_ns: list[int] = field(default_factory=list)
    peak_memory_bytes: list[int] = field(default_factory=list)
    mac_hex: str = ""

    @property
    def median_ns(self) -> float:
        return statistics.median(self.times_ns)

    @property
    def mean_ns(self) -> float:
        return statistics.mean(self.times_ns)

    @property
    def throughput_mbps(self) -> float:
        if self.median_ns == 0:
            return 0.0
        return (self.data_size_bytes / (1024 * 1024)) / (self.median_ns / 1e9)

    @property
    def median_memory_bytes(self) -> float:
        return statistics.median(self.peak_memory_bytes) if self.peak_memory_bytes else 0

    def to_dict(self) -> dict:
        return {
            "algorithm": self.algorithm,
            "data_size_label": self.data_size_label,
            "data_size_bytes": self.data_size_bytes,
            "iterations": self.iterations,
            "median_ns": self.median_ns,
            "mean_ns": self.mean_ns,
            "throughput_mbps": round(self.throughput_mbps, 2),
            "median_memory_bytes": self.median_memory_bytes,
            "mac_hex": self.mac_hex,
        }


# ---------------------------------------------------------------------------
# Benchmark functions
# ---------------------------------------------------------------------------

def _run_hmac(algo_hashlib: str, key: bytes, data: bytes) -> str:
    """Compute HMAC with the given hashlib algorithm."""
    return hmac.new(key, data, algo_hashlib).hexdigest()


def _run_blake2_keyed(variant: str, key: bytes, data: bytes) -> str:
    """Compute keyed BLAKE2 (native keyed mode, not HMAC)."""
    if variant == "blake2b":
        h = hashlib.blake2b(data, key=key)
    else:
        # BLAKE2s key max 32 bytes
        h = hashlib.blake2s(data, key=key[:32])
    return h.hexdigest()


def run_hmac_benchmark(
    iterations: int = DEFAULT_ITERATIONS,
    data_sizes: Optional[dict[str, int]] = None,
    track_memory: bool = True,
) -> list[HmacResult]:
    """
    Run the HMAC / keyed hashing benchmark suite.

    Returns list of HmacResult for each (algorithm, data_size) pair.
    """
    data_sizes = data_sizes or DATA_SIZES
    key = os.urandom(KEY_SIZE)
    test_data = {label: os.urandom(size) for label, size in data_sizes.items()}

    results: list[HmacResult] = []

    for display_name, algo in HMAC_ALGORITHMS:
        is_blake2 = algo.startswith("blake2")
        for label, size in data_sizes.items():
            data = test_data[label]
            hr = HmacResult(
                algorithm=display_name,
                data_size_label=label,
                data_size_bytes=size,
                iterations=iterations,
            )

            for _ in range(iterations):
                if track_memory:
                    tracemalloc.start()

                start = time.perf_counter_ns()
                if is_blake2:
                    mac = _run_blake2_keyed(algo, key, data)
                else:
                    mac = _run_hmac(algo, key, data)
                elapsed = time.perf_counter_ns() - start

                peak_mem = 0
                if track_memory:
                    _, peak_mem = tracemalloc.get_traced_memory()
                    tracemalloc.stop()

                hr.times_ns.append(elapsed)
                hr.peak_memory_bytes.append(peak_mem)

            hr.mac_hex = mac
            results.append(hr)

    return results


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------

def print_hmac_table(results: list[HmacResult]) -> None:
    """Print HMAC benchmark results."""
    if RICH_AVAILABLE:
        _print_rich_hmac(results)
    else:
        _print_plain_hmac(results)


def _print_rich_hmac(results: list[HmacResult]) -> None:
    console = Console()
    table = Table(
        title="HMAC / Keyed Hashing Benchmark",
        show_lines=True,
    )
    table.add_column("Algorithm", style="cyan", no_wrap=True)
    table.add_column("Data Size", style="green")
    table.add_column("Median (us)", justify="right")
    table.add_column("Throughput (MB/s)", justify="right", style="bold")
    table.add_column("Peak Mem (KB)", justify="right")

    for r in results:
        table.add_row(
            r.algorithm,
            r.data_size_label,
            f"{r.median_ns / 1e3:.1f}",
            f"{r.throughput_mbps:.1f}",
            f"{r.median_memory_bytes / 1024:.1f}",
        )
    console.print(table)


def _print_plain_hmac(results: list[HmacResult]) -> None:
    fmt = "{:<18} {:<8} {:>12} {:>10} {:>10}"
    print(fmt.format("Algorithm", "Size", "Median(us)", "MB/s", "Mem(KB)"))
    print("-" * 62)
    for r in results:
        print(fmt.format(
            r.algorithm,
            r.data_size_label,
            f"{r.median_ns / 1e3:.1f}",
            f"{r.throughput_mbps:.1f}",
            f"{r.median_memory_bytes / 1024:.1f}",
        ))


# ---------------------------------------------------------------------------
# Firmware verification analysis
# ---------------------------------------------------------------------------

def firmware_verification_analysis(results: list[HmacResult]) -> dict:
    """
    Analyze HMAC suitability for firmware signature verification.

    Considers typical firmware image sizes and calculates verification
    times for different scenarios.
    """
    # Pick the 1MB results as representative of firmware image hashing
    mb_results = [r for r in results if r.data_size_label == "1MB"]

    analysis = {
        "scenario": "Firmware image verification (1 MB image)",
        "algorithms": {},
    }

    for r in mb_results:
        verification_time_ms = r.median_ns / 1e6
        # Estimate for 4 MB firmware (linear scaling)
        time_4mb_ms = verification_time_ms * 4

        analysis["algorithms"][r.algorithm] = {
            "verification_time_1mb_ms": round(verification_time_ms, 2),
            "estimated_time_4mb_ms": round(time_4mb_ms, 2),
            "throughput_mbps": round(r.throughput_mbps, 2),
            "suitable_for_secure_boot": verification_time_ms < 100,  # < 100ms
            "suitable_for_ota_update": True,  # all are fast enough for OTA
        }

    return analysis


# ---------------------------------------------------------------------------
# Standalone
# ---------------------------------------------------------------------------

def main() -> None:
    print("=" * 60)
    print("  HMAC / Keyed Hashing Benchmark")
    print("  Jalal Essmail | Provadis Hochschule Frankfurt")
    print("=" * 60)
    print()

    iterations = DEFAULT_ITERATIONS
    if len(sys.argv) > 1:
        try:
            iterations = int(sys.argv[1])
        except ValueError:
            pass

    print(f"Running {iterations} iterations per configuration...")
    print()

    results = run_hmac_benchmark(iterations=iterations)
    print_hmac_table(results)

    print("\n--- Firmware Verification Analysis ---")
    analysis = firmware_verification_analysis(results)
    for algo, data in analysis["algorithms"].items():
        print(f"  {algo}:")
        print(f"    1 MB verification: {data['verification_time_1mb_ms']:.2f} ms")
        print(f"    4 MB estimate:     {data['estimated_time_4mb_ms']:.2f} ms")
        print(f"    Secure boot ready: {'Yes' if data['suitable_for_secure_boot'] else 'No'}")
        print()


if __name__ == "__main__":
    main()
