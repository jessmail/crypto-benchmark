#!/usr/bin/env python3
"""
Core performance benchmark for cryptographic hash algorithms.

Measures throughput, latency, and memory usage of SHA-2, SHA-3, and BLAKE2
across multiple data sizes with statistical aggregation.

Author: Jalal Essmail
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import statistics
import sys
import time
import tracemalloc
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Callable

# Optional rich import for progress bars
try:
    from rich.console import Console
    from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn
    from rich.table import Table
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

ALGORITHMS: list[str] = [
    "sha256",
    "sha384",
    "sha512",
    "sha3_256",
    "sha3_512",
    "blake2b",
    "blake2s",
]

DISPLAY_NAMES: dict[str, str] = {
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "sha3_256": "SHA3-256",
    "sha3_512": "SHA3-512",
    "blake2b": "BLAKE2b",
    "blake2s": "BLAKE2s",
}

DATA_SIZES: dict[str, int] = {
    "1KB": 1_024,
    "10KB": 10_240,
    "100KB": 102_400,
    "1MB": 1_048_576,
    "10MB": 10_485_760,
}

DEFAULT_ITERATIONS: int = 100


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class SingleRunResult:
    """Result of a single hash invocation."""
    elapsed_ns: int
    peak_memory_bytes: int
    digest_hex: str


@dataclass
class AlgorithmResult:
    """Aggregated results for one algorithm at one data size."""
    algorithm: str
    display_name: str
    data_size_label: str
    data_size_bytes: int
    iterations: int
    times_ns: list[int] = field(default_factory=list)
    peak_memory_bytes: list[int] = field(default_factory=list)
    digest_hex: str = ""

    # Computed statistics -----------------------------------------------
    @property
    def median_ns(self) -> float:
        return statistics.median(self.times_ns)

    @property
    def mean_ns(self) -> float:
        return statistics.mean(self.times_ns)

    @property
    def stdev_ns(self) -> float:
        return statistics.stdev(self.times_ns) if len(self.times_ns) > 1 else 0.0

    @property
    def min_ns(self) -> int:
        return min(self.times_ns)

    @property
    def max_ns(self) -> int:
        return max(self.times_ns)

    @property
    def throughput_mbps(self) -> float:
        """Throughput in MB/s based on median time."""
        if self.median_ns == 0:
            return 0.0
        seconds = self.median_ns / 1e9
        megabytes = self.data_size_bytes / (1024 * 1024)
        return megabytes / seconds

    @property
    def median_memory_bytes(self) -> float:
        return statistics.median(self.peak_memory_bytes) if self.peak_memory_bytes else 0

    @property
    def estimated_cycles(self) -> float:
        """Rough CPU cycle estimate (assumes ~3 GHz clock)."""
        cpu_ghz = _get_cpu_freq_ghz()
        return self.median_ns * cpu_ghz

    def to_dict(self) -> dict:
        return {
            "algorithm": self.algorithm,
            "display_name": self.display_name,
            "data_size_label": self.data_size_label,
            "data_size_bytes": self.data_size_bytes,
            "iterations": self.iterations,
            "median_ns": self.median_ns,
            "mean_ns": self.mean_ns,
            "stdev_ns": self.stdev_ns,
            "min_ns": self.min_ns,
            "max_ns": self.max_ns,
            "throughput_mbps": round(self.throughput_mbps, 2),
            "median_memory_bytes": self.median_memory_bytes,
            "estimated_cycles": round(self.estimated_cycles, 0),
            "digest_hex": self.digest_hex,
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _get_cpu_freq_ghz() -> float:
    """Best-effort CPU frequency in GHz. Falls back to 3.0."""
    try:
        import cpuinfo  # type: ignore
        info = cpuinfo.get_cpu_info()
        hz = info.get("hz_actual", (3_000_000_000,))[0]
        return hz / 1e9
    except Exception:
        return 3.0


def _make_hasher(algo: str) -> Callable[[], "hashlib._Hash"]:
    """Return a factory for the given algorithm name."""
    mapping: dict[str, Callable[[], "hashlib._Hash"]] = {
        "sha256": hashlib.sha256,
        "sha384": hashlib.sha384,
        "sha512": hashlib.sha512,
        "sha3_256": hashlib.sha3_256,
        "sha3_512": hashlib.sha3_512,
        "blake2b": hashlib.blake2b,
        "blake2s": hashlib.blake2s,
    }
    return mapping[algo]


def _generate_test_data(size: int) -> bytes:
    """Generate deterministic pseudo-random test data."""
    return os.urandom(size)


# ---------------------------------------------------------------------------
# Core benchmark
# ---------------------------------------------------------------------------

def benchmark_single(
    algo: str,
    data: bytes,
    track_memory: bool = True,
) -> SingleRunResult:
    """Run a single hash computation and measure time + memory."""
    hasher_factory = _make_hasher(algo)

    if track_memory:
        tracemalloc.start()

    start = time.perf_counter_ns()
    h = hasher_factory()
    h.update(data)
    digest = h.hexdigest()
    elapsed = time.perf_counter_ns() - start

    peak_mem = 0
    if track_memory:
        _, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    return SingleRunResult(
        elapsed_ns=elapsed,
        peak_memory_bytes=peak_mem,
        digest_hex=digest,
    )


def run_benchmark(
    algorithms: list[str] | None = None,
    data_sizes: dict[str, int] | None = None,
    iterations: int = DEFAULT_ITERATIONS,
    track_memory: bool = True,
    show_progress: bool = True,
) -> list[AlgorithmResult]:
    """
    Run the full benchmark suite.

    Parameters
    ----------
    algorithms : list of algorithm names (default: all seven)
    data_sizes : dict mapping label -> byte count (default: 1KB..10MB)
    iterations : repetitions per (algorithm, size) pair
    track_memory : toggle tracemalloc (slight overhead)
    show_progress : show rich progress bar if available

    Returns
    -------
    List of AlgorithmResult, one per (algorithm, data_size) pair.
    """
    algorithms = algorithms or ALGORITHMS
    data_sizes = data_sizes or DATA_SIZES

    results: list[AlgorithmResult] = []
    total_tasks = len(algorithms) * len(data_sizes)

    # Pre-generate test data (same data for every algorithm at a given size)
    test_data: dict[str, bytes] = {
        label: _generate_test_data(size) for label, size in data_sizes.items()
    }

    if show_progress and RICH_AVAILABLE:
        console = Console()
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            console=console,
        ) as progress:
            task = progress.add_task("Benchmarking...", total=total_tasks)
            for algo in algorithms:
                for label, size in data_sizes.items():
                    data = test_data[label]
                    ar = AlgorithmResult(
                        algorithm=algo,
                        display_name=DISPLAY_NAMES[algo],
                        data_size_label=label,
                        data_size_bytes=size,
                        iterations=iterations,
                    )
                    for _ in range(iterations):
                        result = benchmark_single(algo, data, track_memory)
                        ar.times_ns.append(result.elapsed_ns)
                        ar.peak_memory_bytes.append(result.peak_memory_bytes)
                    ar.digest_hex = result.digest_hex
                    results.append(ar)
                    progress.update(
                        task,
                        advance=1,
                        description=f"{DISPLAY_NAMES[algo]:>10} @ {label}",
                    )
    else:
        idx = 0
        for algo in algorithms:
            for label, size in data_sizes.items():
                idx += 1
                data = test_data[label]
                ar = AlgorithmResult(
                    algorithm=algo,
                    display_name=DISPLAY_NAMES[algo],
                    data_size_label=label,
                    data_size_bytes=size,
                    iterations=iterations,
                )
                for _ in range(iterations):
                    result = benchmark_single(algo, data, track_memory)
                    ar.times_ns.append(result.elapsed_ns)
                    ar.peak_memory_bytes.append(result.peak_memory_bytes)
                ar.digest_hex = result.digest_hex
                results.append(ar)
                print(
                    f"  [{idx}/{total_tasks}] {DISPLAY_NAMES[algo]:>10} @ {label}"
                )

    return results


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

def results_to_json(results: list[AlgorithmResult]) -> str:
    """Serialize results to JSON."""
    payload = {
        "platform": {
            "system": platform.system(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "python_version": platform.python_version(),
        },
        "results": [r.to_dict() for r in results],
    }
    return json.dumps(payload, indent=2)


def print_summary_table(results: list[AlgorithmResult]) -> None:
    """Print a summary table to stdout."""
    if RICH_AVAILABLE:
        _print_rich_table(results)
    else:
        _print_plain_table(results)


def _print_rich_table(results: list[AlgorithmResult]) -> None:
    console = Console()
    table = Table(title="Hash Benchmark Results", show_lines=True)
    table.add_column("Algorithm", style="cyan", no_wrap=True)
    table.add_column("Data Size", style="green")
    table.add_column("Median (us)", justify="right")
    table.add_column("Throughput (MB/s)", justify="right", style="bold")
    table.add_column("Peak Mem (KB)", justify="right")
    table.add_column("Est. Cycles", justify="right")

    for r in results:
        table.add_row(
            r.display_name,
            r.data_size_label,
            f"{r.median_ns / 1e3:.1f}",
            f"{r.throughput_mbps:.1f}",
            f"{r.median_memory_bytes / 1024:.1f}",
            f"{r.estimated_cycles:,.0f}",
        )
    console.print(table)


def _print_plain_table(results: list[AlgorithmResult]) -> None:
    header = f"{'Algorithm':<12} {'Size':<8} {'Median(us)':>12} {'MB/s':>10} {'Mem(KB)':>10} {'Cycles':>12}"
    print(header)
    print("-" * len(header))
    for r in results:
        print(
            f"{r.display_name:<12} {r.data_size_label:<8} "
            f"{r.median_ns / 1e3:>12.1f} {r.throughput_mbps:>10.1f} "
            f"{r.median_memory_bytes / 1024:>10.1f} {r.estimated_cycles:>12,.0f}"
        )


# ---------------------------------------------------------------------------
# Standalone execution
# ---------------------------------------------------------------------------

def main() -> None:
    print("=" * 60)
    print("  Crypto Benchmark - Hash Algorithm Comparison")
    print("  Jalal Essmail | Provadis Hochschule Frankfurt")
    print("=" * 60)
    print()

    iterations = DEFAULT_ITERATIONS
    if len(sys.argv) > 1:
        try:
            iterations = int(sys.argv[1])
        except ValueError:
            pass

    print(f"Running {iterations} iterations per (algorithm, data-size) pair...")
    print(f"Platform: {platform.system()} {platform.machine()}")
    print(f"Python:   {platform.python_version()}")
    print()

    results = run_benchmark(iterations=iterations)
    print()
    print_summary_table(results)

    # Save JSON results
    results_dir = Path(__file__).resolve().parent.parent / "results"
    results_dir.mkdir(exist_ok=True)
    json_path = results_dir / "benchmark_results.json"
    json_path.write_text(results_to_json(results), encoding="utf-8")
    print(f"\nResults saved to {json_path}")


if __name__ == "__main__":
    main()
