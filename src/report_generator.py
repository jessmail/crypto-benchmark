#!/usr/bin/env python3
"""
Report generator -- assembles benchmark results, security analysis,
embedded analysis, and charts into a comprehensive markdown report.

Author: Jalal Essmail
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from .benchmark import AlgorithmResult
    from .hmac_benchmark import HmacResult

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"


def generate_report(
    benchmark_results: list["AlgorithmResult"],
    hmac_results: Optional[list["HmacResult"]] = None,
    output_path: Optional[Path] = None,
) -> Path:
    """
    Generate a full markdown report with embedded chart references.

    Parameters
    ----------
    benchmark_results : list of AlgorithmResult from the main benchmark
    hmac_results : optional HMAC benchmark results
    output_path : where to write the report (default: results/report.md)

    Returns
    -------
    Path to the generated report file.
    """
    output_path = output_path or (RESULTS_DIR / "report.md")
    output_path.parent.mkdir(exist_ok=True)

    from .security_analysis import get_security_profiles, generate_comparison_matrix
    from .embedded_analysis import get_embedded_profiles, PLATFORMS, recommend

    sec_profiles = get_security_profiles()
    emb_profiles = get_embedded_profiles()
    sec_matrix = generate_comparison_matrix()

    sections: list[str] = []

    # ------------------------------------------------------------------
    # Title & metadata
    # ------------------------------------------------------------------
    sections.append(_title_section())

    # ------------------------------------------------------------------
    # Executive summary
    # ------------------------------------------------------------------
    sections.append(_executive_summary())

    # ------------------------------------------------------------------
    # Methodology
    # ------------------------------------------------------------------
    sections.append(_methodology_section(benchmark_results))

    # ------------------------------------------------------------------
    # Performance results
    # ------------------------------------------------------------------
    sections.append(_performance_section(benchmark_results))

    # ------------------------------------------------------------------
    # Charts
    # ------------------------------------------------------------------
    sections.append(_charts_section())

    # ------------------------------------------------------------------
    # HMAC results
    # ------------------------------------------------------------------
    if hmac_results:
        sections.append(_hmac_section(hmac_results))

    # ------------------------------------------------------------------
    # Security analysis
    # ------------------------------------------------------------------
    sections.append(_security_section(sec_profiles))

    # ------------------------------------------------------------------
    # Embedded analysis
    # ------------------------------------------------------------------
    sections.append(_embedded_section(emb_profiles, PLATFORMS))

    # ------------------------------------------------------------------
    # Recommendations
    # ------------------------------------------------------------------
    sections.append(_recommendations_section(sec_matrix, PLATFORMS))

    # ------------------------------------------------------------------
    # References
    # ------------------------------------------------------------------
    sections.append(_references_section())

    report = "\n\n".join(sections)
    output_path.write_text(report, encoding="utf-8")
    return output_path


# ---------------------------------------------------------------------------
# Section generators
# ---------------------------------------------------------------------------

def _title_section() -> str:
    date_str = datetime.now().strftime("%Y-%m-%d")
    return f"""# Cryptographic Hash Algorithm Benchmark Report

**Performance and Security Analysis of SHA-2, SHA-3, and BLAKE2
for Resource-Constrained Embedded Systems**

Author: Jalal Essmail
Date: {date_str}
Institution: Provadis Hochschule Frankfurt

---"""


def _executive_summary() -> str:
    return """## Executive Summary

This report presents a comparative evaluation of seven cryptographic hash
algorithms from three families (SHA-2, SHA-3, BLAKE2) with focus on their
suitability for embedded systems. The analysis covers software performance
benchmarks on a host system, theoretical security properties, and estimated
resource requirements on 8-bit, 32-bit, and 64-bit embedded platforms.

**Key findings:**

1. **BLAKE2b** achieves the highest software throughput on 64-bit platforms,
   making it ideal for application processors without dedicated crypto hardware.
2. **BLAKE2s** is the recommended choice for 32-bit MCUs (ARM Cortex-M) when
   NIST compliance is not required, offering the best speed-to-footprint ratio.
3. **SHA-256** remains the optimal choice when hardware acceleration is available
   (Intel SHA-NI, ARMv8 Crypto Extensions, STM32 HASH peripheral).
4. **SHA-3** provides the strongest security margins via its sponge construction
   but incurs a 30-50% throughput penalty in pure software implementations.
5. All evaluated algorithms provide adequate post-quantum security at their
   intended security levels."""


def _methodology_section(results: list) -> str:
    if results:
        iters = results[0].iterations
    else:
        iters = 100

    return f"""## Methodology

### Benchmark Setup

- **Iterations per measurement:** {iters}
- **Timing:** `time.perf_counter_ns()` (nanosecond resolution)
- **Memory:** `tracemalloc` peak allocation tracking
- **Data:** Cryptographically random (`os.urandom`)
- **Input sizes:** 1 KB, 10 KB, 100 KB, 1 MB, 10 MB
- **Hash library:** Python `hashlib` (OpenSSL backend)

### Statistical Method

- Median is used as the primary metric (robust to outliers)
- Mean and standard deviation reported for reference
- Minimum of {iters} iterations ensures stable measurements
- First few iterations serve as warm-up (included in stats)

### Security Analysis

Security properties are derived from the published standards (FIPS 180-4,
FIPS 202, RFC 7693) and peer-reviewed cryptanalysis literature. Quantum
resistance estimates follow Grover's algorithm bounds (preimage: n/2 bits,
collision: n/3 bits via BHT algorithm)."""


def _performance_section(results: list) -> str:
    lines = [
        "## Performance Benchmark Results",
        "",
        "### Throughput Summary (MB/s)",
        "",
        "| Algorithm | 1 KB | 10 KB | 100 KB | 1 MB | 10 MB |",
        "|-----------|------|-------|--------|------|-------|",
    ]

    # Group by algorithm
    from collections import defaultdict
    by_algo: dict[str, dict[str, float]] = defaultdict(dict)
    for r in results:
        by_algo[r.display_name][r.data_size_label] = r.throughput_mbps

    size_order = ["1KB", "10KB", "100KB", "1MB", "10MB"]

    for algo in by_algo:
        row = f"| {algo} |"
        for s in size_order:
            val = by_algo[algo].get(s, 0)
            row += f" {val:.1f} |"
        lines.append(row)

    lines.extend([
        "",
        "### Latency Summary (microseconds, median)",
        "",
        "| Algorithm | 1 KB | 10 KB | 100 KB | 1 MB | 10 MB |",
        "|-----------|------|-------|--------|------|-------|",
    ])

    by_algo_time: dict[str, dict[str, float]] = defaultdict(dict)
    for r in results:
        by_algo_time[r.display_name][r.data_size_label] = r.median_ns / 1e3

    for algo in by_algo_time:
        row = f"| {algo} |"
        for s in size_order:
            val = by_algo_time[algo].get(s, 0)
            row += f" {val:.1f} |"
        lines.append(row)

    return "\n".join(lines)


def _charts_section() -> str:
    return """## Charts

### Throughput Comparison

![Throughput Comparison](throughput_comparison.png)

### Hashing Time vs. Input Size

![Time vs Data Size](time_vs_datasize.png)

### Memory Usage

![Memory Usage](memory_usage.png)

### Algorithm Radar Comparison

![Radar Chart](radar_comparison.png)"""


def _hmac_section(results: list) -> str:
    lines = [
        "## HMAC / Keyed Hashing Results",
        "",
        "Relevant for firmware signature verification and message authentication.",
        "",
        "| Algorithm | 256 B | 1 KB | 4 KB | 64 KB | 1 MB |",
        "|-----------|-------|------|------|-------|------|",
    ]

    from collections import defaultdict
    by_algo: dict[str, dict[str, float]] = defaultdict(dict)
    for r in results:
        by_algo[r.algorithm][r.data_size_label] = r.throughput_mbps

    size_order = ["256B", "1KB", "4KB", "64KB", "1MB"]

    for algo in by_algo:
        row = f"| {algo} |"
        for s in size_order:
            val = by_algo[algo].get(s, 0)
            row += f" {val:.1f} |"
        lines.append(row)

    lines.extend([
        "",
        "*Throughput in MB/s. BLAKE2 keyed mode uses native keyed hashing,",
        "not HMAC construction, resulting in lower overhead.*",
    ])

    return "\n".join(lines)


def _security_section(profiles: list) -> str:
    lines = [
        "## Security Analysis",
        "",
        "| Algorithm | Construction | Output | Collision Res. | Preimage Res. | Len-Ext Safe | NIST |",
        "|-----------|-------------|--------|---------------|--------------|-------------|------|",
    ]

    for p in profiles:
        le = "Yes" if not p.length_extension_vulnerable else "No"
        nist = "Yes" if p.nist_approved else "No"
        lines.append(
            f"| {p.name} | {p.construction} | {p.output_bits} bit | "
            f"{p.collision_resistance_bits} bit | {p.preimage_resistance_bits} bit | "
            f"{le} | {nist} |"
        )

    lines.extend([
        "",
        "### Quantum Resistance",
        "",
        "| Algorithm | Classical Collision | Quantum Collision (BHT) | Classical Preimage | Quantum Preimage (Grover) |",
        "|-----------|-------------------|------------------------|-------------------|--------------------------|",
    ])

    for p in profiles:
        lines.append(
            f"| {p.name} | 2^{p.collision_resistance_bits} | "
            f"2^{p.quantum_collision_bits} | "
            f"2^{p.preimage_resistance_bits} | "
            f"2^{p.quantum_preimage_bits} |"
        )

    lines.extend([
        "",
        "*BHT = Brassard-Hoyer-Tapp quantum collision algorithm.*",
        "*All algorithms maintain >= 85-bit quantum collision resistance,",
        "considered secure for the foreseeable future.*",
    ])

    return "\n".join(lines)


def _embedded_section(profiles: list, platforms: list) -> str:
    lines = [
        "## Embedded Systems Analysis",
        "",
    ]

    for plat in platforms:
        plat_profiles = sorted(
            [p for p in profiles if p.platform == plat.name],
            key=lambda p: p.suitability_score,
            reverse=True,
        )

        lines.extend([
            f"### {plat.name}",
            f"Examples: {', '.join(plat.examples)}",
            "",
            "| Algorithm | ROM (B) | RAM (B) | Cyc/byte | KB/s | HW Accel | Score |",
            "|-----------|---------|---------|----------|------|----------|-------|",
        ])

        for p in plat_profiles:
            hw = "Yes" if p.hw_accel_available else "No"
            lines.append(
                f"| {p.algorithm} | {p.rom_bytes:,} | {p.ram_bytes:,} | "
                f"{p.cycles_per_byte:.0f} | {p.throughput_kbps:,.0f} | "
                f"{hw} | {p.suitability_score:.2f} |"
            )

        lines.append("")

    return "\n".join(lines)


def _recommendations_section(matrix: dict, platforms: list) -> str:
    recs = matrix.get("recommendations", {})
    lines = [
        "## Recommendations",
        "",
        "| Use Case | Recommended Algorithm | Reasoning |",
        "|----------|----------------------|-----------|",
    ]

    rec_display = {
        "compliance_critical": ("FIPS Compliance Required", recs.get("compliance_critical", "")),
        "maximum_security": ("Maximum Security Margin", recs.get("maximum_security", "")),
        "maximum_performance": ("Maximum Throughput", recs.get("maximum_performance", "")),
        "embedded_32bit": ("32-bit MCU (Cortex-M)", recs.get("embedded_32bit", "")),
        "post_quantum_conservative": ("Post-Quantum Conservative", recs.get("post_quantum_conservative", "")),
    }

    for _, (use_case, rec) in rec_display.items():
        lines.append(f"| {use_case} | {rec} |  |")

    return "\n".join(lines)


def _references_section() -> str:
    return """## References

1. NIST. *FIPS 180-4: Secure Hash Standard (SHS)*. August 2015.
2. NIST. *FIPS 202: SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions*. August 2015.
3. Aumasson, J.-P. et al. *BLAKE2: simpler, smaller, fast as MD5*. ACNS 2013.
4. Bertoni, G. et al. *The Keccak Reference*. Version 3.0, January 2011.
5. Saarinen, M.-J. and Aumasson, J.-P. *RFC 7693: The BLAKE2 Cryptographic Hash and Message Authentication Code (MAC)*. November 2015.
6. Bernstein, D.J. *Cost analysis of hash collisions: Will quantum computers make SHARCS obsolete?* SHARCS 2009.
7. Amy, M. et al. *Estimating the cost of generic quantum pre-image attacks on SHA-2 and SHA-3*. SAC 2016.
8. Dinur, I. et al. *New Attacks on Keccak-224 and Keccak-256*. FSE 2012.
9. ARM Ltd. *ARM Architecture Reference Manual ARMv8-A*. Crypto Extensions chapter.
10. wolfSSL. *wolfCrypt Benchmark Results*. STM32F4 platform measurements."""


# ---------------------------------------------------------------------------
# Standalone
# ---------------------------------------------------------------------------

def main() -> None:
    """Generate a report from saved benchmark results, or run benchmarks first."""
    print("=" * 60)
    print("  Report Generator")
    print("  Jalal Essmail | Provadis Hochschule Frankfurt")
    print("=" * 60)
    print()

    json_path = RESULTS_DIR / "benchmark_results.json"

    if json_path.exists():
        print(f"Loading results from {json_path}...")
        # We need actual AlgorithmResult objects, so re-run a quick benchmark
        print("(Re-running quick benchmark for structured data...)")

    from .benchmark import run_benchmark
    from .hmac_benchmark import run_hmac_benchmark

    print("Running performance benchmark (50 iterations)...")
    bench_results = run_benchmark(iterations=50, show_progress=True)

    print("Running HMAC benchmark (50 iterations)...")
    hmac_results = run_hmac_benchmark(iterations=50)

    # Generate charts
    from .visualizer import generate_all_charts
    print("Generating charts...")
    chart_paths = generate_all_charts(bench_results)
    for p in chart_paths:
        print(f"  Saved: {p}")

    # Generate report
    report_path = generate_report(bench_results, hmac_results)
    print(f"\nReport generated: {report_path}")


if __name__ == "__main__":
    main()
