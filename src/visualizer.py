#!/usr/bin/env python3
"""
Visualization module for crypto benchmark results.

Generates matplotlib charts and ASCII tables for terminal output.

Author: Jalal Essmail
"""

from __future__ import annotations

import math
from collections import defaultdict
from pathlib import Path
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from .benchmark import AlgorithmResult

try:
    import matplotlib
    matplotlib.use("Agg")  # non-interactive backend
    import matplotlib.pyplot as plt
    import matplotlib.ticker as ticker
    from matplotlib.patches import FancyBboxPatch
    import numpy as np
    MPL_AVAILABLE = True
except ImportError:
    MPL_AVAILABLE = False

try:
    from tabulate import tabulate
    TABULATE_AVAILABLE = True
except ImportError:
    TABULATE_AVAILABLE = False


# ---------------------------------------------------------------------------
# Color palette (colorblind-friendly)
# ---------------------------------------------------------------------------

ALGO_COLORS: dict[str, str] = {
    "SHA-256":  "#1b9e77",
    "SHA-384":  "#d95f02",
    "SHA-512":  "#7570b3",
    "SHA3-256": "#e7298a",
    "SHA3-512": "#66a61e",
    "BLAKE2b":  "#e6ab02",
    "BLAKE2s":  "#a6761d",
}

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"


# ---------------------------------------------------------------------------
# Throughput bar chart
# ---------------------------------------------------------------------------

def plot_throughput_comparison(
    results: list["AlgorithmResult"],
    output_path: Optional[Path] = None,
) -> Path:
    """Bar chart: throughput (MB/s) per algorithm, grouped by data size."""
    if not MPL_AVAILABLE:
        raise RuntimeError("matplotlib is required for chart generation")

    output_path = output_path or (RESULTS_DIR / "throughput_comparison.png")
    output_path.parent.mkdir(exist_ok=True)

    # Organize data: {data_size_label: {display_name: throughput}}
    grouped: dict[str, dict[str, float]] = defaultdict(dict)
    algo_order: list[str] = []
    for r in results:
        if r.display_name not in algo_order:
            algo_order.append(r.display_name)
        grouped[r.data_size_label][r.display_name] = r.throughput_mbps

    size_labels = list(grouped.keys())
    n_groups = len(size_labels)
    n_algos = len(algo_order)

    fig, ax = plt.subplots(figsize=(12, 6))

    bar_width = 0.8 / n_algos
    x = range(n_groups)

    for i, algo in enumerate(algo_order):
        values = [grouped[s].get(algo, 0) for s in size_labels]
        positions = [xi + i * bar_width for xi in x]
        ax.bar(
            positions,
            values,
            width=bar_width,
            label=algo,
            color=ALGO_COLORS.get(algo, "#999999"),
            edgecolor="white",
            linewidth=0.5,
        )

    ax.set_xlabel("Input Data Size", fontsize=12)
    ax.set_ylabel("Throughput (MB/s)", fontsize=12)
    ax.set_title("Hash Algorithm Throughput Comparison", fontsize=14, fontweight="bold")
    ax.set_xticks([xi + bar_width * (n_algos - 1) / 2 for xi in x])
    ax.set_xticklabels(size_labels)
    ax.legend(loc="upper left", fontsize=9)
    ax.grid(axis="y", alpha=0.3)
    ax.set_axisbelow(True)

    fig.tight_layout()
    fig.savefig(str(output_path), dpi=150)
    plt.close(fig)
    return output_path


# ---------------------------------------------------------------------------
# Time vs data size (line chart)
# ---------------------------------------------------------------------------

def plot_time_vs_datasize(
    results: list["AlgorithmResult"],
    output_path: Optional[Path] = None,
) -> Path:
    """Line chart: hashing time (ms) as a function of input data size."""
    if not MPL_AVAILABLE:
        raise RuntimeError("matplotlib is required for chart generation")

    output_path = output_path or (RESULTS_DIR / "time_vs_datasize.png")
    output_path.parent.mkdir(exist_ok=True)

    # Organize: {display_name: [(data_size_bytes, median_ns), ...]}
    algo_data: dict[str, list[tuple[int, float]]] = defaultdict(list)
    for r in results:
        algo_data[r.display_name].append((r.data_size_bytes, r.median_ns))

    fig, ax = plt.subplots(figsize=(10, 6))

    for algo, points in algo_data.items():
        points.sort(key=lambda p: p[0])
        sizes = [p[0] for p in points]
        times_ms = [p[1] / 1e6 for p in points]  # ns -> ms
        ax.plot(
            sizes,
            times_ms,
            marker="o",
            label=algo,
            color=ALGO_COLORS.get(algo, "#999999"),
            linewidth=2,
            markersize=6,
        )

    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Input Data Size (bytes)", fontsize=12)
    ax.set_ylabel("Median Hashing Time (ms)", fontsize=12)
    ax.set_title("Hashing Time vs. Input Size", fontsize=14, fontweight="bold")
    ax.legend(loc="upper left", fontsize=9)
    ax.grid(True, which="both", alpha=0.3)
    ax.set_axisbelow(True)

    # Format x-axis with human-readable sizes
    ax.xaxis.set_major_formatter(ticker.FuncFormatter(
        lambda val, _: _format_bytes(int(val))
    ))

    fig.tight_layout()
    fig.savefig(str(output_path), dpi=150)
    plt.close(fig)
    return output_path


# ---------------------------------------------------------------------------
# Memory usage comparison
# ---------------------------------------------------------------------------

def plot_memory_usage(
    results: list["AlgorithmResult"],
    output_path: Optional[Path] = None,
) -> Path:
    """Bar chart: peak memory usage (KB) per algorithm (averaged across sizes)."""
    if not MPL_AVAILABLE:
        raise RuntimeError("matplotlib is required for chart generation")

    output_path = output_path or (RESULTS_DIR / "memory_usage.png")
    output_path.parent.mkdir(exist_ok=True)

    # Average memory across all data sizes per algorithm
    mem_sums: dict[str, list[float]] = defaultdict(list)
    for r in results:
        mem_sums[r.display_name].append(r.median_memory_bytes / 1024)  # KB

    algos = list(mem_sums.keys())
    avg_mem = [sum(v) / len(v) for v in mem_sums.values()]
    colors = [ALGO_COLORS.get(a, "#999999") for a in algos]

    fig, ax = plt.subplots(figsize=(10, 5))
    bars = ax.bar(algos, avg_mem, color=colors, edgecolor="white", linewidth=0.5)

    # Add value labels on bars
    for bar, val in zip(bars, avg_mem):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 0.5,
            f"{val:.1f}",
            ha="center",
            va="bottom",
            fontsize=9,
        )

    ax.set_xlabel("Algorithm", fontsize=12)
    ax.set_ylabel("Average Peak Memory (KB)", fontsize=12)
    ax.set_title("Memory Usage Comparison", fontsize=14, fontweight="bold")
    ax.grid(axis="y", alpha=0.3)
    ax.set_axisbelow(True)

    fig.tight_layout()
    fig.savefig(str(output_path), dpi=150)
    plt.close(fig)
    return output_path


# ---------------------------------------------------------------------------
# Radar chart (multi-axis)
# ---------------------------------------------------------------------------

def plot_radar_chart(
    results: list["AlgorithmResult"],
    output_path: Optional[Path] = None,
) -> Path:
    """
    Radar chart comparing algorithms on four axes:
    Security, Speed, Memory Efficiency, HW Support.

    Uses normalized scores (0-1).
    """
    if not MPL_AVAILABLE:
        raise RuntimeError("matplotlib is required for chart generation")

    output_path = output_path or (RESULTS_DIR / "radar_comparison.png")
    output_path.parent.mkdir(exist_ok=True)

    # Compute normalized scores per algorithm
    # Speed: throughput at 1MB (higher = better)
    # Memory: inverse of peak memory (lower mem = better)
    # Security: collision resistance bits / 256 (cap at 1.0)
    # HW Support: manual scoring

    from .security_analysis import get_security_profiles

    sec_map = {sp.name: sp for sp in get_security_profiles()}

    hw_scores = {
        "SHA-256": 0.95,
        "SHA-384": 0.70,
        "SHA-512": 0.75,
        "SHA3-256": 0.30,
        "SHA3-512": 0.20,
        "BLAKE2b": 0.15,
        "BLAKE2s": 0.15,
    }

    # Get 1MB results for speed comparison
    mb_results = {r.display_name: r for r in results if r.data_size_label == "1MB"}

    if not mb_results:
        # Fallback: use largest available
        for r in results:
            mb_results[r.display_name] = r

    max_throughput = max(r.throughput_mbps for r in mb_results.values()) or 1
    max_mem = max(r.median_memory_bytes for r in mb_results.values()) or 1

    categories = ["Security", "Speed", "Memory Eff.", "HW Support"]
    n_cats = len(categories)

    angles = [n * 2 * math.pi / n_cats for n in range(n_cats)]
    angles += angles[:1]  # close the polygon

    fig, ax = plt.subplots(figsize=(8, 8), subplot_kw=dict(polar=True))

    for algo_name, r in mb_results.items():
        sp = sec_map.get(algo_name)
        security = min((sp.collision_resistance_bits / 256), 1.0) if sp else 0.5
        speed = r.throughput_mbps / max_throughput
        mem_eff = 1.0 - (r.median_memory_bytes / max_mem) if max_mem > 0 else 0.5
        mem_eff = max(0.1, mem_eff)  # floor at 0.1
        hw = hw_scores.get(algo_name, 0.3)

        values = [security, speed, mem_eff, hw]
        values += values[:1]

        ax.plot(
            angles,
            values,
            linewidth=2,
            label=algo_name,
            color=ALGO_COLORS.get(algo_name, "#999999"),
        )
        ax.fill(
            angles,
            values,
            alpha=0.1,
            color=ALGO_COLORS.get(algo_name, "#999999"),
        )

    ax.set_xticks(angles[:-1])
    ax.set_xticklabels(categories, fontsize=11)
    ax.set_ylim(0, 1.05)
    ax.set_title(
        "Algorithm Comparison Radar",
        fontsize=14,
        fontweight="bold",
        pad=20,
    )
    ax.legend(loc="upper right", bbox_to_anchor=(1.3, 1.1), fontsize=9)

    fig.tight_layout()
    fig.savefig(str(output_path), dpi=150, bbox_inches="tight")
    plt.close(fig)
    return output_path


# ---------------------------------------------------------------------------
# Generate all charts
# ---------------------------------------------------------------------------

def generate_all_charts(
    results: list["AlgorithmResult"],
    output_dir: Optional[Path] = None,
) -> list[Path]:
    """Generate all chart types and return list of output paths."""
    output_dir = output_dir or RESULTS_DIR
    output_dir.mkdir(exist_ok=True)

    paths: list[Path] = []

    try:
        paths.append(plot_throughput_comparison(results, output_dir / "throughput_comparison.png"))
    except Exception as e:
        print(f"Warning: throughput chart failed: {e}")

    try:
        paths.append(plot_time_vs_datasize(results, output_dir / "time_vs_datasize.png"))
    except Exception as e:
        print(f"Warning: time chart failed: {e}")

    try:
        paths.append(plot_memory_usage(results, output_dir / "memory_usage.png"))
    except Exception as e:
        print(f"Warning: memory chart failed: {e}")

    try:
        paths.append(plot_radar_chart(results, output_dir / "radar_comparison.png"))
    except Exception as e:
        print(f"Warning: radar chart failed: {e}")

    return paths


# ---------------------------------------------------------------------------
# ASCII table for terminal
# ---------------------------------------------------------------------------

def generate_ascii_table(results: list["AlgorithmResult"]) -> str:
    """Generate an ASCII summary table."""
    if TABULATE_AVAILABLE:
        headers = ["Algorithm", "Size", "Median (us)", "MB/s", "Mem (KB)"]
        rows = []
        for r in results:
            rows.append([
                r.display_name,
                r.data_size_label,
                f"{r.median_ns / 1e3:.1f}",
                f"{r.throughput_mbps:.1f}",
                f"{r.median_memory_bytes / 1024:.1f}",
            ])
        return tabulate(rows, headers=headers, tablefmt="grid")
    else:
        lines = []
        fmt = "{:<12} {:<8} {:>12} {:>10} {:>10}"
        lines.append(fmt.format("Algorithm", "Size", "Median(us)", "MB/s", "Mem(KB)"))
        lines.append("-" * 56)
        for r in results:
            lines.append(fmt.format(
                r.display_name,
                r.data_size_label,
                f"{r.median_ns / 1e3:.1f}",
                f"{r.throughput_mbps:.1f}",
                f"{r.median_memory_bytes / 1024:.1f}",
            ))
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _format_bytes(n: int) -> str:
    """Format byte count as human-readable string."""
    if n >= 1_048_576:
        return f"{n / 1_048_576:.0f} MB"
    elif n >= 1_024:
        return f"{n / 1_024:.0f} KB"
    return f"{n} B"
