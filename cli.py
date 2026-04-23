#!/usr/bin/env python3
"""
CLI entry point for the crypto benchmark suite.

Usage:
    python cli.py benchmark [--iterations N]
    python cli.py security
    python cli.py embedded
    python cli.py report
    python cli.py compare ALGO1 ALGO2

Author: Jalal Essmail
"""

from __future__ import annotations

import sys
from pathlib import Path

import click

# Ensure src is importable
sys.path.insert(0, str(Path(__file__).resolve().parent))

from src.benchmark import (
    ALGORITHMS,
    DISPLAY_NAMES,
    DATA_SIZES,
    run_benchmark,
    print_summary_table,
    results_to_json,
)
from src.security_analysis import (
    get_security_profiles,
    print_security_table,
    generate_comparison_matrix,
)
from src.embedded_analysis import (
    get_embedded_profiles,
    print_embedded_table,
    recommend,
    PLATFORMS,
)
from src.hmac_benchmark import (
    run_hmac_benchmark,
    print_hmac_table,
    firmware_verification_analysis,
)


RESULTS_DIR = Path(__file__).resolve().parent / "results"


@click.group()
@click.version_option(version="1.0.0", prog_name="crypto-benchmark")
def cli() -> None:
    """Crypto Benchmark -- Hash Algorithm Comparison for Embedded Systems."""
    pass


# ---------------------------------------------------------------------------
# benchmark
# ---------------------------------------------------------------------------

@cli.command()
@click.option(
    "--iterations", "-n",
    default=100,
    show_default=True,
    help="Number of iterations per (algorithm, data-size) pair.",
)
@click.option(
    "--no-memory",
    is_flag=True,
    default=False,
    help="Disable memory tracking (slightly faster).",
)
@click.option(
    "--output", "-o",
    type=click.Path(),
    default=None,
    help="Output JSON file path (default: results/benchmark_results.json).",
)
@click.option(
    "--charts/--no-charts",
    default=True,
    show_default=True,
    help="Generate charts after benchmarking.",
)
def benchmark(iterations: int, no_memory: bool, output: str | None, charts: bool) -> None:
    """Run performance benchmarks for all hash algorithms."""
    click.echo("=" * 60)
    click.echo("  Crypto Benchmark - Performance Test")
    click.echo("=" * 60)
    click.echo()

    results = run_benchmark(
        iterations=iterations,
        track_memory=not no_memory,
    )

    print_summary_table(results)

    # Save JSON
    RESULTS_DIR.mkdir(exist_ok=True)
    json_path = Path(output) if output else RESULTS_DIR / "benchmark_results.json"
    json_path.write_text(results_to_json(results), encoding="utf-8")
    click.echo(f"\nResults saved to {json_path}")

    # Generate charts
    if charts:
        try:
            from src.visualizer import generate_all_charts
            click.echo("\nGenerating charts...")
            paths = generate_all_charts(results)
            for p in paths:
                click.echo(f"  Saved: {p}")
        except Exception as e:
            click.echo(f"\nChart generation skipped: {e}")


# ---------------------------------------------------------------------------
# security
# ---------------------------------------------------------------------------

@cli.command()
@click.option(
    "--json-output", "-o",
    type=click.Path(),
    default=None,
    help="Save analysis as JSON.",
)
def security(json_output: str | None) -> None:
    """Generate security analysis comparison."""
    click.echo("=" * 60)
    click.echo("  Security Analysis - Hash Algorithm Comparison")
    click.echo("=" * 60)
    click.echo()

    profiles = get_security_profiles()
    print_security_table(profiles)

    if json_output:
        import json
        matrix = generate_comparison_matrix(profiles)
        Path(json_output).write_text(json.dumps(matrix, indent=2), encoding="utf-8")
        click.echo(f"\nSaved to {json_output}")


# ---------------------------------------------------------------------------
# embedded
# ---------------------------------------------------------------------------

@cli.command()
@click.option(
    "--platform", "-p",
    type=click.Choice(["8bit", "32bit", "64bit", "all"]),
    default="all",
    show_default=True,
    help="Target platform class.",
)
@click.option(
    "--nist-only",
    is_flag=True,
    default=False,
    help="Show only NIST-approved algorithms.",
)
def embedded(platform: str, nist_only: bool) -> None:
    """Run embedded suitability analysis."""
    click.echo("=" * 60)
    click.echo("  Embedded Suitability Analysis")
    click.echo("=" * 60)
    click.echo()

    profiles = get_embedded_profiles()

    if platform != "all":
        plat_map = {
            "8bit": "8-bit MCU",
            "32bit": "32-bit MCU (Cortex-M)",
            "64bit": "64-bit Application Processor",
        }
        target = plat_map[platform]
        profiles = [p for p in profiles if p.platform == target]

    print_embedded_table(profiles)

    # Show recommendations
    click.echo("\n--- Recommendations ---")
    for plat in PLATFORMS:
        if platform != "all":
            plat_map = {
                "8bit": "8-bit MCU",
                "32bit": "32-bit MCU (Cortex-M)",
                "64bit": "64-bit Application Processor",
            }
            if plat.name != plat_map[platform]:
                continue

        recs = recommend(plat.name, require_nist=nist_only)
        if recs:
            top = recs[0]
            click.echo(
                f"\n  {plat.name}: {top['algorithm']} "
                f"(score {top['suitability_score']:.2f})"
            )
            click.echo(f"    {top['reasoning']}")


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------

@cli.command()
@click.option(
    "--iterations", "-n",
    default=50,
    show_default=True,
    help="Benchmark iterations (lower for faster report generation).",
)
@click.option(
    "--output", "-o",
    type=click.Path(),
    default=None,
    help="Report output path (default: results/report.md).",
)
def report(iterations: int, output: str | None) -> None:
    """Generate a full benchmark report with charts."""
    click.echo("=" * 60)
    click.echo("  Full Report Generation")
    click.echo("=" * 60)
    click.echo()

    click.echo(f"Running benchmarks ({iterations} iterations)...")
    bench_results = run_benchmark(iterations=iterations)

    click.echo("Running HMAC benchmarks...")
    hmac_results = run_hmac_benchmark(iterations=iterations)

    # Charts
    try:
        from src.visualizer import generate_all_charts
        click.echo("Generating charts...")
        chart_paths = generate_all_charts(bench_results)
        for p in chart_paths:
            click.echo(f"  Chart: {p}")
    except Exception as e:
        click.echo(f"Chart generation skipped: {e}")

    # Report
    from src.report_generator import generate_report
    out = Path(output) if output else None
    report_path = generate_report(bench_results, hmac_results, out)
    click.echo(f"\nReport generated: {report_path}")


# ---------------------------------------------------------------------------
# compare
# ---------------------------------------------------------------------------

ALGO_ALIASES: dict[str, str] = {
    "sha256": "sha256",
    "sha-256": "sha256",
    "sha384": "sha384",
    "sha-384": "sha384",
    "sha512": "sha512",
    "sha-512": "sha512",
    "sha3-256": "sha3_256",
    "sha3_256": "sha3_256",
    "sha3256": "sha3_256",
    "sha3-512": "sha3_512",
    "sha3_512": "sha3_512",
    "sha3512": "sha3_512",
    "blake2b": "blake2b",
    "blake2s": "blake2s",
}


def _resolve_algo(name: str) -> str:
    """Resolve a user-provided algorithm name to internal name."""
    key = name.lower().strip()
    if key in ALGO_ALIASES:
        return ALGO_ALIASES[key]
    raise click.BadParameter(
        f"Unknown algorithm '{name}'. "
        f"Available: {', '.join(sorted(set(ALGO_ALIASES.values())))}"
    )


@cli.command()
@click.argument("algo1")
@click.argument("algo2")
@click.option(
    "--iterations", "-n",
    default=100,
    show_default=True,
    help="Benchmark iterations.",
)
def compare(algo1: str, algo2: str, iterations: int) -> None:
    """Quick head-to-head comparison of two algorithms."""
    a1 = _resolve_algo(algo1)
    a2 = _resolve_algo(algo2)

    click.echo(f"\nComparing {DISPLAY_NAMES[a1]} vs {DISPLAY_NAMES[a2]}")
    click.echo(f"Iterations: {iterations}")
    click.echo()

    results = run_benchmark(
        algorithms=[a1, a2],
        iterations=iterations,
    )

    print_summary_table(results)

    # Quick winner summary
    click.echo("\n--- Summary ---")
    for size_label in DATA_SIZES:
        r1 = next((r for r in results if r.algorithm == a1 and r.data_size_label == size_label), None)
        r2 = next((r for r in results if r.algorithm == a2 and r.data_size_label == size_label), None)
        if r1 and r2:
            if r1.throughput_mbps > r2.throughput_mbps:
                ratio = r1.throughput_mbps / r2.throughput_mbps if r2.throughput_mbps > 0 else 0
                click.echo(
                    f"  {size_label}: {r1.display_name} wins "
                    f"({ratio:.2f}x faster)"
                )
            else:
                ratio = r2.throughput_mbps / r1.throughput_mbps if r1.throughput_mbps > 0 else 0
                click.echo(
                    f"  {size_label}: {r2.display_name} wins "
                    f"({ratio:.2f}x faster)"
                )


# ---------------------------------------------------------------------------
# hmac
# ---------------------------------------------------------------------------

@cli.command()
@click.option(
    "--iterations", "-n",
    default=100,
    show_default=True,
    help="Benchmark iterations.",
)
def hmac(iterations: int) -> None:
    """Run HMAC / keyed hashing benchmarks."""
    click.echo("=" * 60)
    click.echo("  HMAC / Keyed Hashing Benchmark")
    click.echo("=" * 60)
    click.echo()

    results = run_hmac_benchmark(iterations=iterations)
    print_hmac_table(results)

    click.echo("\n--- Firmware Verification Analysis ---")
    analysis = firmware_verification_analysis(results)
    for algo, data in analysis["algorithms"].items():
        click.echo(f"  {algo}:")
        click.echo(f"    1 MB verification: {data['verification_time_1mb_ms']:.2f} ms")
        click.echo(f"    4 MB estimate:     {data['estimated_time_4mb_ms']:.2f} ms")
        suitable = "Yes" if data["suitable_for_secure_boot"] else "No"
        click.echo(f"    Secure boot ready: {suitable}")
        click.echo()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    cli()
