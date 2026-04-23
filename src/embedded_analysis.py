#!/usr/bin/env python3
"""
Embedded systems suitability analysis for cryptographic hash algorithms.

Evaluates SHA-2, SHA-3, and BLAKE2 against typical resource constraints
of 8-bit, 32-bit, and 64-bit embedded platforms.

Numbers are based on published reference implementation measurements:
    - ARM mbed TLS benchmark suite (Cortex-M4 @ 168 MHz)
    - wolfSSL benchmarks on STM32F407
    - AVR-Crypto-Lib on ATmega1284P @ 20 MHz
    - RISC-V BLAKE2 reference (SiFive E31)

Author: J. Essmail
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

try:
    from rich.console import Console
    from rich.table import Table
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

try:
    from tabulate import tabulate
    TABULATE_AVAILABLE = True
except ImportError:
    TABULATE_AVAILABLE = False


# ---------------------------------------------------------------------------
# Platform definitions
# ---------------------------------------------------------------------------

@dataclass
class EmbeddedPlatform:
    """Characteristics of a target embedded platform class."""
    name: str
    word_size: int          # bits
    typical_clock_mhz: int
    ram_kb: int
    flash_kb: int
    examples: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "word_size": self.word_size,
            "typical_clock_mhz": self.typical_clock_mhz,
            "ram_kb": self.ram_kb,
            "flash_kb": self.flash_kb,
            "examples": self.examples,
        }


PLATFORMS = [
    EmbeddedPlatform(
        name="8-bit MCU",
        word_size=8,
        typical_clock_mhz=20,
        ram_kb=16,
        flash_kb=128,
        examples=["ATmega328P", "ATmega1284P", "PIC18F"],
    ),
    EmbeddedPlatform(
        name="32-bit MCU (Cortex-M)",
        word_size=32,
        typical_clock_mhz=168,
        ram_kb=192,
        flash_kb=1024,
        examples=["STM32F407", "nRF52840", "ESP32", "RP2040"],
    ),
    EmbeddedPlatform(
        name="64-bit Application Processor",
        word_size=64,
        typical_clock_mhz=1500,
        ram_kb=524_288,  # 512 MB
        flash_kb=4_194_304,  # 4 GB eMMC
        examples=["Cortex-A53 (RPi 3)", "Cortex-A72 (RPi 4)", "i.MX 8M"],
    ),
]


# ---------------------------------------------------------------------------
# Algorithm resource profiles
#
# Values based on reference implementation benchmarks cited in the module
# docstring. ROM = compiled code size, RAM = stack + working memory.
# ---------------------------------------------------------------------------

@dataclass
class EmbeddedProfile:
    """Resource footprint of a hash algorithm on a given platform."""
    algorithm: str
    platform: str
    rom_bytes: int              # compiled code size
    ram_bytes: int              # stack + context during hashing
    cycles_per_byte: float      # measured or estimated
    hw_accel_available: bool
    hw_accel_notes: str
    throughput_kbps: float      # KB/s at platform's typical clock
    power_uw_per_hash_1kb: float  # estimated micro-watts for hashing 1 KB
    suitability_score: float    # 0.0 (bad) to 1.0 (ideal)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "algorithm": self.algorithm,
            "platform": self.platform,
            "rom_bytes": self.rom_bytes,
            "ram_bytes": self.ram_bytes,
            "cycles_per_byte": self.cycles_per_byte,
            "hw_accel_available": self.hw_accel_available,
            "hw_accel_notes": self.hw_accel_notes,
            "throughput_kbps": round(self.throughput_kbps, 1),
            "power_uw_per_hash_1kb": round(self.power_uw_per_hash_1kb, 1),
            "suitability_score": round(self.suitability_score, 2),
            "notes": self.notes,
        }


def _compute_throughput(clock_mhz: int, cpb: float) -> float:
    """Throughput in KB/s given clock and cycles-per-byte."""
    if cpb <= 0:
        return 0.0
    bytes_per_sec = (clock_mhz * 1e6) / cpb
    return bytes_per_sec / 1024


def _estimate_power(cpb: float, clock_mhz: int, voltage: float = 3.3) -> float:
    """
    Rough power estimate in micro-watts for hashing 1 KB.

    Assumes ~0.5 mA per MHz active current (typical Cortex-M class).
    P = V * I, Energy = P * t, t = (1024 * cpb) / (clock * 1e6).
    Returns average power in micro-watts during the hash operation.
    """
    current_a = 0.5e-3 * clock_mhz  # rough active current
    power_w = voltage * current_a
    time_s = (1024 * cpb) / (clock_mhz * 1e6)
    energy_j = power_w * time_s
    # Return as micro-watts "equivalent" (energy / 1ms reference window)
    return (energy_j / 1e-3) * 1e6


def get_embedded_profiles() -> list[EmbeddedProfile]:
    """
    Return embedded resource profiles for all algorithm-platform combinations.

    Data sources:
      8-bit AVR: AVR-Crypto-Lib benchmarks, ATmega1284P @ 20 MHz
      32-bit CM4: mbed TLS / wolfSSL, STM32F407 @ 168 MHz
      64-bit A53: Linux perf measurements, Cortex-A53 @ 1.5 GHz
    """
    profiles: list[EmbeddedProfile] = []

    # ---- SHA-256 ----
    profiles.extend([
        EmbeddedProfile(
            algorithm="SHA-256",
            platform="8-bit MCU",
            rom_bytes=3_200,
            ram_bytes=340,
            cycles_per_byte=480.0,
            hw_accel_available=False,
            hw_accel_notes="No HW support on typical 8-bit MCUs",
            throughput_kbps=_compute_throughput(20, 480),
            power_uw_per_hash_1kb=_estimate_power(480, 20, 3.3),
            suitability_score=0.55,
            notes=["Fits in flash/RAM", "Slow due to 32-bit rotations on 8-bit ALU"],
        ),
        EmbeddedProfile(
            algorithm="SHA-256",
            platform="32-bit MCU (Cortex-M)",
            rom_bytes=2_800,
            ram_bytes=300,
            cycles_per_byte=22.0,
            hw_accel_available=True,
            hw_accel_notes="STM32 HASH peripheral, CryptoCell (nRF52)",
            throughput_kbps=_compute_throughput(168, 22),
            power_uw_per_hash_1kb=_estimate_power(22, 168, 3.3),
            suitability_score=0.90,
            notes=["Excellent HW support", "Native 32-bit operations"],
        ),
        EmbeddedProfile(
            algorithm="SHA-256",
            platform="64-bit Application Processor",
            rom_bytes=2_800,
            ram_bytes=300,
            cycles_per_byte=7.5,
            hw_accel_available=True,
            hw_accel_notes="ARMv8-A Crypto Extensions, Intel SHA-NI",
            throughput_kbps=_compute_throughput(1500, 7.5),
            power_uw_per_hash_1kb=_estimate_power(7.5, 1500, 1.8),
            suitability_score=0.95,
            notes=["HW acceleration brings cpb below 2 on SHA-NI"],
        ),
    ])

    # ---- SHA-384 ----
    profiles.extend([
        EmbeddedProfile(
            algorithm="SHA-384",
            platform="8-bit MCU",
            rom_bytes=5_600,
            ram_bytes=520,
            cycles_per_byte=920.0,
            hw_accel_available=False,
            hw_accel_notes="No HW support on 8-bit MCUs",
            throughput_kbps=_compute_throughput(20, 920),
            power_uw_per_hash_1kb=_estimate_power(920, 20, 3.3),
            suitability_score=0.20,
            notes=["64-bit arithmetic very expensive on 8-bit ALU", "High RAM usage"],
        ),
        EmbeddedProfile(
            algorithm="SHA-384",
            platform="32-bit MCU (Cortex-M)",
            rom_bytes=4_200,
            ram_bytes=440,
            cycles_per_byte=46.0,
            hw_accel_available=True,
            hw_accel_notes="Some STM32 HASH peripherals support SHA-384",
            throughput_kbps=_compute_throughput(168, 46),
            power_uw_per_hash_1kb=_estimate_power(46, 168, 3.3),
            suitability_score=0.65,
            notes=["64-bit ops emulated on 32-bit core", "Acceptable with HW accel"],
        ),
        EmbeddedProfile(
            algorithm="SHA-384",
            platform="64-bit Application Processor",
            rom_bytes=4_200,
            ram_bytes=440,
            cycles_per_byte=5.2,
            hw_accel_available=True,
            hw_accel_notes="ARMv8-A Crypto Extensions",
            throughput_kbps=_compute_throughput(1500, 5.2),
            power_uw_per_hash_1kb=_estimate_power(5.2, 1500, 1.8),
            suitability_score=0.90,
            notes=["Native 64-bit ops", "Faster than SHA-256 on 64-bit"],
        ),
    ])

    # ---- SHA-512 ----
    profiles.extend([
        EmbeddedProfile(
            algorithm="SHA-512",
            platform="8-bit MCU",
            rom_bytes=5_600,
            ram_bytes=520,
            cycles_per_byte=940.0,
            hw_accel_available=False,
            hw_accel_notes="No HW support on 8-bit MCUs",
            throughput_kbps=_compute_throughput(20, 940),
            power_uw_per_hash_1kb=_estimate_power(940, 20, 3.3),
            suitability_score=0.15,
            notes=["Not recommended for 8-bit", "Consider SHA-256 or BLAKE2s"],
        ),
        EmbeddedProfile(
            algorithm="SHA-512",
            platform="32-bit MCU (Cortex-M)",
            rom_bytes=4_200,
            ram_bytes=440,
            cycles_per_byte=48.0,
            hw_accel_available=True,
            hw_accel_notes="Limited HW support on 32-bit MCUs",
            throughput_kbps=_compute_throughput(168, 48),
            power_uw_per_hash_1kb=_estimate_power(48, 168, 3.3),
            suitability_score=0.60,
            notes=["64-bit emulation overhead", "Only if >256-bit security needed"],
        ),
        EmbeddedProfile(
            algorithm="SHA-512",
            platform="64-bit Application Processor",
            rom_bytes=4_200,
            ram_bytes=440,
            cycles_per_byte=5.0,
            hw_accel_available=True,
            hw_accel_notes="ARMv8-A Crypto Extensions, Intel SHA-NI (partial)",
            throughput_kbps=_compute_throughput(1500, 5.0),
            power_uw_per_hash_1kb=_estimate_power(5.0, 1500, 1.8),
            suitability_score=0.90,
            notes=["Native 64-bit, fastest SHA-2 variant on 64-bit"],
        ),
    ])

    # ---- SHA3-256 ----
    profiles.extend([
        EmbeddedProfile(
            algorithm="SHA3-256",
            platform="8-bit MCU",
            rom_bytes=6_200,
            ram_bytes=220,  # 200-byte state (1600 bits) + overhead
            cycles_per_byte=1_200.0,
            hw_accel_available=False,
            hw_accel_notes="No HW support on 8-bit MCUs",
            throughput_kbps=_compute_throughput(20, 1200),
            power_uw_per_hash_1kb=_estimate_power(1200, 20, 3.3),
            suitability_score=0.15,
            notes=["Very slow on 8-bit", "64-bit lane operations expensive"],
        ),
        EmbeddedProfile(
            algorithm="SHA3-256",
            platform="32-bit MCU (Cortex-M)",
            rom_bytes=4_800,
            ram_bytes=220,
            cycles_per_byte=52.0,
            hw_accel_available=False,
            hw_accel_notes="Very few 32-bit MCUs have SHA-3 HW (some newer STM32H5)",
            throughput_kbps=_compute_throughput(168, 52),
            power_uw_per_hash_1kb=_estimate_power(52, 168, 3.3),
            suitability_score=0.55,
            notes=["Compact state (200 bytes)", "Slower than SHA-256 in SW"],
        ),
        EmbeddedProfile(
            algorithm="SHA3-256",
            platform="64-bit Application Processor",
            rom_bytes=4_800,
            ram_bytes=220,
            cycles_per_byte=11.0,
            hw_accel_available=False,
            hw_accel_notes="Limited HW support (some newer Intel/AMD, Graviton3)",
            throughput_kbps=_compute_throughput(1500, 11.0),
            power_uw_per_hash_1kb=_estimate_power(11.0, 1500, 1.8),
            suitability_score=0.80,
            notes=["Good throughput on 64-bit", "Small state is cache-friendly"],
        ),
    ])

    # ---- SHA3-512 ----
    profiles.extend([
        EmbeddedProfile(
            algorithm="SHA3-512",
            platform="8-bit MCU",
            rom_bytes=6_200,
            ram_bytes=220,
            cycles_per_byte=2_100.0,
            hw_accel_available=False,
            hw_accel_notes="No HW support",
            throughput_kbps=_compute_throughput(20, 2100),
            power_uw_per_hash_1kb=_estimate_power(2100, 20, 3.3),
            suitability_score=0.05,
            notes=["Not practical on 8-bit MCUs"],
        ),
        EmbeddedProfile(
            algorithm="SHA3-512",
            platform="32-bit MCU (Cortex-M)",
            rom_bytes=4_800,
            ram_bytes=220,
            cycles_per_byte=95.0,
            hw_accel_available=False,
            hw_accel_notes="No dedicated HW accelerators available",
            throughput_kbps=_compute_throughput(168, 95),
            power_uw_per_hash_1kb=_estimate_power(95, 168, 3.3),
            suitability_score=0.35,
            notes=["Low rate (576 bits) limits throughput", "Only for high-security needs"],
        ),
        EmbeddedProfile(
            algorithm="SHA3-512",
            platform="64-bit Application Processor",
            rom_bytes=4_800,
            ram_bytes=220,
            cycles_per_byte=19.0,
            hw_accel_available=False,
            hw_accel_notes="Limited HW support",
            throughput_kbps=_compute_throughput(1500, 19.0),
            power_uw_per_hash_1kb=_estimate_power(19.0, 1500, 1.8),
            suitability_score=0.70,
            notes=["Acceptable for high-assurance applications"],
        ),
    ])

    # ---- BLAKE2b ----
    profiles.extend([
        EmbeddedProfile(
            algorithm="BLAKE2b",
            platform="8-bit MCU",
            rom_bytes=4_800,
            ram_bytes=360,
            cycles_per_byte=780.0,
            hw_accel_available=False,
            hw_accel_notes="No dedicated HW; 64-bit ops expensive on 8-bit",
            throughput_kbps=_compute_throughput(20, 780),
            power_uw_per_hash_1kb=_estimate_power(780, 20, 3.3),
            suitability_score=0.25,
            notes=["64-bit word size unsuitable for 8-bit", "Use BLAKE2s instead"],
        ),
        EmbeddedProfile(
            algorithm="BLAKE2b",
            platform="32-bit MCU (Cortex-M)",
            rom_bytes=3_600,
            ram_bytes=360,
            cycles_per_byte=36.0,
            hw_accel_available=False,
            hw_accel_notes="No dedicated HW; software-only",
            throughput_kbps=_compute_throughput(168, 36),
            power_uw_per_hash_1kb=_estimate_power(36, 168, 3.3),
            suitability_score=0.65,
            notes=["Decent SW performance", "64-bit emulation overhead on CM4"],
        ),
        EmbeddedProfile(
            algorithm="BLAKE2b",
            platform="64-bit Application Processor",
            rom_bytes=3_600,
            ram_bytes=360,
            cycles_per_byte=3.5,
            hw_accel_available=False,
            hw_accel_notes="Pure software, but fastest SW hash on 64-bit",
            throughput_kbps=_compute_throughput(1500, 3.5),
            power_uw_per_hash_1kb=_estimate_power(3.5, 1500, 1.8),
            suitability_score=0.95,
            notes=["Fastest software hash on 64-bit platforms", "No HW accel needed"],
        ),
    ])

    # ---- BLAKE2s ----
    profiles.extend([
        EmbeddedProfile(
            algorithm="BLAKE2s",
            platform="8-bit MCU",
            rom_bytes=2_800,
            ram_bytes=200,
            cycles_per_byte=340.0,
            hw_accel_available=False,
            hw_accel_notes="No HW, but 32-bit design is manageable on 8-bit",
            throughput_kbps=_compute_throughput(20, 340),
            power_uw_per_hash_1kb=_estimate_power(340, 20, 3.3),
            suitability_score=0.70,
            notes=["Best non-SHA-2 option for 8-bit", "32-bit words fit well"],
        ),
        EmbeddedProfile(
            algorithm="BLAKE2s",
            platform="32-bit MCU (Cortex-M)",
            rom_bytes=2_400,
            ram_bytes=180,
            cycles_per_byte=14.0,
            hw_accel_available=False,
            hw_accel_notes="No dedicated HW; pure software",
            throughput_kbps=_compute_throughput(168, 14),
            power_uw_per_hash_1kb=_estimate_power(14, 168, 3.3),
            suitability_score=0.92,
            notes=[
                "Excellent on Cortex-M: fast, small footprint, low RAM",
                "Native 32-bit operations, no 64-bit emulation",
            ],
        ),
        EmbeddedProfile(
            algorithm="BLAKE2s",
            platform="64-bit Application Processor",
            rom_bytes=2_400,
            ram_bytes=180,
            cycles_per_byte=5.5,
            hw_accel_available=False,
            hw_accel_notes="Software-only; BLAKE2b is faster on 64-bit",
            throughput_kbps=_compute_throughput(1500, 5.5),
            power_uw_per_hash_1kb=_estimate_power(5.5, 1500, 1.8),
            suitability_score=0.80,
            notes=["Good but BLAKE2b is faster here", "Prefer BLAKE2b on 64-bit"],
        ),
    ])

    return profiles


# ---------------------------------------------------------------------------
# Recommendation engine
# ---------------------------------------------------------------------------

def recommend(
    platform_name: str,
    require_nist: bool = False,
    min_collision_bits: int = 128,
    profiles: Optional[list[EmbeddedProfile]] = None,
) -> list[dict]:
    """
    Recommend algorithms for a given platform, sorted by suitability.

    Parameters
    ----------
    platform_name : must match one of PLATFORMS[].name
    require_nist : filter to NIST-approved algorithms only
    min_collision_bits : minimum collision resistance
    profiles : optional pre-computed profiles

    Returns
    -------
    Sorted list of dicts with algorithm name, score, and reasoning.
    """
    try:
        from .security_analysis import get_security_profiles
    except ImportError:
        from security_analysis import get_security_profiles

    sec_profiles = {sp.name: sp for sp in get_security_profiles()}
    emb_profiles = profiles or get_embedded_profiles()

    candidates = [
        ep for ep in emb_profiles if ep.platform == platform_name
    ]

    if require_nist:
        candidates = [
            ep for ep in candidates
            if sec_profiles.get(ep.algorithm, None)
            and sec_profiles[ep.algorithm].nist_approved
        ]

    candidates = [
        ep for ep in candidates
        if sec_profiles.get(ep.algorithm, None)
        and sec_profiles[ep.algorithm].collision_resistance_bits >= min_collision_bits
    ]

    candidates.sort(key=lambda ep: ep.suitability_score, reverse=True)

    results = []
    for ep in candidates:
        sp = sec_profiles[ep.algorithm]
        results.append({
            "algorithm": ep.algorithm,
            "suitability_score": ep.suitability_score,
            "throughput_kbps": ep.throughput_kbps,
            "rom_bytes": ep.rom_bytes,
            "ram_bytes": ep.ram_bytes,
            "collision_resistance_bits": sp.collision_resistance_bits,
            "nist_approved": sp.nist_approved,
            "reasoning": "; ".join(ep.notes),
        })

    return results


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------

def print_embedded_table(
    profiles: Optional[list[EmbeddedProfile]] = None,
) -> None:
    """Print the embedded analysis table."""
    profiles = profiles or get_embedded_profiles()

    if RICH_AVAILABLE:
        _print_rich_embedded(profiles)
    else:
        _print_plain_embedded(profiles)


def _print_rich_embedded(profiles: list[EmbeddedProfile]) -> None:
    console = Console()

    for plat in PLATFORMS:
        table = Table(
            title=f"Embedded Suitability: {plat.name} ({', '.join(plat.examples[:2])})",
            show_lines=True,
        )
        table.add_column("Algorithm", style="cyan", no_wrap=True)
        table.add_column("ROM (bytes)", justify="right")
        table.add_column("RAM (bytes)", justify="right")
        table.add_column("Cycles/byte", justify="right")
        table.add_column("Throughput (KB/s)", justify="right", style="bold")
        table.add_column("HW Accel", justify="center")
        table.add_column("Score", justify="right", style="bold green")

        plat_profiles = [p for p in profiles if p.platform == plat.name]
        plat_profiles.sort(key=lambda p: p.suitability_score, reverse=True)

        for p in plat_profiles:
            hw = "[green]Yes[/green]" if p.hw_accel_available else "[dim]No[/dim]"
            score_color = "green" if p.suitability_score >= 0.7 else (
                "yellow" if p.suitability_score >= 0.4 else "red"
            )
            table.add_row(
                p.algorithm,
                f"{p.rom_bytes:,}",
                f"{p.ram_bytes:,}",
                f"{p.cycles_per_byte:.0f}",
                f"{p.throughput_kbps:,.0f}",
                hw,
                f"[{score_color}]{p.suitability_score:.2f}[/{score_color}]",
            )

        console.print(table)
        console.print()


def _print_plain_embedded(profiles: list[EmbeddedProfile]) -> None:
    for plat in PLATFORMS:
        print(f"\n--- {plat.name} ({', '.join(plat.examples[:2])}) ---")
        fmt = "{:<12} {:>8} {:>8} {:>10} {:>14} {:>8} {:>6}"
        print(fmt.format("Algorithm", "ROM(B)", "RAM(B)", "Cyc/byte", "KB/s", "HW", "Score"))
        print("-" * 74)
        plat_profiles = [p for p in profiles if p.platform == plat.name]
        plat_profiles.sort(key=lambda p: p.suitability_score, reverse=True)
        for p in plat_profiles:
            print(fmt.format(
                p.algorithm,
                f"{p.rom_bytes:,}",
                f"{p.ram_bytes:,}",
                f"{p.cycles_per_byte:.0f}",
                f"{p.throughput_kbps:,.0f}",
                "Yes" if p.hw_accel_available else "No",
                f"{p.suitability_score:.2f}",
            ))


# ---------------------------------------------------------------------------
# Standalone
# ---------------------------------------------------------------------------

def main() -> None:
    print("=" * 60)
    print("  Embedded Suitability Analysis - Hash Algorithms")
    print("  J. Essmail | Provadis Hochschule Frankfurt")
    print("=" * 60)

    profiles = get_embedded_profiles()
    print_embedded_table(profiles)

    # Save JSON
    results_dir = Path(__file__).resolve().parent.parent / "results"
    results_dir.mkdir(exist_ok=True)
    out_path = results_dir / "embedded_analysis.json"
    data = {
        "platforms": [p.to_dict() for p in PLATFORMS],
        "profiles": [p.to_dict() for p in profiles],
    }
    out_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"\nFull analysis saved to {out_path}")

    # Print recommendations
    print("\n" + "=" * 60)
    print("  Recommendations")
    print("=" * 60)
    for plat in PLATFORMS:
        recs = recommend(plat.name)
        if recs:
            top = recs[0]
            print(
                f"\n  {plat.name}: {top['algorithm']} "
                f"(score {top['suitability_score']:.2f})"
            )
            print(f"    {top['reasoning']}")


if __name__ == "__main__":
    main()
