#!/usr/bin/env python3
"""
Security analysis and comparison of SHA-2, SHA-3, and BLAKE2 hash families.

Covers collision resistance, known attacks, construction type, NIST approval
status, and quantum resistance estimates.

References:
    - FIPS 180-4 (SHA-2), August 2015
    - FIPS 202 (SHA-3 / Keccak), August 2015
    - RFC 7693 (BLAKE2), November 2015
    - Aumasson et al., "BLAKE2: simpler, smaller, fast as MD5", 2013
    - Bertoni et al., "The Keccak Reference", 2011
    - Bernstein, "Cost analysis of hash collisions", 2009
    - Amy et al., "Estimating the cost of generic quantum pre-image attacks", 2016

Author: Jalal Essmail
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
# Algorithm security profiles
# ---------------------------------------------------------------------------

@dataclass
class SecurityProfile:
    """Security properties of a single hash algorithm."""
    name: str
    family: str
    output_bits: int
    internal_state_bits: int
    block_size_bits: int
    construction: str  # e.g. "Merkle-Damgard", "Sponge", "HAIFA"
    collision_resistance_bits: int
    preimage_resistance_bits: int
    second_preimage_resistance_bits: int
    length_extension_vulnerable: bool
    nist_approved: bool
    nist_standard: str
    best_known_attack: str
    best_known_attack_complexity: str
    quantum_collision_bits: int  # effective security under Grover
    quantum_preimage_bits: int
    year_standardized: int
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "family": self.family,
            "output_bits": self.output_bits,
            "internal_state_bits": self.internal_state_bits,
            "block_size_bits": self.block_size_bits,
            "construction": self.construction,
            "collision_resistance_bits": self.collision_resistance_bits,
            "preimage_resistance_bits": self.preimage_resistance_bits,
            "second_preimage_resistance_bits": self.second_preimage_resistance_bits,
            "length_extension_vulnerable": self.length_extension_vulnerable,
            "nist_approved": self.nist_approved,
            "nist_standard": self.nist_standard,
            "best_known_attack": self.best_known_attack,
            "best_known_attack_complexity": self.best_known_attack_complexity,
            "quantum_collision_bits": self.quantum_collision_bits,
            "quantum_preimage_bits": self.quantum_preimage_bits,
            "year_standardized": self.year_standardized,
            "notes": self.notes,
        }


# ---------------------------------------------------------------------------
# Database of algorithm profiles
# ---------------------------------------------------------------------------

def get_security_profiles() -> list[SecurityProfile]:
    """Return security profiles for all evaluated algorithms."""
    return [
        SecurityProfile(
            name="SHA-256",
            family="SHA-2",
            output_bits=256,
            internal_state_bits=256,
            block_size_bits=512,
            construction="Merkle-Damgard",
            collision_resistance_bits=128,
            preimage_resistance_bits=256,
            second_preimage_resistance_bits=256,
            length_extension_vulnerable=True,
            nist_approved=True,
            nist_standard="FIPS 180-4",
            best_known_attack="Generic birthday (no structural break)",
            best_known_attack_complexity="2^128",
            quantum_collision_bits=85,   # BHT algorithm: ~2^(n/3)
            quantum_preimage_bits=128,   # Grover: 2^(n/2)
            year_standardized=2001,
            notes=[
                "De-facto standard for most applications",
                "Vulnerable to length-extension attacks (use HMAC or SHA-512/256)",
                "Hardware acceleration: Intel SHA-NI, ARMv8-A Crypto Extensions",
                "No structural attacks found in 20+ years",
            ],
        ),
        SecurityProfile(
            name="SHA-384",
            family="SHA-2",
            output_bits=384,
            internal_state_bits=512,
            block_size_bits=1024,
            construction="Merkle-Damgard",
            collision_resistance_bits=192,
            preimage_resistance_bits=384,
            second_preimage_resistance_bits=384,
            length_extension_vulnerable=False,  # truncated from 512-bit state
            nist_approved=True,
            nist_standard="FIPS 180-4",
            best_known_attack="Generic birthday (no structural break)",
            best_known_attack_complexity="2^192",
            quantum_collision_bits=128,
            quantum_preimage_bits=192,
            year_standardized=2001,
            notes=[
                "Truncation of SHA-512 to 384 bits",
                "Not vulnerable to length-extension due to truncation",
                "Faster than SHA-256 on 64-bit platforms (uses 64-bit words)",
            ],
        ),
        SecurityProfile(
            name="SHA-512",
            family="SHA-2",
            output_bits=512,
            internal_state_bits=512,
            block_size_bits=1024,
            construction="Merkle-Damgard",
            collision_resistance_bits=256,
            preimage_resistance_bits=512,
            second_preimage_resistance_bits=512,
            length_extension_vulnerable=True,
            nist_approved=True,
            nist_standard="FIPS 180-4",
            best_known_attack="Generic birthday (no structural break)",
            best_known_attack_complexity="2^256",
            quantum_collision_bits=170,
            quantum_preimage_bits=256,
            year_standardized=2001,
            notes=[
                "Highest security margin in SHA-2 family",
                "Uses 64-bit arithmetic -- slower on 32-bit / 8-bit MCUs",
                "Vulnerable to length-extension (use SHA-512/256 truncation variant)",
            ],
        ),
        SecurityProfile(
            name="SHA3-256",
            family="SHA-3",
            output_bits=256,
            internal_state_bits=1600,
            block_size_bits=1088,  # rate = 1088 bits for SHA3-256
            construction="Sponge (Keccak)",
            collision_resistance_bits=128,
            preimage_resistance_bits=256,
            second_preimage_resistance_bits=256,
            length_extension_vulnerable=False,
            nist_approved=True,
            nist_standard="FIPS 202",
            best_known_attack="Generic birthday (no structural break on full rounds)",
            best_known_attack_complexity="2^128",
            quantum_collision_bits=85,
            quantum_preimage_bits=128,
            year_standardized=2015,
            notes=[
                "Sponge construction -- inherently immune to length-extension",
                "24 rounds of Keccak-f[1600] permutation",
                "Large internal state (1600 bits) provides high security margin",
                "Best known attack on reduced rounds: 8 of 24 (Dinur et al., 2012)",
                "Software throughput lower than SHA-2 on most architectures",
            ],
        ),
        SecurityProfile(
            name="SHA3-512",
            family="SHA-3",
            output_bits=512,
            internal_state_bits=1600,
            block_size_bits=576,  # rate = 576 bits for SHA3-512
            construction="Sponge (Keccak)",
            collision_resistance_bits=256,
            preimage_resistance_bits=512,
            second_preimage_resistance_bits=512,
            length_extension_vulnerable=False,
            nist_approved=True,
            nist_standard="FIPS 202",
            best_known_attack="Generic birthday (no structural break on full rounds)",
            best_known_attack_complexity="2^256",
            quantum_collision_bits=170,
            quantum_preimage_bits=256,
            year_standardized=2015,
            notes=[
                "Lower rate (576 bits) means lower throughput than SHA3-256",
                "Capacity of 1024 bits provides very high security margin",
                "Suitable for long-term archival signatures",
            ],
        ),
        SecurityProfile(
            name="BLAKE2b",
            family="BLAKE2",
            output_bits=512,
            internal_state_bits=512,
            block_size_bits=1024,
            construction="HAIFA (modified Merkle-Damgard)",
            collision_resistance_bits=256,
            preimage_resistance_bits=512,
            second_preimage_resistance_bits=512,
            length_extension_vulnerable=False,
            nist_approved=False,
            nist_standard="RFC 7693 (IETF, not NIST)",
            best_known_attack="Reduced-round: 2.5 of 12 rounds (Aumasson et al.)",
            best_known_attack_complexity="2^256 (full rounds)",
            quantum_collision_bits=170,
            quantum_preimage_bits=256,
            year_standardized=2013,
            notes=[
                "Based on ChaCha stream cipher core (ARX design)",
                "HAIFA construction: built-in salt, personalization, tree hashing",
                "Not NIST-approved but widely adopted (WireGuard, Argon2, libsodium)",
                "64-bit optimized -- fastest in software on 64-bit platforms",
                "Supports keyed hashing natively (no separate HMAC needed)",
                "Used as KDF in Argon2 password hashing (winner of PHC 2015)",
            ],
        ),
        SecurityProfile(
            name="BLAKE2s",
            family="BLAKE2",
            output_bits=256,
            internal_state_bits=256,
            block_size_bits=512,
            construction="HAIFA (modified Merkle-Damgard)",
            collision_resistance_bits=128,
            preimage_resistance_bits=256,
            second_preimage_resistance_bits=256,
            length_extension_vulnerable=False,
            nist_approved=False,
            nist_standard="RFC 7693 (IETF, not NIST)",
            best_known_attack="Reduced-round: 2.5 of 10 rounds (Aumasson et al.)",
            best_known_attack_complexity="2^128 (full rounds)",
            quantum_collision_bits=85,
            quantum_preimage_bits=128,
            year_standardized=2013,
            notes=[
                "32-bit optimized variant -- ideal for ARM Cortex-M and 8-bit MCUs",
                "10 rounds (vs 12 for BLAKE2b) with 32-bit words",
                "Supports keyed hashing natively",
                "Used in Linux kernel (4.17+) for SipHash replacement in some paths",
            ],
        ),
    ]


# ---------------------------------------------------------------------------
# Comparison matrix
# ---------------------------------------------------------------------------

def generate_comparison_matrix(
    profiles: Optional[list[SecurityProfile]] = None,
) -> dict:
    """Generate a structured comparison matrix."""
    profiles = profiles or get_security_profiles()

    matrix = {
        "algorithms": [p.to_dict() for p in profiles],
        "comparison": {
            "collision_resistance": {
                p.name: p.collision_resistance_bits for p in profiles
            },
            "preimage_resistance": {
                p.name: p.preimage_resistance_bits for p in profiles
            },
            "length_extension_safe": {
                p.name: not p.length_extension_vulnerable for p in profiles
            },
            "nist_approved": {
                p.name: p.nist_approved for p in profiles
            },
            "quantum_collision_resistance": {
                p.name: p.quantum_collision_bits for p in profiles
            },
            "construction_type": {
                p.name: p.construction for p in profiles
            },
        },
        "recommendations": {
            "compliance_critical": "SHA-256 or SHA3-256 (NIST FIPS approved)",
            "maximum_security": "SHA3-512 (sponge, 256-bit collision resistance, no length-extension)",
            "maximum_performance": "BLAKE2b (64-bit) or BLAKE2s (32-bit)",
            "embedded_32bit": "BLAKE2s (32-bit words, small state, fast in software)",
            "post_quantum_conservative": "SHA3-512 or SHA-512 (>= 256-bit collision resistance)",
        },
    }
    return matrix


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------

def print_security_table(profiles: Optional[list[SecurityProfile]] = None) -> None:
    """Print the security comparison table."""
    profiles = profiles or get_security_profiles()

    if RICH_AVAILABLE:
        _print_rich_security(profiles)
    elif TABULATE_AVAILABLE:
        _print_tabulate_security(profiles)
    else:
        _print_plain_security(profiles)


def _print_rich_security(profiles: list[SecurityProfile]) -> None:
    console = Console()

    # Main properties table
    table = Table(title="Security Properties Comparison", show_lines=True)
    table.add_column("Algorithm", style="cyan", no_wrap=True)
    table.add_column("Construction", style="yellow")
    table.add_column("Output (bits)", justify="right")
    table.add_column("Collision (bits)", justify="right", style="bold")
    table.add_column("Len-Ext Safe", justify="center")
    table.add_column("NIST", justify="center")
    table.add_column("Q-Collision (bits)", justify="right")

    for p in profiles:
        le_safe = "[green]Yes[/green]" if not p.length_extension_vulnerable else "[red]No[/red]"
        nist = "[green]Yes[/green]" if p.nist_approved else "[yellow]No[/yellow]"
        table.add_row(
            p.name,
            p.construction,
            str(p.output_bits),
            str(p.collision_resistance_bits),
            le_safe,
            nist,
            str(p.quantum_collision_bits),
        )

    console.print(table)
    console.print()

    # Notes
    for p in profiles:
        console.print(f"[bold cyan]{p.name}[/bold cyan] ({p.nist_standard}):")
        for note in p.notes:
            console.print(f"  - {note}")
        console.print()


def _print_tabulate_security(profiles: list[SecurityProfile]) -> None:
    headers = [
        "Algorithm", "Construction", "Output", "Collision",
        "Len-Ext Safe", "NIST", "Q-Collision",
    ]
    rows = []
    for p in profiles:
        rows.append([
            p.name,
            p.construction,
            p.output_bits,
            p.collision_resistance_bits,
            "Yes" if not p.length_extension_vulnerable else "No",
            "Yes" if p.nist_approved else "No",
            p.quantum_collision_bits,
        ])
    print(tabulate(rows, headers=headers, tablefmt="grid"))


def _print_plain_security(profiles: list[SecurityProfile]) -> None:
    fmt = "{:<12} {:<22} {:>6} {:>10} {:>10} {:>6} {:>10}"
    print(fmt.format(
        "Algorithm", "Construction", "Output", "Collision",
        "LE-Safe", "NIST", "Q-Coll",
    ))
    print("-" * 82)
    for p in profiles:
        print(fmt.format(
            p.name,
            p.construction,
            p.output_bits,
            p.collision_resistance_bits,
            "Yes" if not p.length_extension_vulnerable else "No",
            "Yes" if p.nist_approved else "No",
            p.quantum_collision_bits,
        ))


# ---------------------------------------------------------------------------
# Standalone
# ---------------------------------------------------------------------------

def main() -> None:
    print("=" * 60)
    print("  Security Analysis - Hash Algorithm Comparison")
    print("  Jalal Essmail | Provadis Hochschule Frankfurt")
    print("=" * 60)
    print()

    profiles = get_security_profiles()
    print_security_table(profiles)

    matrix = generate_comparison_matrix(profiles)

    # Save to file
    results_dir = Path(__file__).resolve().parent.parent / "results"
    results_dir.mkdir(exist_ok=True)
    out_path = results_dir / "security_analysis.json"
    out_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")
    print(f"\nFull analysis saved to {out_path}")


if __name__ == "__main__":
    main()
