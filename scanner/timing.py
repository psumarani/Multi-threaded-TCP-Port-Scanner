"""
timing.py
=========

Timing and stealth profiles for the Multi-thread TCP Port Scanner.

Modeled loosely on Nmap's -T0 through -T5 options: each profile controls
a per-connection delay (for rate limiting / reduced footprint) and a
recommended thread/concurrency ceiling, trading scan speed for stealth
and reduced network/target load.
"""

from __future__ import annotations

from dataclasses import dataclass

from scanner.config import DEFAULT_TIMING_LEVEL


@dataclass(frozen=True, slots=True)
class TimingProfile:
    """
    A single timing/stealth profile.

    Attributes:
        name: Human-readable profile name (e.g. "paranoid").
        level: The numeric level (0-5), matching Nmap's -T convention.
        delay_seconds: Delay applied before each connection attempt.
        max_threads: Recommended maximum worker/concurrency count.
        description: A short explanation of the profile's tradeoffs.
    """

    name: str
    level: int
    delay_seconds: float
    max_threads: int
    description: str


TIMING_PROFILES: dict[int, TimingProfile] = {
    0: TimingProfile(
        name="paranoid",
        level=0,
        delay_seconds=5.0,
        max_threads=1,
        description="Extremely slow, single-threaded. Minimizes detection risk.",
    ),
    1: TimingProfile(
        name="sneaky",
        level=1,
        delay_seconds=1.0,
        max_threads=5,
        description="Slow scanning with a small footprint.",
    ),
    2: TimingProfile(
        name="polite",
        level=2,
        delay_seconds=0.4,
        max_threads=10,
        description="Reduces load on the network and target.",
    ),
    3: TimingProfile(
        name="normal",
        level=3,
        delay_seconds=0.0,
        max_threads=100,
        description="Default, balanced timing.",
    ),
    4: TimingProfile(
        name="aggressive",
        level=4,
        delay_seconds=0.0,
        max_threads=300,
        description="Faster scanning, assumes a reasonably fast/reliable network.",
    ),
    5: TimingProfile(
        name="insane",
        level=5,
        delay_seconds=0.0,
        max_threads=500,
        description="Maximum speed; may sacrifice accuracy on slow links.",
    ),
}


def get_timing_profile(level: int = DEFAULT_TIMING_LEVEL) -> TimingProfile:
    """
    Retrieve a timing profile by its numeric level.

    Args:
        level: An integer from 0 (paranoid) to 5 (insane).

    Returns:
        The matching TimingProfile.

    Raises:
        ValueError: If the level is not between 0 and 5.
    """
    if level not in TIMING_PROFILES:
        raise ValueError(f"Invalid timing level '{level}'. Valid range: 0-5.")
    return TIMING_PROFILES[level]
