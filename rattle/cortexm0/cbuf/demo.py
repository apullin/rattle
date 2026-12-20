#!/usr/bin/env python3
"""Prove and replay the circular buffer on Cortex-M0."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import m0
from embedded.cbuf import demo, single_step

if __name__ == "__main__":
    demo.main(m0, single_step.Thumb)
