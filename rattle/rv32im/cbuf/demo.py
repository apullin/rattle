#!/usr/bin/env python3
"""Prove and replay the circular buffer on RV32IM."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rv32
from embedded.cbuf import demo, single_step

if __name__ == "__main__":
    demo.main(rv32, single_step.RV32)
