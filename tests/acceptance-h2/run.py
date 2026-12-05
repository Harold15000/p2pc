#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Runs the P2PC H2 beta acceptance criteria (spec H2 §16) and writes an evidence report. See README.md.

The code lives in ``h2runner.py``: this module only starts it, so that no module of this harness is named like one of
the H1 harness (``tests/acceptance/run.py``) when both suites' self-tests run in one pytest process.
"""

import sys

if sys.version_info < (3, 12):  # pragma: no cover
    sys.exit("run.py needs Python 3.12 or newer")

from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import h2runner  # noqa: E402

if __name__ == "__main__":
    sys.exit(h2runner.main())
