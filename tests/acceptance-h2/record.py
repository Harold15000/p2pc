#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Records the results of the manual protocols of the H2 acceptance criteria in a sheet. See README.md.

The code lives in ``h2record.py``, for the same reason as ``run.py``'s.
"""

import sys

if sys.version_info < (3, 11):  # pragma: no cover
    sys.exit("record.py needs Python 3.11 or newer")

from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import h2record  # noqa: E402

if __name__ == "__main__":
    sys.exit(h2record.main())
