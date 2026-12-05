"""Buyer client for the OffSec deep scan. Thin wrapper around scripts/pay_service.py.

Same CLI as pay_service.py; the default message is the kyuto deep scan request.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pay_service import DEEP_SCAN_DONE, DEEP_SCAN_MESSAGE, is_done, main as _main  # noqa: E402

CHAT = DEEP_SCAN_MESSAGE


def _is_findings_summary(text: str) -> bool:
    return is_done(text, DEEP_SCAN_DONE)


def main() -> None:
    _main(default_message=CHAT)


if __name__ == "__main__":
    main()
