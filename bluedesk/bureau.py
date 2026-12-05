"""DEMO_INPROCESS=1 starts Lead Agent alone. The other five names are functions Lead Agent calls."""

from __future__ import annotations

import os


def main() -> None:
    if os.environ.get("DEMO_INPROCESS", "1") == "0":
        print("DEMO_INPROCESS=0: worker processes are not split. Lead Agent still calls them in-process.")
    else:
        print("DEMO_INPROCESS=1: starting Lead Agent. Vuln Agent, Review Agent, Patch Agent, Phish Agent, and OffSec Agent stay in this process.")
    from bluedesk.lead import main as lead_main

    lead_main()


if __name__ == "__main__":
    main()
