"""DEMO_INPROCESS=1 starts Desk alone. The other five names are functions Desk calls."""

from __future__ import annotations

import os


def main() -> None:
    if os.environ.get("DEMO_INPROCESS", "1") == "0":
        print("DEMO_INPROCESS=0: worker processes are not split. Desk still calls them in-process.")
    else:
        print("DEMO_INPROCESS=1: starting Desk. Zerodon, Gate, PatchMan, Intel, and Breakman stay in this process.")
    from bluedesk.desk import main as desk_main

    desk_main()


if __name__ == "__main__":
    main()
