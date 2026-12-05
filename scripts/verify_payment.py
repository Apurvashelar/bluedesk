"""Prove a BlueDesk payment on the Fetch.ai Dorado ledger. Read-only, no keys needed.

  python3 scripts/verify_payment.py <tx hash>
  python3 scripts/verify_payment.py --log /tmp/bluedesk-pay.log    # newest CommitPayment in a pay_service.py log
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import time
import urllib.request
from decimal import Decimal

REST = "https://rest-dorado.fetch.ai/cosmos/tx/v1beta1/txs/"
EXPLORER = "https://explore-dorado.fetch.ai/transactions/"


def _from_log(path: str) -> str:
    found = re.findall(r"CommitPayment: ([0-9A-Fa-f]{64})", pathlib.Path(path).read_text())
    if not found:
        raise SystemExit(f"No CommitPayment line in {path} yet. Did the buyer pay?")
    return found[-1]


def _fetch(tx: str) -> dict:
    last: Exception | None = None
    for _ in range(4):
        try:
            request = urllib.request.Request(REST + tx, headers={"User-Agent": "bluedesk", "Accept": "application/json"})
            with urllib.request.urlopen(request, timeout=15) as response:
                return json.load(response)["tx_response"]
        except Exception as exc:  # the block can take a few seconds to show up
            last = exc
            time.sleep(3)
    raise SystemExit(f"Ledger lookup failed: {type(last).__name__}. Open {EXPLORER}{tx}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Prove a BlueDesk payment on Dorado.")
    parser.add_argument("tx", nargs="?", default="")
    parser.add_argument("--log", default="", help="pay_service.py output file")
    args = parser.parse_args()
    tx = args.tx.strip() or (_from_log(args.log) if args.log else "")
    if not re.fullmatch(r"[0-9A-Fa-f]{64}", tx):
        raise SystemExit("Give a 64-character transaction hash, or --log <file>.")

    result = _fetch(tx)
    ok = result.get("code") == 0
    print("✅ PAYMENT SUCCEEDED on Fetch.ai Dorado" if ok else f"❌ PAYMENT FAILED (code {result.get('code')})")
    print(f"   tx      {tx}")
    print(f"   block   {result.get('height')}  at {result.get('timestamp')}")
    for event in result.get("events", []):
        attrs = {a["key"]: a["value"] for a in event.get("attributes", [])}
        # msg_index marks the transfer the buyer signed; the other transfer is the network fee.
        if event.get("type") == "transfer" and "msg_index" in attrs:
            amount = Decimal(attrs["amount"].removesuffix("atestfet")) / Decimal(10**18)
            print(f"   from    {attrs['sender']}  (buyer)")
            print(f"   to      {attrs['recipient']}  (BlueDesk Lead)")
            print(f"   amount  {amount.normalize():f} testnet FET")
    print(f"   verify  {EXPLORER}{tx}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
