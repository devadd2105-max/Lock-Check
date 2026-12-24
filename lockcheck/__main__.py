"""python3 -m lockcheck [--facts]     check this computer (run as administrator to read disk encryption)"""
import argparse
import json
import sys

from .alerts import line
from .check import check, collect

ap = argparse.ArgumentParser(prog="lock-check", usage=__doc__)
ap.add_argument("--facts", action="store_true", help="also print what was read")
a = ap.parse_args()
facts = collect()
if a.facts:
    print(json.dumps(facts), file=sys.stderr)
found = check(facts)
sys.stdout.write("".join(line(x) for x in found))
sys.exit(1 if any(x["severity"] == "high" for x in found) else 0)
