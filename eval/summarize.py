
# SYMPACT evaluation - build the results table
#
#   python -m eval.summarize eval/results.json > eval/RESULTS.md
#
# results.json is a list of runs:
#   {"scenario": "S1", "variant": "installation-policy", "device": "pico",
#    "leaked": 0, "ms_to_block": 12.5, "pass": true, "notes": ""}

import json
import statistics
import sys
from collections import defaultdict

VARIANTS = ["no-defence", "in-process-disable", "installation-policy"]


def _num(value):
    return f"{value:g}" if isinstance(value, (int, float)) else "-"


def summarise(runs):
    groups = defaultdict(list)
    for run in runs:
        groups[(run["scenario"], run.get("variant", "-"),
                run.get("device", "-"))].append(run)

    lines = ["| Scenario | Variant | Device | Runs | Leaked keys (median, max) "
             "| ms to block (median) | Pass |",
             "|---|---|---|---|---|---|---|"]
    for (scenario, variant, device), items in sorted(groups.items()):
        leaked = [r["leaked"] for r in items if r.get("leaked") is not None]
        timing = [r["ms_to_block"] for r in items
                  if r.get("ms_to_block") is not None]
        passed = sum(1 for r in items if r.get("pass"))
        lines.append(
            f"| {scenario} | {variant} | {device} | {len(items)} | "
            f"{_num(statistics.median(leaked)) if leaked else '-'}, "
            f"{_num(max(leaked)) if leaked else '-'} | "
            f"{_num(round(statistics.median(timing), 1)) if timing else '-'} | "
            f"{passed}/{len(items)} |")
    return "\n".join(lines)


def main(argv):
    if len(argv) != 2:
        print("Usage: python -m eval.summarize results.json")
        return 2
    with open(argv[1], encoding="utf-8") as file:
        print(summarise(json.load(file)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
