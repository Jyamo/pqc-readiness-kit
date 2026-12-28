"""Fail unless every job the gate depends on finished with 'success'."""

import json
import os
import sys


def problems(needs: dict) -> list[str]:
    if not needs:
        return ["the gate depends on no jobs"]
    return [
        f"{job}: {info.get('result')}"
        for job, info in sorted(needs.items())
        if info.get("result") != "success"
    ]


if __name__ == "__main__":
    found = problems(json.loads(os.environ["NEEDS"]))
    for problem in found:
        print(f"not green - {problem}")
    sys.exit(1 if found else 0)
