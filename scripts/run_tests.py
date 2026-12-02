#!/usr/bin/env python3
"""Run tests/*.yaml against wazuh-logtest in a running Wazuh manager container.

Each test case runs in its own wazuh-logtest session, so frequency rules
count only that case's logs.
"""
import re
import subprocess
import sys
from pathlib import Path

import yaml

CONTAINER = "wazuh"
LOGTEST = "/var/ossec/bin/wazuh-logtest"
RULE_MATCH = re.compile(r"\*\*Phase 3: Completed filtering \(rules\)\.\s+id: '(\d+)'\s+level: '(\d+)'")


def run_case(case):
    lines = case["logs"] * case.get("repeat", 1)
    result = subprocess.run(
        ["docker", "exec", "-i", CONTAINER, LOGTEST],
        input="\n".join(lines) + "\n",
        capture_output=True,
        text=True,
        timeout=120,
    )
    # wazuh-logtest prints its results on stderr.
    output = result.stdout + result.stderr
    matches = [(int(rule), int(level)) for rule, level in RULE_MATCH.findall(output)]
    return matches, result


def check(case, matches):
    # No matches at all means logtest didn't run, so a "no_rule" case would pass by accident.
    if not matches:
        return False
    expect = case["expect"]
    if "rule_id" in expect:
        return any(
            rule == expect["rule_id"] and level == expect.get("level", level)
            for rule, level in matches
        )
    if "no_rule" in expect:
        return all(rule != expect["no_rule"] for rule, _ in matches)
    raise ValueError(f"unknown expectation in {case['name']!r}: {expect}")


def main():
    failed = 0
    for path in sorted(Path("tests").glob("*.yaml")):
        for case in yaml.safe_load(path.read_text()):
            matches, result = run_case(case)
            if check(case, matches):
                print(f"PASS  {path.name}: {case['name']}")
                continue
            failed += 1
            print(f"FAIL  {path.name}: {case['name']}")
            print(f"      expected {case['expect']}, rules matched (id, level): {matches}")
            if not matches:
                print(f"      wazuh-logtest exit {result.returncode}")
                print(f"      stdout: {result.stdout[-1500:]!r}")
                print(f"      stderr: {result.stderr[-1500:]!r}")
    print(f"\n{failed} failed" if failed else "\nall tests passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
