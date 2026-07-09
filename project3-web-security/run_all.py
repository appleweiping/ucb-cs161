#!/usr/bin/env python3
"""
CS161 Project 3 driver. For each mode (vuln, secure) it boots the lab app, runs every
exploit, and records the outcome. The pass criterion is: every attack SUCCEEDS against
the vulnerable app and is BLOCKED by the secured app (the fix is the only difference).

    python run_all.py

Evidence is written to results/project3/.
"""
import os
import subprocess
import sys
import time

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from exploits import ATTACKS  # noqa: E402

RESULTS = os.path.join(HERE, "..", "results", "project3")
os.makedirs(RESULTS, exist_ok=True)
PY = sys.executable


def boot(mode, port):
    env = dict(os.environ, CS161_MODE=mode, CS161_PORT=str(port), CS161_DB=":memory:")
    proc = subprocess.Popen([PY, os.path.join(HERE, "app.py")], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            requests.get(base, timeout=0.5)
            return proc, base
        except requests.RequestException:
            time.sleep(0.2)
    proc.terminate()
    raise RuntimeError(f"{mode} server did not start")


def run_mode(mode, port):
    proc, base = boot(mode, port)
    lines = [f"### mode = {mode}  ({base})", ""]
    outcomes = {}
    try:
        for name, fn in ATTACKS:
            ok, detail = fn(base)
            outcomes[name] = ok
            verdict = "SUCCEEDS" if ok else "blocked "
            lines.append(f"[{verdict}] {name}: {detail}")
    finally:
        proc.terminate()
        proc.wait()
    return outcomes, "\n".join(lines)


def main():
    vuln_out, vuln_txt = run_mode("vuln", 5011)
    sec_out, sec_txt = run_mode("secure", 5012)

    report = [vuln_txt, "", sec_txt, "", "=" * 60, "VERDICT (attack must land on vuln, be blocked on secure):"]
    all_good = True
    for name, _ in ATTACKS:
        landed = vuln_out[name]
        blocked = not sec_out[name]
        good = landed and blocked
        all_good = all_good and good
        report.append(f"  {'PASS' if good else 'FAIL'}  {name}: "
                      f"vuln={'hit' if landed else 'miss'}, secure={'blocked' if blocked else 'OPEN'}")
    report.append("")
    report.append("[ALL PASS] every hole exploitable in vuln mode and closed in secure mode"
                  if all_good else "[FAILURE] see above")

    text = "\n".join(report)
    print(text)
    with open(os.path.join(RESULTS, "exploit_run.txt"), "w") as f:
        f.write(text + "\n")
    sys.exit(0 if all_good else 1)


if __name__ == "__main__":
    main()
