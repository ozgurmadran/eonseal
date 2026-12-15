"""Extract the ML-KEM-1024 vectors used by T3 from the NIST ACVP ML-KEM-encapDecap-FIPS203 projection.

Usage: py -I testdata/extract_acvp.py <internalProjection.json> <output.json>

Keeps only the ML-KEM-1024 groups (INTENT.md T3, PLAN.md D-7):
  - decapsulation          (dk, c -> k), including the "modified ciphertext" implicit-rejection cases
  - decapsulationKeyCheck  (dk -> valid?), the FIPS 203 H(ek) check that K5 runs on identity load (INTENT-10)
  - encapsulationKeyCheck  (ek -> valid?), the coefficient check that a trial encapsulation must enforce (§7.1)
The values are copied unchanged; only other parameter sets and functions are dropped.
"""

import json
import sys

KEEP = ("decapsulation", "decapsulationKeyCheck", "encapsulationKeyCheck")


def main(src: str, dst: str) -> None:
    with open(src, encoding="utf-8") as f:
        data = json.load(f)
    out = {
        "source": "usnistgov/ACVP-Server gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json",
        "vsId": data["vsId"],
        "algorithm": data["algorithm"],
        "mode": data["mode"],
        "revision": data["revision"],
        "groups": [],
    }
    for group in data["testGroups"]:
        if group["parameterSet"] != "ML-KEM-1024" or group["function"] not in KEEP:
            continue
        tests = []
        for t in group["tests"]:
            case = {"tcId": t["tcId"], "testPassed": t["testPassed"], "reason": t["reason"]}
            for key in ("ek", "dk", "c", "k"):
                if key in t:
                    case[key] = t[key]
            tests.append(case)
        out["groups"].append({"function": group["function"], "tests": tests})
    with open(dst, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
