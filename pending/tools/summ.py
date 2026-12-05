import json
import sys


def load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def summary(report):
    keys = ["files", "clean", "suspicious", "malicious", "errors", "wall_millis",
            "throughput_mib_per_second", "latency_p50_micros", "latency_p95_micros",
            "latency_p99_micros"]
    return {key: report.get(key) for key in keys}


def main():
    report = load(sys.argv[1])
    print(summary(report))
    incomplete = [r for r in report["results"] if r.get("completeness") not in (None, "Complete", "PrefixOnly", "PrefixAndTargetedRegions", "ResourceLimitReached")]
    for result in report["results"]:
        if result["verdict"] != "clean":
            print("  ", result["verdict"], result["path"][:100], result["threat_name"],
                  result["risk_score"], result.get("completeness"))
    if incomplete:
        print("  not repeatable:", len(incomplete))
        for result in incomplete[:20]:
            print("    ", result["path"][:100], result.get("completeness"), result["elapsed_micros"])
    slow = sorted(report["results"], key=lambda r: -r["elapsed_micros"])[:8]
    print("  slowest:", [(r["path"][:40], r["elapsed_micros"] // 1000) for r in slow])
    if len(sys.argv) > 2:
        other = load(sys.argv[2])
        before = {r["path"]: r for r in other["results"]}
        changed = 0
        for result in report["results"]:
            old = before.get(result["path"])
            if old is None:
                continue
            if (old["verdict"], old["threat_name"]) != (result["verdict"], result["threat_name"]):
                changed += 1
                print("  CHANGED", result["path"][:100], (old["verdict"], old["threat_name"]),
                      "->", (result["verdict"], result["threat_name"]))
        print("  verdict changes vs", sys.argv[2], ":", changed)


main()
