"""Verify the multi-hour run against the submitted GUI steps and saved DEMO data."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics

from PIL import Image

from portable import main_path, read
from release import require, sha


def parse(path):
    return json.loads(path.read_bytes())


def check(binary, root):
    summary = parse(root / "endurance.json")
    steps = parse(root / "trial.json")["steps"]
    ui = root / "UI"
    result = parse(ui / "result.json")
    count = summary["cycles"]
    require(summary["exe"].lower() == sha(binary), "Different executable")
    require(result["error"] is None and summary["measure"]["Exit"] == 0, "Process error")
    require(summary["actions"] == len(result["actions"]) == len(steps) == 14 * count + 5, "Action count")
    require(result["elapsed_ms"] == summary["elapsed"] >= 7200000 and summary["multihour"], "Duration")
    require(len(result["metrics"]["idle"]) == count, "Missing idle samples")
    for item in result["metrics"]["idle"]:
        require(item["duration_ms"] >= summary["idle_seconds"] * 1000, "Short idle window")
    names = [s["shot"] for s in steps if "shot" in s]
    require(names == ["start"] + [f"cycle-{i:03d}" for i in range(1, count+1)] + ["end"], "Screen order")
    index = hashlib.sha256()
    for name in names:
        screen = ui / f"{name}.png"
        with Image.open(screen) as img:
            require(img.width >= 1100 and img.height >= 600, "Unexpected viewport")
            img.verify()
        index.update(f"{sha(screen)}  {screen.name}\n".encode())
        expected = "Utwórz raport" if name == "end" else "Rozpocznij audyt"
        widgets = parse(ui / f"{name}.json")
        require(any(w["label"] == expected and w["enabled"] and w["visible"] for w in widgets),
                f"{expected} not available in {name}")
    project, data, meta = read(main_path(ui))
    require(project["demo"] and meta["schema"] == 2, "Wrong project")
    require(len(data["asset"]) == 82 and len(data["snapshot"]) == 3 and len(project["reports"]) == 7,
            "Incomplete training project")
    require({r["kind"] for r in project["reports"]} >= {"SUM", "REQ"}, "Missing original reports")
    samples = [json.loads(row) for row in (root / "samples.jsonl").read_bytes().splitlines()]
    require(len(samples) == summary["samples"], "Sample count")
    require(samples[-1]["cycles"] == count, "Last cycle not observed")
    for a, b in zip(samples, samples[1:]):
        require(a["elapsed"] < b["elapsed"] and a["cycles"] <= b["cycles"] and a["cpu"] <= b["cpu"],
                "Unexpected counter reset")
    settled = [s for s in samples if s["cycles"] > 0]
    require(summary["max_handles"] == max(s["handles"] for s in samples), "Handle count")
    require(summary["max_private"] == max(s["private"] for s in samples), "Memory count")
    windows = {}
    for key in ("private", "ws", "handles"):
        values = [s[key] for s in settled]
        windows[key] = dict(min=min(values), max=max(values),
                            first_10_median=statistics.median(values[:10]),
                            last_10_median=statistics.median(values[-10:]))
    fields = ("exe", "started", "elapsed", "cycles", "idle_seconds", "actions", "frames",
              "peak_ws", "max_private", "max_handles", "multihour")
    public = {field: summary[field] for field in fields}
    public.update(
        cpu_ms=summary["measure"]["CpuMs"],
        settled=windows,
        screens=len(names),
        screens_index_sha256=index.hexdigest(),
        scenario_sha256=sha(root / "trial.json"),
        result_sha256=sha(ui / "result.json"),
        project=dict(assets=len(data["asset"]), snapshots=len(data["snapshot"]),
                     reports=len(project["reports"]), verified_blobs=len(data["blob"]),
                     records=len(data["record"]), revision=project["revision"]),
        samples=[{k: row[k] for k in ("elapsed", "cycles", "private", "ws", "handles", "cpu")} for row in samples],
    )
    return public


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run acceptance checks without -O")
    verified = check(args.binary, args.directory)
    with args.output.open("x", encoding="utf-8", newline="\n") as file:
        json.dump(verified, file, indent=2)
        file.write("\n")
    verified["samples"] = len(verified["samples"])
    print(json.dumps(verified))


if __name__ == "__main__":
    main()
