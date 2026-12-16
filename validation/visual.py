"""Inspect only synthetic UI captures referenced by successful test receipts."""
from collections import Counter
import json
import math
from pathlib import Path
import sys

from PIL import Image, ImageStat

from release import TESTS, read, require, sha


def inspect(root, binary):
    result = Counter()
    dimensions = Counter()
    for record in sorted(root.rglob("receipt.json")):
        receipt = read(record)
        name = receipt["scenario"]
        script = read(TESTS / (name + ".json"))
        require(not script.get("passive"), "Refusing live capture")
        require(receipt["ok"] and receipt["exe"].lower() == binary, "Wrong receipt")
        result["runs"] += 1
        for row in receipt["screens"]:
            path = record.parent / row["name"]
            require(sha(path) == row["sha256"].lower(), "Image changed since capture")
            with Image.open(path) as image:
                require(image.format == "PNG", "Unexpected format")
                dimensions[f"{image.width}x{image.height}"] += 1
                frame = image.convert("L")
                lo, hi = frame.getextrema()
                require(hi - lo > 80 and ImageStat.Stat(frame).stddev[0] > 4,
                        f"Check blank or low contrast frame {name}/{path.name}")
            result["screens"] += 1
            controls = read(path.with_suffix(".json"))
            for entry in controls:
                coords = entry["rect"]
                require(len(coords) == 4 and all(math.isfinite(x) for x in coords), "Invalid bounds")
                if entry["visible"]:
                    result["visible_observations"] += 1
                    result["focused_observations"] += int(entry["focus"])
                    result["disabled_observations"] += int(not entry["enabled"])
                    require("\ufffd" not in entry["label"], f"Replacement character {name}/{path.name}")
    require(result["screens"] > 0, "Empty set")
    return dict(result, dimensions=dict(dimensions))


if __name__ == "__main__":
    exe, target, *dirs = map(Path, sys.argv[1:])
    binary = sha(exe)
    summary = Counter()
    sizes = Counter()
    for directory in dirs:
        outcome = inspect(directory, binary)
        sizes.update(outcome.pop("dimensions"))
        summary.update(outcome)
        print(directory.name, outcome["screens"], flush=True)
    data = dict(summary, dimensions=dict(sizes), binary_sha256=binary)
    with target.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(data, out, indent=2)
        out.write("\n")
    print(json.dumps(data))
