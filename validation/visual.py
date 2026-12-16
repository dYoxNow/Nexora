"""Inspect only synthetic UI captures referenced by successful test receipts."""
from collections import Counter
import json
import math
from pathlib import Path
import sys

from PIL import Image, ImageStat

from release import TESTS, read, require, sha


def scale_at(name, screen, script):
    width, height = script["size"]
    cap = max(0.8, min(width / 426, height / 270))
    if name == "zoom_keys":
        if screen.startswith("s") and screen[1:].isdigit():
            return min(int(screen[1:]) / 100, cap)
        if screen == "down":
            return max(level / 100 for level in range(100, 251, 25) if level < round(100 * cap))
        if screen in {"adjusted", "home"}:
            return 1.25
    if name == "verify_zoom" and screen in {"initial", "restored", "motion"}:
        return 1.25
    return min(script.get("scale", 100) / 100, cap)


def geometry(controls, width, height, result, case):
    for entry in controls:
        coords = entry["rect"]
        require(len(coords) == 4 and all(math.isfinite(x) for x in coords), "Invalid bounds")
        x1, y1, x2, y2 = coords
        if not entry["visible"]:
            if entry["focus"]:
                result["scrolled_away_with_focus"] += 1
            continue
        result["visible_observations"] += 1
        result["focused_observations"] += int(entry["focus"])
        result["disabled_observations"] += int(not entry["enabled"])
        label = entry["label"]
        require(label.strip() and "\ufffd" not in label, f"Label in {case}")
        require(x1 < x2 and y1 < y2, f"Empty bounds in {case}")
        if x1 >= width or y1 >= height or x2 <= 0 or y2 <= 0:
            # Canvas and board probes are emitted before clipping the scroll area.
            if label.startswith("Kanban  /  "):
                result["offscreen_drop_regions"] += 1
            elif label.startswith(("Węzeł  /  ", "Relacja  /  ", "Node  /  ", "Link  /  ")):
                result["offscreen_map_regions"] += 1
            else:
                raise ValueError(f"Offscreen control in {case}")
        if entry["focus"]:
            require(min(x1, y1) >= -1 and x2 <= width + 1 and y2 <= height + 1, f"Focus bounds in {case}")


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
                require(list(image.size) == script["size"], f"Unexpected viewport in {name}")
                dimensions[f"{image.width}x{image.height}"] += 1
                scale = scale_at(name, path.stem, script)
                bounds = image.width / scale, image.height / scale
                frame = image.convert("L")
                lo, hi = frame.getextrema()
                require(hi - lo > 80 and ImageStat.Stat(frame).stddev[0] > 4,
                        f"Check blank or low contrast frame {name}/{path.name}")
            result["screens"] += 1
            controls = read(path.with_suffix(".json"))
            geometry(controls, *bounds, result, f"{name}/{path.name}")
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
