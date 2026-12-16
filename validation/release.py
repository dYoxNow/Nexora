"""Verify local test receipts and export a public, synthetic-only index."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct

def default_suites(tag, transfer_suffix=""):
    require(re.fullmatch(r"[a-z0-9_]+", tag), "Unexpected build identifier")
    sets = ("AssetCycle", "Controls", "Display", "Operations", "Profiles", "Protection",
            "Public", "Resumption", "Scope", "Updates", "Vendors", "Vpn")
    result = {"assets" if s == "AssetCycle" else s.lower(): f"test{tag}{s}" for s in sets}
    result["transfer"] = f"transfer{tag}{transfer_suffix}"
    return result



TESTS = Path(__file__).parent / "ui"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def screenshot(path, expected):
    require(path.is_file() and not path.is_symlink(), "Missing or linked screenshot")
    with path.open("rb") as image:
        header = image.read(24)
    require(header[:8] == b"\x89PNG\r\n\x1a\n" and header[12:16] == b"IHDR", "PNG header")
    size = struct.unpack(">II", header[16:24])
    require(all(0 < n <= 8192 for n in size), "PNG dimensions")
    digest = sha(path)
    require(digest == expected.lower(), "Screenshot changed")
    return digest


def event(step):
    """Translate a GUI step to the public part of the executable's action log."""
    for key in ("shot", "click", "expect", "key"):
        if step.get(key):
            return key + "/" + step[key]
    for key, name in (("drop_inputs", "drop_files"), ("text", "type"), ("move_to", "move"),
                      ("point", "point"), ("scroll", "wheel"), ("drag", "drag")):
        if step.get(key):
            return name
    require(set(step).issubset({"quiet", "frames", "ms"}), "Unrecognised GUI step")
    return "wait"


def verify_actions(actions, steps, duration, frames):
    require(len(actions) == len(steps) > 0, "Step count")
    previous_time = previous_frame = 0
    for index, (action, step) in enumerate(zip(actions, steps, strict=True)):
        require(action["n"] == index, "Step order")
        require(action["action"] == event(step), f"Unexpected GUI action at step {index}")
        require(previous_time <= action["elapsed_ms"] <= duration, "Unexpected event time")
        require(previous_frame <= action["frame"] <= frames, "Unexpected frame sequence")
        previous_time, previous_frame = action["elapsed_ms"], action["frame"]


def verify(receipt, binary):
    result = read(receipt)
    name = result["scenario"]
    require(re.fullmatch(r"[a-z0-9_]+", name), "Unknown scenario name")
    path = TESTS / (name + ".json")
    doc = read(path)
    require(not doc.get("passive"), "Live data must not be included")
    require(result["ok"] is True and result["exe"].lower() == binary, "Wrong release build")
    require(sha(path) == result["script"].lower(), "Script has changed since the run")
    require(result["restart"] == bool(doc.get("restart")), "Unexpected start mode")
    require(result["renderer"].startswith("Dx12 / "), "Unexpected renderer")
    folder = receipt.parent
    log = folder / "result.json"
    require(sha(log) == result["log"].lower(), "Event log has changed")
    events = read(log)
    require(not events["error"] and events["renderer"] == result["renderer"], "Runtime error")
    actions = events["actions"]
    count = len(doc["steps"])
    require(count == result["expected"] == result["actions"] == len(actions), "Step count")
    verify_actions(actions, doc["steps"], events["elapsed_ms"], events["frames"])
    require(events["frames"] > 0 and events["elapsed_ms"] > 0, "Empty run")
    expected = [s["shot"] + ".png" for s in doc["steps"] if "shot" in s]
    shots = result["screens"]
    require(sorted(s["name"] for s in shots) == sorted(expected), "Wrong screenshot list")
    require(len(expected) == len(set(expected)), "Reused screenshot name")
    hashes = []
    for row in sorted(shots, key=lambda x: x["name"]):
        filename = row["name"]
        require(re.fullmatch(r"[A-Za-z0-9_.-]+[.]png", filename), "Screenshot name")
        digest = screenshot(folder / filename, row["sha256"])
        hashes.append(f"{digest}  {filename}\n")
    # Keep path names, widget contents, event data and workstation details local.
    canonical = path.read_bytes().replace(b"\r\n", b"\n")
    return dict(
        scenario=name,
        events=dict(sorted(Counter(a["action"].split("/", 1)[0] for a in actions).items())),
        restart=bool(result["restart"]),
        language=doc.get("lang", "pl"),
        actions=count,
        screens=len(hashes),
        elapsed_ms=events["elapsed_ms"],
        script_sha256=sha(path),
        script_lf_sha256=hashlib.sha256(canonical).hexdigest(),
        log_sha256=sha(log),
        screens_index_sha256=hashlib.sha256("".join(hashes).encode("ascii")).hexdigest(),
    )


def summarize(rows):
    events = Counter()
    for row in rows:
        events.update(row["events"])
    require(sum(events.values()) == sum(r["actions"] for r in rows), "Mismatched action totals")
    return dict(
        events=dict(sorted(events.items())),
        runs=len(rows),
        restarts=sum(r["restart"] for r in rows),
        scenarios=len({r["scenario"] for r in rows}),
        actions=sum(r["actions"] for r in rows),
        screens=sum(r["screens"] for r in rows),
        languages=dict(sorted(Counter(r["language"] for r in rows).items())),
    )


def collect(binary, roots):
    groups = {}
    seen = set()
    for suite, root in roots.items():
        rows = []
        for record in sorted(root.rglob("receipt.json")):
            require(record.resolve() not in seen, "Duplicate receipt")
            seen.add(record.resolve())
            try:
                rows.append(verify(record, binary))
            except Exception as error:
                raise ValueError(f"{suite}/{record.parent.name}: {error}") from error
        require(rows, f"No receipts for {suite}")
        rows.sort(key=lambda row: (row["scenario"], row["log_sha256"]))
        groups[suite] = dict(totals=summarize(rows), runs=rows)
    all_rows = [r for s in groups.values() for r in s["runs"]]
    return dict(
        format=2,
        binary_sha256=binary,
        scope="Synthetic release GUI receipts only. Not a complete acceptance verdict.",
        totals=summarize(all_rows),
        suites=groups,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--root", type=Path, default=Path(".work"))
    parser.add_argument("--suite", action="append", default=[], metavar="NAME=DIR")
    parser.add_argument("--no-defaults", action="store_true")
    parser.add_argument("--build", default="63", help="Local output directory identifier")
    args = parser.parse_args()
    defaults = default_suites(args.build, "b" if args.build == "63" else "")
    roots = {} if args.no_defaults else {k: args.root / v for k, v in defaults.items()}
    for value in args.suite:
        key, path = value.split("=", 1)
        require(re.fullmatch("[a-z][a-z0-9_]{0,40}", key), "Invalid suite label")
        roots[key] = Path(path)
    require(roots, "Specify at least one suite")
    summary = collect(sha(args.executable), roots)
    with args.output.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(summary, out, ensure_ascii=False, indent=2)
        out.write("\n")
    print(json.dumps(summary["totals"], sort_keys=True))


if __name__ == "__main__":
    main()
