"""Timed, read-only observation of the editor's DEMO database during a long burst of edits."""
from contextlib import closing
from pathlib import Path
import json
import sqlite3
import sys
import time
import zlib

from portable import main_path, read, sha
from release import TESTS, read as load, require, sha as file_hash, verify_actions


def revision(path):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.01)) as db:
        db.execute("PRAGMA trusted_schema = OFF")
        db.execute("PRAGMA query_only = ON")
        digest, raw = db.execute("SELECT digest,payload FROM meta WHERE k=1").fetchone()
    require(sha(raw) == digest, "Bad manifest checksum")
    return json.loads(zlib.decompress(raw))["revision"]


def observe(folder):
    start = time.monotonic()
    stop = start + 140
    records = []
    project = None
    busy = 0
    while not (folder / "result.json").exists():
        if time.monotonic() > stop:
            raise TimeoutError("Observation deadline exceeded")
        if project is None:
            choices = list((folder / "Files").rglob("Projekt/*.nexora"))
            require(len(choices) < 2, "Unexpected extra projects")
            if choices:
                project = choices[0]
        if project:
            try:
                current = revision(project)
            except sqlite3.OperationalError:
                busy += 1
            else:
                if not records or records[-1]["revision"] != current:
                    records.append({"revision": current, "ms": round(1000 * (time.monotonic() - start))})
                    print(records[-1], flush=True)
        time.sleep(0.06)
    return dict(observed=records, busy=busy)


def verify(folder):
    screen = load(folder / "result.json")
    steps = load(TESTS / "continuous.json")["steps"]
    require(not screen["error"], "Window run failed")
    verify_actions(screen["actions"], steps, screen["elapsed_ms"], screen["frames"])
    values = load(folder / "observed.json")
    records = values["observed"]
    project, data, meta = read(main_path(folder))
    require(len(records) > 0, "No project revisions observed")
    base = records[0]["revision"]
    history = [h for h in project["history"] if h["revision"] > base]
    changes = [r for r in screen["actions"] if r["action"] in {"click/Przypnij", "click/Odepnij"}]
    require(len(changes) == len(history) == 69, "Lost edit")
    for number, item in enumerate(history, start=1):
        require(item["operation"] == ("map:pin" if number % 2 else "map:unpin"), "Order")
        require(item["revision"] == base + number, "Revision gap")
    gaps = [b["time"] - a["time"] for a, b in zip(history, history[1:])]
    require(min(gaps) > 0 and max(gaps) < 4000, "Inactivity interval reached")
    require(len(records) == 4 and records[-1]["revision"] == meta["revision"] == base + len(changes),
            "Expected two commits during editing, then one after inactivity")
    require(all(b["revision"] > a["revision"] for a, b in zip(records, records[1:])), "Non-monotonic revision")
    require(len(project["map"]["pins"]) == 2 and len(data["asset"]) == 82, "Unexpected project state")
    require(len(project["reports"]) == 7 and len(data["snapshot"]) == 3, "Changed archive")
    checkpoints = [h["time"] - history[0]["time"] for h in history]
    for item in records[1:-1]:
        require(item["revision"] < meta["revision"], "Premature last revision")
    # Rotation has its own cooldown. The read-only observer sees every committed revision.
    copies = sorted((int(path.stem.rsplit("-", 2)[-2]), revision(path))
                    for path in (folder / "Files").rglob("Kopie/*.nexora"))
    require(len(copies) >= 2 and copies[0][1] == base, "Missing recovery point")
    require(all(item[1] in {r["revision"] for r in records} for item in copies), "Unknown backup revision")
    intervals = [b["ms"] - a["ms"] for a, b in zip(records, records[1:])]
    require(all(0 < ms <= 30_000 for ms in intervals), f"Autosave deadline exceeded: {intervals} ms")
    restart, = folder.glob("Restart-*/receipt.json")
    return dict(**values, exe=load(restart)["exe"].lower(), readback_intervals_ms=intervals,
                recovery_revisions=[item[1] for item in copies],
                edits=len(changes), max_gap_ms=max(gaps), edit_span_ms=checkpoints[-1],
                edit_offsets_ms=checkpoints, duration_ms=screen["elapsed_ms"], pins=len(project["map"]["pins"]),
                initial_revision=base, final_revision=meta["revision"],
                source_sha256=file_hash(TESTS / "continuous.json"), log_sha256=file_hash(folder / "result.json"))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run checks without -O")
    operation, location = sys.argv[1:]
    root = Path(location)
    result = {"observe": observe, "verify": verify}[operation](root)
    target = root / ("observed.json" if operation == "observe" else "continuous.json")
    with target.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
    print(operation, result["observed"])
