"""Collect verified synthetic outputs. No test logs, paths or user network data."""
from collections import Counter
import json
from pathlib import Path
import sys

from release import require, sha
from standalone import KINDS, verify_demo


def keep(row, fields):
    return {key: row[key] for key in fields.split()}


def load(path):
    return json.loads(path.read_bytes())


def books(folder):
    expected = load(folder / "audit.json")
    reports = {code: folder / code / "document.pdf" for code in sorted(KINDS)}
    result = verify_demo(folder / "DEMO-PV-05.nexora", reports)
    require(len(expected) == len(reports), "Template count")
    items = {}
    for row in expected:
        code = row["code"]
        pdf = reports[code]
        checked = load(pdf.with_name("comparison.json"))
        require(sha(pdf) == checked["sha256"] == row["pdf"], "PDF changed")
        pages = checked["pages"]
        require(row["pages"] == len(pages) > 0, "Incorrect page count")
        require(all(p["missing_characters"] == 0 and p["text_characters"] > 0 for p in pages), "Text")
        error = max(p["mae"] for p in pages)
        require(error < 5, "Rendering mismatch")
        items[code] = dict(**keep(row, "pages tables values pdf"), max_mae=error)
    require(set(items) == KINDS, "Report coverage")
    result.update(pages=sum(r["pages"] for r in items.values()),
                  values=sum(r["values"] for r in items.values()), templates=items,
                  spreadsheet_sha256=sha(folder / "DEMO-Rejestr.xlsx"))
    return result


def sessions(root, checked):
    protected = load(root / "session62b/protected/independent.json")
    require(protected["protected"] and protected["original_verified"] and protected["files"] == 8,
            "Encrypted attachment")
    result = {"protected": keep(protected, "revision assets files photo_bytes original_verified protected")}
    printing = load(root / "session62b/printing/independent.json")
    require(printing["original"] and printing["greyscale"] and printing["page"] == 1, "Print origin")
    require(printing["average_error"] < 5 and 0.9 < printing["ink_ratio"] < 1.1, "Printed copy")
    result["printing"] = keep(printing, "page original greyscale average_error ink_ratio")
    result["migration"] = {}
    for case, source in (("schema-0", 0), ("schema-1", 1), ("schema-original", 1)):
        test = load(root / "session62b" / case / "independent.json")
        require(test["data_equal"] and test["rekeyed"], "Migration data")
        require(test["source"] == source and test["target"] == 2, "Migration version")
        result["migration"][case] = keep(test, "source target revision rekeyed files data_equal")
    english = checked("english62/independent.json", "binary")
    require(english["original"] and english["persisted"], "English session")
    result["english"] = keep(english, "assets snapshots pages original persisted")
    standalone = checked("standalone62b/standalone.json")
    flags = "single_file access_denied system_path_only external_folder training"
    require(all(standalone[key] is True for key in flags.split()), "Isolation conditions")
    library = load(root / "standalone62b/library/independent.json")
    require(library["reports"] == 18 and library["blobs"] == 37, "Standalone documents")
    result["standalone"] = dict(**keep(standalone, flags + " profiles exported"),
                                **keep(library, "assets snapshots revision reports checked blobs"))
    return result


def collect(executable, root):
    binary = sha(executable)

    def checked(filename, key="exe"):
        row = load(root / filename)
        require(row[key].lower() == binary, "Different binary in " + filename)
        return row

    output = dict(format=2, binary_sha256=binary, description="Synthetic checks on the portable executable")
    output["sessions"] = sessions(root, checked)
    receipts = checked("receipts62b.json", "binary_sha256")["totals"]
    visual = checked("visual62b.json", "binary_sha256")
    for key in ("runs", "screens"):
        require(receipts[key] == visual[key], "Unequal receipt and screenshot counts")
    require(sum(visual["dimensions"].values()) == receipts["screens"], "Viewport counts")
    output["visual"] = keep(visual, "runs screens visible_observations focused_observations "
                                    "disabled_observations offscreen_map_regions offscreen_drop_regions "
                                    "scrolled_away_with_focus dimensions")
    test = checked("portable/p62/Test/binary.json", "sha256")
    output["image"] = keep(test, "renderer bytes version signature protections elevation dpi longPaths "
                                 "sbomComponents noticeFiles runtime matchingNotices")
    output["image"]["native_objects"] = len(test["nativeObjects"])
    output["image"]["static_libraries"] = len(test["staticImports"])
    storage = checked("test62Storage/storage.json", "sha256")
    output["storage"] = dict(**load(root / "test62Storage/independent.json"),
                             interrupted_processes=storage["process_kills"])
    require(storage["process_kills"] == 2, "Interrupted write cases")
    for mode in ("retry", "redirect", "restore"):
        folder = f"access62-{mode}"
        acl = checked(folder + "/access.json", "sha256")
        state = load(root / folder / "independent.json")
        require(acl["access_denied"] and acl["error_seen"] and acl["acl_restored"], "Access workflow")
        output["storage"][mode] = keep(state, "mode assets reports revision")
    payloads = {
        "assets": ("AssetCycle/summary", "processes revisions controls images sourceFiles evidence assets "
                   "independentBranch unchangedArchivedReports backups csv xlsx"),
        "scope": ("Scope/validated-scope", "runs actions screens documents pages cells scanned_files "
                  "forbidden excluded_matches redacted"),
        "vendors": ("Vendors/summary", "processes actions screens vendors files sources settings unexpected_passes"),
        "public": ("Public/summary", "source_rows included duplicate excluded cells inspected_xml forbidden"),
        "vpn": ("Vpn/summary", "protocols addressed_interfaces counter_samples independent_domains policy_matches "
                "internet_confirmations matched_routes_v4 tied matched_routes_v6 filtered_rows csv_values"),
        "operations": ("Operations/summary", "rules states total xlsx references reports pages technicalPages "
                       "technicalValues snapshots"),
    }
    for key, (location, fields) in payloads.items():
        data = checked(f"test62{location}.json")
        output[key] = keep(data, fields)
    require(output["scope"]["excluded_matches"] == output["vpn"]["internet_confirmations"] == 0, "Scope")
    require(output["vendors"]["unexpected_passes"] == 0, "Configuration")
    require(sum(output["operations"]["rules"].values()) == output["operations"]["total"], "Rule count")
    private = checked("test62Protection/fields/privacy.json", "sha256")
    require(private["hits"] == 0 and private["pending_erased"] and private["locked_after_idle"], "Privacy")
    output["privacy"] = keep(private, "probes hits memory_apis revision schema files pending_erased locked_after_idle")
    transport = checked("test62Protection/transport/transport.json")
    rows = transport["rows"]
    output["tls"] = [keep(case, "case state version") for case in rows]
    require(len(rows) == 22 and Counter(r["version"] for r in rows) == {"TLSv1_2": 11, "TLSv1_3": 11},
            "TLS test count")
    require(sum(r["state"] == "Matched" for r in rows) == 6, "Unexpected acceptance")
    output["topology"] = load(root / "graphout62/review.json")["metrics"]
    for key in ("physical", "protocol"):
        scope = output["topology"][key]
        require(scope["fp"] == scope["fn"] == 0 and scope["tp"] > 0, "Topology")
    require(output["topology"]["ambiguous"]["fraction"] == 1, "Ambiguous topology")
    output["display"] = []
    for path in sorted(root.glob("test62Display/*/display.json")):
        data = checked(path.relative_to(root).as_posix())
        output["display"].append(keep(data, "size percent lang theme documents actions screens column_drift"))
    require(len(output["display"]) == 8, "Scale tests")
    output["profiles"] = {}
    for profile in ("quick", "full", "accept", "ot", "custom"):
        data = checked(f"test62Profiles/{profile}/validated-profiles-2.json")
        output["profiles"][profile] = keep(data, "profile plan snapshots pages actions screens")
    output["resume"] = []
    for action in ("Earlier", "Interrupt"):
        data = checked(f"test62Resumption/{action}/validated-replay.json")
        output["resume"].append(keep(data, "case preexisting plan snapshots reports current_assets snapshot_assets"))
    output["reports"] = books(root / "books62")
    output["scale"] = []
    for size in (0, 1, 10000):
        data = checked(f"reportScale62/{size}/summary.json")
        clock = checked(f"reportScale62/{size}/measure.json", "executable")
        require(data["templates"] == 18 and data["max_mae"] < 5, "Report scale")
        require(data["assets"] == clock["assets"] == size and clock["duration"]["Exit"] == 0, "Scale input")
        output["scale"].append(dict(**keep(data, "assets templates pages cells max_mae seconds"),
                                    peak_ws=clock["peakWorkingSet"], time_ms=clock["duration"]["WallMs"]))
    return output


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run acceptance checks without -O")
    exe, local, target = map(Path, sys.argv[1:])
    report = collect(exe, local)
    with target.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(report, out, indent=2)
        out.write("\n")
    print(report["binary_sha256"], report["reports"]["pages"], report["reports"]["values"])
