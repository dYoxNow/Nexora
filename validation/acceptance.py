"""Collect verified synthetic outputs. No test logs, paths or user network data."""
import argparse
from collections import Counter
import json
from pathlib import Path

from release import TESTS, require, sha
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


def sessions(root, checked, tag):
    protected = load(root / f"session{tag}b/protected/independent.json")
    require(protected["protected"] and protected["original_verified"] and protected["files"] == 8,
            "Encrypted attachment")
    result = {"protected": keep(protected, "revision assets files photo_bytes original_verified protected")}
    printing = load(root / f"session{tag}b/printing/independent.json")
    require(printing["original"] and printing["greyscale"] and printing["page"] == 1, "Print origin")
    require(printing["average_error"] < 5 and 0.9 < printing["ink_ratio"] < 1.1, "Printed copy")
    result["printing"] = keep(printing, "page original greyscale average_error ink_ratio")
    result["migration"] = {}
    for case, source in (("schema-0", 0), ("schema-1", 1), ("schema-original", 1)):
        test = load(root / f"session{tag}b" / case / "independent.json")
        require(test["data_equal"] and test["rekeyed"], "Migration data")
        require(test["source"] == source and test["target"] == 2, "Migration version")
        result["migration"][case] = keep(test, "source target revision rekeyed files data_equal")
    english = checked(f"english{tag}/independent.json", "binary")
    require(english["original"] and english["persisted"], "English session")
    result["english"] = keep(english, "assets snapshots pages original persisted")
    standalone = checked(f"standalone{tag}b/standalone.json")
    flags = "single_file access_denied system_path_only external_folder training"
    require(all(standalone[key] is True for key in flags.split()), "Isolation conditions")
    library = load(root / f"standalone{tag}b/library/independent.json")
    require(library["reports"] == 18 and library["blobs"] == 37, "Standalone documents")
    result["standalone"] = dict(**keep(standalone, flags + " profiles exported"),
                                **keep(library, "assets snapshots revision reports checked blobs"))
    result["branding"] = {}
    for kind in ("png", "jpeg"):
        before = checked(f"brand{tag}/{kind}/brand_add.json")
        after = checked(f"brand{tag}/{kind}/brand_clear.json")
        require(before["pages"] == [3] and after["pages"] == [3, 3], "Report pages")
        require(len(before["pdfs"]) == 8 and before["pdfs"] == after["pdfs"][:-1], "Document history")
        result["branding"][kind] = dict(retained=len(before["pdfs"]), pages=after["pages"],
                                        revision=after["revision"], last_two=after["pdfs"][-2:])
    result["autosave"] = []
    for suffix in ("", "b"):
        evidence = checked(f"continuous{tag}{suffix}/continuous.json")
        require(evidence["source_sha256"] == sha(TESTS / "continuous.json"), "Autosave script")
        require(evidence["edits"] == evidence["final_revision"] - evidence["initial_revision"] == 69,
                "Autosave data loss")
        require(len(evidence["readback_intervals_ms"]) == 3 and
                0 < max(evidence["readback_intervals_ms"]) <= 30_000 and evidence["max_gap_ms"] < 4000,
                "Autosave timing")
        result["autosave"].append(keep(evidence, "observed busy readback_intervals_ms recovery_revisions "
                                              "edits max_gap_ms edit_span_ms duration_ms pins initial_revision "
                                              "final_revision source_sha256 log_sha256"))
    return result


def collect(executable, root, *, checkpoint=False):
    name = executable.parent.name
    require(name.startswith("p") and name[1:].isdigit(), "Use a numbered build directory, such as p63")
    tag = name[1:]
    binary = sha(executable)

    def checked(filename, key="exe"):
        row = load(root / filename)
        require(row[key].lower() == binary, "Different binary in " + filename)
        return row

    output = dict(format=2, binary_sha256=binary, description="Synthetic checks on the portable executable")
    output["sessions"] = sessions(root, checked, tag)
    receipts = checked(f"receipts{tag}.json", "binary_sha256")["totals"]
    visual = checked(f"visual{tag}.json", "binary_sha256")
    for key in ("runs", "screens"):
        require(receipts[key] == visual[key], "Unequal receipt and screenshot counts")
    require(sum(visual["dimensions"].values()) == receipts["screens"], "Viewport counts")
    output["visual"] = keep(visual, "runs screens visible_observations focused_observations "
                                    "disabled_observations offscreen_map_regions offscreen_drop_regions "
                                    "scrolled_away_with_focus dimensions")
    process = checked(f"test{tag}Controls/analysis-process.json")
    cases = load(root / f"test{tag}Controls/Analysis/validated.json")
    controls = load(root / f"test{tag}Controls/validated-ui.json")
    require(process["requests"] == controls["assumed_https_results"] == 0, "Offline policy check")
    require(cases["unexpected_passes"] == cases["unexpected_confirmations"] == 0, "False positive")
    require(cases["cases"] == cases["confirmed_targets"] + cases["negative_cases"] == 23,
            "Policy scenario count")
    output["controls"] = dict(requests=process["requests"], input_sha256=process["source"].lower(),
                              **keep(cases, "cases rows confirmed_targets unexpected_confirmations "
                                            "negative_cases entities assessments reviewer_confirmed "
                                            "unexpected_passes withheld_public_records pages"),
                              interface=keep(controls, "processes actions screenshots export_rows "
                                                       "export_values kept_reports new_reports "
                                                       "replayed_pages assumed_https_results"))
    test = checked(f"portable/p{tag}/Test/binary.json", "sha256")
    output["image"] = keep(test, "renderer bytes version signature protections elevation dpi longPaths "
                                 "sbomComponents noticeFiles runtime matchingNotices")
    output["image"]["native_objects"] = len(test["nativeObjects"])
    output["image"]["static_libraries"] = len(test["staticImports"])
    storage = checked(f"test{tag}Storage/storage.json", "sha256")
    output["storage"] = dict(**load(root / f"test{tag}Storage/independent.json"),
                             interrupted_processes=storage["process_kills"])
    require(storage["process_kills"] == 2, "Interrupted write cases")
    for mode in ("retry", "redirect", "restore"):
        folder = f"access{tag}-{mode}"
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
        data = checked(f"test{tag}{location}.json")
        output[key] = keep(data, fields)
    require(output["scope"]["excluded_matches"] == output["vpn"]["internet_confirmations"] == 0, "Scope")
    require(output["vendors"]["unexpected_passes"] == 0, "Configuration")
    require(sum(output["operations"]["rules"].values()) == output["operations"]["total"], "Rule count")
    private = checked(f"test{tag}Protection/fields/privacy.json", "sha256")
    require(private["hits"] == 0 and private["pending_erased"] and private["locked_after_idle"], "Privacy")
    output["privacy"] = keep(private, "probes hits memory_apis revision schema files pending_erased locked_after_idle")
    transport = checked(f"test{tag}Protection/transport/transport.json")
    rows = transport["rows"]
    output["tls"] = [keep(case, "case state version") for case in rows]
    require(len(rows) == 22 and Counter(r["version"] for r in rows) == {"TLSv1_2": 11, "TLSv1_3": 11},
            "TLS test count")
    require(sum(r["state"] == "Matched" for r in rows) == 6, "Unexpected acceptance")
    topology = load(root / f"graphout{tag}/review.json")
    output["topology"] = topology["metrics"]
    require(len(topology["cases"]) == 19, "Topology scenario count")
    output["topology"]["cases"] = {name: keep(case, "nodes links physical protocol conflicts unknown")
                                   for name, case in topology["cases"].items()}
    for key in ("physical", "protocol"):
        scope = output["topology"][key]
        require(scope["fp"] == scope["fn"] == 0 and scope["tp"] > 0, "Topology")
    require(output["topology"]["ambiguous"]["fraction"] == 1, "Ambiguous topology")
    output["display"] = []
    for path in sorted(root.glob(f"test{tag}Display/*/display.json")):
        data = checked(path.relative_to(root).as_posix())
        output["display"].append(keep(data, "size percent lang theme documents actions screens column_drift"))
    require(len(output["display"]) == 8, "Scale tests")
    output["profiles"] = {}
    for profile in ("quick", "full", "accept", "ot", "custom"):
        data = checked(f"test{tag}Profiles/{profile}/validated-profiles-2.json")
        output["profiles"][profile] = keep(data, "profile plan snapshots pages actions screens")
    output["resume"] = []
    for action in ("Earlier", "Interrupt"):
        data = checked(f"test{tag}Resumption/{action}/validated-replay.json")
        output["resume"].append(keep(data, "case preexisting plan snapshots reports current_assets snapshot_assets"))
    output["reports"] = books(root / f"books{tag}")
    output["scale"] = []
    for size in (0, 1, 10000):
        clock = checked(f"reportScale{tag}/{size}/measure.json", "executable")
        filename = f"reportScale{tag}/{size}/summary.json"
        if checkpoint and size == 10000 and not (root / filename).exists():
            require(clock["assets"] == size and clock["duration"]["Exit"] == 0, "Generation failed")
            output["incomplete_scale"] = dict(assets=size, generated_pages=int(clock["pages"]),
                                              independent_validation="interrupted")
            continue
        data = checked(filename)
        require(data["templates"] == 18 and data["max_mae"] < 5, "Report scale")
        require(data["assets"] == clock["assets"] == size and clock["duration"]["Exit"] == 0, "Scale input")
        output["scale"].append(dict(**keep(data, "assets templates pages cells max_mae seconds"),
                                    peak_ws=clock["peakWorkingSet"], time_ms=clock["duration"]["WallMs"]))
    return output


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run acceptance checks without -O")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("local", type=Path)
    parser.add_argument("target", type=Path)
    parser.add_argument("--checkpoint", action="store_true", help="Record unfinished large-report validation")
    args = parser.parse_args()
    report = collect(args.exe, args.local, checkpoint=args.checkpoint)
    if args.checkpoint:
        report["status"] = "CHECKPOINT_ONLY"
    with args.target.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(report, out, indent=2)
        out.write("\n")
    print(report["binary_sha256"], report["reports"]["pages"], report["reports"]["values"])
