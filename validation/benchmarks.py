"""Reproduce the timing tables from the independently checked trial series."""
import argparse
import json
import math
from pathlib import Path
import statistics

from performance import p95
from release import require

LABELS = {"dx12": "D3D12", "igpu": "D3D12 iGPU", "glow": "OpenGL"}
STAGES = ["import", "graph", "layout", "aggregate", "csv", "graphml", "save", "reload"]


def number(value, digits=2):
    return f"{value:.{digits}f}".replace(".", ",")


def pair(sample, scale=1, digits=2):
    return " / ".join(number(sample[key] / scale, digits) for key in ("median", "p95"))


def table(title, description, headers, rows):
    fields = ["Wariant", "N"] + headers
    out = ["## " + title, "", description, "", "| " + " | ".join(fields) + " |",
           "|---|" + "---:|" * (len(fields) - 1)]
    for row in rows:
        require(len(row) == len(fields), "Incorrect table width")
        out.append("| " + " | ".join(map(str, row)) + " |")
    return "\n".join(out)


def tables(data):
    config = data["config"]
    trials = config["trials"]
    sizes = config["counts"]
    require(set(config["order"]) == set(LABELS) and trials >= 3, "Incomplete benchmark")
    require(len(data["raw"]) == len(LABELS) * trials * len(sizes), "Missing trial pair")
    start, memory, stages, panning = [], [], [], []
    for name in ("dx12", "igpu", "glow"):
        for n in sizes:
            key = f"{name}-{n:05}"
            summary = data["summary"][key]
            measured = [run for run in data["raw"] if run["run"]["renderer"] == name
                        and run["run"]["size"] == n]
            require(len(measured) == trials, "Wrong number of trials")
            prefix = [LABELS[name], n]
            start.append(prefix + [pair(summary[f"{mode}_{event}_ms"], digits=1)
                                   for event in ("start", "home") for mode in ("fresh", "warm")])
            memory.append(prefix + [pair(summary[f"{mode}_idle_{field}_bytes"], 1e6, 2)
                                    for field in ("private", "ws") for mode in ("fresh", "warm")] +
                          [pair(summary[f"{mode}_idle_core_pct"], digits=3) for mode in ("fresh", "warm")])
            stages.append(prefix + [pair(summary[f"{s}_ms"]) for s in STAGES])
            if n == 0:
                continue
            frames, single = [], []
            for run in measured:
                for mode in ("fresh", "warm"):
                    pan, = run["gui"][mode]["metrics"]["pan"]
                    times = pan["frame_ms"]
                    frames.extend(times)
                    single.append(sorted(times)[math.ceil(len(times) * .95)-1])
            require(statistics.median(frames) == summary["frame_ms"]["median"], "Frame median")
            require(p95(frames) == summary["frame_ms"]["p95"], "Frame percentile")
            require(max(single) == summary["single_run_frame_p95"]["max"], "Worst run")
            nodes = n if n <= config["group_above"] else math.ceil(n / 20)
            panning.append(prefix + [nodes, len(frames), pair(summary["frame_ms"]),
                                     pair(summary["single_run_frame_p95"]), number(max(single))])
    return "\n\n".join([
        table("Uruchomienie", "Mediana / p95 w ms od startu procesu. Pierwsze otwarcie i ponowne otwarcie tego samego projektu mają osobne procesy.",
              ["Okno · pierwsze", "Okno · ponowne", "Pulpit · pierwsze", "Pulpit · ponowne"], start),
        table("Pamięć i bezczynność", "Mediana / p95 na końcu okna bezczynności. MB oznacza 1 000 000 bajtów. CPU podano jako procent czasu jednego logicznego procesora. WS to zbiór roboczy. P oznacza pierwsze otwarcie, K kolejne.",
              ["Prywatna P", "Prywatna K", "WS P", "WS K", "CPU P, %", "CPU K, %"], memory),
        table("Ruch mapy", "Mediana / p95 odstępów między klatkami w ms w całej serii i mediana / p95 z percentyli poszczególnych przebiegów. Ostatnia kolumna wskazuje najwyższy p95 z jednego procesu. Przy N = 0 nie ma przesuwania.",
              ["Widoczne węzły", "Odstępy", "Klatka", "p95 procesów", "Najwyższy p95"], panning),
        table("Etapy przetwarzania", "Mediana / p95 w ms w procesie wsadowym. Są to etapy procesora i operacji na plikach. Różnic między wierszami nie należy przypisywać samej karcie graficznej.",
              ["Import", "Graf", "Układ", "Agregacja", "CSV", "GraphML", "Zapis", "Odczyt"], stages),
    ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    content = tables(json.loads(args.input.read_bytes()))
    with args.output.open("x", encoding="utf-8", newline="\n") as out:
        out.write(content + "\n")


if __name__ == "__main__":
    main()
