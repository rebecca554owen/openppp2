"""Summarize connected intervals from soak.ps1 using single-core CPU time."""
import csv
import statistics
import sys
from pathlib import Path


def summarize(rows):
    gaps = [int(b["seconds"]) - int(a["seconds"]) for a, b in zip(rows, rows[1:])]
    print("samples", len(rows), "largest gap s", max(gaps, default=0),
          "kernel PIDs", len({r["kernel"] for r in rows if r["kernel"] != "0"}))
    for visible in ("true", "false"):
        # The app publishes visibility every five seconds. Exclude both
        # boundaries of each minute for memory as well as CPU measurements.
        samples = [r for r in rows if r["visible"] == visible and r["state"] == "connected"
                   and 10 <= int(r["seconds"]) % 60 <= 55
                   and r["kernelBytes"] and r["kernelCpuTicks"]]
        memory = [(int(r["uiBytes"]) + int(r["kernelBytes"])) / 1e6 for r in samples]
        ui = kernel = elapsed = counter_resets = 0
        for a, b in zip(samples, samples[1:]):
            start, end = int(a["seconds"]), int(b["seconds"])
            if (not 4 <= end - start <= 7 or a["kernel"] != b["kernel"]
                    or start // 60 != end // 60):
                continue
            ui_delta = int(b["uiCpuTicks"]) - int(a["uiCpuTicks"])
            kernel_delta = int(b["kernelCpuTicks"]) - int(a["kernelCpuTicks"])
            if ui_delta < 0 or kernel_delta < 0:
                counter_resets += 1
                continue
            ui += ui_delta
            kernel += kernel_delta
            elapsed += end - start
        if counter_resets:
            print(visible, "counter-reset intervals excluded", counter_resets)
        if memory and elapsed:
            print(visible, "seconds", elapsed, "CPU %", round((ui+kernel) / 1e5 / elapsed, 4),
                  "UI/kernel", round(ui / 1e5 / elapsed, 4), round(kernel / 1e5 / elapsed, 4),
                  "MB median/max", round(statistics.median(memory), 3), round(max(memory), 3))
            if len(memory) >= 120:
                print("first/last 60 median MB", statistics.median(memory[:60]), statistics.median(memory[-60:]))
    restores = {r["cycle"]: int(r["restoreUs"]) / 1000 for r in rows if r["cycle"] != "-1"}
    if restores:
        print("show calls", len(restores), "max ms", max(restores.values()))
    if rows:
        print("observed seconds", rows[0]["seconds"], rows[-1]["seconds"],
              "non-connected samples", sum(r["state"] != "connected" for r in rows))


if __name__ == "__main__":
    with Path(sys.argv[1]).open(encoding="ascii", newline="") as stream:
        summarize(list(csv.DictReader(stream)))
