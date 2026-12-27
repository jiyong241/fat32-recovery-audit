"""Measure complete audits, whole-image hashes and directory planning separately."""
import argparse
import csv
from pathlib import Path
from statistics import median
import struct
from tempfile import TemporaryDirectory
from time import perf_counter_ns

import audit
from demo import (END, PAYLOAD, REFERENCE, SECTOR, address, create, entry,
                  set_fat, write_at)


def create_dense(path):
    """Use the same geometry as demo.py with a chain of 65 root clusters."""
    create(path)
    with path.open("r+b") as f:
        for c in range(2, 67):
            set_fat(f, c, c + 1 if c < 66 else END)
        write_at(f, address(2), bytes(65 * SECTOR))
        for i in range(1024):
            start = 100 + 2 * i
            alias = b"\xe5" + f"{i:07d}".encode("ascii") + b"DAT"
            write_at(f, address(2) + i * 32, entry(alias, start, len(PAYLOAD)))
            data = PAYLOAD if i == 0 else struct.pack("<I", i) + PAYLOAD[4:]
            write_at(f, address(start), data)


def measure(image, out, reference, offset):
    """Time one in-process audit. Instrument only this single-threaded call."""
    start_hash, start_scan = audit.digest, audit.scan
    times = {"image_ns": 0, "plan_ns": 0}

    def timed_hash(stream):
        if Path(stream.name) != image:
            return start_hash(stream)  # Exclude the small export read-back.
        then = perf_counter_ns()
        result = start_hash(stream)
        times["image_ns"] += perf_counter_ns() - then
        return result

    def timed_scan(stream, base):
        then = perf_counter_ns()
        result = start_scan(stream, base)
        times["plan_ns"] += perf_counter_ns() - then
        return result

    audit.digest, audit.scan = timed_hash, timed_scan
    try:
        start = perf_counter_ns()
        case = audit.audit(image, out, offset, reference)
        elapsed = perf_counter_ns() - start
    finally:
        audit.digest, audit.scan = start_hash, start_scan
    assert case["stable"] and len(list(out.glob("*.bin"))) == case["exported"]
    for r in case["records"]:
        if "output" in r:
            with (out / r["output"]).open("rb") as f:
                assert start_hash(f) == reference.lower()
    return dict(image_bytes=case["image_bytes"], entries=len(case["records"]),
                compared=sum("sha256" in r for r in case["records"]),
                exports=case["exported"], elapsed_ns=elapsed, **times)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("results", type=Path, help="New CSV file for per-trial counts and timings")
    p.add_argument("--image", type=Path, help="Optional raw image instead of the two generated cases")
    p.add_argument("--sha256", help="File reference for the optional image")
    p.add_argument("--offset", type=int, default=0)
    p.add_argument("--runs", type=int, default=7)
    args = p.parse_args()
    if args.runs < 1 or (not args.image and (args.sha256 or args.offset)):
        p.error("Use a positive run count. The digest and offset require --image.")
    if args.results.exists():
        p.error("Choose a new CSV filename.")
    rows = []
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        if args.image:
            cases = [("local", args.image, args.sha256)]
        else:
            create(work / "small.img")
            create_dense(work / "dense.img")
            cases = [(n, work / (n + ".img"), REFERENCE) for n in ("small", "dense")]
        for label, image, reference in cases:
            group = []
            for run in range(args.runs + 1):
                data = measure(image, work / f"{label}-{run}", reference, args.offset)
                if label != "local":
                    assert data["entries"] == (7 if label == "small" else 1024)
                    assert data["compared"] == (2 if label == "small" else 1024)
                    assert data["exports"] == 1
                if run:  # Discard one warm-up per image.
                    group.append(dict(case=label, run=run, **data))
            rows.extend(group)
            sec = median(r["elapsed_ns"] for r in group) / 1e9
            print(f"{label}  median {sec*1000:.3f} ms  {data['image_bytes']/2**20/sec:.2f} MiB/s")
    with args.results.open("x", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    main()
