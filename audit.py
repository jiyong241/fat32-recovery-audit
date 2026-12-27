"""Audit a FAT32 root directory. Only export bytes matching a reference SHA-256."""
import argparse
from dataclasses import asdict
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from fat32 import scan

VERSION = "2.0"
CHUNK = 1024 * 1024


def digest(stream):
    stream.seek(0)
    h = sha256()
    for part in iter(lambda: stream.read(CHUNK), b""):
        h.update(part)
    return h.hexdigest()


def span(stream, record):
    """Read only the declared payload, excluding final-cluster slack."""
    stream.seek(record["byte_start"])
    remaining = record["size"]
    while remaining:
        part = stream.read(min(CHUNK, remaining))
        if not part:
            raise ValueError("Image ended inside a candidate")
        yield part
        remaining -= len(part)


def check_and_stage(stream, record, out, reference):
    """Do not create a file until the range passes an independent check."""
    if not reference:
        record["reference_result"] = "unverified"
        return None
    h = sha256()
    for part in span(stream, record):
        h.update(part)
    record["sha256"] = h.hexdigest()
    if h.hexdigest() != reference:
        record["reference_result"] = "different"
        return None
    record["reference_result"] = "match"
    filename = f"entry_{record['entry_offset']}.bin"
    with (out / filename).open("xb") as dst:
        for part in span(stream, record):
            dst.write(part)
    with (out / filename).open("rb") as check:
        if digest(check) != reference:
            raise ValueError("Export failed read-back verification")
    return filename


def html_report(case):
    g = case["volume"]
    def pair(key, value):
        return f"<tr><th>{escape(key)}</th><td>{escape(str(value))}</td></tr>"
    parts = ['''<!doctype html><html lang="en"><meta charset="utf-8">
<title>FAT32 recovery audit</title>
<style>
body{max-width:54rem;margin:3rem auto;padding:0 1rem;font:16px/1.45 Georgia,serif;
color:black;background:white}h1,h2{margin-bottom:.3rem}
table{width:100%;border-collapse:collapse}th,td{border-bottom:1px solid black;
text-align:left;vertical-align:top;padding:.35rem;overflow-wrap:anywhere}
th{width:29%}td{font-family:monospace}section{break-inside:avoid}
@media print{body{margin:0;font-size:10pt}}
</style><main><h1>FAT32 recovery audit</h1>
<p>Root directory only. Ranges use byte offsets with an exclusive end.
Long names are hypotheses. A free span can contain unrelated data.
Only matches with a supplied SHA-256 are eligible for export.</p><table>''',
             pair("Image", case["image"]), pair("Image bytes", case["image_bytes"]),
             pair("SHA-256 before", case["before"]), pair("SHA-256 after", case["after"]),
             pair("Image check", "unchanged" if case["stable"] else "CHANGED - discard results"),
             pair("Volume offset", g["base"]), pair("Bytes per cluster", g["cluster_size"]),
             pair("First data sector", g["first_data_sector"]),
             pair("Root chain", case["root_chain"]), pair("FAT indexes checked", g["checked_copies"]),
             pair("Reference SHA-256", case["reference"] or "none"),
             pair("Deleted file entries", len(case["records"])),
             pair("Files exported", case["exported"]), "</table>"]
    for r in case["records"]:
        parts.append(f"<section><h2>Entry at byte {r['entry_offset']}</h2><table>")
        for key in ("alias", "name_hint", "entry_hex", "size", "cluster", "last_cluster",
                    "byte_start", "byte_stop", "excluded_slack", "decision", "conflict_cluster",
                    "values", "output", "sha256", "reference_result"):
            if key in r:
                parts.append(pair(key.replace("_", " ").capitalize(), r[key] if r[key] is not None else "unknown"))
        parts.append("</table></section>")
    return "".join(parts) + "</main></html>\n"


def audit(image, out, offset=0, reference=None, limit=64 * CHUNK):
    image, out = Path(image), Path(out)
    if reference is not None:
        if not re.fullmatch("[0-9a-fA-F]{64}", reference):
            raise ValueError("Expected a 64-digit SHA-256 hexadecimal digest")
        reference = reference.lower()
    if limit < 0:
        raise ValueError("Export budget must be nonnegative")
    if not image.is_file():
        raise ValueError("Use a regular image file")
    if out.exists():
        raise ValueError("Choose a new output directory")
    with image.open("rb") as stream:
        before = digest(stream)
        image_bytes = stream.tell()
        g, chain, records = scan(stream, offset)
        out.mkdir(parents=True, exist_ok=False)
        remaining = limit
        with TemporaryDirectory(dir=out) as scratch:
            staged = []
            for r in records:
                if r["decision"] != "free span":
                    continue
                if r["size"] > remaining:
                    r["decision"] = "budget exceeded"
                    continue
                name = check_and_stage(stream, r, Path(scratch), reference)
                if name:
                    staged.append((r, name))
                    remaining -= r["size"]
            after = digest(stream)
            if after == before:
                for r, name in staged:
                    (Path(scratch) / name).rename(out / name)
                    r["output"] = name
    volume = dict(asdict(g), cluster_size=g.cluster_size, first_data_sector=g.first_data_sector)
    case = dict(version=VERSION, image=image.name, image_bytes=image_bytes, before=before,
                after=after, stable=before == after, reference=reference, budget_bytes=limit,
                volume=volume, root_chain=chain, records=records,
                exported=sum("output" in r for r in records))
    (out / "audit.json").write_text(json.dumps(case, indent=2) + "\n", encoding="utf-8")
    (out / "audit.html").write_text(html_report(case), encoding="utf-8")
    if before != after:
        raise ValueError("Image changed during analysis. Discard all results.")
    return case


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("image", help="Raw volume or disk image file")
    p.add_argument("output", help="New case directory")
    p.add_argument("--offset", type=int, default=0, help="Volume start in bytes")
    p.add_argument("--sha256", help="Known file digest required for export. Omit for an audit only.")
    p.add_argument("--budget-mib", type=int, default=64, help="Total export limit in MiB, zero for scan only")
    a = p.parse_args()
    try:
        c = audit(a.image, a.output, a.offset, a.sha256, a.budget_mib * CHUNK)
    except (ValueError, OSError) as err:
        p.exit(2, f"Audit failed. Do not rely on partial outputs. {err}\n")
    print(f"Image SHA-256 unchanged  {c['before']}")
    print(f"Root chain  {c['root_chain']}    Deleted file entries  {len(c['records'])}")
    for r in c["records"]:
        print(f"Entry {r['entry_offset']}  {r['size']} bytes  {r['decision']}  "
              f"{r.get('output', '-')}  {r.get('reference_result', '-')}")
    print(f"Files exported  {c['exported']}    Reports  audit.json and audit.html")


if __name__ == "__main__":
    main()
