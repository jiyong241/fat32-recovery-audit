# FAT32 Recovery Audit

A read-only Python command-line tool for examining deleted file entries in the root directory of a FAT32 volume image. Version 2 exports only files whose bytes match a supplied SHA-256 reference. With no reference, the tool produces an audit without exporting files.

Use Python 3.10 or later. All modules are in the standard library. Work with a copy of a raw image. Keep case data and output outside the repository.

## Try a synthetic case

From the repository directory, run the following commands. Use new names for the image and output folder on subsequent runs.

```text
python -m unittest -v
python demo.py ../sample.img
python audit.py ../sample.img ../demo_result --sha256 b923bd4c3414ee9941a6f7c5201c1f5c3302120a68f58e78634280454208cb09
```

Open `../demo_result/audit.html` locally or inspect `audit.json`. The fixture has 65,536 data clusters and occupies 34,096,128 logical bytes. It is designed for the parser only. Do not mount it. The original 700-byte payload is generated deterministically.

| Start cluster | Expected outcome | Explanation |
| ---: | --- | --- |
| 10 | Match | Two free clusters hold the payload. The last 324 bytes are slack. |
| 20 | Skipped | Cluster 21 has a nonzero entry in both FATs. |
| 30 | Skipped | The FAT copies disagree at cluster 31. |
| 40 | Different | The original tail is in cluster 50. The free cluster 41 contains filler. |
| 65,537 | Skipped | The requested length crosses the end of the volume. |
| 0 | Skipped | The directory entry has size zero. |
| 70 | Skipped | A live root entry points to this start cluster despite the free FAT entry. |

Seven deleted file records yield two comparisons and one export. The directory and live file are excluded from the deleted-file count. The deliberate mismatch at cluster 40 illustrates why free FAT entries cannot establish the former allocation order. Repeat the audit with a new output folder and omit `--sha256` to see two unverified ranges and zero exports.

## Examine an image

```text
python audit.py --help
python audit.py ../volume.img ../case01
python audit.py ../disk.img ../case02 --offset 1048576 --budget-mib 0
```

- Supply the start of the volume as a byte offset. The default is zero. No partition discovery is performed.
- Supply the independently recorded SHA-256 of one known file using `--sha256` to enable export. A mismatch rules out identity with this reference. Other intact files will also be withheld.
- The default export budget is 64 MiB across the entire case. Zero performs a metadata scan and integrity checks without exporting candidates. The output folder must not already exist.
- A successful run writes a JSON log, a self-contained black-and-white HTML report and any candidates. Read the recorded offsets as half-open ranges, with the end excluded. Export names use decimal directory offsets and a fixed .bin extension. No filename from the evidence becomes an output path.
- A failed run exits with code 2. Disregard partial output. A successful run can still contain no candidates.

## How the decision is made

1. Hash the image. Parse the boot record, verify the volume bounds and derive the FAT type from the number of data clusters.
2. Follow the root FAT chain, checking for cycles, invalid links and copy disagreement. Stop at the first zero directory marker. Record deleted regular-file slots starting with 0xE5.
3. Keep the short alias's missing first byte unknown. An optional long-name hint assumes adjacent deleted slots remain in order and the short alias began with the same uppercase ASCII character. Check their checksum under that assumption. Lost ordinals and possible slot reuse make the hint uncertain.
4. Derive the consecutive cluster span from the starting cluster and size. Require zero in the low 28 bits of every applicable FAT entry. Check both copies when mirrored and only the indicated active copy otherwise. Reject overlap with the root chain or any live start recorded in the root.
5. For each eligible span within the remaining budget, compare exactly the recorded length to the reference using SHA-256. Skip mismatches without consuming the budget. Stage each match under a generated name and hash the saved bytes again. Release staged files only if the final image digest equals the initial digest. The tool never opens its input for writing.

## Reproduce the measurements

```text
python benchmark.py ../timing.csv
```

The benchmark creates two images with the same logical size. One has seven deleted records and the other has 1,024. Each has one match. The script checks output counts and digests, discards one warm-up per image and records seven runs by default. Use `--runs` to change the count. For a local case, add `--image` and optionally `--sha256` and `--offset`. Use a fresh CSV name each time.

The timer covers one in-process audit including report creation. Fixture setup, interpreter startup, the benchmark's independent checks and cleanup are excluded. The CSV records total time, time in both full-image hashes and time in the directory scan and planning routine, all in nanoseconds. The remaining time includes candidate verification, export and reporting. Throughput divides one logical image size by median elapsed seconds. It measures job throughput under the current cache conditions. The image is read more than once.

## Limits

The program supports a single FAT32 volume with one or two FATs and a root chain of at most 2 MiB. It does not recurse into subdirectories, reconstruct fragmented files, rebuild missing cluster numbers or check all live chains for cross-links. The live-start check is only a guard against some inconsistent metadata. Free space may contain stale or unrelated bytes. Two equal image hashes check the observed contents at two times. They cannot prove the acquisition history.

The parser is in `fat32.py`. The CLI, streaming hashes, export logic and local reports are in `audit.py`. The generator and regression tests are in `demo.py` and `test_audit.py`. The layout follows Microsoft's FAT32 File System Specification, version 1.03, including the boot record, directory and long-name rules.
