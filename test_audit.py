"""Tests use generated layouts only. No external disk images are needed."""
import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from audit import audit, digest, span
from demo import (COUNT, END, PAYLOAD, REFERENCE, SECTOR, address, create,
                  entry, set_fat, write_at)
from fat32 import checksum, scan


class AuditTests(unittest.TestCase):
    def setUp(self):
        area = TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.home = Path(area.name)
        self.img = self.home / "sample.img"
        self.out = self.home / "case"
        create(self.img)

    def change(self, where, data):
        with self.img.open("r+b") as f:
            write_at(f, where, data)

    def inspect(self):
        with self.img.open("rb") as f:
            return scan(f)

    def test_geometry_and_conflicts(self):
        g, chain, records = self.inspect()
        self.assertEqual((g.cluster_count, chain, g.offset(2)), (COUNT, [2], 541696))
        self.assertEqual([r["decision"] for r in records], [
            "free span", "nonfree cluster", "FAT disagreement", "free span",
            "outside volume", "empty entry", "root or live start"])
        self.assertEqual(records[1]["conflict_cluster"], 21)
        self.assertEqual(records[2]["values"], [0, END])
        self.assertEqual(records[6]["conflict_cluster"], 70)

    def test_hashes_slack_and_fragmentation(self):
        with self.img.open("rb") as f:
            before = digest(f)
        c = audit(self.img, self.out, reference=REFERENCE.upper())
        self.assertEqual((before, before), (c["before"], c["after"]))
        r, split = c["records"][0], c["records"][3]
        self.assertEqual(r["excluded_slack"], 324)
        self.assertEqual((self.out / r["output"]).read_bytes(), PAYLOAD)
        self.assertEqual((r["reference_result"], split["reference_result"]), ("match", "different"))
        self.assertEqual(split["sha256"], sha256(PAYLOAD[:512] + b"X" * 188).hexdigest())
        self.assertNotIn("output", split)
        self.assertEqual(len(list(self.out.glob("*.bin"))), 1)
        self.assertEqual(c["exported"], 1)
        parsed = json.loads((self.out / "audit.json").read_text(encoding="utf-8"))
        self.assertTrue(parsed["stable"])
        self.assertIn(REFERENCE, (self.out / "audit.html").read_text(encoding="utf-8"))

    def test_no_reference(self):
        c = audit(self.img, self.out)
        self.assertEqual(c["records"][0]["reference_result"], "unverified")
        self.assertEqual(c["exported"], 0)
        self.assertEqual({p.name for p in self.out.iterdir()}, {"audit.json", "audit.html"})

    def test_wrong_reference_never_writes_candidates(self):
        with patch("audit.span", wraps=span) as spans:
            c = audit(self.img, self.out, reference="0" * 64)
        self.assertEqual(spans.call_count, 2)
        self.assertEqual(c["exported"], 0)
        self.assertEqual({p.name for p in self.out.iterdir()}, {"audit.json", "audit.html"})
        self.assertEqual([r["reference_result"] for r in c["records"]
                          if "sha256" in r], ["different", "different"])

    def test_staged_match_discarded_on_image_change(self):
        with patch("audit.digest", side_effect=["a" * 64, REFERENCE, "b" * 64]):
            with self.assertRaisesRegex(ValueError, "changed"):
                audit(self.img, self.out, reference=REFERENCE)
        self.assertFalse(list(self.out.rglob("*.bin")))
        log = json.loads((self.out / "audit.json").read_text(encoding="utf-8"))
        self.assertFalse(log["stable"])
        self.assertEqual(log["exported"], 0)

    def test_read_back_failure(self):
        with patch("audit.digest", side_effect=["a" * 64, "b" * 64]):
            with self.assertRaisesRegex(ValueError, "read-back"):
                audit(self.img, self.out, reference=REFERENCE)
        self.assertFalse(list(self.out.rglob("*.bin")))

    def test_mismatch_does_not_use_budget(self):
        self.change(address(2), entry(b"\xe5PLIT   DAT", 40, 700))
        self.change(address(2) + 96, entry(b"\xe5LEAN   DAT", 10, 700))
        c = audit(self.img, self.out, reference=REFERENCE, limit=700)
        self.assertEqual(c["records"][0]["reference_result"], "different")
        self.assertEqual(c["records"][3]["reference_result"], "match")
        self.assertEqual(c["exported"], 1)

    def test_scan_only(self):
        c = audit(self.img, self.out, limit=0)
        self.assertFalse(list(self.out.glob("*.bin")))
        self.assertEqual(c["records"][0]["decision"], "budget exceeded")

    def test_cumulative_budget(self):
        c = audit(self.img, self.out, reference=REFERENCE, limit=700)
        self.assertEqual(len(list(self.out.glob("*.bin"))), 1)
        self.assertEqual(c["records"][3]["decision"], "budget exceeded")

    def test_no_overwrite(self):
        self.out.mkdir()
        with self.assertRaisesRegex(ValueError, "new output"):
            audit(self.img, self.out)
        with self.assertRaises(FileExistsError):
            create(self.img)

    def test_damaged_bpb(self):
        for off, data in ((510, b"\0"), (13, b"\3"), (11, b"\x01\x00"),
                          (36, b"\x02\0\0\0"), (44, b"\1\0\0\0"), (40, b"\x82\0")):
            with self.subTest(off=off):
                with self.img.open("rb") as f:
                    f.seek(off)
                    saved = f.read(len(data))
                self.change(off, data)
                with self.assertRaises(ValueError):
                    self.inspect()
                self.change(off, saved)

    def test_short_image(self):
        with self.img.open("r+b") as f:
            f.truncate(2048)
        with self.assertRaisesRegex(ValueError, "beyond"):
            self.inspect()

    def test_volume_offset(self):
        shifted = self.home / "shifted.img"
        create(shifted, 4096)
        with shifted.open("rb") as f:
            g, _, results = scan(f, 4096)
            self.assertEqual(results[0]["byte_start"], 4096 + address(10))
            self.assertEqual(g.offset(2), 4096 + address(2))

    def test_loop_or_bad_root(self):
        with self.img.open("r+b") as f:
            for target in (2, 0, 0x0FFFFFF7):
                set_fat(f, 2, target)
                with self.assertRaises(ValueError):
                    scan(f)

    def test_fat_mirror_and_active_copy(self):
        with self.img.open("r+b") as f:
            set_fat(f, 2, 0, (1,))
            with self.assertRaisesRegex(ValueError, "disagree"):
                scan(f)
            write_at(f, 40, b"\x80\0")
            g, _, results = scan(f)
            self.assertEqual(g.checked_copies, (0,))
            self.assertEqual(results[2]["decision"], "free span")

    def test_fat_high_nibble_is_reserved(self):
        with self.img.open("r+b") as f:
            set_fat(f, 11, 0xF0000000, (1,))
        self.assertEqual(self.inspect()[2][0]["decision"], "free span")

    def test_second_root_and_end_marker(self):
        with self.img.open("r+b") as f:
            set_fat(f, 2, 5)
            set_fat(f, 5, END)
            write_at(f, address(2), entry(b"LABEL      ", 0, 0, 8) * (SECTOR // 32))
            row = entry(b"\xe5ECOND  TXT", 6, 99)
            write_at(f, address(5), row + bytes(32) + row)
        _, chain, results = self.inspect()
        self.assertEqual(chain, [2, 5])
        self.assertEqual([r["entry_offset"] for r in results], [address(5)])

    def test_deleted_long_name_is_conditional(self):
        alias = b"EXAMPL~1TXT"
        slot = bytearray(32)
        slot[0], slot[11], slot[13] = 229, 15, checksum(alias)
        name = "Example.txt\0\uffff".encode("utf-16le")
        slot[1:11], slot[14:26], slot[28:] = name[:10], name[10:22], name[22:]
        row = entry(b"\xe5" + alias[1:], 10, 700)
        self.change(address(2), slot + row + bytes(32))
        self.assertEqual(self.inspect()[2][0]["name_hint"], "Example.txt")
        self.change(address(2) + 13, bytes([slot[13] ^ 1]))
        self.assertIsNone(self.inspect()[2][0]["name_hint"])

    def test_escaped_names_and_safe_export(self):
        self.change(address(2), entry(b"\xe5<TEST> DAT", 10, 700))
        c = audit(self.img, self.out, reference=REFERENCE)
        html = (self.out / "audit.html").read_text(encoding="utf-8")
        self.assertIn("&lt;TEST&gt;", html)
        self.assertNotIn("<TEST>", html)
        self.assertEqual(c["records"][0]["output"], "entry_541696.bin")

    def test_failed_integrity_check(self):
        with patch("audit.digest", side_effect=["a" * 64, "b" * 64]):
            with self.assertRaisesRegex(ValueError, "changed"):
                audit(self.img, self.out, limit=0)
        self.assertFalse(json.loads((self.out / "audit.json").read_text(encoding="utf-8"))["stable"])

    def test_invalid_reference(self):
        with self.assertRaisesRegex(ValueError, "64-digit"):
            audit(self.img, self.out, reference="bad digest")
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
