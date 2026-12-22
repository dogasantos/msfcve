import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import extract_metasploit_modules as msf

NOW = datetime(2026, 12, 22, 8, 0, tzinfo=timezone.utc)
LATER = datetime(2026, 12, 23, 8, 0, tzinfo=timezone.utc)


def entry(path="exploits/linux/http/a.rb", *references, **fields):
    kinds = {"exploits": "exploit", "auxiliary": "auxiliary", "post": "post"}
    base = {
        "name": "Module", "description": "Some\n   text", "references": list(references),
        "type": kinds[path.split("/")[0]], "author": ["a <a@example.com>"], "rank": 600,
        "platform": "Linux,Unix", "targets": ["Auto", "Other"], "disclosure_date": None,
        "path": f"/modules/{path}", "rport": 80,
    }
    return {**base, **fields}


class Workspace(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.framework = Path(directory.name) / "framework"
        self.root = Path(directory.name) / "root"

    def write(self, *entries, source=""):
        metadata = self.framework / msf.METADATA_FILE
        metadata.parent.mkdir(parents=True, exist_ok=True)
        metadata.write_text(json.dumps({str(i): e for i, e in enumerate(entries)}))
        for item in entries:
            path = self.framework / item["path"].removeprefix("/")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source)

    def update(self, now=NOW, **options):
        return msf.update(self.root, self.framework, now, **options)

    def output(self):
        return json.loads((self.root / msf.OUTPUT_FILE).read_text())

    def module(self):
        return next(iter(self.output()["cves"].values()))["modules"][0]


class ModuleTest(Workspace):
    def test_keeps_the_original_schema(self):
        self.write(entry("exploits/linux/http/a.rb", "CVE-2021-1000"))
        self.update()
        self.assertEqual(list(self.output()["metadata"]), [
            "generated_at", "source", "source_url", "total_modules_scanned",
            "modules_with_cves", "total_cves", "total_module_cve_mappings"])
        self.assertEqual(list(self.module()), [
            "module_path", "name", "description", "authors", "rank", "platform", "targets",
            "privileged", "disclosure_date", "references", "github_url", "raw_url",
            "usage_commands"])

    def test_maps_fields(self):
        self.write(entry("exploits/linux/http/a.rb", "CVE-2021-1000", "URL-https://a-b.example"),
                   source="'Privileged' => true")
        self.update()
        module = self.module()
        self.assertEqual(module["module_path"], "exploits/linux/http/a")
        self.assertEqual(module["description"], "Some text")
        self.assertEqual(module["rank"], "Excellent")
        self.assertEqual(module["platform"], ["linux", "unix"])
        self.assertIs(module["privileged"], True)
        self.assertEqual(module["disclosure_date"], "")
        self.assertEqual(module["references"][1], {"type": "URL", "value": "https://a-b.example"})

    def test_links_modules_that_are_not_ruby(self):
        self.write(entry("auxiliary/dos/slow.py", "CVE-2021-1000", targets=None))
        self.update()
        self.assertEqual(self.module()["module_path"], "auxiliary/dos/slow")
        self.assertTrue(self.module()["github_url"].endswith("/modules/auxiliary/dos/slow.py"))

    def test_finds_cves_in_padded_references_and_description(self):
        self.write(entry("exploits/a/b/a.rb", "CVE-2021-10000 ", description="and cve-2021-9999"))
        self.update()
        self.assertEqual(list(self.output()["cves"]), ["CVE-2021-9999", "CVE-2021-10000"])

    def test_local_and_post_modules_ask_for_a_session(self):
        for path in ("exploits/linux/local/a.rb", "post/linux/a.rb"):
            commands = msf.usage_commands(path.removesuffix(".rb"), entry(path))
            self.assertIn("set SESSION <session_id>", commands)
            self.assertNotIn("set RHOSTS <target>", commands)


class UpdateTest(Workspace):
    def snapshot(self):
        return {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}

    def test_idle_run_leaves_every_file_untouched(self):
        self.write(entry("exploits/a/b/a.rb", "CVE-2021-1000"))
        self.assertTrue(self.update())
        before = self.snapshot()
        self.write(entry("exploits/a/b/a.rb", "CVE-2021-1000"), entry("post/linux/b.rb"))
        self.assertFalse(self.update(LATER))
        self.assertEqual(self.snapshot(), before)

    def test_new_cve_updates_chart(self):
        self.write(entry("exploits/a/b/a.rb", "CVE-2021-1000"))
        self.update()
        self.write(entry("exploits/a/b/a.rb", "CVE-2021-1000", "CVE-2026-1000"))
        self.update(LATER)
        self.assertIn("’26", (self.root / msf.CHART_FILE).read_text())

    def test_refuses_sharp_shrink(self):
        self.write(entry("exploits/a/b/a.rb", *(f"CVE-2021-{n}" for n in range(1000, 1010))))
        self.update()
        before = self.snapshot()
        self.write(entry("exploits/a/b/a.rb", "CVE-2021-1000"))
        with self.assertRaisesRegex(ValueError, "refusing"):
            self.update(LATER)
        self.assertEqual(self.snapshot(), before)
        self.assertTrue(self.update(LATER, force=True))


if __name__ == "__main__":
    unittest.main()
