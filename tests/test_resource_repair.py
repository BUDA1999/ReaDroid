from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from readroid import builder


class DollarResourceRepairTests(unittest.TestCase):
    def make_decoded(self, root: Path) -> Path:
        decoded = root / "decoded"
        (decoded / "res" / "drawable").mkdir(parents=True)
        (decoded / "res" / "values").mkdir(parents=True)
        return decoded

    def test_dry_run_updates_only_typed_xml_refs_and_public_declaration(self):
        with tempfile.TemporaryDirectory() as tmp:
            decoded = self.make_decoded(Path(tmp))
            (decoded / "res/drawable/$foo.xml").write_text("<vector />", encoding="utf-8")
            drawable_xml = decoded / "res/drawable/use.xml"
            original = (
                '<vector xmlns:android="http://schemas.android.com/apk/res/android" '
                'android:src="@drawable/$foo"><!-- @drawable/$foo stays as comment -->'
                '<string>$foo</string></vector>'
            )
            drawable_xml.write_text(original, encoding="utf-8")
            public = decoded / "res/values/public.xml"
            public.write_text('<resources><public type="drawable" name="$foo" id="0x7f010001"/></resources>')
            unrelated = decoded / "notes.txt"
            unrelated.write_text("Unrelated file remains unchanged.\n")

            plan = builder.plan_dollar_resource_repair(decoded)
            self.assertTrue(plan["ok"], plan["conflicts"])
            self.assertEqual(plan["reference_count"], 2)
            self.assertTrue((decoded / "res/drawable/$foo.xml").exists())  # dry-run is read-only
            result = builder.apply_dollar_resource_repair(decoded, plan, confirmed=True)

            self.assertTrue(result["ok"], result)
            self.assertFalse((decoded / "res/drawable/$foo.xml").exists())
            self.assertTrue((decoded / "res/drawable/foo.xml").exists())
            updated = drawable_xml.read_text(encoding="utf-8")
            self.assertIn('android:src="@drawable/foo"', updated)
            self.assertIn('<!-- @drawable/$foo stays as comment -->', updated)
            self.assertIn("<string>$foo</string>", updated)
            self.assertIn('name="foo"', public.read_text(encoding="utf-8"))
            self.assertEqual(unrelated.read_text(encoding="utf-8"), "Unrelated file remains unchanged.\n")
            self.assertTrue(Path(result["backup"]).is_dir())
            self.assertTrue((Path(result["backup"]) / "res/drawable/$foo.xml").is_file())

    def test_requires_explicit_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            decoded = self.make_decoded(Path(tmp))
            source = decoded / "res/drawable/$foo.xml"
            source.write_text("<vector />")
            plan = builder.plan_dollar_resource_repair(decoded)
            result = builder.apply_dollar_resource_repair(decoded, plan)
            self.assertFalse(result["ok"])
            self.assertTrue(source.exists())

    def test_backup_failure_leaves_source_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            decoded = self.make_decoded(Path(tmp))
            source = decoded / "res/drawable/$foo.xml"
            source.write_text("<vector />")
            plan = builder.plan_dollar_resource_repair(decoded)
            with patch("readroid.builder.shutil.copytree", side_effect=OSError("disk full")):
                result = builder.apply_dollar_resource_repair(decoded, plan, confirmed=True)
            self.assertFalse(result["ok"])
            self.assertIn("backup", result["message"].lower())
            self.assertTrue(source.exists())
            self.assertFalse((decoded / "res/drawable/foo.xml").exists())

    def test_detects_collision_across_resource_configurations(self):
        with tempfile.TemporaryDirectory() as tmp:
            decoded = self.make_decoded(Path(tmp))
            (decoded / "res/drawable-hdpi").mkdir()
            (decoded / "res/drawable-xhdpi").mkdir()
            bad = decoded / "res/drawable-hdpi/$icon.png"
            bad.write_bytes(b"bad")
            (decoded / "res/drawable-xhdpi/icon.png").write_bytes(b"existing")
            before = bad.read_bytes()
            plan = builder.plan_dollar_resource_repair(decoded)
            self.assertFalse(plan["ok"])
            self.assertTrue(any("Colisão" in item for item in plan["conflicts"]))
            result = builder.apply_dollar_resource_repair(decoded, plan, confirmed=True)
            self.assertFalse(result["ok"])
            self.assertTrue(bad.exists())
            self.assertEqual(bad.read_bytes(), before)

    def test_known_non_xml_reference_blocks_automatic_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            decoded = self.make_decoded(Path(tmp))
            (decoded / "res/drawable/$foo.xml").write_text("<vector />")
            (decoded / "smali").mkdir()
            (decoded / "smali/Use.smali").write_text('const-string v0, "@drawable/$foo"')
            plan = builder.plan_dollar_resource_repair(decoded)
            self.assertFalse(plan["ok"])
            self.assertTrue(any("smali/Use.smali" in item for item in plan["conflicts"]))
            self.assertTrue(any("dinamicamente" in item for item in plan["warnings"]))

    def test_rolls_back_prior_xml_and_renames_after_midway_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            decoded = self.make_decoded(Path(tmp))
            (decoded / "res/drawable/$a.png").write_bytes(b"A")
            (decoded / "res/drawable/$b.png").write_bytes(b"B")
            xml = decoded / "res/drawable/use.xml"
            xml.write_text('<x a="@drawable/$a" b="@drawable/$b"/>')
            original_xml = xml.read_bytes()
            original_a = (decoded / "res/drawable/$a.png").read_bytes()
            original_b = (decoded / "res/drawable/$b.png").read_bytes()
            plan = builder.plan_dollar_resource_repair(decoded)
            self.assertTrue(plan["ok"], plan["conflicts"])

            actual_rename = Path.rename
            def failing_rename(path: Path, target: Path):
                if path.name == "$b.png":
                    raise OSError("simulated rename failure")
                return actual_rename(path, target)

            with patch.object(Path, "rename", new=failing_rename):
                result = builder.apply_dollar_resource_repair(decoded, plan, confirmed=True)
            self.assertFalse(result["ok"])
            self.assertEqual(xml.read_bytes(), original_xml)
            self.assertEqual((decoded / "res/drawable/$a.png").read_bytes(), original_a)
            self.assertEqual((decoded / "res/drawable/$b.png").read_bytes(), original_b)
            self.assertFalse((decoded / "res/drawable/a.png").exists())
            self.assertFalse((decoded / "res/drawable/b.png").exists())


if __name__ == "__main__":
    unittest.main()
