"""Source-level checks for Android copy and locale wiring. No SDK required."""
import re
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
ANDROID = "{http://schemas.android.com/apk/res/android}"
FORMAT = re.compile(r"%(?:\d+\$)?[-+0,( #]*\d*(?:\.\d+)?[a-zA-Z%]")


def strings(module, qualifier="values"):
    path = ROOT / module / "src/main/res" / qualifier / "strings.xml"
    nodes = list(ET.parse(path).getroot())
    assert len(nodes) == len({n.attrib["name"] for n in nodes})
    return {n.attrib["name"]: (n.text, n.get("translatable") != "false") for n in nodes}


class LanguageTest(unittest.TestCase):
    def test_resource_keys_and_formats(self):
        for module in ["app", "service/session"]:
            base = strings(module)
            chinese = strings(module, "values-zh-rCN")
            self.assertEqual({k for k, (_, tr) in base.items() if tr}, set(chinese))
            for k, (translation, _) in chinese.items():
                with self.subTest(module=module, key=k):
                    self.assertTrue(translation.strip())
                    self.assertCountEqual(FORMAT.findall(base[k][0]), FORMAT.findall(translation))

    def test_supported_locales_match_picker_and_packaging(self):
        config = ET.parse(ROOT / "app/src/main/res/xml/locales_config.xml").getroot()
        self.assertEqual([e.attrib[ANDROID + "name"] for e in config], ["en", "zh-CN"])
        picker = (ROOT / "app/src/main/kotlin/com/orbitssh/mobile/ui/screens/AppLanguagePicker.kt").read_text()
        self.assertIn('SYSTEM("",', picker)
        self.assertIn('ENGLISH("en",', picker)
        self.assertIn('SIMPLIFIED_CHINESE("zh-CN",', picker)
        self.assertIn('resourceConfigurations += listOf("en", "zh-rCN")', (ROOT / "app/build.gradle.kts").read_text())

    def test_no_startup_override_and_persisted_manual_selection(self):
        manifest = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot().find("application")
        self.assertEqual(manifest.get(ANDROID + "localeConfig"), "@xml/locales_config")
        holder = list(manifest.iter("service"))[0]
        self.assertTrue(holder.get(ANDROID + "name").endswith(".AppLocalesMetadataHolderService"))
        self.assertEqual(holder.find("meta-data").get(ANDROID + "value"), "true")
        base = ROOT / "app/src/main/kotlin"
        setters = [p.name for p in base.rglob("*.kt") if "setApplicationLocales(" in p.read_text()]
        self.assertEqual(setters, ["AppLanguagePicker.kt"])

    def test_all_ui_resource_references_exist(self):
        app = strings("app")
        for p in (ROOT / "app/src/main/kotlin").rglob("*.kt"):
            for key in re.findall(r'(?<!android\.)\bR\.string\.(\w+)', p.read_text()):
                self.assertIn(key, app, str(p))

    def test_messages_use_actual_resource_formatting(self):
        activity = (ROOT / "app/src/main/kotlin/com/orbitssh/mobile/MainActivity.kt").read_text()
        self.assertNotIn('replace("99999', activity)
        self.assertNotIn('replace("%s"', activity)
        self.assertIn("getString(R.string.cloud_sync_done_fmt, h, k)", activity)

    def test_legacy_sftp_never_claims_atomic_completion(self):
        base = strings("app")
        for k in ("sftp_upload_done", "sftp_saved", "sftp_atomic_save"):
            self.assertNotIn("atomic", base[k][0].lower())
        self.assertIn("separate copy", base["sftp_legacy_overwrite_desc"][0])


if __name__ == "__main__":
    unittest.main()
