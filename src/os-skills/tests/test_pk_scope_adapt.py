"""Check that release filtering is scoped to adapter tables."""
import sys
import unittest
from pathlib import Path
PACKAGING = Path(__file__).resolve().parents[1] / "packaging"
sys.path.insert(0, str(PACKAGING))
from release_catalog import _adapter_scope, _table_key_path, release_manifest  # noqa: E402
RELEASED = [Path("devops/released")]
PREFIX = """manifest_version = 2
anolisa_min_version = "0.1.15"
[component]
name = "os-skills"
version = "0.9.2"
[install]
modes = ["system"]
"""
PARENT = """[[adapters]]
framework = "hermes"
name = "os-skills-hermes"
display_name = "OS Skills for Hermes"
adapter_type = "skill_bundle"
trust = "first-party"
dest = "{datadir}/skills"
detect = { binary = "hermes" }
"""
RELEASED_ENTRY = """[[adapters.hermes.skills]]
name = "released"
source = "{datadir}/skills/released/"
"""
UNRELEASED_ENTRY = """[[adapters.hermes.skills]]
name = "incubating"
source = "{datadir}/skills/incubating/"
"""
class AdapterScopeTests(unittest.TestCase):
    def render(self, metadata=""):
        return PREFIX + metadata + PARENT + RELEASED_ENTRY + UNRELEASED_ENTRY
    def test_unrelated_metadata_is_preserved_and_filtered_entry_removed(self):
        for metadata in (
            '[metadata.tools]\nskills = ["hello"]\n',
            '[metadata.adapters_notes]\nlabel = ["hello"]\n',
            '[metadata."adapters_notes"]\nskills = ["hello"]\n',
            '[[metadata.adapters_notes]]\nskills = ["hello"]\n',
        ):
            result = release_manifest(self.render(metadata), RELEASED)
            self.assertIn(metadata, result)
            self.assertIn('name = "released"', result)
            self.assertNotIn('name = "incubating"', result)
    def test_quoted_child_is_filtered_by_framework(self):
        child = ('[[adapters."hermes".skills]]\n'
                 'name = "released"\n'
                 'source = "{datadir}/skills/released/"\n')
        result = release_manifest(PREFIX + PARENT + child + UNRELEASED_ENTRY, RELEASED)
        self.assertIn('[[adapters."hermes".skills]]', result)
        self.assertNotIn('name = "incubating"', result)
    def test_table_parser_and_scope(self):
        self.assertEqual(_table_key_path("[[adapters.hermes.skills]]"),
                         ["adapters", "hermes", "skills"])
        self.assertEqual(_table_key_path('[metadata."adapters_notes"]'),
                         ["metadata", "adapters_notes"])
        self.assertEqual(_table_key_path("[broken"), [])
        self.assertEqual(_adapter_scope("[[adapters]]"), "parent")
        self.assertEqual(_adapter_scope("[[adapters.openclaw.skills]]"), "openclaw")
        self.assertIsNone(_adapter_scope("[metadata.adapters_notes]"))
        self.assertEqual(_adapter_scope("[adapters.hermes.skills]"), "unsupported")
    def test_rejects_top_level_and_unknown_adapter_declarations(self):
        with self.assertRaisesRegex(ValueError, "top-level"):
            release_manifest('skills = ["hello"]\n' + self.render(), RELEASED)
        unknown = PREFIX + PARENT + ('[[adapters.other.skills]]\nname = "released"\n'
                                    'source = "{datadir}/skills/released/"\n')
        with self.assertRaisesRegex(ValueError, "unsupported OS Skills adapter"):
            release_manifest(unknown, RELEASED)
        single = PREFIX + '[adapters]\nframework = "hermes"\n'
        with self.assertRaisesRegex(ValueError, "unsupported OS Skills adapter"):
            release_manifest(single, RELEASED)
    def test_rejects_unknown_framework_and_bad_entries(self):
        unknown = PREFIX + PARENT.replace("hermes", "other")
        with self.assertRaisesRegex(ValueError, "unsupported OS Skills adapter framework"):
            release_manifest(unknown, RELEASED)
        entries = (
            (RELEASED_ENTRY + PARENT, "invalid OS Skills adapter entry"),
            (PARENT + RELEASED_ENTRY + 'comment = "unexpected"\n',
             "invalid OS Skills adapter entry"),
            (PARENT + RELEASED_ENTRY.replace("released/", "other/"),
             "invalid OS Skills adapter entry"),
        )
        for text, message in entries:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, message):
                    release_manifest(PREFIX + text, RELEASED)
    def test_duplicate_and_unrelated_entries(self):
        duplicate = PREFIX + PARENT + RELEASED_ENTRY + RELEASED_ENTRY
        with self.assertRaisesRegex(ValueError, "duplicate OS Skills adapter entry"):
            release_manifest(duplicate, RELEASED)
        metadata = '[metadata.tools]\nskills = ["incubating"]\n'
        result = release_manifest(self.render(metadata) + '[metadata.more]\nlabel = "kept"\n', RELEASED)
        self.assertEqual(result.count('name = "released"'), 1)
        self.assertNotIn('name = "incubating"', result)
        self.assertIn('[metadata.more]', result)
if __name__ == "__main__":
    unittest.main()
