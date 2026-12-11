import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("gen_source", Path(__file__).parents[1] / "gen_source.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class AltGalleryDedupeTests(unittest.TestCase):
    def test_drops_matching_bundle_id_case_insensitively(self):
        apps = [
            {"name": "A", "bundleIdentifier": "com.x.A"},
            {"name": "B", "bundleIdentifier": "com.y.B"},
        ]
        kept = m.drop_altgallery_duplicates(apps, {"com.x.a"})
        self.assertEqual([a["name"] for a in kept], ["B"])

    def test_keeps_everything_when_altgallery_is_empty(self):
        apps = [{"name": "A", "bundleIdentifier": "com.x.A"}]
        self.assertEqual(m.drop_altgallery_duplicates(apps, set()), apps)

    def test_entries_without_bundle_id_are_kept(self):
        apps = [{"name": "A"}, {"name": "B", "bundleIdentifier": ""}]
        self.assertEqual(len(m.drop_altgallery_duplicates(apps, {"com.x.a"})), 2)

    def test_beta_suffix_is_a_distinct_app(self):
        apps = [{"name": "A Beta", "bundleIdentifier": "com.x.A.beta"}]
        self.assertEqual(len(m.drop_altgallery_duplicates(apps, {"com.x.a"})), 1)


if __name__ == "__main__":
    unittest.main()
