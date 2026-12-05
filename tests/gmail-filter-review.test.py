"""Offline CLI tests using only synthetic Gmail and generated MailShield exports."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from xml.sax.saxutils import quoteattr

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/review-gmail-filters.py"


def feed(*entries):
    xml = ['<feed xmlns="http://www.w3.org/2005/Atom" '
           'xmlns:apps="http://schemas.google.com/apps/2006">']
    for props in entries:
        xml.append('<entry><category term="filter"/>')
        xml.extend(f"<apps:property value={quoteattr(v)} name={quoteattr(k)}/>"
                   for k, v in props)
        xml.append('</entry>')
    return ''.join([*xml, '</feed>'])


class ReviewTest(unittest.TestCase):
    def compare(self, current, proposed):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = [Path(tmp) / name for name in ('private.xml', 'generated.xml')]
            a.write_text(current, encoding="utf-8")
            b.write_text(proposed, encoding="utf-8")
            return subprocess.run([sys.executable, SCRIPT, a, b],
                                  capture_output=True, text=True, check=False)

    def test_comparison_does_not_expose_private_values(self):
        same = ("from", "suspicious.example")
        conflict = ("hasTheWord", '"sample & warning"')
        label = ("label", "Verdacht")
        current = feed([same, label, ("sizeUnit", "s_smb")],
                       [conflict, ("shouldTrash", "true")],
                       [("to", "private@example.test"), ("forwardTo", "other@example.test")])
        r = self.compare(current, feed([same, label], [conflict, label],
                                       [("from", "another.example"), label]))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {
            "gmailFilters": 3, "gmailTrashRules": 1, "gmailForwardRules": 1,
            "mailShieldProposals": 3, "alreadyCovered": 1,
            "needsReviewExisting": 1, "newForReview": 1,
        })
        self.assertNotIn("example", r.stdout + r.stderr)

    def test_refuses_unsafe_or_malformed_proposals(self):
        crit = ("from", "example.test")
        label = ("label", "Verdacht")
        for bad in (feed([crit, label, ("shouldTrash", "true")]),
                    feed([crit, label, ("unknownAction", "true")]),
                    feed([label]), feed([crit, label], [crit, label]),
                    '<!DOCTYPE feed [<!ENTITY x "private">]>' + feed(),
                    '<not-a-feed/>'):
            with self.subTest(bad=bad):
                r = self.compare(feed(), bad)
                self.assertEqual(r.returncode, 2)
                self.assertNotIn("private", r.stdout + r.stderr)

    def test_real_generated_export_round_trips(self):
        xml = subprocess.check_output(
            ["node", ROOT / "scripts/export-filters.cjs", "--provider", "gmail", "--stdout"],
            text=True,
        )
        r = self.compare(xml, xml)
        self.assertEqual(r.returncode, 0, r.stderr)
        result = json.loads(r.stdout)
        self.assertGreater(result["alreadyCovered"], 0)
        self.assertEqual(result["newForReview"], 0)
        self.assertEqual(result["gmailTrashRules"], 0)


if __name__ == "__main__":
    unittest.main()
