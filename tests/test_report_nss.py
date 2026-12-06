# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The report says which other NSS sources a criterion's identity files leave out.
# Implements: D-79, REC-005, SCOPE-045
#
# 0.7.1 (owner wording, 2026-12-02): beside a criterion that reads /etc/passwd, /etc/group or
# /etc/shadow, the sources NSS declares besides the file for that database, from the NSS
# section of the same snapshot. Presentation only: no committed result changes.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""0.7.1: NSS sources beside the criteria that read local identity files."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from isedraf import catalog, report                                   # noqa: E402
from isedraf.report import model as report_model                      # noqa: E402
from isedraf.report import render                                     # noqa: E402
import test_evaluate as slice_                                         # noqa: E402

OWNER_WORDING = ("The criterion evaluated the entries of /etc/passwd. NSS also declares altfiles. "
                 "Entries from that source were not evaluated.")


def nss(sources=(), status="PARTIAL", undeclared=None):
    return {"nss": {"collection_status": status, "evidence": {
        "non_files_identity_sources": [{"database": d, "service": s, "class": k}
                                       for d, s, k in sources],
        "undeclared_identity_databases": undeclared or {}}}}


def notes(sections):
    return report_model.nss_scope(sections, "SDS-X", catalog.load()[0])["notes"]


class Notes(unittest.TestCase):

    def test_altfiles_on_passwd_reads_in_the_owner_wording(self):
        n = notes(nss([("passwd", "altfiles", "UNKNOWN")]))
        self.assertEqual(n["ISE-ACCOUNT-001"], [OWNER_WORDING])
        self.assertEqual(n["ISE-ACCOUNT-006"], [OWNER_WORDING])   # passwd and shadow; shadow plain
        self.assertNotIn("ISE-ACCOUNT-005", n)                     # reads /etc/group only
        self.assertNotIn("ISE-SSH-001", n)

    def test_each_file_a_criterion_reads_gets_its_own_line(self):
        n = notes(nss([("passwd", "altfiles", "UNKNOWN"), ("passwd", "sss", "REMOTE_DIRECTORY"),
                       ("shadow", "sss", "REMOTE_DIRECTORY"), ("group", "systemd",
                                                               "LOCAL_NON_FILES")]))
        self.assertEqual(n["ISE-ACCOUNT-002"], [
            "The criterion evaluated the entries of /etc/passwd. NSS also declares altfiles and "
            "sss. Entries from those sources were not evaluated.",
            "The criterion evaluated the entries of /etc/shadow. NSS also declares sss. Entries "
            "from that source were not evaluated."])
        self.assertEqual(n["ISE-ACCOUNT-005"], [
            "The criterion evaluated the entries of /etc/group. NSS also declares systemd. "
            "Entries from that source were not evaluated."])

    def test_files_and_compat_alone_say_nothing(self):
        self.assertEqual(notes(nss([("passwd", "compat", "COMPAT")], status="COLLECTED")), {})

    def test_an_unread_nss_configuration_is_not_read_as_files_only(self):
        n = notes(nss(status="NOT_TESTED"))
        self.assertEqual(n["ISE-ACCOUNT-001"], [
            "Whether NSS declares other sources for /etc/passwd was not established: the NSS "
            "configuration is NOT_TESTED in this run."])
        self.assertIn("not established", " ".join(notes({})["ISE-ACCOUNT-003"]))

    def test_an_undeclared_database_does_not_exclude_other_sources(self):
        n = notes(nss(status="COLLECTED", undeclared={"shadow": "DEFAULT_NOT_ASSERTED"}))
        self.assertEqual(n["ISE-ACCOUNT-004"], [
            "NSS declares no shadow line; the default glibc applies is not asserted, so other "
            "sources for /etc/shadow are not excluded."])
        self.assertNotIn("ISE-ACCOUNT-001", n)


class OnARealStore(slice_.Slice):

    def test_both_formats_show_the_note_beside_the_criterion(self):
        self.audit(**{"etc/nsswitch.conf": "passwd: files altfiles\ngroup: files\n"
                                           "shadow: files\n"})
        self.evaluate()
        committed = report.committed_run(self.store)
        m = report.build(self.store, committed["sections"]["inventory"]["evidence"],
                         audit_sections=committed["sections"],
                         audit_digests=committed["digests"],
                         snapshot_id=committed["snapshot_id"])
        self.assertEqual(m["report_schema_version"], 8)
        self.assertEqual(m["nss_scope"]["notes"]["ISE-ACCOUNT-001"], [OWNER_WORDING])
        md, html = render.to_markdown(m), render.to_html(m)
        self.assertIn("- ISE-ACCOUNT-001 NSS: " + OWNER_WORDING, md)
        self.assertIn("NSS: " + OWNER_WORDING, html)
        self.assertNotIn("ISE-SSH-001 NSS:", md)
        # Presentation only: the committed result of the criterion is the one shown.
        results = dict((r["criterion_id"], r["result"]) for r in m["native_results"]["results"])
        self.assertIn(results["ISE-ACCOUNT-001"], ("PASS", "FAIL", "NOT_EVALUATED"))


if __name__ == "__main__":
    unittest.main(verbosity=0)
