# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Which report model fields can hold personal data, and of which class.
# Implements: OUT-020, OUT-022
#
# A shared copy of a report has to replace host names, user names, home paths, addresses
# and e-mail addresses. It can do that without guessing only if the model says, field by
# field, where they can be. This is that statement, carried in every report model as
# `personal_data`. host_id is pseudonymous but a persistent correlator (OUT-022), so it is
# tagged too. A path pattern names keys separated by dots: `*` is any one key or list index,
# and a trailing `**` is everything below.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""The personal-data tags of the report model."""

SCHEMA = 1

HOSTNAME = "HOSTNAME"
FQDN = "FQDN"
HOST_CORRELATOR = "HOST_CORRELATOR"
USER_NAME = "USER_NAME"
HOME_PATH = "HOME_PATH"
EMAIL = "EMAIL"
PERSON_NAME = "PERSON_NAME"
ORGANIZATION = "ORGANIZATION"
NETWORK_ADDRESS = "NETWORK_ADDRESS"
# Text written by a collector or a person that can quote any of the classes above.
FREE_TEXT = "FREE_TEXT"

CLASSES = {
    HOSTNAME: "a host name, declared or reported by the kernel",
    FQDN: "a fully qualified domain name",
    HOST_CORRELATOR: "a pseudonymous host identifier that links reports of one host",
    USER_NAME: "a local or directory account name",
    HOME_PATH: "a path that can contain an account name, such as a home directory",
    EMAIL: "an e-mail address",
    PERSON_NAME: "the name of a person",
    ORGANIZATION: "the name of an organization",
    NETWORK_ADDRESS: "an IP address, network route or name server",
    FREE_TEXT: "recorded text that can quote any of the classes above",
}

FIELDS = (
    ("target.hostname", HOSTNAME),
    ("target.fqdn", FQDN),
    ("target.host_id", HOST_CORRELATOR),
    ("assessment.prepared_by", PERSON_NAME),
    ("assessment.email", EMAIL),
    ("assessment.organization", ORGANIZATION),
    ("assessment.customer", ORGANIZATION),
    ("assessment.engagement", FREE_TEXT),
    ("assessment.reference", FREE_TEXT),
    ("assessment.report_title", FREE_TEXT),
    ("assessment.notes", FREE_TEXT),
    ("assessment.logo.*", ORGANIZATION),
    ("identity_evidence.host_id", HOST_CORRELATOR),
    ("identity_evidence.evidence_root", HOME_PATH),
    ("identity_evidence.reason", FREE_TEXT),
    ("identity_evidence.verification.problems.*", FREE_TEXT),
    # D-136, imported runs only: who brought the bundle, and what links it to its host.
    ("identity_evidence.import_provenance.transferred_by", PERSON_NAME),
    ("identity_evidence.import_provenance.bundle_digest", HOST_CORRELATOR),
    ("identity_evidence.import_provenance.bundle_run_id", HOST_CORRELATOR),
    ("inventory.subdomains.host.data.hostname", HOSTNAME),
    ("inventory.subdomains.host.data.fqdn", FQDN),
    ("inventory.subdomains.network.data.**", NETWORK_ADDRESS),
    ("inventory.subdomains.dns.data.**", NETWORK_ADDRESS),
    ("inventory.subdomains.software.data.sources.*.addresses.*.url", NETWORK_ADDRESS),
    ("inventory.subdomains.software.data.sources.*.addresses.*.host", NETWORK_ADDRESS),
    ("inventory.subdomains.software.data.sources.*.name", FREE_TEXT),
    ("inventory.subdomains.software.data.sources.*.detail", FREE_TEXT),
    ("inventory.subdomains.software.data.sources.*.file", HOME_PATH),
    ("inventory.subdomains.software.data.sources.*.mirror_list", HOME_PATH),
    ("inventory.subdomains.software.data.packages.*.supplier", FREE_TEXT),
    ("inventory.subdomains.time.data.source", NETWORK_ADDRESS),
    ("inventory.subdomains.storage.data.filesystems.*.mount_point", HOME_PATH),
    ("inventory.subdomains.storage.data.filesystems.*.source", HOME_PATH),
    ("inventory.subdomains.storage.data.utilisation.*.mount_point", HOME_PATH),
    ("inventory.subdomains.*.reason", FREE_TEXT),
    # A collection method names the file it read, under the audited root.
    ("inventory.subdomains.*.method", HOME_PATH),
    ("collection_summary.*.method", HOME_PATH),
    ("provenance.collection_methods.*", HOME_PATH),
    ("collection_summary.*.reason", FREE_TEXT),
    ("audit_sections.*.reason", FREE_TEXT),
    ("audit_sections.*.summary.*.1", FREE_TEXT),
    ("audit_sections.*.dimensions.*.2", FREE_TEXT),
    ("evidence_limits.**", HOME_PATH),
    ("evidence_limitations.items.*.source", HOME_PATH),
    ("evidence_limitations.items.*.reason", FREE_TEXT),
    ("native_results.results.*.observations.**", USER_NAME),
    ("observations.**", FREE_TEXT),
    ("native_results.results.*.reason", FREE_TEXT),
    ("native_results.results.*.scope", FREE_TEXT),
    ("native_results.changes.**", HOST_CORRELATOR),
    ("native_results.reason", FREE_TEXT),
    ("native_results.problems.*", FREE_TEXT),
    ("baseline_comparison.reason", FREE_TEXT),
    ("baseline_comparison.changes.*.reason", FREE_TEXT),
    ("baseline_comparison.not_tracked.*.reason", FREE_TEXT),
    # A changed entity or value can be an account, a host name, a path or an address.
    ("run_comparison.host_changes.*.entity", FREE_TEXT),
    ("run_comparison.host_changes.*.fields.**", FREE_TEXT),
    ("run_comparison.coverage_changes.*.old_reason", FREE_TEXT),
    ("run_comparison.coverage_changes.*.new_reason", FREE_TEXT),
    ("run_comparison.parts.*.reason", FREE_TEXT),
    # D-143: what a finding concerns is an account, a rule or an algorithm name.
    ("run_comparison.results.*.*.evolution.added.*", FREE_TEXT),
    ("run_comparison.results.*.*.evolution.removed.*", FREE_TEXT),
    ("password_max_age.rows.*.name", USER_NAME),
    ("password_max_age.accounts_section_reason", FREE_TEXT),
    ("pam_nullok.pam_section_reason", FREE_TEXT),
    ("nss_scope.notes.**", FREE_TEXT),
    ("limitations.*", FREE_TEXT),
)


def schema():
    """The `personal_data` block of a report model."""
    return {"schema": SCHEMA,
            "classes": dict(CLASSES),
            "fields": [{"path": path, "class": cls} for path, cls in FIELDS]}


def matches(pattern, path):
    """Whether a field path (a list of keys and indexes) is covered by a pattern."""
    parts = pattern.split(".")
    for i, part in enumerate(parts):
        if part == "**":
            return len(path) >= i
        if i >= len(path) or (part != "*" and part != "%s" % (path[i],)):
            return False
    return len(path) == len(parts)
