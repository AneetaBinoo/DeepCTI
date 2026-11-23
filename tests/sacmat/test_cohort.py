"""Tests for the source-grounded cohort (SPEC §2): schema, version-range sanity, header lines."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from deepcti.sacmat import versions as V

ROOT = Path(__file__).resolve().parents[2]
COHORT = ROOT / "data" / "sacmat" / "cohort" / "cohort.json"
SOURCES = ROOT / "data" / "sacmat" / "cohort" / "SOURCES.json"

KEYS = {
    "project", "ecosystem", "cve", "release", "package", "source_package", "affected_version", "fixed_version",
    "range", "artifacts", "header_documents", "header_lines", "sources", "checks", "replaced",
}
SOURCE_KEYS = {"kind", "url", "retrieved_at", "sha256", "path"}
# checks that are recorded for information and are not qualification rules
INFORMATIONAL = {"ghsa_osv_agree_all_final_releases"}
CHANGELOG_HEADER = re.compile(r"^(?P<src>[a-z0-9][a-z0-9+.\-]+) \((?P<ver>[^()\s]+)\) (?P<dists>[^;]+);.*urgency=")
SHA = re.compile(r"^[0-9a-f]{64}$")
UTC = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

pytestmark = pytest.mark.skipif(not COHORT.exists(), reason="cohort not built (scripts/sacmat/build_cohort.py)")


@pytest.fixture(scope="module")
def cohort() -> list[dict]:
    return json.loads(COHORT.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def sources() -> dict:
    return json.loads(SOURCES.read_text(encoding="utf-8"))


def _cases(cohort):
    return [pytest.param(r, id=f"{r['project']}-{r['cve']}") for r in cohort]


# ---------------------------------------------------------------- schema


def test_twelve_projects_six_per_ecosystem(cohort):
    assert isinstance(cohort, list) and len(cohort) == 12
    assert sum(r["ecosystem"] == "ubuntu" for r in cohort) == 6
    assert sum(r["ecosystem"] == "pypi" for r in cohort) == 6
    assert len({r["cve"] for r in cohort}) == 12
    assert len({(r["ecosystem"], r["project"]) for r in cohort}) == 12


def test_release_split_four_jammy_two_noble(cohort):
    ub = [r["release"] for r in cohort if r["ecosystem"] == "ubuntu"]
    assert sorted(ub) == ["jammy"] * 4 + ["noble"] * 2
    assert all(r["release"] is None for r in cohort if r["ecosystem"] == "pypi")


def test_schema(cohort):
    for r in cohort:
        assert set(r) == KEYS, r["project"]
        assert r["ecosystem"] in ("ubuntu", "pypi")
        assert re.fullmatch(r"CVE-\d{4}-\d{4,}", r["cve"])
        for k in ("project", "package", "source_package", "affected_version", "fixed_version"):
            assert isinstance(r[k], str) and r[k]
        if r["ecosystem"] == "ubuntu":
            assert r["release"] in ("jammy", "noble")
            assert r["range"] == {"type": "dpkg_lt", "fixed": r["fixed_version"]}
        else:
            assert r["release"] is None
            assert r["range"]["type"] == "pep440" and set(r["range"]) == {"type", "events"}
            for ev in r["range"]["events"]:
                assert len(ev) == 1 and next(iter(ev)) in ("introduced", "fixed", "last_affected")
        for role in ("affected", "fixed"):
            a = r["artifacts"][role]
            assert set(a) == {"filename", "url", "sha256", "size"}
            assert SHA.match(a["sha256"]) and isinstance(a["size"], int) and a["size"] > 0
            assert a["url"].endswith(a["filename"]) or a["url"].endswith(a["filename"].replace("+", "%2b"))
            assert isinstance(r["header_documents"][role], str) and r["header_documents"][role]
            assert isinstance(r["header_lines"][role], str) and r["header_lines"][role]
        assert set(r["artifacts"]) == set(r["header_documents"]) == set(r["header_lines"]) == {"affected", "fixed"}
        assert r["sources"]
        for s in r["sources"]:
            assert SOURCE_KEYS <= set(s)
            assert SHA.match(s["sha256"]) and UTC.match(s["retrieved_at"])
            assert s["path"].startswith("data/sacmat/cohort/raw/")
        assert r["checks"]
        for name, c in r["checks"].items():
            assert set(c) == {"pass", "detail"}, name
            assert isinstance(c["pass"], bool)
        if r["replaced"] is not None:
            assert {"original_cve", "reason"} <= set(r["replaced"])


def test_every_qualification_check_passed(cohort):
    for r in cohort:
        failed = [k for k, c in r["checks"].items() if not c["pass"] and k not in INFORMATIONAL]
        assert not failed, (r["project"], failed)


def test_required_checks_present(cohort):
    ub = {"release_and_fixed_boundary_agree", "signed_index_chain", "dpkg_deb_identity",
          "oval_full_tree_evaluation", "exclusion_cve_unused", "version_semantics", "header_lines_parse"}
    py = {"ghsa_range_placement", "osv_exact_version_queries", "osv_record_range", "wheel_sha256_matches_pypi",
          "wheel_metadata_identity", "exclusion_cve_unused", "exclusion_name_and_project_url_unused",
          "version_semantics", "header_lines_parse"}
    for r in cohort:
        need = ub if r["ecosystem"] == "ubuntu" else py
        assert need <= set(r["checks"]), (r["project"], need - set(r["checks"]))


def test_artifacts_are_archived_sources(cohort, sources):
    by_path = {s["path"]: s for s in sources["files"]}
    for r in cohort:
        for s in r["sources"]:
            assert s["path"] in by_path and by_path[s["path"]]["sha256"] == s["sha256"]
        for role in ("affected", "fixed"):
            a = r["artifacts"][role]
            match = [s for s in r["sources"] if s["url"] == a["url"]]
            assert match and match[0]["sha256"] == a["sha256"], (r["project"], role)


def test_local_raw_files_match_recorded_sha256(sources):
    present = [s for s in sources["files"] if (ROOT / s["path"]).exists()]
    if not present:
        pytest.skip("raw cache not present (git-ignored)")
    for s in present:
        h = hashlib.sha256((ROOT / s["path"]).read_bytes()).hexdigest()
        assert h == s["sha256"], s["path"]


# ---------------------------------------------------------------- version-range sanity


def test_versions_valid_and_ordered(cohort):
    for r in cohort:
        eco = r["ecosystem"]
        assert V.valid_version(eco, r["affected_version"]), r["affected_version"]
        assert V.valid_version(eco, r["fixed_version"]), r["fixed_version"]
        assert V.compare(eco, r["affected_version"], r["fixed_version"]) < 0


def test_affected_in_range_fixed_out_of_range(cohort):
    for r in cohort:
        eco, rng = r["ecosystem"], r["range"]
        assert V.in_range(eco, rng, r["affected_version"]), r["project"]
        assert not V.in_range(eco, rng, r["fixed_version"]), r["project"]
        assert V.status_of(eco, rng, r["affected_version"]) == V.AFFECTED
        assert V.status_of(eco, rng, r["fixed_version"]) == V.FIXED


def test_fixed_version_is_a_fixed_event(cohort):
    for r in cohort:
        if r["ecosystem"] == "pypi":
            assert {"fixed": r["fixed_version"]} in r["range"]["events"], r["project"]


def test_fixed_boundary_is_first_fixed_for_multi_range():
    rng = {"type": "pep440", "events": [{"introduced": "1.8.0"}, {"fixed": "1.30.0"},
                                        {"introduced": "2.0.0"}, {"fixed": "2.2.0"}]}
    assert V.fixed_boundary(rng) == "1.30.0"
    assert V.status_of("pypi", rng, "1.29.9") == V.AFFECTED
    assert V.status_of("pypi", rng, "1.30.0") == V.FIXED
    assert V.status_of("pypi", rng, "2.1.1") == V.AFFECTED
    assert V.status_of("pypi", rng, "2.2.0") == V.FIXED
    assert V.status_of("pypi", rng, "1.7.0") == V.NOT_AFFECTED


# ---------------------------------------------------------------- header documents


def test_header_line_parses_to_artifact_version(cohort):
    for r in cohort:
        for role, ver in (("affected", r["affected_version"]), ("fixed", r["fixed_version"])):
            doc, line = r["header_documents"][role], r["header_lines"][role]
            if r["ecosystem"] == "ubuntu":
                assert doc.split("\n", 1)[0] == line
                m = CHANGELOG_HEADER.match(line)
                assert m and m.group("ver") == ver and m.group("src") == r["source_package"], line
                assert doc.split("\n")[-1].startswith(" -- ")  # first entry ends with its trailer line
                assert sum(1 for ln in doc.split("\n") if CHANGELOG_HEADER.match(ln)) == 1
            else:
                assert "\n\n" not in doc  # header block only
                vlines = [ln for ln in doc.split("\n") if ln.startswith("Version:")]
                assert vlines == [line] == [f"Version: {ver}"]
                names = [ln.split(":", 1)[1].strip() for ln in doc.split("\n") if ln.startswith("Name:")]
                norm = re.sub(r"[-_.]+", "-", names[0]).lower()
                assert norm == re.sub(r"[-_.]+", "-", r["package"]).lower()


def test_affected_and_fixed_documents_differ(cohort):
    for r in cohort:
        assert r["header_lines"]["affected"] != r["header_lines"]["fixed"]
        assert r["artifacts"]["affected"]["sha256"] != r["artifacts"]["fixed"]["sha256"]
