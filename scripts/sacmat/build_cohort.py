#!/usr/bin/env python3
"""Build the SACMAT source-grounded cohort (docs/sacmat/SPEC.md §2; paper §IV-A).

Run (downloaded content is untrusted data, so always run isolated):

    .venv/bin/python -I scripts/sacmat/build_cohort.py

Re-runnable and idempotent: every download is cached under ``data/sacmat/cohort/raw/`` (git-ignored) together
with a fetch log (URL, UTC retrieval time, SHA-256). A re-run reuses the cached bytes and their original
retrieval times, so the outputs are reproducible from the cache. ``--refresh`` re-downloads everything.

Outputs: ``data/sacmat/cohort/cohort.json`` (SPEC §2 schema), ``data/sacmat/cohort/SOURCES.json`` (every file
used), ``data/sacmat/cohort/raw/_build_log.json`` (machine-readable details incl. replacement search).

Nothing from a downloaded package is executed: ``.deb`` files are read with ``dpkg-deb -f`` and
``dpkg-deb --fsys-tarfile`` (streamed into Python's tarfile, only one regular member is read); wheels are read
as zip files. XML is parsed with the standard library (expat; no external entity resolution).
"""

from __future__ import annotations

import argparse
import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from debian.deb822 import Packages
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion
from packaging.version import Version as PepVersion

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))  # our own package; -I keeps cwd and env out of sys.path
from deepcti.sacmat import versions as V

OUT = ROOT / "data" / "sacmat" / "cohort"
RAW = OUT / "raw"
KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
UA = "sacmat-cohort-builder/1.0 (research reproduction; python-requests)"

# --------------------------------------------------------------------------------------------------------------
# Cohort definition (SPEC §2, Table I)
# --------------------------------------------------------------------------------------------------------------
UBUNTU = [  # (project = source package, CVE)
    ("libyaml-perl", "CVE-2026-63676"),
    ("libx11", "CVE-2026-88806"),
    ("libdbi-perl", "CVE-2026-78030"),
    ("libxml2", "CVE-2026-86138"),
    ("libde265", "CVE-2026-88373"),
    ("libgit2", "CVE-2026-53583"),
]
PYPI = [  # (package, CVE)
    ("tinytag", "CVE-2026-104266"),
    ("copyparty", "CVE-2026-104102"),
    ("unstructured", "CVE-2026-104250"),
    ("mcp", "CVE-2026-59951"),
    ("social-auth-core", "CVE-2026-62322"),
    ("docling", "CVE-2026-105742"),
]
# Binary chosen per Ubuntu source package (reconstruction; see docs/sacmat/deviations/cohort.md): the runtime
# shared-library / Perl-module binary, i.e. what a host running dependent software has installed. The code
# verifies that it is listed in the USN for the release and ships its own changelog.Debian.gz.
UBUNTU_BINARY = {
    "libyaml-perl": "libyaml-perl",
    "libx11": "libx11-6",
    "libdbi-perl": "libdbi-perl",
    "libxml2": "libxml2",
    "libde265": "libde265-0",
    "libgit2": "libgit2-1.7",
}
RELEASES = {"jammy": "22.04", "noble": "24.04"}
RELEASE_PREFERENCE = ["jammy", "noble"]  # jammy when its fix is in the public archive, else noble
PUBLIC_POCKETS = {"security", "updates"}  # Canonical CVE JSON pockets that are in the public archive
LP_POCKETS = {"Release", "Updates", "Security"}  # Launchpad pockets searched for the affected artifact
ARCH = "amd64"
REPLACEMENT_SEARCH_LIMIT = 60  # advisories examined before giving up (then stop and report)

# --------------------------------------------------------------------------------------------------------------
# Fetching with an archive log
# --------------------------------------------------------------------------------------------------------------


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rel(p: Path) -> str:
    return str(p.relative_to(ROOT))


class FetchError(RuntimeError):
    pass


class Fetcher:
    def __init__(self, refresh: bool = False):
        RAW.mkdir(parents=True, exist_ok=True)
        self.log_path = RAW / "_fetch_log.json"
        self.log: dict = json.loads(self.log_path.read_text()) if self.log_path.exists() else {}
        self.refresh = refresh
        self.s = requests.Session()
        self.s.headers["User-Agent"] = UA
        self._last: dict[str, float] = {}
        self.used: dict[str, dict] = {}  # every file used this run (-> SOURCES.json)
        self.project: list[dict] | None = None  # per-project source list being collected
        self._gh_token: str | None = None
        self.refreshed: set[str] = set()

    # -- helpers
    def begin(self) -> list[dict]:
        self.project = []
        return self.project

    def _note(self, key: str) -> dict:
        e = self.log[key]
        entry = {
            "kind": e["kind"],
            "url": e["url"],
            "retrieved_at": e["retrieved_at"],
            "sha256": e["sha256"],
            "size": e["size"],
            "path": e["path"],
        }
        if e.get("method", "GET") != "GET":
            entry["method"] = e["method"]
            # key order normalised so outputs are byte-identical whether or not the file came from the cache
            entry["request_body"] = json.loads(json.dumps(e.get("request_body"), sort_keys=True))
        self.used[key] = entry
        if self.project is not None and all(x["path"] != entry["path"] for x in self.project):
            self.project.append(entry)
        return entry

    def _throttle(self, url: str) -> None:
        host = urllib.parse.urlsplit(url).hostname or ""
        gap = 1.0 if any(h in host for h in ("launchpad", "github", "ubuntu.com")) else 0.4
        wait = self._last.get(host, 0) + gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last[host] = time.monotonic()

    def gh_token(self) -> str | None:
        if self._gh_token is None:
            try:
                self._gh_token = subprocess.run(
                    ["gh", "auth", "token"], capture_output=True, text=True, check=True, timeout=30
                ).stdout.strip()
            except Exception:
                self._gh_token = ""
        return self._gh_token or None

    @staticmethod
    def path_for(url: str, body: dict | None = None, suffix: str = "") -> Path:
        u = urllib.parse.urlsplit(url)
        parts = [u.hostname or "nohost"] + [urllib.parse.unquote(x) for x in u.path.split("/") if x]
        if not parts[-1:] or u.path.endswith("/"):
            parts.append("index")
        name = parts[-1]
        tag = ""
        if u.query:
            tag += u.query
        if body is not None:
            tag += json.dumps(body, sort_keys=True)
        if tag:
            name = f"{name}__{hashlib.sha256(tag.encode()).hexdigest()[:16]}{suffix}"
        safe = [re.sub(r"[^A-Za-z0-9._+~:@=-]", "_", x) for x in parts[:-1]] + [
            re.sub(r"[^A-Za-z0-9._+~:@=-]", "_", name)
        ]
        safe = [x if x not in (".", "..") else "_" for x in safe]
        return RAW.joinpath(*safe)

    def get(
        self,
        url: str,
        kind: str,
        *,
        method: str = "GET",
        body: dict | None = None,
        github: bool = False,
        allow_status: tuple[int, ...] = (),
        suffix: str = "",
    ) -> Path | int:
        """Download (or reuse) ``url``; returns the local path, or the HTTP status if it is in ``allow_status``."""
        dest = self.path_for(url, body, suffix)
        key = rel(dest)
        e = self.log.get(key)
        if e and e.get("status") in allow_status and e.get("status") != 200 and not self.refresh:
            return e["status"]
        if (
            e
            and e.get("status") == 200
            and dest.exists()
            and not (self.refresh and key not in self.refreshed)
            and sha256_file(dest) == e["sha256"]
        ):
            self._note(key)
            return dest
        headers = {}
        if github:
            headers["Accept"] = "application/vnd.github+json"
            headers["X-GitHub-Api-Version"] = "2022-11-28"
            tok = self.gh_token()
            if tok:
                headers["Authorization"] = f"Bearer {tok}"
        last_exc = None
        for attempt in range(4):
            self._throttle(url)
            try:
                if method == "POST":
                    r = self.s.post(url, json=body, headers=headers, timeout=(20, 300))
                else:
                    r = self.s.get(url, headers=headers, timeout=(20, 600), stream=True)
            except requests.RequestException as exc:  # transient
                last_exc = exc
                time.sleep(2 + 3 * attempt)
                continue
            if r.status_code in (429, 500, 502, 503, 504):
                last_exc = FetchError(f"HTTP {r.status_code} for {url}")
                time.sleep(3 + 5 * attempt)
                continue
            break
        else:
            raise FetchError(f"giving up on {url}: {last_exc}")
        retrieved = utcnow()
        if r.status_code != 200:
            if r.status_code in allow_status:
                self.log[key] = {"url": url, "kind": kind, "status": r.status_code, "retrieved_at": retrieved,
                                 "method": method, "path": key, "sha256": None, "size": 0}
                self.save_log()
                return r.status_code
            raise FetchError(f"HTTP {r.status_code} for {url}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".part")
        with open(tmp, "wb") as f:
            for chunk in r.iter_content(1 << 20):
                f.write(chunk)
        os.replace(tmp, dest)
        self.log[key] = {
            "url": url,
            "kind": kind,
            "status": 200,
            "method": method,
            "request_body": body,
            "retrieved_at": retrieved,
            "sha256": sha256_file(dest),
            "size": dest.stat().st_size,
            "path": key,
            "link_header": r.headers.get("Link"),
        }
        self.refreshed.add(key)
        self.save_log()
        self._note(key)
        return dest

    def link_next(self, path: Path) -> str | None:
        e = self.log.get(rel(path)) or {}
        link = e.get("link_header") or ""
        m = re.search(r'<([^>]+)>;\s*rel="next"', link)
        return m.group(1) if m else None

    def json(self, url: str, kind: str, **kw):
        p = self.get(url, kind, **kw)
        return json.loads(Path(p).read_text(encoding="utf-8")), p

    def save_log(self) -> None:
        tmp = self.log_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.log, indent=1, sort_keys=True))
        os.replace(tmp, self.log_path)


def check(ok: bool, detail) -> dict:
    return {"pass": bool(ok), "detail": detail}


class Disqualified(Exception):
    """A project fails a qualification rule (-> replacement rule)."""

    def __init__(self, check_name: str, detail):
        super().__init__(f"{check_name}: {detail}")
        self.check_name = check_name
        self.detail = detail


# --------------------------------------------------------------------------------------------------------------
# dpkg helpers
# --------------------------------------------------------------------------------------------------------------
_DPKG_CACHE: dict = {}
_OPS = {
    "less than": "lt",
    "less than or equal": "le",
    "equals": "eq",
    "not equal": "ne",
    "greater than": "gt",
    "greater than or equal": "ge",
}


def dpkg_cmp(a: str, op: str, b: str) -> bool:
    """Native ``dpkg --compare-versions a op b`` (op in lt/le/eq/ne/gt/ge)."""
    k = (a, op, b)
    if k not in _DPKG_CACHE:
        r = subprocess.run(["dpkg", "--compare-versions", a, op, b], capture_output=True, text=True)
        if r.returncode not in (0, 1) or r.stderr.strip():
            raise RuntimeError(f"dpkg --compare-versions {a} {op} {b}: rc={r.returncode} {r.stderr.strip()}")
        _DPKG_CACHE[k] = r.returncode == 0
        # cross-check with python-debian (deepcti.sacmat.versions); any disagreement is a hard error
        c = V.compare("ubuntu", a, b)
        py = {"lt": c < 0, "le": c <= 0, "eq": c == 0, "ne": c != 0, "gt": c > 0, "ge": c >= 0}[op]
        if py != _DPKG_CACHE[k]:
            raise RuntimeError(f"dpkg and python-debian disagree on {a} {op} {b}")
    return _DPKG_CACHE[k]


def dpkg_sort_key_max(versions: list[str]) -> str:
    best = versions[0]
    for v in versions[1:]:
        if dpkg_cmp(v, "gt", best):
            best = v
    return best


def dpkg_deb_fields(deb: Path) -> dict:
    out = subprocess.run(
        ["dpkg-deb", "-f", str(deb), "Package", "Version", "Architecture", "Source"],
        capture_output=True, text=True, check=True,
    ).stdout
    fields = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            fields[k.strip()] = v.strip()
    return fields


def deb_changelog_first_entry(deb: Path, binary: str) -> tuple[str, str, dict]:
    """Stream ``dpkg-deb --fsys-tarfile`` and read only usr/share/doc/<binary>/changelog.Debian.gz."""
    want = {f"./usr/share/doc/{binary}/changelog.Debian.gz", f"usr/share/doc/{binary}/changelog.Debian.gz"}
    proc = subprocess.Popen(["dpkg-deb", "--fsys-tarfile", str(deb)], stdout=subprocess.PIPE)
    data = None
    info = {}
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
            for m in tf:
                if m.name in want:
                    info = {"member": m.name, "type": "symlink" if m.issym() else ("file" if m.isfile() else "other"),
                            "linkname": m.linkname or None, "size": m.size}
                    if m.isfile():
                        data = tf.extractfile(m).read()
                    break
    finally:
        proc.stdout.close()
        proc.wait()
    if data is None:
        raise Disqualified("changelog_extracted", f"{binary}: no regular changelog.Debian.gz in {deb.name} ({info})")
    text = gzip.decompress(data).decode("utf-8")
    lines = text.split("\n")
    end = None
    for i, line in enumerate(lines):
        if i > 0 and line.startswith(" -- "):
            end = i
            break
    if end is None:
        raise Disqualified("changelog_extracted", f"no trailer line in first changelog entry of {deb.name}")
    entry = "\n".join(lines[: end + 1])
    info["changelog_sha256"] = hashlib.sha256(data).hexdigest()
    return entry, lines[0], info


CHANGELOG_HEADER = re.compile(r"^(?P<src>[a-z0-9][a-z0-9+.\-]+) \((?P<ver>[^()\s]+)\) (?P<dists>[^;]+);(?P<kv>.*)$")


def parse_changelog_header(line: str) -> dict | None:
    m = CHANGELOG_HEADER.match(line)
    if not m or "urgency=" not in m.group("kv"):
        return None
    return {"source": m.group("src"), "version": m.group("ver"), "dists": m.group("dists").split()}


# --------------------------------------------------------------------------------------------------------------
# OVAL: targeted streaming parse + full criteria-tree evaluation against a fixture
# --------------------------------------------------------------------------------------------------------------


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _todict(el) -> dict:
    return {
        "tag": _local(el.tag),
        "attrib": dict(el.attrib),
        "text": (el.text or "").strip(),
        "children": [_todict(c) for c in el],
    }


def _walk(d: dict):
    yield d
    for c in d["children"]:
        yield from _walk(c)


def parse_oval(path: Path, ref_source: str, ref_ids: set[str]) -> dict:
    """One streaming pass. Keeps the definitions that reference ``ref_ids`` (by <reference source=..>), all
    inventory definitions, and exactly the tests/objects/states/variables they need."""
    defs: dict[str, dict] = {}
    by_ref: dict[str, list[str]] = {}
    tests: dict[str, dict] = {}
    objects: dict[str, dict] = {}
    states: dict[str, dict] = {}
    variables: dict[str, dict] = {}
    need_tests: set[str] = set()
    need_objs: set[str] = set()
    need_states: set[str] = set()
    need_vars: set[str] = set()
    generator = {}
    depth = 0
    section = None
    with bz2.open(path, "rb") as fh:
        for ev, el in ET.iterparse(fh, events=("start", "end")):
            if ev == "start":
                depth += 1
                if depth == 2:
                    section = _local(el.tag)
                continue
            # end
            if depth == 3 and section == "generator":
                generator[_local(el.tag)] = (el.text or "").strip()
            if depth == 2:
                if section == "definitions":
                    # resolve extend_definition targets and needed tests
                    for d in defs.values():
                        for n in _walk(d):
                            if n["tag"] == "criterion":
                                need_tests.add(n["attrib"]["test_ref"])
                el.clear()
                section = None
            elif depth == 3 and section in ("definitions", "tests", "objects", "states", "variables"):
                eid = el.attrib.get("id")
                if section == "definitions":
                    refs = [r for r in el.iter() if _local(r.tag) == "reference"]
                    hit = [r.attrib["ref_id"] for r in refs
                           if r.attrib.get("source") == ref_source and r.attrib.get("ref_id") in ref_ids]
                    if hit or el.attrib.get("class") == "inventory":
                        defs[eid] = _todict(el)
                        for h in hit:
                            by_ref.setdefault(h, []).append(eid)
                elif section == "tests" and eid in need_tests:
                    d = _todict(el)
                    tests[eid] = d
                    for n in _walk(d):
                        if n["tag"] == "object":
                            need_objs.add(n["attrib"]["object_ref"])
                        elif n["tag"] == "state":
                            need_states.add(n["attrib"]["state_ref"])
                elif section == "objects" and eid in need_objs:
                    d = _todict(el)
                    objects[eid] = d
                    need_vars.update(n["attrib"]["var_ref"] for n in _walk(d) if "var_ref" in n["attrib"])
                elif section == "states" and eid in need_states:
                    d = _todict(el)
                    states[eid] = d
                    need_vars.update(n["attrib"]["var_ref"] for n in _walk(d) if "var_ref" in n["attrib"])
                elif section == "variables" and eid in need_vars:
                    variables[eid] = _todict(el)
                el.clear()
            depth -= 1
    # every extend_definition must resolve
    for d in list(defs.values()):
        for n in _walk(d):
            if n["tag"] == "extend_definition" and n["attrib"]["definition_ref"] not in defs:
                raise RuntimeError(f"extend_definition {n['attrib']['definition_ref']} not captured")
    missing = (need_tests - tests.keys()) | (need_objs - objects.keys()) | (need_states - states.keys()) | (
        need_vars - variables.keys())
    if missing:
        raise RuntimeError(f"OVAL references not found in {path.name}: {sorted(missing)[:5]}")
    return {"defs": defs, "by_ref": by_ref, "tests": tests, "objects": objects, "states": states,
            "variables": variables, "generator": generator}


class OvalEval:
    """Evaluate OVAL definitions (criteria/criterion/extend_definition, negate, AND/OR/ONE/XOR) against a fixture
    {family, files{path: text}, dpkg{name: version}}; dpkginfo evr comparisons use native dpkg."""

    def __init__(self, oval: dict, fixture: dict):
        self.o = oval
        self.fx = fixture
        self.trace: list[dict] = []

    def definition(self, def_id: str) -> bool:
        d = self.o["defs"][def_id]
        crit = next(c for c in d["children"] if c["tag"] == "criteria")
        return self._criteria(crit)

    @staticmethod
    def _neg(node: dict, v: bool) -> bool:
        return (not v) if node["attrib"].get("negate", "false") == "true" else v

    def _criteria(self, node: dict) -> bool:
        vals = []
        for c in node["children"]:
            if c["tag"] == "criteria":
                vals.append(self._criteria(c))
            elif c["tag"] == "criterion":
                v = self._neg(c, self.test(c["attrib"]["test_ref"]))
                self.trace.append({"criterion": c["attrib"]["test_ref"], "comment": c["attrib"].get("comment"),
                                   "result": v})
                vals.append(v)
            elif c["tag"] == "extend_definition":
                v = self._neg(c, self.definition(c["attrib"]["definition_ref"]))
                self.trace.append({"extend_definition": c["attrib"]["definition_ref"],
                                   "comment": c["attrib"].get("comment"), "result": v})
                vals.append(v)
            else:
                raise RuntimeError(f"unsupported criteria child {c['tag']}")
        op = node["attrib"].get("operator", "AND")
        res = {"AND": all(vals), "OR": any(vals), "ONE": sum(vals) == 1, "XOR": sum(vals) % 2 == 1}[op]
        return self._neg(node, res)

    def _var(self, var_id: str) -> list[str]:
        v = self.o["variables"][var_id]
        if v["tag"] != "constant_variable":
            raise RuntimeError(f"unsupported variable type {v['tag']}")
        return [c["text"] for c in v["children"] if c["tag"] == "value"]

    def _entity_values(self, ent: dict) -> list[str]:
        if "var_ref" in ent["attrib"]:
            return self._var(ent["attrib"]["var_ref"])
        return [ent["text"]]

    @staticmethod
    def _cmp_str(item_val: str, op: str, ref: str) -> bool:
        if op == "equals":
            return item_val == ref
        if op == "not equal":
            return item_val != ref
        if op == "pattern match":
            return re.search(ref, item_val) is not None
        if op == "case insensitive equals":
            return item_val.lower() == ref.lower()
        raise RuntimeError(f"unsupported string operation {op}")

    def _entity_match(self, ent: dict, item_val) -> bool:
        op = ent["attrib"].get("operation", "equals")
        dt = ent["attrib"].get("datatype", "string")
        refs = self._entity_values(ent)
        var_check = ent["attrib"].get("var_check", "all")
        res = []
        for ref in refs:
            if item_val is None:
                res.append(False)
            elif dt == "debian_evr_string":
                res.append(dpkg_cmp(item_val, _OPS[op], ref))
            elif dt == "int":
                a, b = int(item_val), int(ref)
                res.append({"equals": a == b, "less than": a < b, "greater than": a > b,
                            "greater than or equal": a >= b, "less than or equal": a <= b,
                            "not equal": a != b}[op])
            else:
                res.append(self._cmp_str(str(item_val), op, ref))
        if var_check in ("all",):
            return all(res)
        if var_check in ("at least one",):
            return any(res)
        if var_check == "only one":
            return sum(res) == 1
        if var_check == "none satisfy":
            return not any(res)
        raise RuntimeError(f"unsupported var_check {var_check}")

    def _items(self, obj: dict) -> list[dict]:
        t = obj["tag"]
        ch = {c["tag"]: c for c in obj["children"]}
        if t == "family_object":
            return [{"family": self.fx["family"]}]
        if t == "textfilecontent54_object":
            if "filepath" not in ch:
                raise RuntimeError("textfilecontent54_object without filepath unsupported")
            items = []
            beh = ch.get("behaviors", {"attrib": {}})["attrib"]
            flags = 0
            if beh.get("multiline", "true") == "true":
                flags |= re.MULTILINE
            if beh.get("singleline", "false") == "true":
                flags |= re.DOTALL
            if beh.get("ignore_case", "false") == "true":
                flags |= re.IGNORECASE
            for fp, text in self.fx["files"].items():
                if not self._entity_match(ch["filepath"], fp):
                    continue
                pats = self._entity_values(ch["pattern"])
                for pat in pats:
                    for i, m in enumerate(re.finditer(pat, text, flags), start=1):
                        item = {"filepath": fp, "instance": i, "text": m.group(0), "subexpression": list(m.groups())}
                        if self._entity_match(ch["instance"], i):
                            items.append(item)
            return items
        if t == "dpkginfo_object":
            items = []
            for name, ver in self.fx["dpkg"].items():
                if self._entity_match(ch["name"], name):
                    items.append({"name": name, "evr": ver})
            return items
        raise RuntimeError(f"unsupported object type {t}")

    def _state_ok(self, state: dict, item: dict) -> bool:
        res = []
        for ent in state["children"]:
            tag = ent["tag"]
            if tag == "subexpression":
                vals = item.get("subexpression") or []
                ec = ent["attrib"].get("entity_check", "all")
                rr = [self._entity_match(ent, v) for v in vals]
                res.append(bool(rr) and (all(rr) if ec == "all" else any(rr)))
            elif tag in ("family", "text", "name", "evr"):
                res.append(self._entity_match(ent, item.get(tag)))
            else:
                raise RuntimeError(f"unsupported state entity {tag}")
        op = state["attrib"].get("operator", "AND")
        return {"AND": all(res), "OR": any(res), "ONE": sum(res) == 1, "XOR": sum(res) % 2 == 1}[op]

    def test(self, test_id: str) -> bool:
        t = self.o["tests"][test_id]
        obj_ref = next(c for c in t["children"] if c["tag"] == "object")["attrib"]["object_ref"]
        st_refs = [c["attrib"]["state_ref"] for c in t["children"] if c["tag"] == "state"]
        items = self._items(self.o["objects"][obj_ref])
        ce = t["attrib"].get("check_existence", "at_least_one_exists")
        exist_ok = {
            "at_least_one_exists": len(items) >= 1,
            "all_exist": len(items) >= 1,
            "any_exist": True,
            "none_exist": len(items) == 0,
            "only_one_exists": len(items) == 1,
        }[ce]
        if not exist_ok:
            return False
        if not st_refs or not items:
            return True
        sop = t["attrib"].get("state_operator", "AND")
        per_item = []
        for it in items:
            rr = [self._state_ok(self.o["states"][s], it) for s in st_refs]
            per_item.append({"AND": all(rr), "OR": any(rr), "ONE": sum(rr) == 1, "XOR": sum(rr) % 2 == 1}[sop])
        chk = t["attrib"].get("check", "all")
        return {"all": all(per_item), "at least one": any(per_item), "none satisfy": not any(per_item),
                "only one": sum(per_item) == 1, "none exist": not any(per_item)}[chk]


def oval_fixed_versions(oval: dict, def_id: str, binary: str) -> list[dict]:
    """Collect (test, binary names, evr operation, boundary) for dpkginfo tests in a definition."""
    out = []
    ev = OvalEval(oval, {"family": "unix", "files": {}, "dpkg": {}})
    for n in _walk(oval["defs"][def_id]):
        if n["tag"] != "criterion":
            continue
        t = oval["tests"][n["attrib"]["test_ref"]]
        if t["tag"] != "dpkginfo_test":
            continue
        obj = oval["objects"][next(c for c in t["children"] if c["tag"] == "object")["attrib"]["object_ref"]]
        name_ent = next(c for c in obj["children"] if c["tag"] == "name")
        names = ev._entity_values(name_ent)
        for c in t["children"]:
            if c["tag"] != "state":
                continue
            st = oval["states"][c["attrib"]["state_ref"]]
            for ent in st["children"]:
                if ent["tag"] == "evr":
                    out.append({"test": t["attrib"]["id"], "comment": n["attrib"].get("comment"),
                                "binaries": names, "binary_listed": binary in names,
                                "operation": ent["attrib"].get("operation"), "evr": ev._entity_values(ent)})
    return out


def lsb_release_fixture(codename: str) -> str:
    # Authored fixture file (the only file the fixture contains); content follows Ubuntu's /etc/lsb-release keys.
    return (f"DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE={RELEASES[codename]}\nDISTRIB_CODENAME={codename}\n"
            f"DISTRIB_DESCRIPTION=\"Ubuntu {RELEASES[codename]} LTS\"\n")


# --------------------------------------------------------------------------------------------------------------
# Signed archive indexes
# --------------------------------------------------------------------------------------------------------------


def gpgv_verify(inrelease: Path) -> tuple[str, str]:
    """Verify an InRelease file with gpgv and the Ubuntu archive keyring; return (signed text, status)."""
    with tempfile.TemporaryDirectory() as td:
        outp = Path(td) / "signed.txt"
        r = subprocess.run(
            ["gpgv", "--status-fd", "1", "--keyring", KEYRING, "--output", str(outp), str(inrelease)],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            raise Disqualified("inrelease_signature", f"gpgv failed for {inrelease.name}: {r.stderr.strip()}")
        good = [ln for ln in r.stdout.splitlines() if "GOODSIG" in ln or "VALIDSIG" in ln]
        return outp.read_text(encoding="utf-8"), " | ".join(good)


class Archive:
    def __init__(self, f: Fetcher):
        self.f = f
        self._pk: dict = {}

    def suite_base(self, pocket: str, snapshot: str | None) -> str:
        if snapshot:
            return f"https://snapshot.ubuntu.com/ubuntu/{snapshot}"
        return "http://security.ubuntu.com/ubuntu" if pocket == "Security" else "http://archive.ubuntu.com/ubuntu"

    @staticmethod
    def suite(release: str, pocket: str) -> str:
        return release if pocket == "Release" else f"{release}-{pocket.lower()}"

    def packages(self, release: str, pocket: str, component: str, snapshot: str | None) -> dict:
        key = (release, pocket, component, snapshot)
        base = self.suite_base(pocket, snapshot)
        suite = self.suite(release, pocket)
        target = f"{component}/binary-{ARCH}/Packages.xz"
        if key in self._pk:  # re-note the (cached) files so every project lists the indexes it relied on
            self.f.get(f"{base}/dists/{suite}/InRelease", "ubuntu_inrelease")
            self.f.get(f"{base}/dists/{suite}/{target}", "ubuntu_packages_index")
            return self._pk[key]
        inr = self.f.get(f"{base}/dists/{suite}/InRelease", "ubuntu_inrelease")
        signed, status = gpgv_verify(inr)
        sha_section = False
        expect = None
        date = None
        for line in signed.splitlines():
            if line.startswith("Date:"):
                date = line.split(":", 1)[1].strip()
            if line.startswith("SHA256:"):
                sha_section = True
                continue
            if sha_section:
                if not line.startswith(" "):
                    sha_section = False
                    continue
                parts = line.split()
                if len(parts) == 3 and parts[2] == target:
                    expect = (parts[0], int(parts[1]))
        if not expect:
            raise Disqualified("packages_index_sha256", f"{target} not listed in signed {suite} InRelease")
        pkp = self.f.get(f"{base}/dists/{suite}/{target}", "ubuntu_packages_index")
        got = sha256_file(pkp)
        if got != expect[0] or pkp.stat().st_size != expect[1]:
            raise Disqualified("packages_index_sha256", f"{suite} {target}: sha256 {got} != signed {expect[0]}")
        text = lzma.decompress(pkp.read_bytes()).decode("utf-8")
        idx: dict = {}
        for para in Packages.iter_paragraphs(io.StringIO(text), use_apt_pkg=False):
            idx.setdefault((para["Package"], para["Version"]), []).append(dict(para))
        res = {"index": idx, "inrelease": rel(inr), "inrelease_sha256": sha256_file(inr), "gpgv": status,
               "inrelease_date": date, "packages_url": f"{base}/dists/{suite}/{target}",
               "packages_sha256": got, "base": base, "suite": suite}
        self._pk[key] = res
        return res


def lp_binary_publications(f: Fetcher, binary: str, release: str) -> list[dict]:
    url = ("https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedBinaries"
           f"&binary_name={binary}&exact_match=true"
           f"&distro_arch_series=https://api.launchpad.net/1.0/ubuntu/{release}/{ARCH}&ws.size=300")
    out = []
    while url:
        d, _ = f.json(url, "launchpad_publishing_history")
        out.extend(d["entries"])
        url = d.get("next_collection_link")
    return out


def snapshot_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def parse_lp_time(s: str | None) -> datetime | None:
    if not s:
        return None
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def verify_deb_in_signed_index(f: Fetcher, ar: Archive, binary: str, version: str, release: str,
                               pubs: list[dict]) -> dict:
    """Find ``binary=version`` in a gpg-verified Packages index (current archive if still published there,
    otherwise a snapshot.ubuntu.com index from while it was published), then download and verify the .deb."""
    attempts = []
    vp = [p for p in pubs if p["binary_package_version"] == version and p["pocket"] in LP_POCKETS
          and p["status"] in ("Published", "Superseded")]
    if not vp:
        raise Disqualified("artifact_published", f"{binary} {version} has no Release/Updates/Security publication")
    order = {"Security": 0, "Updates": 1, "Release": 2}
    vp.sort(key=lambda p: (p["status"] != "Published", order[p["pocket"]]))
    for p in vp:
        comp = p["component_name"]
        if p["status"] == "Published":
            plans = [(p["pocket"], None)]
        else:
            pub = parse_lp_time(p["date_published"])
            sup = parse_lp_time(p["date_superseded"])
            cands = []
            if sup:
                cands += [sup - timedelta(hours=2), sup - timedelta(hours=12), sup - timedelta(days=2)]
            if pub:
                cands += [pub + timedelta(days=1), pub + timedelta(hours=6)]
            plans = [(p["pocket"], snapshot_ts(t)) for t in cands if (not pub or t > pub) and (not sup or t < sup)]
        for pocket, snap in plans:
            try:
                pk = ar.packages(release, pocket, comp, snap)
            except FetchError as exc:
                attempts.append({"pocket": pocket, "snapshot": snap, "error": str(exc)})
                continue
            paras = [x for x in pk["index"].get((binary, version), []) if x.get("Architecture") in (ARCH, "all")]
            attempts.append({"pocket": pocket, "snapshot": snap, "found": bool(paras)})
            if not paras:
                continue
            para = paras[0]
            url = f"{pk['base']}/{para['Filename']}"
            deb = f.get(url, "ubuntu_deb")
            got = sha256_file(deb)
            if got != para["SHA256"] or deb.stat().st_size != int(para["Size"]):
                raise Disqualified("deb_sha256", f"{url}: sha256 {got} != index {para['SHA256']}")
            return {
                "deb": deb, "url": url, "filename": Path(para["Filename"]).name, "sha256": got,
                "size": int(para["Size"]), "pocket": pocket, "snapshot": snap, "component": comp,
                "index": {k: pk[k] for k in ("inrelease", "inrelease_sha256", "gpgv", "inrelease_date",
                                             "packages_url", "packages_sha256", "suite")},
                "lp_publication": {k: p.get(k) for k in ("display_name", "pocket", "status", "date_published",
                                                         "date_superseded", "self_link")},
                "attempts": attempts,
            }
    raise Disqualified("artifact_in_signed_index", f"{binary} {version} not found in a signed index: {attempts}")


# --------------------------------------------------------------------------------------------------------------
# Exclusion checks (SPEC §2): this repo's earlier evaluations
# --------------------------------------------------------------------------------------------------------------
SCAN_ROOTS = ["data", "results", "prereg", "runs", "logs"]
SCAN_EXCLUDE = ["data/sacmat", "data/external/vex-bench"]  # this build's own outputs; vex-bench is off limits


def classify_hit(path: str) -> str:
    if re.match(r"^data/[^/]+/hosts/", path):
        return "host_data"  # host scanner dumps / host root filesystems: not an evaluation use (SPEC §2)
    if path.startswith("data/mirrors/"):
        return "source_mirror"  # advisory / package mirrors, not case lists
    if path.startswith("data/cache/") and not re.match(r"^data/cache/selected", path):
        return "build_cache"  # package-index dumps, candidate pools, download caches
    return "evaluation_artifact"


class RepoScanner:
    def __init__(self):
        self._gz: list[Path] | None = None

    def _grep(self, args: list[str], patterns: list[str]) -> list[str]:
        # --exclude-dir works on basenames: "sacmat" (this build's outputs) and "vex-bench" (off limits, not read)
        cmd = ["grep", "-rIl", "--exclude-dir=sacmat", "--exclude-dir=vex-bench", *args]
        for p in patterns:
            cmd += ["-e", p]
        cmd += [r for r in SCAN_ROOTS if (ROOT / r).exists()]
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        if r.returncode not in (0, 1):
            raise RuntimeError(f"grep failed: {r.stderr[:500]}")
        hits = [h for h in r.stdout.splitlines() if h]
        return sorted(h for h in hits if not any(h == x or h.startswith(x + "/") for x in SCAN_EXCLUDE))

    def gz_files(self) -> list[Path]:
        """Compressed text outside host trees / mirror raw dumps / unpacked .deb caches (grep can't see inside)."""
        if self._gz is None:
            out = []
            for r in SCAN_ROOTS:
                base = ROOT / r
                if not base.exists():
                    continue
                for dirpath, dirnames, filenames in os.walk(base):
                    rp = rel(Path(dirpath))
                    if any(rp == x or rp.startswith(x + "/") for x in SCAN_EXCLUDE) or re.match(
                            r"^data/[^/]+/hosts(/|$)|^data/mirrors(/|$)|^data/cache/debx(/|$)", rp):
                        dirnames[:] = []
                        continue
                    out += [Path(dirpath) / fn for fn in filenames if fn.endswith((".gz", ".jsonl.gz"))]
            self._gz = sorted(out)
        return self._gz

    def _grep_gz(self, regex: re.Pattern) -> list[str]:
        hits = []
        for p in self.gz_files():
            try:
                with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        if regex.search(line):
                            hits.append(rel(p))
                            break
            except (OSError, EOFError):
                continue
        return hits

    def scan(self, label: str, fixed: list[str] | None = None, regex: list[str] | None = None,
             icase: bool = False, exact_cve: str | None = None) -> dict:
        if fixed:
            hits = self._grep(["-F"] + (["-i"] if icase else []), fixed)
            rx = re.compile("|".join(re.escape(x) for x in fixed), re.I if icase else 0)
        else:
            hits = self._grep(["-E"] + (["-i"] if icase else []), regex)
            rx = re.compile("|".join(regex), re.I if icase else 0)
        hits += self._grep_gz(rx)
        if exact_cve:  # boundary: CVE-2026-1 must not match CVE-2026-10
            hits = [h for h in hits if _has_exact_cve(ROOT / h, exact_cve)]
        by = {}
        for h in sorted(set(hits)):
            by.setdefault(classify_hit(h), []).append(h)
        summary = {k: (v if len(v) <= 12 else v[:12] + [f"... {len(v) - 12} more"]) for k, v in by.items()}
        return {"label": label, "patterns": fixed or regex, "case_insensitive": icase,
                "roots": SCAN_ROOTS, "excluded": SCAN_EXCLUDE, "gz_files_scanned": len(self.gz_files()),
                "hits": summary, "counts": {k: len(v) for k, v in by.items()},
                "evaluation_hits": by.get("evaluation_artifact", [])}


def cve_exclusion(sc: RepoScanner, cve: str) -> dict:
    r = sc.scan(f"CVE id {cve}", fixed=[cve], exact_cve=cve)
    return check(not r["evaluation_hits"], r)


def _has_exact_cve(p: Path, cve: str) -> bool:
    rx = re.compile(re.escape(cve) + r"(?![0-9])")
    opener = gzip.open if p.suffix == ".gz" else open
    with opener(p, "rt", encoding="utf-8", errors="replace") as fh:
        return any(rx.search(line) for line in fh)


def pypi_mirror_projects() -> list[Path]:
    return sorted((ROOT / "data" / "mirrors" / "pypi").glob("*/projects/*.json"))


def name_variants_regex(name: str) -> str:
    n = canonicalize_name(name)
    return "[-_.]".join(re.escape(x) for x in n.split("-"))


def pypi_name_url_exclusion(sc: RepoScanner, package: str, repo_urls: list[str], scope: str) -> dict:
    """Package names / project URLs used earlier: the PyPI project mirror and evaluation case files."""
    norm = canonicalize_name(package)
    mirror = {"projects_checked": len(pypi_mirror_projects()), "project_file": [], "name_or_url": [],
              "requires_dist_mentions": []}
    for p in pypi_mirror_projects():
        if canonicalize_name(p.stem) == norm:
            mirror["project_file"].append(rel(p))
        try:
            info = json.loads(p.read_text(encoding="utf-8")).get("info") or {}
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        urls = [info.get("home_page") or "", info.get("project_url") or ""] + list(
            (info.get("project_urls") or {}).values())
        if canonicalize_name(info.get("name") or "") == norm or any(
                _norm_url(u) in {_norm_url(x) for x in repo_urls} for u in urls if u):
            mirror["name_or_url"].append(rel(p))
        for req in info.get("requires_dist") or []:
            try:
                if canonicalize_name(Requirement(req).name) == norm:
                    mirror["requires_dist_mentions"].append(f"{rel(p)}: {req}")
            except InvalidRequirement:
                pass
    nv = name_variants_regex(package)
    # the name as a JSON/quoted string value, optionally followed by an extras/specifier
    name_scan = sc.scan(f"package name {package}", regex=[rf'"{nv}(\[[^]"]*\])?[ \t]*(["<>=!~;])'],
                        icase=True)
    url_scan = sc.scan(f"project URLs of {package}", fixed=[_norm_url(u) for u in repo_urls], icase=True) \
        if repo_urls else {"hits": {}, "evaluation_hits": [], "patterns": []}
    name_eval = name_scan["evaluation_hits"]
    if scope == "pypi-only":
        # only PyPI evaluation case files count (debian/ubuntu tracker case lists use source-package names)
        name_eval = [h for h in name_eval if _is_pypi_case_file(ROOT / h, package)]
    hits = mirror["project_file"] + mirror["name_or_url"] + name_eval + url_scan["evaluation_hits"]
    return check(not hits, {"scope": scope, "pypi_mirror": mirror, "name_scan": name_scan, "url_scan": url_scan,
                            "disqualifying_hits": hits})


def _is_pypi_case_file(p: Path, package: str) -> bool:
    rx = re.compile(r"pypi", re.I)
    opener = gzip.open if p.suffix == ".gz" else open
    with opener(p, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if re.search(r"\"" + name_variants_regex(package) + r"\"", line, re.I) and rx.search(line):
                return True
    return False


def _norm_url(u: str) -> str:
    u = u.strip().lower()
    u = re.sub(r"^https?://(www\.)?", "", u)
    u = re.sub(r"(\.git)?/*$", "", u)
    return u


def github_repo_urls(info: dict) -> list[str]:
    urls = [info.get("home_page") or ""] + list((info.get("project_urls") or {}).values())
    out = set()
    for u in urls:
        m = re.match(r"^https?://(www\.)?github\.com/([^/\s]+)/([^/\s#?]+)", u or "", re.I)
        if m:
            repo = re.sub(r"\.git$", "", m.group(3))
            out.add(f"https://github.com/{m.group(2)}/{repo}")
    return sorted(out)


# --------------------------------------------------------------------------------------------------------------
# Ubuntu project
# --------------------------------------------------------------------------------------------------------------


def ubuntu_advisories(f: Fetcher, src: str, cve: str) -> dict:
    spec_url = f"https://ubuntu.com/security/{cve}.json"
    spec_status = f.get(spec_url, "canonical_cve_json_spec_url", allow_status=(404,))
    url = f"https://ubuntu.com/security/cves/{cve}.json"
    cj, _ = f.json(url, "canonical_cve_json")
    statuses = {}
    for p in cj.get("packages", []):
        if p["name"] == src:
            for s in p["statuses"]:
                statuses[s["release_codename"]] = s
    usns = {}
    for nid in cj.get("notices_ids", []):
        if nid.startswith("USN-"):
            usns[nid], _ = f.json(f"https://ubuntu.com/security/notices/{nid}.json", "ubuntu_usn_json")
    return {"cve_json": cj, "statuses": statuses, "usns": usns,
            "spec_url_status": spec_status if isinstance(spec_status, int) else 200, "cve_json_url": url}


def choose_release(adv: dict) -> tuple[str | None, dict]:
    detail = {}
    chosen = None
    for r in RELEASE_PREFERENCE:
        s = adv["statuses"].get(r)
        ok = bool(s) and s["status"] == "released" and s.get("pocket") in PUBLIC_POCKETS and bool(s["description"])
        detail[r] = {"status": s and s["status"], "fixed": s and s["description"], "pocket": s and s.get("pocket"),
                     "eligible": ok}
        if ok and chosen is None:
            chosen = r
    return chosen, detail


def build_ubuntu(f: Fetcher, ar: Archive, sc: RepoScanner, src: str, cve: str, adv: dict, release: str,
                 ovals: dict, checks: dict) -> dict:
    sources = f.begin()
    binary = UBUNTU_BINARY[src]
    cj = adv["cve_json"]
    status = adv["statuses"][release]
    fixed_src = status["description"]
    checks["canonical_cve_record"] = check(
        True, {"url": adv["cve_json_url"], "status": status, "notices": cj.get("notices_ids"),
               "spec_url": f"https://ubuntu.com/security/{cve}.json", "spec_url_http_status": adv["spec_url_status"]})
    # USN
    usn_hits = []
    for nid, u in adv["usns"].items():
        if cve not in (u.get("cves_ids") or []):
            continue
        rp = u.get("release_packages", {}).get(release, [])
        bins = {p["name"]: p["version"] for p in rp if not p.get("is_source")}
        srcs = {p["name"]: p["version"] for p in rp if p.get("is_source")}
        usn_hits.append({"usn": nid, "published": u.get("published"), "binaries": bins, "source": srcs})
    usn_for_bin = [h for h in usn_hits if binary in h["binaries"]]
    if not usn_for_bin:
        raise Disqualified("usn_lists_release_binary", {"binary": binary, "usns": usn_hits})
    usn_fixed = {h["binaries"][binary] for h in usn_for_bin}
    usn_src_fixed = {h["source"].get(src) for h in usn_for_bin}
    usn_ids = [h["usn"] for h in usn_for_bin]
    # OVAL (CVE feed and USN feed)
    o_cve = ovals[(release, "cve")]
    o_usn = ovals[(release, "usn")]
    cve_defs = o_cve["by_ref"].get(cve, [])
    usn_defs = [d for nid in usn_ids for d in o_usn["by_ref"].get(nid, [])]
    if len(cve_defs) != 1 or not usn_defs:
        raise Disqualified("oval_definitions", {"cve_defs": cve_defs, "usn_defs": usn_defs})
    cve_def = cve_defs[0]
    oval_cve_fixed = oval_fixed_versions(o_cve, cve_def, binary)
    oval_usn_fixed = [x for d in usn_defs for x in oval_fixed_versions(o_usn, d, binary)]
    ocf = {v for x in oval_cve_fixed if x["binary_listed"] and x["operation"] == "less than" for v in x["evr"]}
    ouf = {v for x in oval_usn_fixed if x["binary_listed"] and x["operation"] == "less than" for v in x["evr"]}
    agree_vals = {"canonical_cve_json(source)": fixed_src, "usn(binary)": sorted(usn_fixed),
                  "usn(source)": sorted(x for x in usn_src_fixed if x), "oval_cve(binary)": sorted(ocf),
                  "oval_usn(binary)": sorted(ouf)}
    allv = {fixed_src} | usn_fixed | {x for x in usn_src_fixed if x} | ocf | ouf
    ok = len(allv) == 1 and bool(ocf) and bool(ouf)
    checks["release_and_fixed_boundary_agree"] = check(ok, {
        "release": release, "values": agree_vals, "usns": usn_hits,
        "oval_cve_definition": {"id": cve_def, "title": _def_title(o_cve, cve_def), "tests": oval_cve_fixed},
        "oval_usn_definitions": [{"id": d, "title": _def_title(o_usn, d)} for d in usn_defs],
        "oval_files": {k: v for k, v in ovals["_meta"].items() if k.startswith(release)}})
    if not ok:
        raise Disqualified("release_and_fixed_boundary_agree", agree_vals)
    fixed = fixed_src
    # Launchpad publishing history -> affected = highest version < fixed in Release/Updates/Security
    pubs = lp_binary_publications(f, binary, release)
    cand = sorted({p["binary_package_version"] for p in pubs
                   if p["pocket"] in LP_POCKETS and p["status"] in ("Published", "Superseded")})
    below = [v for v in cand if dpkg_cmp(v, "lt", fixed)]
    if not below:
        raise Disqualified("affected_artifact_available", {"versions": cand})
    affected = dpkg_sort_key_max(below)
    fixed_pubs = [p for p in pubs if p["binary_package_version"] == fixed and p["pocket"] in ("Security", "Updates")]
    checks["artifacts_selected"] = check(bool(fixed_pubs), {
        "binary": binary, "launchpad_versions_in_release_updates_security": cand, "affected": affected,
        "fixed": fixed, "fixed_publications": [{k: p[k] for k in ("pocket", "status", "date_published")}
                                               for p in fixed_pubs],
        "affected_publications": [{k: p[k] for k in ("pocket", "status", "date_published", "date_superseded")}
                                  for p in pubs if p["binary_package_version"] == affected]})
    if not fixed_pubs:
        raise Disqualified("artifacts_selected", f"fixed {binary} {fixed} not published in Security/Updates")
    arts, headers, lines, idxinfo = {}, {}, {}, {}
    for role, ver in (("affected", affected), ("fixed", fixed)):
        a = verify_deb_in_signed_index(f, ar, binary, ver, release, pubs)
        fields = dpkg_deb_fields(a["deb"])
        if fields.get("Package") != binary or fields.get("Version") != ver:
            raise Disqualified("dpkg_deb_identity", {role: fields})
        entry, head, cinfo = deb_changelog_first_entry(a["deb"], binary)
        ph = parse_changelog_header(head)
        if not ph or ph["version"] != ver or ph["source"] != src:
            raise Disqualified("changelog_header", {role: head})
        arts[role] = {"filename": a["filename"], "url": a["url"], "sha256": a["sha256"], "size": a["size"]}
        headers[role], lines[role] = entry, head
        idxinfo[role] = {k: a[k] for k in ("pocket", "snapshot", "component", "index", "lp_publication", "attempts")}
        idxinfo[role]["dpkg_deb"] = fields
        idxinfo[role]["changelog"] = cinfo
    checks["signed_index_chain"] = check(True, {
        r: {"suite": idxinfo[r]["index"]["suite"], "snapshot": idxinfo[r]["snapshot"],
            "inrelease_gpgv": idxinfo[r]["index"]["gpgv"], "inrelease_date": idxinfo[r]["index"]["inrelease_date"],
            "packages_index": idxinfo[r]["index"]["packages_url"],
            "packages_sha256_matches_inrelease": True, "deb_sha256_matches_packages": True,
            "lp_publication": idxinfo[r]["lp_publication"], "attempts": idxinfo[r]["attempts"]}
        for r in arts})
    checks["dpkg_deb_identity"] = check(True, {r: idxinfo[r]["dpkg_deb"] for r in arts})
    # OVAL full-tree evaluation on a fixture: only the selected binary + the declared release
    oval_res = {}
    ok_all = True
    for role, ver in (("affected", affected), ("fixed", fixed)):
        fx = {"family": "unix", "files": {"/etc/lsb-release": lsb_release_fixture(release)}, "dpkg": {binary: ver}}
        r_role = {}
        for feed, oval, dids in (("cve", o_cve, [cve_def]), ("usn", o_usn, usn_defs)):
            for d in dids:
                ev = OvalEval(oval, fx)
                res = ev.definition(d)
                r_role[f"{feed}:{d}"] = {"vulnerable": res, "trace": ev.trace}
                want = role == "affected"
                ok_all &= res is want
        # negative control: same package, other release codename -> definitions must not apply
        other = next(x for x in RELEASES if x != release)
        fx2 = {"family": "unix", "files": {"/etc/lsb-release": lsb_release_fixture(other)}, "dpkg": {binary: ver}}
        ev2 = OvalEval(o_cve, fx2)
        r_role["negative_control_other_release"] = {"release": other, "vulnerable": ev2.definition(cve_def)}
        ok_all &= r_role["negative_control_other_release"]["vulnerable"] is False
        r_role["fixture"] = fx
        oval_res[role] = r_role
    checks["oval_full_tree_evaluation"] = check(ok_all, oval_res)
    if not ok_all:
        raise Disqualified("oval_full_tree_evaluation", oval_res)
    rng = {"type": "dpkg_lt", "fixed": fixed}
    vr_ok = V.status_of("ubuntu", rng, affected) == V.AFFECTED and V.status_of("ubuntu", rng, fixed) == V.FIXED
    checks["version_semantics"] = check(vr_ok, {"affected_status": V.status_of("ubuntu", rng, affected),
                                                "fixed_status": V.status_of("ubuntu", rng, fixed),
                                                "valid_affected": V.valid_version("ubuntu", affected),
                                                "valid_fixed": V.valid_version("ubuntu", fixed)})
    checks["header_lines_parse"] = check(
        all(parse_changelog_header(lines[r])["version"] == v for r, v in (("affected", affected), ("fixed", fixed))),
        {r: parse_changelog_header(lines[r]) for r in lines})
    checks["exclusion_cve_unused"] = cve_exclusion(sc, cve)
    if not checks["exclusion_cve_unused"]["pass"]:
        raise Disqualified("exclusion_cve_unused", checks["exclusion_cve_unused"]["detail"]["evaluation_hits"])
    return {
        "project": src, "ecosystem": "ubuntu", "cve": cve, "release": release, "package": binary,
        "source_package": src, "affected_version": affected, "fixed_version": fixed, "range": rng,
        "artifacts": arts, "header_documents": headers, "header_lines": lines,
        "sources": sorted(sources, key=lambda x: x["path"]), "checks": checks, "replaced": None,
    }


def _def_title(oval: dict, did: str) -> str:
    for n in _walk(oval["defs"][did]):
        if n["tag"] == "title":
            return n["text"]
    return ""


# --------------------------------------------------------------------------------------------------------------
# PyPI project
# --------------------------------------------------------------------------------------------------------------


def ghsa_spec(rng: str) -> SpecifierSet:
    parts = [p.strip() for p in rng.split(",") if p.strip()]
    return SpecifierSet(",".join(re.sub(r"^(<=|>=|<|>|=)\s*", lambda m: ("==" if m.group(1) == "=" else m.group(1)),
                                        p) for p in parts))


def osv_events(osv: dict, package: str) -> list[dict]:
    evs = []
    for a in osv.get("affected", []):
        pk = a.get("package", {})
        if pk.get("ecosystem") != "PyPI" or canonicalize_name(pk.get("name", "")) != canonicalize_name(package):
            continue
        for r in a.get("ranges", []):
            if r.get("type") != "ECOSYSTEM":
                continue
            evs.extend(r["events"])

    def key(ev):
        (k, v), = ev.items()
        return (PepVersion("0") if v == "0" else PepVersion(v), 0 if k == "introduced" else 1)

    return sorted(evs, key=key)


def osv_listed_versions(osv: dict, package: str) -> set[str]:
    out = set()
    for a in osv.get("affected", []):
        pk = a.get("package", {})
        if pk.get("ecosystem") == "PyPI" and canonicalize_name(pk.get("name", "")) == canonicalize_name(package):
            out.update(a.get("versions", []))
    return out


def osv_query(f: Fetcher, package: str, version: str) -> tuple[list[dict], Path]:
    body = {"package": {"name": package, "ecosystem": "PyPI"}, "version": version}
    vulns, page, first = [], None, None
    while True:
        b = dict(body)
        if page:
            b["page_token"] = page
        p = f.get("https://api.osv.dev/v1/query", "osv_query", method="POST", body=b, suffix=".json")
        first = first or p
        d = json.loads(Path(p).read_text(encoding="utf-8"))
        vulns.extend(d.get("vulns", []))
        page = d.get("next_page_token")
        if not page:
            return vulns, first


def pick_wheel(files: list[dict]) -> dict | None:
    wheels = [x for x in files if x["packagetype"] == "bdist_wheel" and not x.get("yanked")]
    if not wheels:
        return None
    pure = [x for x in wheels if x["filename"].endswith("-none-any.whl")]
    pool = pure or wheels
    py3 = [x for x in pool if "-py3-none-any" in x["filename"]]
    return sorted(py3 or pool, key=lambda x: x["filename"])[0]


def wheel_metadata(whl: Path) -> tuple[str, str]:
    with zipfile.ZipFile(whl) as z:
        names = [n for n in z.namelist() if re.fullmatch(r"[^/]+\.dist-info/METADATA", n)]
        if len(names) != 1:
            raise Disqualified("wheel_metadata", f"{whl.name}: METADATA entries {names}")
        raw = z.read(names[0]).decode("utf-8")
    raw = raw.replace("\r\n", "\n")
    idx = raw.find("\n\n")
    header = raw if idx < 0 else raw[:idx]
    return header, names[0]


def parse_metadata_header(header: str) -> dict:
    out: dict = {}
    for line in header.split("\n"):
        if line[:1] in (" ", "\t") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        out.setdefault(k.strip(), []).append(v.strip())
    return out


def build_pypi(f: Fetcher, sc: RepoScanner, package: str, cve: str, scope: str, checks: dict | None = None) -> dict:
    sources = f.begin()
    checks = {} if checks is None else checks
    # GHSA
    adv_list, _ = f.json(f"https://api.github.com/advisories?cve_id={cve}", "ghsa_advisory", github=True)
    advs = [a for a in adv_list if a.get("cve_id") == cve]
    if len(advs) != 1:
        raise Disqualified("ghsa_advisory", f"{len(advs)} GHSA advisories for {cve}")
    adv = advs[0]
    if adv.get("withdrawn_at"):
        raise Disqualified("ghsa_advisory", "withdrawn")
    gh_single, _ = f.json(f"https://api.github.com/advisories/{adv['ghsa_id']}", "ghsa_advisory", github=True)
    vulns = [v for v in gh_single["vulnerabilities"] if v["package"]["ecosystem"] == "pip"
             and canonicalize_name(v["package"]["name"]) == canonicalize_name(package)]
    if not vulns:
        raise Disqualified("ghsa_advisory", f"no pip vulnerability entry for {package}")
    fixable = [v for v in vulns if v.get("first_patched_version")]
    if not fixable:
        raise Disqualified("ghsa_advisory", "no first_patched_version")
    chosen = max(fixable, key=lambda v: PepVersion(v["first_patched_version"]))
    fixed = chosen["first_patched_version"]
    spec = ghsa_spec(chosen["vulnerable_version_range"])
    all_specs = [ghsa_spec(v["vulnerable_version_range"]) for v in vulns]
    # PyPI
    pj, _ = f.json(f"https://pypi.org/pypi/{package}/json", "pypi_project_json")
    rel_files = pj["releases"]

    def finals():
        out = []
        for v, files in rel_files.items():
            try:
                pv = PepVersion(v)
            except InvalidVersion:
                continue
            if pv.is_prerelease or pv.is_devrelease:
                continue
            out.append((pv, v, files))
        return sorted(out)

    cands = [(pv, v, files) for pv, v, files in finals()
             if pv < PepVersion(fixed) and spec.contains(pv, prereleases=True) and pick_wheel(files)]
    if not cands:
        raise Disqualified("affected_wheel_available", {"range": chosen["vulnerable_version_range"]})
    affected = cands[-1][1]
    if fixed not in rel_files or not pick_wheel(rel_files[fixed]):
        raise Disqualified("fixed_wheel_available", fixed)
    skipped = [v for pv, v, files in finals() if PepVersion(affected) < pv < PepVersion(fixed)]
    checks["artifacts_selected"] = check(True, {
        "ghsa_id": adv["ghsa_id"], "ghsa_vulnerabilities": [{"range": v["vulnerable_version_range"],
                                                               "first_patched": v["first_patched_version"]}
                                                              for v in vulns],
        "chosen_range": chosen["vulnerable_version_range"], "affected": affected, "fixed": fixed,
        "final_releases_between": skipped})
    # GHSA range placement
    in_aff = any(s.contains(affected, prereleases=True) for s in all_specs)
    in_fix = any(s.contains(fixed, prereleases=True) for s in all_specs)
    checks["ghsa_range_placement"] = check(in_aff and not in_fix, {
        "affected_inside": in_aff, "fixed_inside": in_fix, "ranges": [str(s) for s in all_specs],
        "url": f"https://api.github.com/advisories/{adv['ghsa_id']}", "published_at": gh_single.get("published_at"),
        "updated_at": gh_single.get("updated_at")})
    # OSV
    osv, _ = f.json(f"https://api.osv.dev/v1/vulns/{adv['ghsa_id']}", "osv_record")
    events = osv_events(osv, package)
    listed = osv_listed_versions(osv, package)
    q = {}
    for role, ver in (("affected", affected), ("fixed", fixed)):
        vv, p = osv_query(f, package, ver)
        ids = sorted({x["id"] for x in vv})
        match = [x["id"] for x in vv if x["id"] == adv["ghsa_id"] or cve in (x.get("aliases") or [])
                 or x["id"] == cve]
        q[role] = {"version": ver, "returned_ids": ids, "matches_advisory": match, "archived": rel(Path(p))}
    rng = {"type": "pep440", "events": events}
    osv_ok = bool(q["affected"]["matches_advisory"]) and not q["fixed"]["matches_advisory"]
    checks["osv_exact_version_queries"] = check(osv_ok, q)
    ev_ok = (bool(events) and V.in_range("pypi", rng, affected) and not V.in_range("pypi", rng, fixed)
             and affected in listed and fixed not in listed)
    checks["osv_record_range"] = check(ev_ok, {"id": osv.get("id"), "aliases": osv.get("aliases"),
                                               "modified": osv.get("modified"), "events": events,
                                               "affected_listed": affected in listed,
                                               "fixed_listed": fixed in listed})
    # agreement GHSA vs OSV over every final release on PyPI (informational unless affected/fixed differ)
    disagree = []
    for pv, v, _files in finals():
        g = any(s.contains(pv, prereleases=True) for s in all_specs)
        o = V.in_range("pypi", rng, v)
        if g != o:
            disagree.append({"version": v, "ghsa": g, "osv": o})
    checks["ghsa_osv_agree_all_final_releases"] = check(not disagree, {"disagreements": disagree,
                                                                        "releases_compared": len(finals())})
    if not (checks["ghsa_range_placement"]["pass"] and osv_ok and ev_ok):
        raise Disqualified("advisory_sources_agree", {k: checks[k] for k in
                                                       ("ghsa_range_placement", "osv_exact_version_queries",
                                                        "osv_record_range")})
    # wheels
    arts, headers, lines, meta = {}, {}, {}, {}
    for role, ver in (("affected", affected), ("fixed", fixed)):
        w = pick_wheel(rel_files[ver])
        whl = f.get(w["url"], "pypi_wheel")
        got = sha256_file(whl)
        if got != w["digests"]["sha256"] or whl.stat().st_size != w["size"]:
            raise Disqualified("wheel_sha256", {role: {"got": got, "pypi": w["digests"]["sha256"]}})
        header, member = wheel_metadata(whl)
        h = parse_metadata_header(header)
        name_ok = [canonicalize_name(x) for x in h.get("Name", [])] == [canonicalize_name(package)]
        ver_lines = [ln for ln in header.split("\n") if ln.startswith("Version:")]
        ver_ok = h.get("Version") == [ver] and len(ver_lines) == 1
        if not (name_ok and ver_ok):
            raise Disqualified("wheel_metadata_identity", {role: {"Name": h.get("Name"), "Version": h.get("Version")}})
        arts[role] = {"filename": w["filename"], "url": w["url"], "sha256": got, "size": w["size"]}
        headers[role] = header
        lines[role] = ver_lines[0]
        meta[role] = {"member": member, "Name": h["Name"][0], "Version": h["Version"][0],
                      "Metadata-Version": (h.get("Metadata-Version") or [None])[0],
                      "pypi_upload_time": w.get("upload_time_iso_8601"), "yanked": w.get("yanked")}
    checks["wheel_sha256_matches_pypi"] = check(True, {r: arts[r]["sha256"] for r in arts})
    checks["wheel_metadata_identity"] = check(True, meta)
    vr_ok = V.status_of("pypi", rng, affected) == V.AFFECTED and V.status_of("pypi", rng, fixed) == V.FIXED
    checks["version_semantics"] = check(vr_ok, {"affected_status": V.status_of("pypi", rng, affected),
                                                "fixed_status": V.status_of("pypi", rng, fixed)})
    if not vr_ok:
        raise Disqualified("version_semantics", checks["version_semantics"]["detail"])
    checks["header_lines_parse"] = check(
        all(lines[r] == f"Version: {v}" for r, v in (("affected", affected), ("fixed", fixed))), lines)
    # exclusions
    checks["exclusion_cve_unused"] = cve_exclusion(sc, cve)
    repo_urls = github_repo_urls(pj["info"])
    checks["exclusion_name_and_project_url_unused"] = pypi_name_url_exclusion(sc, package, repo_urls, scope)
    for k in ("exclusion_cve_unused", "exclusion_name_and_project_url_unused"):
        if not checks[k]["pass"]:
            d = checks[k]["detail"]
            raise Disqualified(k, d.get("disqualifying_hits") or d.get("evaluation_hits"))
    return {
        "project": package, "ecosystem": "pypi", "cve": cve, "release": None, "package": package,
        "source_package": package, "affected_version": affected, "fixed_version": fixed, "range": rng,
        "artifacts": arts, "header_documents": headers, "header_lines": lines,
        "sources": sorted(sources, key=lambda x: x["path"]), "checks": checks, "replaced": None,
        "_ghsa": {"ghsa_id": adv["ghsa_id"], "published_at": gh_single.get("published_at")},
    }


def pypi_replacement(f: Fetcher, sc: RepoScanner, original: dict, taken: set[str], scope: str, log: list) -> dict:
    """Next qualifying PyPI CVE in the inferred selection order (descending GHSA publication time, which is
    the order of Table I's PyPI column), starting just before the replaced advisory."""
    before = original["published_at"]
    url = ("https://api.github.com/advisories?type=reviewed&ecosystem=pip"
           f"&published=%3C{urllib.parse.quote(before)}&sort=published&direction=desc&per_page=50")
    examined = 0
    while url and examined < REPLACEMENT_SEARCH_LIMIT:
        page, p = f.json(url, "ghsa_listing", github=True)
        for adv in page:
            if examined >= REPLACEMENT_SEARCH_LIMIT:
                break
            examined += 1
            row = {"ghsa_id": adv["ghsa_id"], "cve": adv.get("cve_id"), "published_at": adv.get("published_at")}
            if adv.get("withdrawn_at"):
                log.append({**row, "result": "skip: withdrawn"})
                continue
            if not adv.get("cve_id"):
                log.append({**row, "result": "skip: no CVE id"})
                continue
            pkgs = []
            for v in adv["vulnerabilities"]:
                if v["package"]["ecosystem"] == "pip" and v["package"]["name"] not in pkgs:
                    pkgs.append(v["package"]["name"])
            for pkg in pkgs:
                if canonicalize_name(pkg) in taken:
                    log.append({**row, "package": pkg, "result": "skip: project already in cohort"})
                    continue
                cks: dict = {}
                try:
                    rec = build_pypi(f, sc, pkg, adv["cve_id"], scope, cks)
                except Disqualified as d:
                    log.append({**row, "package": pkg, "result": f"fail: {d.check_name}",
                                "detail": _short(d.detail), "checks_passed_before_failure":
                                    [k for k, v in cks.items() if v["pass"]]})
                    continue
                log.append({**row, "package": pkg, "result": "qualifies"})
                return rec
        url = f.link_next(p)
    raise SystemExit(f"STOP: no qualifying PyPI replacement within {examined} advisories; see build log")


def _short(x, n: int = 600) -> str:
    s = x if isinstance(x, str) else json.dumps(x, default=str)
    return s if len(s) <= n else s[:n] + "..."


# --------------------------------------------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------------------------------------------


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--refresh", action="store_true", help="re-download every source")
    ap.add_argument("--name-scope", choices=["all-case-files", "pypi-only"], default="all-case-files",
                    help="which earlier case files count for the PyPI package-name exclusion "
                         "(default: every evaluation case file, SPEC §2)")
    a = ap.parse_args()
    f = Fetcher(refresh=a.refresh)
    ar = Archive(f)
    sc = RepoScanner()
    build_log: dict = {"started": utcnow(), "name_scope": a.name_scope, "ubuntu": {}, "pypi": {},
                       "replacements": []}
    cohort: list[dict] = []

    # ---------------- Ubuntu
    advs, rels = {}, {}
    for src, cve in UBUNTU:
        f.begin()
        advs[cve] = ubuntu_advisories(f, src, cve)
        r, detail = choose_release(advs[cve])
        build_log["ubuntu"][cve] = {"release_choice": detail, "release": r}
        if r is None:
            raise SystemExit(f"STOP: {cve} has no public-archive fix in jammy/noble: {detail}")
        rels[cve] = r
    ovals: dict = {"_meta": {}}
    for release in sorted(set(rels.values())):
        cves = {c for c, r in rels.items() if r == release}
        usn_ids = {n for c in cves for n in advs[c]["usns"]}
        for feed, ids, refsrc in (("cve", cves, "CVE"), ("usn", usn_ids, "USN")):
            url = f"https://security-metadata.canonical.com/oval/com.ubuntu.{release}.{feed}.oval.xml.bz2"
            p = f.get(url, f"ubuntu_oval_{feed}")
            print(f"parsing {url}", flush=True)
            ovals[(release, feed)] = parse_oval(p, refsrc, ids)
            ovals["_meta"][f"{release}:{feed}"] = {"url": url, "sha256": sha256_file(p),
                                                   "generator": ovals[(release, feed)]["generator"]}
    for src, cve in UBUNTU:
        print(f"ubuntu {src} {cve} ({rels[cve]})", flush=True)
        cks: dict = {}
        try:
            rec = build_ubuntu(f, ar, sc, src, cve, advs[cve], rels[cve], ovals, cks)
        except Disqualified as d:
            build_log["ubuntu"][cve]["checks"] = cks
            build_log["ubuntu"][cve]["disqualified"] = {"check": d.check_name, "detail": _short(d.detail, 4000)}
            _write_log(build_log)
            raise SystemExit(f"STOP: Ubuntu {src} {cve} fails qualification ({d.check_name}); "
                             "Ubuntu replacement search is not automated - report to the lead") from None
        # advisory files fetched before begin() of this project belong to it too
        rec["sources"] = _merge_sources(rec["sources"], _advisory_sources(f, cve, advs[cve], rels[cve]))
        cohort.append(rec)
    n_rel = {r: sum(1 for x in rels.values() if x == r) for r in RELEASES}
    build_log["release_split"] = n_rel

    # ---------------- PyPI
    taken = {canonicalize_name(p) for p, _ in PYPI}
    for pkg, cve in PYPI:
        print(f"pypi {pkg} {cve}", flush=True)
        cks: dict = {}
        try:
            rec = build_pypi(f, sc, pkg, cve, a.name_scope, cks)
            cohort.append(rec)
            build_log["pypi"][cve] = {"result": "qualifies"}
        except Disqualified as d:
            build_log["pypi"][cve] = {"result": f"fail: {d.check_name}", "detail": _short(d.detail, 4000),
                                      "checks": cks}
            adv_list, _ = f.json(f"https://api.github.com/advisories?cve_id={cve}", "ghsa_advisory", github=True)
            orig = {"ghsa_id": adv_list[0]["ghsa_id"], "published_at": adv_list[0]["published_at"]}
            search_log: list = []
            rep = pypi_replacement(f, sc, orig, taken, a.name_scope, search_log)
            taken.add(canonicalize_name(rep["package"]))
            rep["replaced"] = {"original_cve": cve, "original_project": pkg,
                               "reason": f"{d.check_name}: {_short(d.detail, 1500)}",
                               "original_checks": {k: v["pass"] for k, v in cks.items()},
                               "rule": "SPEC §2 replacement: next qualifying PyPI CVE by the same rules; order = "
                                       "descending GHSA publication time before the replaced advisory",
                               "candidates_examined": search_log}
            build_log["replacements"].append({"original": cve, "replacement": rep["cve"],
                                              "package": rep["package"], "search": search_log})
            cohort.append(rep)
    for rec in cohort:
        rec.pop("_ghsa", None)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "cohort.json").write_text(json.dumps(cohort, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    sources = sorted(f.used.values(), key=lambda x: x["path"])
    (OUT / "SOURCES.json").write_text(json.dumps({"generated_by": "scripts/sacmat/build_cohort.py",
                                                  "files": sources}, indent=1) + "\n", encoding="utf-8")
    build_log["finished"] = utcnow()
    _write_log(build_log)
    print(json.dumps([{k: r[k] for k in ("project", "cve", "release", "package", "affected_version",
                                         "fixed_version")} | {"replaced": bool(r["replaced"])} for r in cohort],
                     indent=1))
    print("release split:", n_rel)


def _advisory_sources(f: Fetcher, cve: str, adv: dict, release: str) -> list[dict]:
    keys = [rel(Fetcher.path_for(f"https://ubuntu.com/security/cves/{cve}.json"))]
    keys += [rel(Fetcher.path_for(f"https://ubuntu.com/security/notices/{n}.json")) for n in adv["usns"]]
    keys += [rel(Fetcher.path_for(f"https://security-metadata.canonical.com/oval/com.ubuntu.{release}.{feed}"
                                  f".oval.xml.bz2")) for feed in ("cve", "usn")]
    return [f.used[k] for k in keys if k in f.used]


def _merge_sources(a: list[dict], b: list[dict]) -> list[dict]:
    seen = {x["path"] for x in a}
    return sorted(a + [x for x in b if x["path"] not in seen], key=lambda x: x["path"])


def _write_log(build_log: dict) -> None:
    (RAW / "_build_log.json").write_text(json.dumps(build_log, indent=1, default=str) + "\n")


if __name__ == "__main__":
    main()
