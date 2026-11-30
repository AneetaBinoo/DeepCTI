# Cohort (SPEC §2, paper §IV-A): judgement calls and deviations

Scope: `scripts/sacmat/build_cohort.py`, `data/sacmat/cohort/{cohort.json,SOURCES.json}`,
`tests/sacmat/test_cohort.py`, and one fix in `src/deepcti/sacmat/versions.py`. Every item below is
something the paper (and SPEC §2) leaves open, or a place where the build departs from the literal spec. No
choice was made by looking at study results; no model was run. Outcomes are in `docs/sacmat/COHORT.md`.

## 1. Replacement: social-auth-core (CVE-2026-62322) replaced by bbot (CVE-2026-14966)

**This changes Table I and needs the lead's attention.**

- social-auth-core / CVE-2026-62322 (GHSA-526j-582w-7fm9) passes every source check (GHSA range, OSV
  queries, OSV record, wheel SHA-256, METADATA identity; affected 5.0.1, first fixed 5.0.2). It fails
  only the **package-name exclusion**: `data/d6/test.jsonl` (the frozen D6 test split, committed
  2026-10-05 in d53c3f6 "Frozen D1 ..., D6, E0/E1 results") has a case with
  `"src_package": "social-auth-core"` (CVE-2026-57177, the LoginRadius OAuth-state issue in Python
  Social Auth). That is the same upstream project under the same name, in an earlier evaluation's case
  file. SPEC §2 says "for PyPI also project URLs and package names used earlier
  (`data/mirrors/pypi/*/projects/`, case files)", and the paper says "earlier project URLs and listed
  package names", so the build counts it.
- **The other reading:** the D6 entry is a *Debian tracker* source-package name, not a PyPI case. If
  "package names used earlier" means only PyPI case lists and the PyPI project mirror, social-auth-core
  qualifies and stays. The original authors kept it in Table I even though D6 already existed, which
  suggests they read the rule that way. The builder supports both readings:
  `--name-scope pypi-only` counts a name hit only in case files whose matching line also mentions PyPI.
  With that option no replacement happens and social-auth-core 5.0.1 → 5.0.2 enters the cohort. All of its
  checks are kept in `data/sacmat/cohort/raw/_build_log.json` (`pypi.CVE-2026-62322`).
- **Which CVE counts as "next".** The paper does not say how candidates were ordered. Table I's PyPI column
  (tinytag, copyparty, unstructured, mcp, social-auth-core, docling) is in exactly **descending GHSA
  publication time** (2026-10-15 20:16:47Z, 20:16:38Z, 20:16:18Z, 20:13:13Z, 20:09:11Z; then docling on
  2026-10-07). So the replacement search continues that order: GitHub-reviewed `pip` advisories published
  before the replaced advisory (2026-10-15T20:09:11Z), newest first. It skips withdrawn advisories,
  advisories without a CVE id, and projects already in the cohort, and applies every rule, exclusions
  included. The first candidate, GHSA-xpf3-p7gm-7756 / CVE-2026-14966 (bbot, published
  2026-10-14T19:34:31Z), qualified: affected 2.8.6, first fixed 3.0.0, range `>= 2.3.1, < 3.0.0`.
- Alternative order (ascending, after the replaced advisory): the next advisory is GHSA-gfp8-w835-v44j
  (borgbackup, CVE-2026-62268, published 12 s later). The original authors seem to have skipped it.
  Not evaluated.
- Side note: under the descending-order reading, the original selection would also have reached bbot (and
  the other advisories published between 2026-10-07 and 2026-10-15) before docling. That it chose docling
  means the original rules or cut-off differed from ours in a way the paper does not record.

## 2. Ubuntu

- **Canonical CVE record URL.** SPEC's `https://ubuntu.com/security/<CVE>.json` returns HTTP 404 (recorded
  for every CVE in the fetch log, `canonical_cve_json_spec_url`). The JSON record is served at
  `https://ubuntu.com/security/cves/<CVE>.json`; that is the one archived.
- **USN.** `https://ubuntu.com/security/notices/<USN>.json`, for every USN listed in the CVE record's
  `notices_ids`. A USN counts when its `cves_ids` contain the CVE and its `release_packages[<release>]`
  lists the chosen binary.
- **OVAL.** Both Canonical feeds were used: the CVE feed (`com.ubuntu.<rel>.cve.oval.xml.bz2`, the
  definition that references the CVE) and the USN feed (`com.ubuntu.<rel>.usn.oval.xml.bz2`, the
  definition for the USN). The "fixed-version boundary" from OVAL is the `evr` of the `less than`
  `dpkginfo_state` whose object's binary list contains the chosen binary. Agreement means one identical
  string across five values: CVE JSON (source version for the release), USN binary version, USN source
  version, OVAL CVE feed, OVAL USN feed. In all six projects the five values are identical.
- **Release (jammy vs noble).** The paper gives only the split, 4 on 22.04 and 2 on 24.04. Rule used: take
  jammy when the Canonical record shows status `released` in a public-archive pocket (`security` or
  `updates`) for jammy, otherwise noble under the same condition. Result: libyaml-perl, libx11, libdbi-perl
  and libxml2 on jammy; libde265 on noble (its jammy fix `1.0.8-1ubuntu0.3+esm3` is ESM-only, pocket
  `esm-apps`, not in the public archive); libgit2 on noble (jammy status `needs-triage`, no fix). This
  rule reproduces the paper's 4/2 split; it was written before the split was computed.
- **Binary chosen** (one per source package; the paper says "the selected binary" without naming it): the
  runtime shared-library or Perl-module binary, i.e. what a host running dependent software actually
  has installed. -dev, -doc, -data, -utils, -examples, -fixtures and python3-* bindings were not used.
  libyaml-perl → `libyaml-perl`; libx11 → `libx11-6`; libdbi-perl → `libdbi-perl`; libxml2 → `libxml2`;
  libde265 → `libde265-0`; libgit2 → `libgit2-1.7`. The code checks that the binary is in the USN for the
  release and ships its own regular `usr/share/doc/<binary>/changelog.Debian.gz` (not a symlink).
- **Architecture.** amd64 (`binary-amd64` indexes; libyaml-perl is `Architecture: all`, so it is listed
  in the amd64 index).
- **Affected artifact = "the last version before the fix in that release's pockets".** Candidates are
  every Launchpad binary publication (`getPublishedBinaries`, exact name, `<release>/amd64`) in the
  Release, Updates or Security pocket with status Published or Superseded. -proposed and -backports are
  left out because they are not production pockets. The affected artifact is the highest version
  (dpkg order) below the fixed version. For libyaml-perl this is the release-pocket GA version
  `1.30-1`: jammy never had an earlier update, so the affected changelog header names Debian `unstable`,
  the distribution of the synced upload. For the other five it is the previous security update, now
  superseded.
- **Signed-index chain for superseded versions.** A superseded version is no longer in the current
  Packages index, so it was verified against a **snapshot.ubuntu.com** index taken while it was still
  published. Timestamp: 2 h before Launchpad's `date_superseded` for the Security publication, with
  fall-backs at 12 h, 2 d, and publication + 6 h / 1 d. The .deb was downloaded from the same snapshot
  pool. The chain is the same as for current versions: `gpgv` on `InRelease` with
  `/usr/share/keyrings/ubuntu-archive-keyring.gpg`, the signed `SHA256` line for
  `<component>/binary-amd64/Packages.xz`, then the Packages stanza (`Filename`, `SHA256`, `Size`) for the
  .deb. The Packages data is parsed from `gpgv --output`, the signed text only. Current versions came
  from `archive.ubuntu.com` (Release/Updates) or `security.ubuntu.com` (Security) over plain HTTP;
  integrity comes from the signature chain, not the transport.
- **OVAL evaluation.** The evaluator was written for this build (no OVAL interpreter is installed). It
  covers what the definitions use: criteria with AND/OR/ONE/XOR and negate, criterion,
  extend_definition, `family_test`, `textfilecontent54_test` (default OVAL behaviours: multiline on),
  `dpkginfo_test` with `constant_variable` names, check / check_existence / state_operator. Every
  `debian_evr_string` comparison runs **native `dpkg --compare-versions`**; each result is also
  cross-checked against python-debian, and any disagreement is a hard error (there were none).
  Fixture (authored): family `unix`; one file `/etc/lsb-release` with
  `DISTRIB_ID/RELEASE/CODENAME/DESCRIPTION` for the declared release; dpkg database = **only** the chosen
  binary at the artifact version. Both the CVE-feed and the USN-feed definitions are evaluated in full,
  including the `def:100` "release installed" inventory definition. Added negative control: the same
  package with the other release's codename must evaluate not vulnerable (it does in all 12 runs).
- **Header document.** The first entry of `changelog.Debian.gz` is the decompressed text from line 1
  through the first ` -- ` trailer line, with no trailing newline. The changelog member is read by
  streaming `dpkg-deb --fsys-tarfile` into Python's `tarfile` and reading only that member; nothing is
  extracted to disk and nothing is executed. The header line is checked to be
  `<source> (<artifact version>) <dists>; urgency=…`.

## 3. PyPI

- **GHSA source.** `GET https://api.github.com/advisories?cve_id=<CVE>` and
  `GET https://api.github.com/advisories/<GHSA>` (authenticated with the local `gh` token; the token is
  not archived). Archived bodies are the API responses at retrieval time; the advisory can change later.
- **Multi-range advisory (mcp).** GHSA-84m7-p3x7-pcfv has two ranges, `>= 1.8.0, < 1.30.0` and
  `>= 2.0.0, < 2.2.0`. The paper does not say which line was used. Rule: the range with the highest
  `first_patched_version`, i.e. the current release line. mcp: affected 2.1.1, fixed 2.2.0. The cohort
  `range` keeps **both** ranges, so z(v) is right for any version.
- **Affected wheel = the latest release before the fix inside the range.** Highest final
  (non-pre-release, non-dev) PyPI version by PEP 440 order that is inside the chosen GHSA range, below the
  first patched version, and has a non-yanked wheel. Version order, not upload order (mcp 2.0.1 was
  uploaded after 2.1.0). In all six projects no final release lies between the affected and the fixed
  version.
- **Fixed wheel** = GHSA `first_patched_version` (which must have a non-yanked wheel).
- **Wheel choice.** Prefer `py3-none-any`, then other pure wheels; all 12 chosen wheels are
  `py3-none-any`.
- **Cohort `range`.** The `events` of the OSV record for the GHSA id (`GET /v1/vulns/<GHSA>`, ECOSYSTEM
  ranges for the package, flattened and sorted). GHSA's `<= 0.24.0` for unstructured appears in OSV as
  `fixed: 0.24.1` (OSV's `last_known_affected_version_range` keeps `<= 0.24.0`). OSV's form is used so the
  first fixed version is explicit.
- **Checks.** (a) GHSA ranges: affected inside, fixed outside. (b) OSV exact-version queries
  (`POST /v1/query`, archived): the affected query returns the advisory (by GHSA id or CVE alias), the
  fixed query does not. (c) OSV record: events put affected inside and fixed outside, and the record's
  enumerated `versions` list includes affected and excludes fixed. Also recorded for information:
  GHSA-range vs OSV-events agreement on every final PyPI release of the package (no disagreements in any
  project).
- **Header document** = the `*.dist-info/METADATA` text before the first blank line, verbatim (no `\r\n`
  occurred). The authoritative line is the single `Version:` line. `Name` (PEP 503-normalised) and
  `Version` must match the package and the artifact version.
- **`source_package`** for PyPI = the PyPI project name. The schema has the field; a PyPI wheel has no
  separate source package.

## 4. Exclusion checks (what "used in an earlier evaluation" means here)

- **Scanned:** `data/`, `results/`, `prereg/`, `runs/`, `logs/`, recursively, text files via `grep -rIl`,
  plus every `.gz` file outside host trees, mirrors and `data/cache/debx`. **Not scanned:**
  `data/external/vex-bench/` (off limits to this build, never read), any directory named `sacmat` (this
  reproduction's outputs), and the compressed raw mirror dumps (`*.xz`, `*.bz2`, `*.zip` under
  `data/mirrors/*/raw/`: whole-ecosystem package and advisory dumps, not case lists).
- **Classification of hits:**
  - `data/*/hosts/**` → host data (scanner dumps and host root filesystems). Not an evaluation use (SPEC §2).
  - `data/mirrors/**` → source mirror. Not an evaluation use.
  - `data/cache/**` except `data/cache/selected*` → build cache: package-index dumps and the D1 candidate
    pool `recent_candidates.txt`. Not an evaluation use.
  - Everything else, `data/cache/selected*` included → evaluation artifact. Any hit here disqualifies.
- **Notable non-disqualifying hits:**
  - CVE-2026-86138 (libxml2) appears in 80 host scanner dumps (`data/d1/hosts/*/scans/*.json`,
    `data/d7/hosts/*/scans/*.json`), in the D1 candidate pool `data/cache/recent_candidates.txt`, in its
    OSV mirror record (`data/mirrors/osv/2026-10-05/…`), and in the Debian tracker dump. It is in **no**
    selected-CVE list or case file (`data/d1/selected_cves*`, `data/d7/selected_cves.json`,
    `data/d*/cases/*.jsonl`, d2/d3/d4/d6, sealed labels, results, prereg). So it was a candidate that was
    not selected. Treated as unused, but this is a judgement call.
  - Every Ubuntu CVE appears in `data/mirrors/debian_tracker/2026-10-05/raw/tracker.json` (the full
    Debian tracker dump).
  - "mcp" appears as an optional-extra name of mlflow in the PyPI mirror (`provides_extra`). It is not a
    project or dependency name (the extra pulls in `fastmcp`), and the structured mirror check (project
    file, project name, project URL) finds nothing.
  - The project URLs (GitHub repos) occur only in the Debian/Ubuntu package-index dumps under
    `data/cache/` (Homepage fields).
- **Name matching:** the PEP 503 name with `-`, `_`, `.` treated as equivalent, as a quoted string value,
  optionally followed by extras or a version specifier. Free text such as "unstructured text" in
  `prereg/PREREGISTRATION_V3.md` therefore does not count. **PyPI mirror:** a project file with the same
  normalised name, or a project whose `info.name` or URLs match; `requires_dist` mentions are recorded
  but do not disqualify (there were none).

## 5. versions.py fix (shared module)

`fixed_boundary()` returned the **last** `fixed` event. SPEC §3.3 defines z(v) = fixed when v ≥ the
**first** fixed version. For a multi-range advisory (mcp) the old code classified 1.30.0, the fix of
the 1.x line, as `not_affected`. It now returns the lowest fixed event. The cohort's own
affected/fixed versions get the same z(v) under both versions of the code, but lane A's `status_of`
(`decision/cases.py`, `gate_d.py`, `llm.py`) calls this function, so lane owners should know. Not
changed: `_DEB_RE` in `valid_version` rejects hyphens inside the upstream version, which Debian policy
allows when a revision is present. No cohort version is affected.

## 6. Archiving and reproducibility

- Every download is cached under `data/sacmat/cohort/raw/<host>/<path>` (query strings and POST bodies
  are hashed into the file name). `raw/_fetch_log.json` records URL, method, request body, UTC retrieval
  time, SHA-256 and size. A re-run reuses the cached bytes and their original retrieval times and gives
  byte-identical `cohort.json` and `SOURCES.json`. `--refresh` downloads everything again.
- `SOURCES.json` lists every file used in the run, including advisories and wheels examined for the
  replaced project and the replacement search. Each project's `sources` lists the files it relied on.
- Downloaded content is treated as data: the builder runs with `python -I`; XML is parsed with the
  standard library's expat parser (no external entities; `defusedxml` is not installed and was not
  added); package contents are never executed. No packages were installed.
- Launchpad, snapshot.ubuntu.com and the GitHub API are additional sources the paper does not name. They
  locate and verify the artifacts; they are never used for the advisory boundary.
