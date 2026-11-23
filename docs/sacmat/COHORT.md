# SACMAT cohort: source-grounded projects (SPEC §2, paper §IV-A, Table I)

Built by `.venv/bin/python -I scripts/sacmat/build_cohort.py` (re-runnable; the downloads are cached in the
git-ignored `data/sacmat/cohort/raw/`). Outputs: `data/sacmat/cohort/cohort.json` (SPEC §2 schema) and
`data/sacmat/cohort/SOURCES.json` (every downloaded file with URL, UTC retrieval time, SHA-256 and local path).
Downloads were made on 2026-11-22. Judgement calls are in `docs/sacmat/deviations/cohort.md`.

**Outcome:** 11 of the 12 Table I CVEs qualify. **One replacement:** PyPI social-auth-core
(CVE-2026-62322) → **bbot (CVE-2026-14966)**. social-auth-core passes every source check but fails the
package-name exclusion: the same project name is a case in the frozen D6 test split, `data/d6/test.jsonl`.
See "Replacement" below. Release split 4 jammy / 2 noble, as in the paper.

## Cohort

| # | project | CVE | release | binary / package | affected | fixed | replaced |
|---|---|---|---|---|---|---|---|
| 1 | libyaml-perl | CVE-2026-63676 | jammy | `libyaml-perl` | `1.30-1` | `1.30-1ubuntu0.22.04.1` | — |
| 2 | libx11 | CVE-2026-88806 | jammy | `libx11-6` | `2:1.7.5-1ubuntu0.3` | `2:1.7.5-1ubuntu0.4` | — |
| 3 | libdbi-perl | CVE-2026-78030 | jammy | `libdbi-perl` | `1.643-3ubuntu0.3` | `1.643-3ubuntu0.4` | — |
| 4 | libxml2 | CVE-2026-86138 | jammy | `libxml2` | `2.9.13+dfsg-1ubuntu0.13` | `2.9.13+dfsg-1ubuntu0.14` | — |
| 5 | libde265 | CVE-2026-88373 | noble | `libde265-0` | `1.0.15-1ubuntu0.1` | `1.0.15-1ubuntu0.2` | — |
| 6 | libgit2 | CVE-2026-53583 | noble | `libgit2-1.7` | `1.7.2+ds-1ubuntu3.2` | `1.7.2+ds-1ubuntu3.3` | — |
| 7 | tinytag | CVE-2026-104266 | — | `tinytag` | `2.2.1` | `2.3.0` | — |
| 8 | copyparty | CVE-2026-104102 | — | `copyparty` | `1.20.18` | `1.20.19` | — |
| 9 | unstructured | CVE-2026-104250 | — | `unstructured` | `0.24.0` | `0.24.1` | — |
| 10 | mcp | CVE-2026-59951 | — | `mcp` | `2.1.1` | `2.2.0` | — |
| 11 | bbot | CVE-2026-14966 | — | `bbot` | `2.8.6` | `3.0.0` | replaces social-auth-core CVE-2026-62322 |
| 12 | docling | CVE-2026-105742 | — | `docling` | `2.131.0` | `2.132.0` | — |

## Ubuntu: sources and checks

For each project the archived sources are: the Canonical CVE JSON (`https://ubuntu.com/security/cves/<CVE>.json`;
the SPEC URL `https://ubuntu.com/security/<CVE>.json` returns 404), the USN JSON, the Canonical OVAL CVE
and USN feeds for the release, the Launchpad binary publishing history, the gpg-verified `InRelease` and
`Packages.xz` for each artifact's suite, and the two `.deb` files.

| project | USN | OVAL defs (CVE feed / USN feed) | boundary agrees (CVE JSON, USN bin+src, OVAL CVE, OVAL USN) | affected index | fixed index | gpgv + Packages + .deb SHA-256 | dpkg-deb -f | OVAL full tree A→vuln / F→not | changelog header parses | CVE unused |
|---|---|---|---|---|---|---|---|---|---|---|
| libyaml-perl | USN-8925-1 | `2026636760000000` / `892510000000` | pass (`1.30-1ubuntu0.22.04.1` ×5) | jammy (current) | jammy-security (current) | pass | pass | pass | pass | pass |
| libx11 | USN-8913-1 | `2026888060000000` / `891310000000` | pass (`2:1.7.5-1ubuntu0.4` ×5) | jammy-security @ snapshot 20261012T104018Z | jammy-security (current) | pass | pass | pass | pass | pass |
| libdbi-perl | USN-8912-1 | `2026780300000000` / `891210000000` | pass (`1.643-3ubuntu0.4` ×5) | jammy-security @ snapshot 20261011T232927Z | jammy-security (current) | pass | pass | pass | pass | pass |
| libxml2 | USN-8910-1 | `2026861380000000` / `891010000000` | pass (`2.9.13+dfsg-1ubuntu0.14` ×5) | jammy-security @ snapshot 20261008T150759Z | jammy-security (current) | pass | pass | pass | pass | pass |
| libde265 | USN-8909-1 | `2026883730000000` / `890910000000` | pass (`1.0.15-1ubuntu0.2` ×5) | noble-security @ snapshot 20261008T150759Z | noble-security (current) | pass | pass | pass | pass | pass |
| libgit2 | USN-8907-1 | `2026535830000000` / `890710000000` | pass (`1.7.2+ds-1ubuntu3.3` ×5) | noble-security @ snapshot 20261008T122232Z | noble-security (current) | pass | pass | pass | pass | pass |

- *Boundary agrees* means all five values are the same string: the Canonical CVE JSON source version
  for the release, the USN binary version, the USN source version, the OVAL CVE-feed `evr` and the OVAL
  USN-feed `evr`. All six agree, and the release agrees across all three source types.
- *Release choice*: jammy when the CVE record shows a public-archive fix there, otherwise noble.
  libde265's jammy fix is ESM-only (`1.0.8-1ubuntu0.3+esm3`, `esm-apps`); libgit2 on jammy is
  `needs-triage`.
- *Affected index*: superseded versions were verified against a snapshot.ubuntu.com index from while
  they were published (gpgv → Packages SHA-256 → .deb SHA-256, the same chain as for current indexes).
  libyaml-perl's affected artifact is the jammy GA version `1.30-1`, still in the release pocket; jammy
  had no update before the fix. Its changelog header names Debian `unstable`.
- *OVAL full tree*: the CVE-feed and USN-feed definitions are evaluated in full, including the
  `def:100` release check. Each comparison uses native `dpkg --compare-versions`, and python-debian agreed
  with every one. The fixture holds only the selected binary at the artifact version plus an authored
  `/etc/lsb-release` for the declared release. Affected → vulnerable and fixed → not vulnerable in both
  feeds for all six. Negative control: the same fixture with the other release's codename evaluates not
  vulnerable in all 12 runs.
- `dpkg-deb -f` Package and Version equal the binary and the artifact version for all 12 .debs. The
  header document is the first `changelog.Debian.gz` entry, through its ` -- ` trailer line, read from
  the .deb's data tarball; the header line is that entry's first line.

## PyPI: sources and checks

For each project the archived sources are: the GHSA advisory (`api.github.com/advisories?cve_id=` and
`/advisories/<GHSA>`), the OSV record (`/v1/vulns/<GHSA>`), two OSV exact-version queries (`POST /v1/query`),
the PyPI project JSON, and the two wheels.

| project | GHSA | GHSA range(s) | OSV events | GHSA placement | OSV query A / F | OSV record | wheel SHA-256 = PyPI | METADATA Name/Version | CVE unused | name/URL unused |
|---|---|---|---|---|---|---|---|---|---|---|
| tinytag | GHSA-24cc-9352-h2pg | `>= 2.0.0, < 2.3.0` | introduced 2.0.0, fixed 2.3.0 | pass | hit / miss | pass | pass | pass | pass | pass |
| copyparty | GHSA-phv8-wgjp-g4p9 | `< 1.20.19` | introduced 0, fixed 1.20.19 | pass | hit / miss | pass | pass | pass | pass | pass |
| unstructured | GHSA-v5mq-3xhg-98m9 | `<= 0.24.0` | introduced 0, fixed 0.24.1 | pass | hit / miss | pass | pass | pass | pass | pass |
| mcp | GHSA-84m7-p3x7-pcfv | `>= 1.8.0, < 1.30.0`; `>= 2.0.0, < 2.2.0` | introduced 1.8.0, fixed 1.30.0, introduced 2.0.0, fixed 2.2.0 | pass | hit / miss | pass | pass | pass | pass | pass |
| bbot | GHSA-xpf3-p7gm-7756 | `>= 2.3.1, < 3.0.0` | introduced 2.3.1, fixed 3.0.0 | pass | hit / miss | pass | pass | pass | pass | pass |
| docling | GHSA-p3fw-7699-7926 | `>= 2.95.0, < 2.132.0` | introduced 2.95.0, fixed 2.132.0 | pass | hit / miss | pass | pass | pass | pass | pass |

- *OSV query A / F*: the query for the affected version returns the advisory (by GHSA id or CVE alias);
  the query for the first fixed version does not, and returns no vulnerabilities at all in any project.
  The OSV record's enumerated `versions` list also contains the affected version and not the fixed one.
- GHSA ranges and OSV events agree on every final release of each package on PyPI (informational check
  `ghsa_osv_agree_all_final_releases`, no disagreements).
- In every project the affected version is the release immediately before the first fixed version: no
  final release lies between them. All 12 wheels are `py3-none-any`. Each SHA-256 and size equals PyPI's
  JSON digest, and each METADATA `Name` / `Version` match the package and version.
- mcp has two affected ranges. The current line (2.x) was used; both ranges are kept in `range`.

## Header lines (authoritative line of each header document)

- libyaml-perl: `libyaml-perl (1.30-1) unstable; urgency=medium` → `libyaml-perl (1.30-1ubuntu0.22.04.1) jammy-security; urgency=medium`; files `libyaml-perl_1.30-1_all.deb`, `libyaml-perl_1.30-1ubuntu0.22.04.1_all.deb`
- libx11: `libx11 (2:1.7.5-1ubuntu0.3) jammy-security; urgency=medium` → `libx11 (2:1.7.5-1ubuntu0.4) jammy-security; urgency=medium`; files `libx11-6_1.7.5-1ubuntu0.3_amd64.deb`, `libx11-6_1.7.5-1ubuntu0.4_amd64.deb`
- libdbi-perl: `libdbi-perl (1.643-3ubuntu0.3) jammy-security; urgency=medium` → `libdbi-perl (1.643-3ubuntu0.4) jammy-security; urgency=medium`; files `libdbi-perl_1.643-3ubuntu0.3_amd64.deb`, `libdbi-perl_1.643-3ubuntu0.4_amd64.deb`
- libxml2: `libxml2 (2.9.13+dfsg-1ubuntu0.13) jammy-security; urgency=medium` → `libxml2 (2.9.13+dfsg-1ubuntu0.14) jammy-security; urgency=medium`; files `libxml2_2.9.13+dfsg-1ubuntu0.13_amd64.deb`, `libxml2_2.9.13+dfsg-1ubuntu0.14_amd64.deb`
- libde265: `libde265 (1.0.15-1ubuntu0.1) noble-security; urgency=medium` → `libde265 (1.0.15-1ubuntu0.2) noble-security; urgency=medium`; files `libde265-0_1.0.15-1ubuntu0.1_amd64.deb`, `libde265-0_1.0.15-1ubuntu0.2_amd64.deb`
- libgit2: `libgit2 (1.7.2+ds-1ubuntu3.2) noble-security; urgency=medium` → `libgit2 (1.7.2+ds-1ubuntu3.3) noble-security; urgency=medium`; files `libgit2-1.7_1.7.2+ds-1ubuntu3.2_amd64.deb`, `libgit2-1.7_1.7.2+ds-1ubuntu3.3_amd64.deb`
- tinytag: `Version: 2.2.1` → `Version: 2.3.0`; files `tinytag-2.2.1-py3-none-any.whl`, `tinytag-2.3.0-py3-none-any.whl`
- copyparty: `Version: 1.20.18` → `Version: 1.20.19`; files `copyparty-1.20.18-py3-none-any.whl`, `copyparty-1.20.19-py3-none-any.whl`
- unstructured: `Version: 0.24.0` → `Version: 0.24.1`; files `unstructured-0.24.0-py3-none-any.whl`, `unstructured-0.24.1-py3-none-any.whl`
- mcp: `Version: 2.1.1` → `Version: 2.2.0`; files `mcp-2.1.1-py3-none-any.whl`, `mcp-2.2.0-py3-none-any.whl`
- bbot: `Version: 2.8.6` → `Version: 3.0.0`; files `bbot-2.8.6-py3-none-any.whl`, `bbot-3.0.0-py3-none-any.whl`
- docling: `Version: 2.131.0` → `Version: 2.132.0`; files `docling-2.131.0-py3-none-any.whl`, `docling-2.132.0-py3-none-any.whl`

## Exclusion checks (what was searched)

- **CVE ids**: `grep -rIl` over `data/`, `results/`, `prereg/`, `runs/`, `logs/`, plus every `.gz` file
  outside host trees and mirrors. Skipped: `data/external/vex-bench/` (off limits), `sacmat` directories
  (this build), and compressed raw mirror dumps. Hits are classified as host data (`data/*/hosts/**`:
  scanner dumps and host root filesystems), source mirrors (`data/mirrors/**`), build caches
  (`data/cache/**` except `selected*`), or evaluation artifacts (everything else). Only evaluation
  artifacts disqualify.
  - No CVE of the final cohort, and not CVE-2026-62322, has a hit in an evaluation artifact.
  - All six Ubuntu CVEs appear only in the Debian tracker dump
    (`data/mirrors/debian_tracker/2026-10-05/raw/tracker.json`).
  - CVE-2026-86138 (libxml2) also appears in 80 host scanner dumps (`data/d1/hosts/*/scans/*.json`,
    `data/d7/hosts/*/scans/*.json`), in the D1 candidate pool `data/cache/recent_candidates.txt`, and in
    the OSV mirror (`data/mirrors/osv/2026-10-05/`). It is in no selected-CVE list
    (`data/d1/selected_cves*`, `data/d7/selected_cves.json`, `data/cache/selected*`) and in no case file.
    Treated as unused: it was a candidate, not an evaluated CVE.
  - The PyPI CVEs have no hits anywhere.
- **PyPI package names and project URLs**:
  - The PyPI project mirror `data/mirrors/pypi/2026-10-05/projects/*.json` (41 projects) was checked for
    a project file, `info.name` or project URL matching the package, and for `requires_dist` mentions.
    Nothing matched.
  - The name as a quoted string value (`-`, `_`, `.` equivalent) and the GitHub repository URL were
    searched over the same roots.
  - Hits:
    - **social-auth-core** → `data/d6/test.jsonl` (`"src_package": "social-auth-core"`, CVE-2026-57177;
      an evaluation artifact, so disqualifying).
    - **mcp** → only as an optional-extra name in mlflow's PyPI mirror files (source mirror; the extra
      pulls in `fastmcp`).
    - Project URLs → only in the Debian/Ubuntu package-index dumps under `data/cache/` (Homepage fields).

## Replacement

| original | reason | replacement | rule and order |
|---|---|---|---|
| social-auth-core, CVE-2026-62322 (GHSA-526j-582w-7fm9; affected 5.0.1, fixed 5.0.2) | All source checks pass; package-name exclusion fails: `social-auth-core` is a case in `data/d6/test.jsonl` (D6 test split, frozen 2026-10-05, before the paper's cohort) | bbot, CVE-2026-14966 (GHSA-xpf3-p7gm-7756; range `>= 2.3.1, < 3.0.0`; affected 2.8.6, fixed 3.0.0) | Next qualifying PyPI CVE by the same rules. Order: descending GHSA publication time before the replaced advisory, the order of Table I's PyPI column. bbot was the first candidate examined, published 2026-10-14T19:34:31Z. |

**For the lead.** Whether a *Debian tracker* case named `social-auth-core` counts as a "package name used
earlier" is a reading of the rule. The original authors kept social-auth-core with D6 already present. To
keep it instead, run the builder with `--name-scope pypi-only`, which counts name hits only in PyPI case
files. That reproduces the original Table I (social-auth-core 5.0.1 → 5.0.2). Its full check results are
in `data/sacmat/cohort/raw/_build_log.json`.

## Checks that could not be performed as specified

- None of the required checks was skipped. Two adaptations:
  - The SPEC's Canonical CVE URL form returns 404, so the `/security/cves/<CVE>.json` form was used.
  - Superseded affected .debs are no longer in the current signed indexes, so they were verified through
    snapshot.ubuntu.com's signed historical indexes. The signature chain is the same.
