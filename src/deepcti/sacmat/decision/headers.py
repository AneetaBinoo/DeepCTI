"""Deterministic header parsing and the extraction check of gate E (SPEC §3.2, Eq. 2).

parseHeader:
  * Ubuntu (Debian changelog entry): the first line must match the changelog header grammar
    ``<source> (<version>) <distributions>; <key>=<value>...``; the version is the parenthesised part.
  * PyPI (wheel METADATA): the header block is everything before the first blank line; it must contain
    exactly one ``Version:`` line, whose value is the version.

The *authoritative header line* is the line parseHeader read the version from. A quote passes the check iff it
equals that line (surrounding whitespace ignored), contains the proposed version, and the proposed version equals
the parsed version (exact string equality).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..versions import compare, valid_version

_CHANGELOG_RE = re.compile(
    r"^(?P<src>[a-z0-9][a-z0-9+.\-]+) \((?P<ver>[^ ()]+)\) (?P<dists>[^;]+);\s*(?P<meta>[^\s].*)$"
)
_METADATA_VERSION_RE = re.compile(r"^Version:[ \t]*(?P<ver>\S+)[ \t]*$")


MAX_VERSION_LEN = 200  # far above any real version string; guards int-conversion limits in comparisons


def safe_valid_version(ecosystem: str, v) -> bool:
    """validVersion that can never raise: rejects non-strings, overlong strings, and anything whose parsing or
    comparison raises (e.g. ValueError from >4300-digit integer components, RecursionError)."""
    if not isinstance(v, str) or len(v) > MAX_VERSION_LEN:
        return False
    try:
        if not valid_version(ecosystem, v):
            return False
        compare(ecosystem, v, v)  # exercise the comparison path used later by gates E and D
        return True
    except (ValueError, RecursionError, OverflowError, TypeError):
        return False


@dataclass(frozen=True)
class Header:
    version: str
    line: str
    line_no: int


def parse_header(ecosystem: str, doc: str) -> Header | None:
    if not isinstance(doc, str) or not doc:
        return None
    lines = doc.splitlines()
    if ecosystem == "ubuntu":
        if not lines:
            return None
        m = _CHANGELOG_RE.match(lines[0].rstrip())
        if not m:
            return None
        return Header(m.group("ver"), lines[0].rstrip(), 0)
    if ecosystem == "pypi":
        found: list[Header] = []
        for i, line in enumerate(lines):
            if line.rstrip("\r") == "":  # header block ends at the first empty line
                break
            m = _METADATA_VERSION_RE.match(line.rstrip())
            if m:
                found.append(Header(m.group("ver"), line.rstrip(), i))
        return found[0] if len(found) == 1 else None
    raise ValueError(f"unknown ecosystem {ecosystem!r}")


@dataclass(frozen=True)
class QuoteVerdict:
    accepted: bool
    reasons: tuple[str, ...]  # empty when accepted

    def to_dict(self) -> dict:
        return {"accepted": self.accepted, "reasons": list(self.reasons)}


REASON_TEXT = {
    "invalid_version": "the proposed version is not a well-formed {eco} version string",
    "quote_not_header": "the quote is not the document's single authoritative version header line (copy that "
                        "line exactly)",
    "version_not_in_quote": "the proposed version does not appear in the quoted line",
    "parse_mismatch": "the proposed version does not equal the version stated in the authoritative header line",
    "no_header": "the document has no parseable authoritative header line",
}


def check_extraction(ecosystem: str, doc: str, version, quote, *, quote_check: bool = True) -> QuoteVerdict:
    """Eq. 2. With ``quote_check=False`` (no_quote_check ablation) only validVersion is required."""
    reasons: list[str] = []
    if not safe_valid_version(ecosystem, version):
        reasons.append("invalid_version")
    if not quote_check:
        return QuoteVerdict(not reasons, tuple(reasons))
    header = parse_header(ecosystem, doc)
    if header is None:
        reasons.append("no_header")
        return QuoteVerdict(False, tuple(reasons))
    if not isinstance(quote, str) or quote.strip() != header.line.strip():
        reasons.append("quote_not_header")
    if isinstance(version, str) and isinstance(quote, str) and version and version not in quote:
        reasons.append("version_not_in_quote")
    if version != header.version:
        reasons.append("parse_mismatch")
    # de-duplicate while keeping order
    out = tuple(dict.fromkeys(reasons))
    return QuoteVerdict(not out, out)


def feedback_text(ecosystem: str, verdict: QuoteVerdict) -> str:
    eco = "Debian/Ubuntu (dpkg)" if ecosystem == "ubuntu" else "Python (PEP 440)"
    parts = [REASON_TEXT[r].format(eco=eco) for r in verdict.reasons]
    return "; ".join(parts)
