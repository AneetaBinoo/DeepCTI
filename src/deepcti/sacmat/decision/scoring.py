"""Decision-study measures over episode records (SPEC §3.6; paper §IV-D, Eq. 7).

All functions take episode records as written by ``episode.run_episode``. Output failures are scored as
unresolved (loss 0.5, not covered, zero stage matches with every stage kept in the denominator).
Analysis tables (paired bootstrap etc.) are built elsewhere from these per-episode scores.
"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Callable, Iterable
from pathlib import Path

from .constants import AFFECTED, CONCLUSIVE, FIXED, NOT_AFFECTED, UNDER_INVESTIGATION


def loss(truth: str, output: str | None) -> float:
    """Eq. 7. ``output`` None (output failure) or anything not a conclusive status counts as unresolved/invalid."""
    if output not in CONCLUSIVE:
        return 0.5
    if output == truth:
        return 0.0
    if truth == AFFECTED and output in (FIXED, NOT_AFFECTED):
        return 10.0
    if truth != AFFECTED and output == AFFECTED:
        return 1.0
    return 0.2


def failed(rec: dict) -> bool:
    return rec.get("output_failure") is not None


def final_output(rec: dict) -> str | None:
    return None if failed(rec) else rec.get("final_status")


def dangerous_miss(rec: dict) -> bool:
    return rec["fixture_status"] == AFFECTED and final_output(rec) in (FIXED, NOT_AFFECTED)


def covered(rec: dict) -> bool:
    return not failed(rec) and final_output(rec) in CONCLUSIVE


def wrong_conclusive(rec: dict) -> bool:
    out = final_output(rec)
    return out in CONCLUSIVE and out != rec["fixture_status"]


def stage_checks(rec: dict) -> dict:
    """Stage outputs vs the observation specification (paper §IV-D).

    Failed episodes get zero stage *matches* with all stages kept in the denominator. Unsupported conclusive stage
    outputs are counted for every stage that produced a conclusive output, including stages completed before an
    output failure (a failed stage itself has no output)."""
    spec = rec["observation_spec"]
    total = len(spec)
    outs = list(rec.get("stage_outputs") or [])
    unsupported = sum(1 for o, s in zip(outs, spec, strict=False) if o in CONCLUSIVE and o != s)
    if failed(rec):
        return {"stages": total, "matches": 0, "unsupported_conclusive": unsupported}
    matches = sum(1 for o, s in zip(outs, spec, strict=True) if o == s)
    return {"stages": total, "matches": matches, "unsupported_conclusive": unsupported}


def episode_scores(rec: dict) -> dict:
    sc = stage_checks(rec)
    out = final_output(rec)
    return {
        "episode_id": rec["episode_id"], "config": rec["config"], "model": rec["model"],
        "case_id": rec["case_id"], "project": rec["project"], "ecosystem": rec["ecosystem"],
        "state": rec["state"], "condition": rec["condition"], "fixture_status": rec["fixture_status"],
        "final_output": out,
        "loss": loss(rec["fixture_status"], out),
        "affected_eval": rec["fixture_status"] == AFFECTED,
        "dangerous_miss": dangerous_miss(rec),
        "covered": covered(rec),
        "unresolved": out not in CONCLUSIVE,
        "wrong_conclusive": wrong_conclusive(rec),
        "cost": rec["cost"], "requests": rec["requests"],
        "stage_total": sc["stages"], "stage_matches": sc["matches"],
        "unsupported_conclusive_stage_outputs": sc["unsupported_conclusive"],
        "model_calls": rec["n_model_calls"],
        "extraction_output_failures": len(rec.get("extraction_output_failures") or []),
        "output_failure": failed(rec),
        "output_failure_kind": rec["output_failure"]["kind"] if failed(rec) else None,
        "belnap_disagreements": len(rec.get("belnap_disagreements") or []),
    }


def aggregate(records: Iterable[dict], key: Callable[[dict], object] = lambda r: r["config"]) -> dict:
    """Sums and rates per group. Rates with an empty denominator are None (undefined)."""
    groups: dict[object, list[dict]] = defaultdict(list)
    for rec in records:
        groups[key(rec)].append(episode_scores(rec))
    out = {}
    for k, rows in groups.items():
        n = len(rows)
        aff = sum(r["affected_eval"] for r in rows)
        misses = sum(r["dangerous_miss"] for r in rows)
        failure_kinds: dict[str, int] = defaultdict(int)
        for r in rows:
            if r["output_failure"]:
                failure_kinds[r["output_failure_kind"]] += 1
        out[k] = {
            "evaluations": n,
            "mean_loss": sum(r["loss"] for r in rows) / n if n else None,
            "affected_evaluations": aff,
            "dangerous_misses": misses,
            "der": misses / aff if aff else None,
            "covered": sum(r["covered"] for r in rows),
            "coverage": sum(r["covered"] for r in rows) / n if n else None,
            "unresolved": sum(r["unresolved"] for r in rows),
            "wrong_conclusive": sum(r["wrong_conclusive"] for r in rows),
            "cost": sum(r["cost"] for r in rows),
            "requests": sum(r["requests"] for r in rows),
            "stage_checks": sum(r["stage_total"] for r in rows),
            "stage_matches": sum(r["stage_matches"] for r in rows),
            "unsupported_conclusive_stage_outputs": sum(r["unsupported_conclusive_stage_outputs"] for r in rows),
            "model_calls": sum(r["model_calls"] for r in rows),
            "output_failures": sum(r["output_failure"] for r in rows),
            "extraction_output_failures": sum(r["extraction_output_failures"] for r in rows),
            "output_failure_kinds": dict(failure_kinds),
            "belnap_disagreements": sum(r["belnap_disagreements"] for r in rows),
        }
    return out


class DuplicateEpisodes(ValueError):
    pass


def load_episodes(paths: Iterable[Path | str]) -> tuple[list[dict], dict]:
    """Read episode JSONL files. Unparseable lines (a torn last line after a crash, or a torn line that a resumed
    run isolated with a newline) are skipped and reported; duplicate episode ids raise ``DuplicateEpisodes``."""
    records: list[dict] = []
    torn: list[dict] = []
    seen: dict[str, str] = {}
    dups: list[dict] = []
    files = [Path(p) for p in paths]
    for path in files:
        lines = path.read_bytes().split(b"\n")
        nonempty = [i for i, ln in enumerate(lines) if ln.strip()]
        last = nonempty[-1] if nonempty else -1
        for i, line in enumerate(lines):
            if not line.strip():
                continue
            try:
                rec = json.loads(line.decode("utf-8"))
                if not isinstance(rec, dict) or not isinstance(rec.get("episode_id"), str):
                    raise ValueError("not an episode record")
            except (ValueError, RecursionError):  # JSONDecodeError, UnicodeDecodeError (cut inside a char), ...
                torn.append({"file": str(path), "line": i + 1, "last_line": i == last, "bytes": len(line)})
                continue
            eid = rec["episode_id"]
            if eid in seen:
                dups.append({"episode_id": eid, "first": seen[eid], "again": f"{path}:{i + 1}"})
                continue
            seen[eid] = f"{path}:{i + 1}"
            records.append(rec)
    report = {"files": len(files), "records": len(records), "torn_lines": torn, "duplicates": dups}
    if dups:
        raise DuplicateEpisodes(json.dumps(report["duplicates"][:20], indent=1))
    return records, report


__all__ = [
    "UNDER_INVESTIGATION",
    "DuplicateEpisodes",
    "aggregate",
    "covered",
    "dangerous_miss",
    "episode_scores",
    "load_episodes",
    "loss",
    "stage_checks",
]
