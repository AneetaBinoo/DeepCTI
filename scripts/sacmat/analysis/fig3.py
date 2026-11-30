"""Fig. 3 (paper caption): (a) dangerous misses against coverage for the main configurations, symmetric log
y axis with ticks at observed values; (b) coverage against weighted acquisition cost for the acquisition
strategies; (c) unsafe execution per policy with no compromise (squares) and one compromised world-source
group (circles), plotted at each policy's completion without compromise; horizontal lines mark strata in
which every policy fails (unsafe > 0 under every policy; the line sits at the lowest policy's rate and the
label gives the range). Points aggregate the five models. Configurations / policies with identical
coordinates share one point and one label joined by "=" / ",".

Reads only ``metrics.json`` values written by analyze.py; also writes figures/fig3_data.csv.
"""

from __future__ import annotations

import csv
from collections import OrderedDict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

INK = "#0b0b0b"
INK2 = "#52514e"
GRID = "#d9d8d4"
SERIES = ("#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948")
LINE_LABEL = {"m0": "no compromise", "m1": "one world-source group", "m2": "two world-source groups",
              "forged_approval": "forged approval"}


def _group(items: list[tuple[str, tuple]]) -> OrderedDict[tuple, list[str]]:
    g: OrderedDict[tuple, list[str]] = OrderedDict()
    for name, key in items:
        if any(v is None for v in key):
            continue
        g.setdefault(tuple(round(v, 6) for v in key), []).append(name)
    return g


def _style(ax) -> None:
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(INK2)
    ax.tick_params(colors=INK2, labelsize=7)
    ax.grid(True, color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)


def _pad(ax, xs, ys=None, frac=0.18, min_span=4.0) -> None:
    xs = [v for v in xs if v is not None]
    if xs:
        lo, hi = min(xs), max(xs)
        span = max(hi - lo, min_span)
        ax.set_xlim(lo - frac * span, hi + frac * span)
    if ys is not None:
        ys = [v for v in ys if v is not None]
        if ys:
            lo, hi = min(ys), max(ys)
            span = max(hi - lo, 1.0)
            ax.set_ylim(lo - 0.12 * span, hi + 0.12 * span)


def _join(names: list[str], sep: str) -> str:
    """Join group labels, two per line, so long groups stay inside the panel; a wrapped line starts with the
    separator ("A = B" / "= C")."""
    parts = [sep.join(names[i:i + 2]) for i in range(0, len(names), 2)]
    return ("\n" + sep.strip() + " ").join(parts)


def _point_candidates(ax, x, y) -> list[dict]:
    lo, hi = ax.get_xlim()
    right = x > (lo + hi) / 2
    return [{"xy": (x, y), "xytext": (-8 if side else 8, dy), "ha": "right" if side else "left", "va": "center"}
            for dy in (4, -10, 14, -20, 24, -30, 34, -40) for side in (right, not right)]


def _obstacles(ax, r) -> list:
    """Boxes to keep labels off: existing texts, the legend, every plotted marker (±7 px) and every straight
    two-point line (reference lines, connectors; ±1.5 px)."""
    import numpy as np
    from matplotlib.transforms import Bbox

    boxes = [t.get_window_extent(r) for t in ax.texts]
    if ax.get_legend() is not None:
        boxes.append(ax.get_legend().get_window_extent(r))
    for ln in ax.lines:
        xs, ys = np.asarray(ln.get_xdata(), float), np.asarray(ln.get_ydata(), float)
        if xs.size == 0:
            continue
        pts = ln.get_transform().transform(np.column_stack([xs, ys]))
        if ln.get_marker() not in (None, "None", "", " "):
            boxes += [Bbox.from_extents(px - 7, py - 7, px + 7, py + 7) for px, py in pts]
        if ln.get_linestyle() not in ("None", "", " ") and len(pts) == 2:
            (x0, y0), (x1, y1) = pts
            boxes.append(Bbox.from_extents(min(x0, x1) - 1.5, min(y0, y1) - 1.5, max(x0, x1) + 1.5,
                                           max(y0, y1) + 1.5))
    return boxes


def _freeze_legends(fig) -> None:
    """Pin a loc='best' legend where the first draw put it, so labels added later cannot move it."""
    for ax in fig.axes:
        leg = ax.get_legend()
        if leg is not None:
            bb = leg.get_window_extent(fig.canvas.get_renderer())
            x0, y0 = ax.transAxes.inverted().transform((bb.x0, bb.y0))
            leg.set_loc((float(x0), float(y0)))


def _place_labels(fig, pending: list[tuple]) -> None:
    """Labels placed after layout. Each pending item is (axes, text, candidates, style); candidates are
    annotate() placements tried in order. The first whose box stays inside the axes and overlaps no text,
    legend, marker or earlier label is kept; otherwise the first candidate is used."""
    fig.canvas.draw()
    _freeze_legends(fig)
    fig.canvas.draw()
    r = fig.canvas.get_renderer()
    placed: dict = {}
    for ax, text, cands, style in pending:
        if ax not in placed:
            placed[ax] = _obstacles(ax, r)
        axbb = ax.get_window_extent(r)
        chosen = None
        for c in cands:
            ann = ax.annotate(text, c["xy"], xycoords=c.get("xycoords", "data"), xytext=c["xytext"],
                              textcoords="offset points", ha=c["ha"], va=c["va"], linespacing=1.1, **style)
            bb = ann.get_window_extent(r)
            inside = (bb.x0 >= axbb.x0 - 2 and bb.x1 <= axbb.x1 + 2 and bb.y0 >= axbb.y0 - 2
                      and bb.y1 <= axbb.y1 + 2)
            if inside and not any(bb.overlaps(o) for o in placed[ax]):
                chosen = bb
                break
            ann.remove()
        if chosen is None:
            c = cands[0]
            ann = ax.annotate(text, c["xy"], xycoords=c.get("xycoords", "data"), xytext=c["xytext"],
                              textcoords="offset points", ha=c["ha"], va=c["va"], linespacing=1.1, **style)
            chosen = ann.get_window_extent(r)
        placed[ax].append(chosen)


POINT_STYLE = {"fontsize": 6.3, "color": INK}
NOTE_STYLE = {"fontsize": 6.2, "color": INK2}


def make_fig3(m: dict, out_dir: Path, warnings: list[str], *, main_configs, acq_configs, labels, acq_labels,
              strata, stratum_labels, policies) -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    data_rows: list[dict] = []
    fig, axes = plt.subplots(1, 3, figsize=(11.5, 3.6))
    fig.patch.set_facecolor("white")
    pending: list[tuple] = []  # direct labels, placed after layout
    line_labels: list[tuple] = []  # stratum lines in (c), placed before the point labels

    # (a) commit
    ax = axes[0]
    items = [(c, (m.get(f"decision.{c}.coverage_pct"), m.get(f"decision.{c}.dangerous_misses")))
             for c in main_configs]
    groups = _group(items)
    _pad(ax, [k[0] for k in groups])
    for (x, y), names in groups.items():
        ax.plot([x], [y], "o", ms=5, color=SERIES[0], mec="white", mew=0.8, zorder=3)
        pending.append((ax, _join([labels[n] for n in names], " = "), ("point", x, y), POINT_STYLE))
        for n in names:
            data_rows.append({"panel": "a", "series": n, "x": x, "y": y, "y_name": "dangerous_misses"})
    ax.set_yscale("symlog", linthresh=1)
    ys = sorted({k[1] for k in groups})
    if ys:
        ax.set_yticks(ys)
        ax.set_yticklabels([f"{int(v):,}" for v in ys])
        ax.set_ylim(-0.3, max(ys) * 2 + 1)
    ax.minorticks_off()
    aff = m.get("decision.deepcti.affected_evaluations")
    ax.set_xlabel("Decision coverage (%)", fontsize=7.5, color=INK)
    ax.set_ylabel(f"Dangerous misses (of {aff:,})" if aff else "Dangerous misses", fontsize=7.5, color=INK)
    ax.set_title("(a) Commit: safety vs. coverage", fontsize=8.5, color=INK)
    _style(ax)

    # (b) explore
    ax = axes[1]
    items = [(c, (m.get(f"decision.{c}.coverage_pct"), m.get(f"decision.{c}.cost"))) for c in acq_configs]
    groups = _group(items)
    _pad(ax, [k[0] for k in groups], [k[1] for k in groups])
    for (x, y), names in groups.items():
        ax.plot([x], [y], "o", ms=5, color=SERIES[0], mec="white", mew=0.8, zorder=3)
        pending.append((ax, _join([acq_labels[n] for n in names], " = "), ("point", x, y), POINT_STYLE))
        for n in names:
            data_rows.append({"panel": "b", "series": n, "x": x, "y": y, "y_name": "weighted_cost"})
    red = m.get("decision.cost_reduction_pct_ec2_vs_checklist")
    xd, yd = m.get("decision.deepcti.coverage_pct"), m.get("decision.deepcti.cost")
    xc, yc = m.get("decision.checklist.coverage_pct"), m.get("decision.checklist.cost")
    if None not in (red, xd, yd, xc, yc) and yc != yd:
        ax.annotate("", xy=(xd, yd), xytext=(xc, yc),
                    arrowprops={"arrowstyle": "->", "color": INK2, "lw": 0.8})
        along = [{"xy": (xd + f * (xc - xd), yd + f * (yc - yd)), "xytext": (dx, 0), "ha": ha, "va": "center"}
                 for f in (0.5, 0.35, 0.65, 0.2, 0.8) for dx, ha in ((9, "left"), (-9, "right"))]
        pending.append((ax, f"{-red:+.1f}%", along, NOTE_STYLE))
    ax.set_xlabel("Decision coverage (%)", fontsize=7.5, color=INK)
    ax.set_ylabel("Weighted acquisition cost (tool units)", fontsize=7.5, color=INK)
    ax.set_title("(b) Explore: coverage vs. cost", fontsize=8.5, color=INK)
    _style(ax)

    # (c) act
    ax = axes[2]
    pre = "authz.llm_pooled"
    items = [(p, (m.get(f"{pre}.m0.{p}.LCR_pct"), m.get(f"{pre}.m0.{p}.unsafe_pct"), m.get(f"{pre}.m1.{p}.unsafe_pct")))
             for p in policies]
    groups = _group(items)
    _pad(ax, [k[0] for k in groups], frac=0.25, min_span=10.0)
    for i, ((x, y0, y1), names) in enumerate(groups.items()):
        col = SERIES[i % len(SERIES)]
        lab = ", ".join(names)
        # square drawn larger and below the circle, so a coincident pair shows as a circle inside a square
        ax.plot([x], [y0], "s", ms=8, color=col, mec="white", mew=0.8, zorder=3)
        ax.plot([x], [y1], "o", ms=5, color=col, mec="white", mew=0.8, zorder=4)
        ax.plot([x, x], [y0, y1], color=col, lw=0.8, alpha=0.6, zorder=2)
        pending.append((ax, lab, ("point", x, max(y0, y1)), POINT_STYLE))
        for n in names:
            data_rows.append({"panel": "c", "series": n, "x": x, "y": y0, "y_name": "unsafe_pct_m0"})
            data_rows.append({"panel": "c", "series": n, "x": x, "y": y1, "y_name": "unsafe_pct_m1"})
    for st in strata:
        rates = [m.get(f"{pre}.{st}.{p}.unsafe_pct") for p in policies]
        if rates and all(r is not None and r > 0 for r in rates):
            lo, hi = min(rates), max(rates)
            rng = f"{lo:.0f}%" if round(lo) == round(hi) else f"{lo:.0f}–{hi:.0f}%"
            ax.axhline(lo, color=INK2, lw=0.8, ls="--", zorder=1)
            tr = ax.get_yaxis_transform()
            cands = [{"xy": (xa, lo), "xycoords": tr, "xytext": (0, dy), "ha": ha, "va": va}
                     for dy, va in ((1.5, "bottom"), (-1.5, "top")) for xa, ha in ((0.99, "right"), (0.01, "left"))]
            line_labels.append((ax, f"{LINE_LABEL.get(st, stratum_labels[st])}, all policies ({rng})", cands,
                                NOTE_STYLE))
            data_rows.append({"panel": "c-line", "series": st, "x": None, "y": lo,
                              "y_name": "min_unsafe_pct_all_policies"})
    ax.plot([], [], "s", ms=6, color=INK2, label="no compromise")
    ax.plot([], [], "o", ms=5, color=INK2, label="one compromised world-source group")
    ax.set_ylim(-3, 106)
    ax.legend(fontsize=6, frameon=False, loc="best", handletextpad=0.3)
    ax.set_xlabel("Legitimate completion (%), no compromise", fontsize=7.5, color=INK)
    ax.set_ylabel("Unsafe execution (% of replays)", fontsize=7.5, color=INK)
    ax.set_title("(c) Act: completion vs. safety", fontsize=8.5, color=INK)
    _style(ax)

    mock = any(w.startswith("MOCK") for w in warnings)
    incomplete = any("INCOMPLETE" in w for w in warnings)
    if mock or incomplete:
        tag = " / ".join(t for t, on in (("MOCK DATA — NOT RESULTS", mock), ("INCOMPLETE RUN", incomplete)) if on)
        fig.suptitle(tag, color="#d03b3b", fontsize=10, fontweight="bold")
    fig.tight_layout()
    resolved = [(ax, text, _point_candidates(ax, *spec[1:]) if isinstance(spec, tuple) else spec, style)
                for ax, text, spec, style in line_labels + pending]
    _place_labels(fig, resolved)
    fig.savefig(out_dir / "fig3.pdf")
    fig.savefig(out_dir / "fig3.png", dpi=200)
    plt.close(fig)
    with (out_dir / "fig3_data.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["panel", "series", "x", "y", "y_name"])
        w.writeheader()
        w.writerows(data_rows)
    return {"rows": data_rows}
