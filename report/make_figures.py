"""Regenerate the report figures from measured / computed results.

Every chart reads only files under experiments/results/. Nothing is typed in by hand
except the two block diagrams (architecture, remediation workflow), which describe the
design, not data.

    report\\.venv\\Scripts\\python.exe report\\make_figures.py

Output: experiments/figures/*.png (300 dpi)
"""

from __future__ import annotations

import csv
import json
import statistics
from datetime import datetime
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "experiments" / "results"
OUT = ROOT / "experiments" / "figures"

plt.rcParams.update(
    {
        "font.family": "serif",
        "font.serif": ["Times New Roman", "DejaVu Serif"],
        "font.size": 10,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "savefig.dpi": 300,
        "savefig.bbox": "tight",
    }
)
GREY, BLUE, ORANGE = "#7f7f7f", "#1f4e79", "#c55a11"


def read_csv(rel: str) -> list[dict[str, str]]:
    with open(RESULTS / rel, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def save(fig, name: str) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / name)
    plt.close(fig)
    print("wrote", OUT / name)


# ---------------------------------------------------------------- block diagrams
def _box(ax, x, y, w, h, text, color="#dde7f0", edge=BLUE, size=8.5):
    ax.add_patch(
        FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                       fc=color, ec=edge, lw=1)
    )
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=size, wrap=True)


def _arrow(ax, x1, y1, x2, y2, style="-|>", ls="-"):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle=style, mutation_scale=10,
                                 lw=1, color="#333333", linestyle=ls))


def architecture() -> None:
    fig, ax = plt.subplots(figsize=(7.2, 5.0))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 8.6)
    ax.axis("off")
    # monitored project
    ax.add_patch(FancyBboxPatch((0.1, 6.2), 11.8, 2.2, boxstyle="round,pad=0.02", fc="#f4f4f4",
                                ec=GREY, ls="--"))
    ax.text(0.3, 8.15, "Monitored lab GCP project", fontsize=8, style="italic", color=GREY)
    _box(ax, 0.4, 6.5, 2.4, 1.2, "IAM / resource\nchange", "#ffffff")
    _box(ax, 3.4, 6.5, 2.4, 1.2, "Cloud Audit Logs\n(Admin Activity)", "#ffffff")
    _box(ax, 8.9, 6.5, 2.7, 1.2, "Cloud Asset Inventory\n(current state)", "#ffffff")
    _box(ax, 6.3, 6.5, 2.2, 1.2, "Cloud Scheduler\n(hourly scan)", "#ffffff")
    # platform
    ax.add_patch(FancyBboxPatch((0.1, 0.1), 11.8, 5.8, boxstyle="round,pad=0.02", fc="#fbfbfb",
                                ec=BLUE, ls="--"))
    ax.text(0.3, 5.6, "Monitoring platform (serverless, scale-to-zero)", fontsize=8,
            style="italic", color=BLUE)
    _box(ax, 3.4, 4.3, 2.4, 1.0, "Eventarc\n(10 triggers)")
    _box(ax, 0.4, 2.8, 2.4, 1.1, "Ingestion\n(Cloud Run)\nvalidate · normalize")
    _box(ax, 3.4, 2.8, 2.4, 1.1, "Pub/Sub\nsecurity-events\n(+ dead-letter)", "#fff2cc", ORANGE)
    _box(ax, 6.3, 2.5, 2.8, 1.7, "Analyzer (Cloud Run)\ndedup · context · rules\nrisk (baseline + ctx-1.0)\nfindings · alerts · proposals", "#e2efda", "#548235")
    _box(ax, 9.6, 4.3, 1.6, 1.0, "Email /\nSlack alerts")
    _box(ax, 9.6, 2.8, 2.1, 1.1, "Remediation\n(Cloud Run,\nonly write role)", "#fce4d6", ORANGE)
    _box(ax, 6.3, 0.5, 1.7, 1.0, "Firestore\ncurrent state", "#fff2cc", ORANGE)
    _box(ax, 8.2, 0.5, 1.7, 1.0, "BigQuery\nhistory", "#fff2cc", ORANGE)
    _box(ax, 3.4, 0.5, 2.4, 1.0, "REST API\n(FastAPI)")
    _box(ax, 0.4, 0.5, 2.4, 1.0, "Dashboard\n(Next.js)")
    _arrow(ax, 2.8, 7.1, 3.4, 7.1)
    _arrow(ax, 4.6, 6.5, 4.6, 5.3)
    _arrow(ax, 3.4, 4.8, 1.6, 3.9)
    _arrow(ax, 2.8, 3.35, 3.4, 3.35)
    _arrow(ax, 5.8, 3.35, 6.3, 3.35)
    _arrow(ax, 7.4, 6.5, 7.4, 4.2)
    _arrow(ax, 8.9, 7.0, 8.4, 4.2, style="<|-|>")
    _arrow(ax, 9.1, 3.9, 9.6, 4.6)
    _arrow(ax, 9.1, 3.3, 9.6, 3.3)
    _arrow(ax, 7.2, 2.5, 7.15, 1.5)
    _arrow(ax, 8.2, 2.5, 9.05, 1.5)
    _arrow(ax, 10.65, 2.8, 9.9, 1.5)
    _arrow(ax, 11.5, 3.9, 11.5, 6.5, ls="--")
    _arrow(ax, 6.3, 1.0, 5.8, 1.0, style="<|-")
    _arrow(ax, 3.4, 1.0, 2.8, 1.0, style="<|-")
    save(fig, "fig_architecture.png")


def remediation_flow() -> None:
    fig, ax = plt.subplots(figsize=(7.2, 3.2))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 5)
    ax.axis("off")
    steps = [
        ("PROPOSED\n(analyzer,\npolicy passed)", 0.1),
        ("DRY_RUNNING", 2.5),
        ("AWAITING_\nAPPROVAL", 4.9),
        ("APPROVED\n(admin, API)", 7.3),
        ("EXECUTING", 9.7),
    ]
    for text, x in steps:
        _box(ax, x, 3.2, 2.0, 1.2, text, size=8)
    for (_, x1), (_, x2) in zip(steps, steps[1:]):
        _arrow(ax, x1 + 2.0, 3.8, x2, 3.8)
    _box(ax, 2.5, 0.6, 2.0, 1.0, "NOT_NEEDED\n/ FAILED", "#eeeeee", GREY, 8)
    _box(ax, 4.9, 0.6, 2.0, 1.0, "REJECTED", "#eeeeee", GREY, 8)
    _box(ax, 7.3, 0.6, 2.0, 1.0, "BLOCKED\n(switch off / re-check)", "#fce4d6", ORANGE, 7.5)
    _box(ax, 9.7, 0.6, 2.0, 1.0, "VERIFIED\n(re-read state)", "#e2efda", "#548235", 8)
    _arrow(ax, 3.5, 3.2, 3.5, 1.6)
    _arrow(ax, 5.9, 3.2, 5.9, 1.6)
    _arrow(ax, 9.9, 3.2, 8.3, 1.6)
    _arrow(ax, 10.7, 3.2, 10.7, 1.6)
    save(fig, "fig_remediation_flow.png")


# ---------------------------------------------------------------- data figures
def ingestion_latency() -> None:
    rows = read_csv("2026-10-08-phase2-ingestion-smoke/ingestion_latency.csv")
    vals = [float(r["ingestion_latency_ms"]) / 1000 for r in rows]
    labels = [r["method_name"].split(".")[-1] for r in rows]
    fig, ax = plt.subplots(figsize=(6.4, 3.0))
    ax.bar(range(len(vals)), vals, color=BLUE)
    ax.axhline(statistics.median(vals), color=ORANGE, ls="--", lw=1,
               label=f"median {statistics.median(vals):.2f} s")
    ax.set_xticks(range(len(vals)), [f"{i + 1}. {lab}" for i, lab in enumerate(labels)],
                  fontsize=7, rotation=35, ha="right")
    ax.set_ylabel("audit log → ingestion (s)")
    ax.legend(frameon=False)
    save(fig, "fig_ingestion_latency.png")


def baseline_vs_context() -> None:
    rows = read_csv("2026-10-08-phase5-scoring/scenario_scores.csv")
    labels = [f"{r['scenario']}\n{r['rule_id']}" for r in rows]
    base = [float(r["baseline_score"]) for r in rows]
    ctx = [float(r["context_score"]) for r in rows]
    fig, ax = plt.subplots(figsize=(7.2, 3.6))
    x = range(len(rows))
    ax.bar([i - 0.2 for i in x], base, 0.4, color=GREY, label="Baseline (static severity)")
    ax.bar([i + 0.2 for i in x], ctx, 0.4, color=BLUE, label="Context-aware (ctx-1.0)")
    for y in (25, 50, 75):
        ax.axhline(y, color="#bbbbbb", lw=0.6, ls=":")
    ax.set_xticks(list(x), labels, rotation=60, ha="right", fontsize=6.5)
    ax.set_ylabel("risk score (0–100)")
    ax.set_ylim(0, 100)
    ax.legend(frameon=False, fontsize=8, loc="upper left", ncol=2)
    save(fig, "fig_baseline_vs_context.png")


def experiment5() -> None:
    rows = read_csv("2026-10-08-phase5-scoring/experiment5_context_pairs.csv")
    labels = [f"{r['rule_id']}\n{r['case_dev'].split(' / ')[0]}" for r in rows]
    fig, ax = plt.subplots(figsize=(6.4, 3.0))
    x = range(len(rows))
    ax.bar([i - 0.27 for i in x], [float(r["baseline_dev"]) for r in rows], 0.27, color=GREY,
           label="Baseline (dev = prod)")
    ax.bar([i for i in x], [float(r["context_dev"]) for r in rows], 0.27, color="#9dc3e6",
           label="Context-aware, development")
    ax.bar([i + 0.27 for i in x], [float(r["context_prod"]) for r in rows], 0.27, color=BLUE,
           label="Context-aware, production")
    ax.set_xticks(list(x), labels, fontsize=7.5)
    ax.set_ylabel("risk score")
    ax.set_ylim(0, 100)
    ax.legend(frameon=False, fontsize=7.5, ncol=3, loc="upper left")
    save(fig, "fig_experiment5_context_pairs.png")


def experiment6() -> None:
    rows = read_csv("2026-10-08-phase5-scoring/experiment6_compound_ladder.csv")
    steps = [r["step"] for r in rows]
    fig, ax = plt.subplots(figsize=(6.4, 3.0))
    ax.plot(range(len(rows)), [float(r["context_score"]) for r in rows], "o-", color=BLUE,
            label="Context-aware (ctx-1.0)")
    ax.plot(range(len(rows)), [float(r["baseline_score"]) for r in rows], "s--", color=GREY,
            label="Baseline")
    for i, r in enumerate(rows):
        ax.annotate(r["context_score"], (i, float(r["context_score"])), textcoords="offset points",
                    xytext=(0, 6), ha="center", fontsize=8)
    for y in (25, 50, 75):
        ax.axhline(y, color="#bbbbbb", lw=0.6, ls=":")
    ax.set_xticks(range(len(rows)), [s.replace(", ", ",\n") for s in steps], fontsize=7)
    ax.set_ylim(0, 100)
    ax.set_ylabel("risk score")
    ax.legend(frameon=False, fontsize=8)
    save(fig, "fig_experiment6_compound.png")


WEIGHTS = {"privilege_severity": 0.30, "exposure_severity": 0.20, "asset_sensitivity": 0.20,
           "scope_severity": 0.15, "identity_risk": 0.10, "contextual_factor": 0.05}


def components() -> None:
    rows = read_csv("2026-10-08-phase5-scoring/scenario_scores.csv")
    seen, uniq = set(), []
    for r in rows:  # one bar per scenario (the score describes the grant, not the rule)
        if r["scenario"] not in seen:
            seen.add(r["scenario"])
            uniq.append(r)
    colors = ["#1f4e79", "#2e75b6", "#9dc3e6", "#c55a11", "#f4b183", "#a5a5a5"]
    fig, ax = plt.subplots(figsize=(7.2, 3.4))
    bottom = [0.0] * len(uniq)
    for (comp, w), c in zip(WEIGHTS.items(), colors):
        vals = [float(r[comp]) * w for r in uniq]
        ax.bar(range(len(uniq)), vals, bottom=bottom, color=c,
               label=f"{comp.replace('_', ' ')} (w={w})")
        bottom = [b + v for b, v in zip(bottom, vals)]
    ax.set_xticks(range(len(uniq)), [r["scenario"].replace("_", "\n", 1) for r in uniq],
                  fontsize=6.5)
    ax.set_ylabel("contribution (points)")
    ax.set_ylim(0, 100)
    ax.legend(frameon=False, fontsize=6.5, ncol=3, loc="upper left")
    save(fig, "fig_component_contributions.png")


def sensitivity() -> None:
    rows = read_csv("2026-10-08-phase5-scoring/sensitivity_analysis.csv")
    labels = [f"{r['weight'].replace('_severity', '').replace('_', ' ')} ×{r['factor']}"
              for r in rows]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.2, 3.2), sharey=True)
    y = range(len(rows))
    a1.barh(y, [float(r["max_abs_score_change"]) for r in rows], color=ORANGE)
    a1.set_xlabel("max |score change| (points)")
    a1.set_yticks(list(y), labels, fontsize=7)
    a1.invert_yaxis()
    a2.barh(y, [float(r["kendall_tau_vs_default"]) for r in rows], color=BLUE)
    a2.set_xlim(0.8, 1.0)
    a2.set_xlabel("Kendall's τ vs default ranking")
    save(fig, "fig_sensitivity.png")


def remediation_latency() -> None:
    data = json.loads((RESULTS / "2026-10-29-phase9-remediation/execute-161428.json")
                      .read_text(encoding="utf-8"))
    t = {k: datetime.fromisoformat(v) for k, v in data["timestamps"].items()}
    order = [
        ("Detection (event → proposal)", "event_time", "proposed (detected)", BLUE),
        ("Dry run", "proposed (detected)", "dry_run_at", "#2e75b6"),
        ("Human approval", "dry_run_at", "approved_at", GREY),
        ("Execution", "approved_at", "executed_at", ORANGE),
        ("Verification", "executed_at", "verified_at", "#548235"),
    ]
    fig, ax = plt.subplots(figsize=(6.4, 1.6))
    left = 0.0
    for name, a, b, c in order:
        d = (t[b] - t[a]).total_seconds()
        ax.barh(0, d, left=left, color=c, label=f"{name}: {d:.2f} s")
        left += d
    ax.set_yticks([])
    ax.set_xlabel(f"seconds since misconfiguration (total {left:.2f} s to verified secure state)")
    ax.legend(frameon=False, fontsize=8.5, ncol=2, loc="upper center", bbox_to_anchor=(0.5, -0.5))
    save(fig, "fig_remediation_latency.png")


P12 = "2026-11-28-phase12-experiments"
EXP_LABELS = {"exp1": "1\nOwner", "exp2": "2\nEditor", "exp3": "3\nbucket",
              "exp4": "4\nkey", "exp5-development": "5\ndev", "exp5-production": "5\nprod"}


def p12_detection() -> None:
    if not (RESULTS / P12 / "latency_runs.csv").exists():
        return
    rows = [r for r in read_csv(f"{P12}/latency_runs.csv") if r["finding_recorded_s"]]
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 3.2), sharey=True)
    for ax, phase, title in zip(axes, ("detected", "resolved"),
                                ("event → finding OPEN/REOPENED", "revert event → finding RESOLVED")):
        exps = [e for e in EXP_LABELS if any(r["experiment"] == e and r["phase"] == phase for r in rows)]
        data = [[float(r["finding_recorded_s"]) for r in rows
                 if r["experiment"] == e and r["phase"] == phase] for e in exps]
        ax.boxplot(data, widths=0.5, medianprops={"color": ORANGE}, flierprops={"markersize": 3})
        for i, d in enumerate(data, 1):
            ax.scatter([i + (k % 5 - 2) * 0.04 for k in range(len(d))], d, s=6, color=BLUE,
                       alpha=0.6, zorder=3)
        ax.set_xticks(range(1, len(exps) + 1), [f"{EXP_LABELS[e]}\nn={len(d)}"
                                                for e, d in zip(exps, data)], fontsize=7)
        ax.set_title(title, fontsize=9)
    axes[0].set_ylabel("seconds (server-side timestamps)")
    save(fig, "fig_p12_detection_latency.png")


def p12_h1() -> None:
    f = RESULTS / P12 / "summary.json"
    if not f.exists():
        return
    h = json.loads(f.read_text(encoding="utf-8"))["h1"]
    labels = ["Event-driven\n(observed)", "Hourly scan\n(observed scan time)"]
    med = [h["event_driven_detect_median_s"], h["periodic_expected_s"]]
    p95 = [h["event_driven_detect_p95_s"], h["periodic_p95_s"]]
    fig, ax = plt.subplots(figsize=(6.0, 2.8))
    x = range(2)
    ax.bar([i - 0.18 for i in x], med, 0.36, color=BLUE, label="median / expected")
    ax.bar([i + 0.18 for i in x], p95, 0.36, color=ORANGE, label="p95")
    for i in x:
        ax.text(i - 0.18, med[i] * 1.15, f"{med[i]:.0f} s", ha="center", fontsize=8)
        ax.text(i + 0.18, p95[i] * 1.15, f"{p95[i]:.0f} s", ha="center", fontsize=8)
    ax.set_yscale("log")
    ax.set_ylim(1, 20000)
    ax.set_xticks(list(x), labels)
    ax.set_ylabel("time to detection (s, log scale)")
    ax.legend(frameon=False, fontsize=8)
    save(fig, "fig_p12_h1_comparison.png")


def p12_remediation() -> None:
    if not (RESULTS / P12 / "remediation_runs.csv").exists():
        return
    rows = read_csv(f"{P12}/remediation_runs.csv")
    steps = [("detection (event -> proposal)", "Detection"), ("dry run (proposal -> dry run)", "Dry run"),
             ("human_approval_s", "Approval"), ("remediation (approval -> executed)", "Execution"),
             ("verification (executed -> verified)", "Verification"),
             ("event -> verified secure state", "Total")]
    data = [[float(r[k]) for r in rows if r.get(k)] for k, _ in steps]
    fig, ax = plt.subplots(figsize=(6.4, 3.0))
    ax.boxplot(data, widths=0.5, medianprops={"color": ORANGE})
    ax.set_xticks(range(1, len(steps) + 1), [f"{n}\nn={len(d)}" for (_, n), d in zip(steps, data)],
                  fontsize=8)
    ax.set_ylabel("seconds")
    save(fig, "fig_p12_remediation_steps.png")


def p12_refinements() -> None:
    f = RESULTS / P12 / "refinement_summary.json"
    if not f.exists():
        return
    s = json.loads(f.read_text(encoding="utf-8"))
    names = list(s)
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.2, 2.8))
    a1.bar(range(len(names)), [s[n]["storage002_score"] for n in names],
           color=[GREY] + [BLUE] * (len(names) - 1))
    a1.axhline(75, color=ORANGE, ls="--", lw=1, label="CRITICAL band")
    a1.set_ylim(0, 100)
    a1.set_title("STORAGE-002 score", fontsize=9)
    a1.legend(frameon=False, fontsize=7)
    a2.bar(range(len(names)), [s[n]["others_mean_abs_delta"] for n in names], color=ORANGE)
    a2.set_title("mean |Δ| on all other findings", fontsize=9)
    for ax in (a1, a2):
        ax.set_xticks(range(len(names)), [n.replace(" ", "\n", 1) for n in names], fontsize=7)
    save(fig, "fig_p12_refinements.png")


P10 = "2026-11-29-phase10-benchmark"


def p10_throughput() -> None:
    if not (RESULTS / P10 / "lab_by_run.csv").exists():
        return
    lab = [r for r in read_csv(f"{P10}/lab_by_run.csv") if r["workload"] == "unique"]
    loc = read_csv(f"{P10}/local_by_size.csv")
    sizes = [int(r["size"]) for r in lab]
    labels = [f"{s:,}" for s in sizes]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.2, 2.9))
    x = range(len(sizes))
    lab_tp = [float(r["throughput_ev_s"]) for r in lab]
    loc_tp = [float(r["throughput_ev_s_median"]) for r in loc]
    a1.bar([i - 0.2 for i in x], lab_tp, 0.4, color=BLUE, label="lab (deployed, 3 instances max)")
    a1.bar([i + 0.2 for i in x], loc_tp, 0.4, color=GREY, label="local (1 worker, no I/O)")
    for i in x:
        a1.text(i - 0.2, lab_tp[i] + 4, f"{lab_tp[i]:.0f}", ha="center", fontsize=7)
    a1.set_xticks(list(x), labels)
    a1.set_xlabel("batch size (events)")
    a1.set_ylabel("throughput (events/s)")
    a1.set_title("(a) Throughput", fontsize=10)
    a1.legend(frameon=False, fontsize=7, loc="upper left")
    a1.set_ylim(0, max(loc_tp) * 1.35)
    p50 = [float(r["latency_s_p50"]) for r in lab]
    p95 = [float(r["latency_s_p95"]) for r in lab]
    a2.plot(list(x), p50, "o-", color=BLUE, label="p50")
    a2.plot(list(x), p95, "s--", color=ORANGE, label="p95")
    a2.set_yscale("log")
    a2.set_xticks(list(x), labels)
    a2.set_xlabel("batch size (events)")
    a2.set_ylabel("publish → processed (s, log)")
    a2.set_title("(b) Lab latency", fontsize=10)
    a2.legend(frameon=False, fontsize=8)
    fig.tight_layout()
    save(fig, "fig_p10_throughput_latency.png")


def p10_responses() -> None:
    if not (RESULTS / P10 / "lab_by_run.csv").exists():
        return
    rows = read_csv(f"{P10}/lab_by_run.csv")
    labels = [f"{int(r['size']):,}" + ("\nrepeat" if r["workload"] == "repeat" else "") for r in rows]
    parts = [("http_2xx", "200 processed / duplicate", BLUE), ("http_409", "409 in progress", GREY),
             ("http_429", "429 no instance", ORANGE), ("http_5xx", "500 (aborted / contention)",
                                                       "#a50021")]
    fig, ax = plt.subplots(figsize=(7.0, 2.9))
    x = range(len(rows))
    bottom = [0.0] * len(rows)
    for key, label, color in parts:
        vals = [float(r[key]) / float(r["messages"]) for r in rows]
        ax.bar(list(x), vals, 0.6, bottom=bottom, color=color, label=label)
        bottom = [b + v for b, v in zip(bottom, vals, strict=True)]
    for i, r in enumerate(rows):
        dl = float(r["dead_lettered"])
        if dl:
            ax.text(i, bottom[i] + 0.05, f"{dl:.0f} dead-\nlettered", ha="center", fontsize=7)
    ax.set_xticks(list(x), labels)
    ax.set_xlabel("batch size (events)")
    ax.set_ylabel("push requests per message")
    ax.legend(frameon=False, fontsize=7, ncol=2, loc="upper left")
    ax.set_ylim(0, max(bottom) * 1.35)
    save(fig, "fig_p10_responses.png")


P13Q = "2026-11-29-phase13-detection-quality"
P4 = "2026-10-08-phase4-rules"


def alert_latency() -> None:
    """Event -> alert sent (e-mail), Phase 12 alert_history (observed)."""
    if not (RESULTS / P12 / "alerts.csv").exists():
        return
    rows = read_csv(f"{P12}/alerts.csv")
    sent = sorted(float(r["alert_latency_s"]) for r in rows if r["status"] == "SENT")
    suppressed = sum(r["status"] == "SUPPRESSED" for r in rows)
    fig, ax = plt.subplots(figsize=(6.0, 2.8))
    ax.step(sent, [(i + 1) / len(sent) for i in range(len(sent))], where="post", color=BLUE)
    ax.scatter(sent, [(i + 1) / len(sent) for i in range(len(sent))], s=12, color=BLUE, zorder=3)
    med = statistics.median(sent)
    ax.axvline(med, color=ORANGE, ls="--", lw=1)
    ax.text(med, 0.05, f" median {med:.2f} s", color=ORANGE, fontsize=8)
    ax.set_xlabel("event time → alert sent (s, server-side timestamps)")
    ax.set_ylabel("cumulative share")
    ax.set_ylim(0, 1.05)
    ax.set_title(f"Alert latency, e-mail (n = {len(sent)} sent; {suppressed} suppressed by cooldown)",
                 fontsize=9)
    save(fig, "fig_alert_latency.png")


def detection_quality() -> None:
    """TP / FP / FN per rule: synthetic scenarios (Phase 4) and real lab events (Phase 12)."""
    syn_f, lab_f = RESULTS / P4 / "synthetic" / "detection_by_rule.csv", RESULTS / P13Q / "lab_detection_by_rule.csv"
    if not (syn_f.exists() and lab_f.exists()):
        return
    sets = [("synthetic scenarios (Phase 4)", read_csv(f"{P4}/synthetic/detection_by_rule.csv")),
            ("real lab events (Phase 12)", read_csv(f"{P13Q}/lab_detection_by_rule.csv"))]
    fig, axes = plt.subplots(1, 2, figsize=(7.4, 3.0), sharey=False)
    for ax, (title, rows) in zip(axes, sets):
        rules = [r["rule_id"] for r in rows]
        x = range(len(rules))
        w = 0.27
        for k, (key, color, label) in enumerate(
                [("tp", BLUE, "TP"), ("fp", ORANGE, "FP"), ("fn", GREY, "FN")]):
            vals = [int(r[key]) for r in rows]
            ax.bar([i + (k - 1) * w for i in x], vals, w, color=color, label=label)
        f1 = sorted({float(r["f1"]) for r in rows})
        f1_text = f"F1 = {f1[0]:.2f} for every rule" if len(f1) == 1 else \
            f"F1 {f1[0]:.2f}–{f1[-1]:.2f}"
        fps = sum(int(r["fp"]) for r in rows)
        fns = sum(int(r["fn"]) for r in rows)
        ax.set_xticks(list(x), rules, rotation=45, ha="right", fontsize=7)
        ax.set_title(f"{title}\n{f1_text}; FP = {fps}, FN = {fns}", fontsize=9)
        ax.set_ylabel("count")
    axes[0].legend(fontsize=7, frameon=False)
    save(fig, "fig_detection_quality.png")


def main() -> None:
    alert_latency()
    detection_quality()
    p10_throughput()
    p10_responses()
    p12_detection()
    p12_h1()
    p12_remediation()
    p12_refinements()
    architecture()
    remediation_flow()
    ingestion_latency()
    baseline_vs_context()
    experiment5()
    experiment6()
    components()
    sensitivity()
    remediation_latency()


if __name__ == "__main__":
    main()
