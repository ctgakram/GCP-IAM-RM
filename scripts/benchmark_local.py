"""Phase 10: in-process throughput benchmark of the analyzer (brief section 36), no cloud.

Pushes synthetic batches (100 / 500 / 1,000 / 5,000 / 10,000 events by default) through the
analyzer's real HTTP push endpoint (FastAPI TestClient) with the full processing path:
decode -> dedup -> context -> rules -> risk -> findings -> alert policy -> remediation policy.
Stores are in memory and nothing leaves the laptop (APP_ENV=local), so the numbers show the
CPU cost of the analyzer code on one worker, without network or database latency. Logs are
still formatted (as in the service) but written to a null stream.

Measured per batch: wall time, throughput, per-message latency distribution, HTTP status
counts (error rate), duplicates acknowledged, findings created, process CPU time.

Usage (from the repository root, backend virtualenv):
  python scripts/benchmark_local.py --out experiments/results/<dir> [--sizes 100 500]
      [--workload unique|repeat] [--duplicate-rate 0.05] [--repeats 3]
"""

from __future__ import annotations

import argparse
import base64
import csv
import json
import logging
import os
import platform
import statistics
import sys
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

PROJECT = "mcs-capstone-511004"
for k, v in {"APP_ENV": "local", "GCP_PROJECT_ID": PROJECT, "GCP_PROJECT_NUMBER": "416553306514",
             "LOG_LEVEL": "INFO", "REMEDIATION_ENABLED": "false", "DRY_RUN": "true"}.items():
    os.environ[k] = v
for k in ("FIRESTORE_EMULATOR_HOST", "PUBSUB_EMULATOR_HOST"):
    os.environ.pop(k, None)

import analyzer.main as analyzer
from common.config import get_settings
from fastapi.testclient import TestClient
from synthetic.scenarios import ScenarioContext
from synthetic.workload import build_batch

SIZES = [100, 500, 1000, 5000, 10000]


def envelope(event, message_id: str, attempt: int = 1) -> dict:
    return {
        "message": {
            "data": base64.b64encode(event.model_dump_json().encode()).decode(),
            "messageId": message_id,
            "publishTime": datetime.now(UTC).isoformat(),
            "attributes": {"source": "SYNTHETIC"},
        },
        "subscription": f"projects/{PROJECT}/subscriptions/security-events-analyzer",
        "deliveryAttempt": attempt,
    }


def steady_cpu() -> str:
    """Keep the CPU speed steady on Windows laptops.

    Windows power throttling (EcoQoS) moves a busy background process to efficiency cores a
    few seconds after it starts; this made throughput drop ~2.4x mid-run (Phase 10, D80).
    Disable it for this process and raise the priority. No effect on other platforms.
    """
    if sys.platform != "win32":
        return "not windows (unchanged)"
    import ctypes
    from ctypes import wintypes

    class PowerThrottling(ctypes.Structure):
        _fields_ = [("Version", wintypes.ULONG), ("ControlMask", wintypes.ULONG),
                    ("StateMask", wintypes.ULONG)]

    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.GetCurrentProcess.restype = wintypes.HANDLE
    k.SetPriorityClass.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k.SetProcessInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                        wintypes.DWORD]
    high = k.SetPriorityClass(k.GetCurrentProcess(), 0x80)  # HIGH_PRIORITY_CLASS
    state = PowerThrottling(1, 1, 0)  # EXECUTION_SPEED controlled, never throttled
    off = k.SetProcessInformation(k.GetCurrentProcess(), 4, ctypes.byref(state),
                                  ctypes.sizeof(state))  # 4 = ProcessPowerThrottling
    return f"power throttling off: {bool(off)}, high priority: {bool(high)}"


def pct(values: list[float], p: float) -> float:
    """Nearest-rank percentile (same definition as analyze_phase12.py)."""
    s = sorted(values)
    return s[max(0, min(len(s) - 1, -(-len(s) * p // 100) - 1))] if s else float("nan")


def run_batch(size: int, run_id: str, workload: str, dup_rate: float) -> tuple[dict, list[dict]]:
    get_settings.cache_clear()
    analyzer.get_processor.cache_clear()  # fresh in-memory stores for every batch
    analyzer.get_alert_manager.cache_clear()
    processor = analyzer.get_processor()
    findings_store = next(s for s in processor._sinks if hasattr(s, "_store"))._store
    client = TestClient(analyzer.app)

    batch = build_batch(size, run_id, ScenarioContext(project_id=PROJECT), workload, dup_rate)
    messages = [(b, 1) for b in batch] + [(b, 2) for b in batch if b.duplicate]
    status, outcome, lat = Counter(), Counter(), []
    rows = []
    cpu0, t0 = time.process_time(), time.perf_counter()
    for n, (b, copy) in enumerate(messages):
        s = time.perf_counter()
        r = client.post("/", json=envelope(b.event, f"{run_id}-{n}"))
        ms = (time.perf_counter() - s) * 1000
        lat.append(ms)
        status[r.status_code] += 1
        body = r.json() if r.status_code == 200 else {}
        outcome[body.get("status", f"http_{r.status_code}")] += 1
        rows.append({"size": size, "run_id": run_id, "message": n, "event_id": b.event.event_id,
                     "scenario": b.scenario, "copy": copy, "status_code": r.status_code,
                     "outcome": body.get("status", ""), "latency_ms": round(ms, 3)})
    wall = time.perf_counter() - t0
    cpu = time.process_time() - cpu0
    errors = sum(v for k, v in status.items() if k != 200)
    summary = {
        "size": size, "run_id": run_id, "workload": workload, "duplicate_rate": dup_rate,
        "messages": len(messages), "processed": outcome["processed"],
        "duplicates_acknowledged": outcome["duplicate"], "duplicates_sent": len(messages) - size,
        "errors": errors, "error_rate": round(errors / len(messages), 6),
        "findings": len(findings_store.findings),
        "wall_s": round(wall, 3), "cpu_s": round(cpu, 3),
        "throughput_msg_per_s": round(len(messages) / wall, 1),
        "throughput_events_per_s": round(size / wall, 1),
        "latency_ms_mean": round(statistics.fmean(lat), 3),
        "latency_ms_p50": round(pct(lat, 50), 3), "latency_ms_p95": round(pct(lat, 95), 3),
        "latency_ms_p99": round(pct(lat, 99), 3), "latency_ms_max": round(max(lat), 3),
    }
    return summary, rows


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--out", required=True)
    p.add_argument("--sizes", type=int, nargs="+", default=SIZES)
    p.add_argument("--workload", choices=["unique", "repeat"], default="unique")
    p.add_argument("--duplicate-rate", type=float, default=0.05)
    p.add_argument("--repeats", type=int, default=3)
    p.add_argument("--allow-throttling", action="store_true",
                   help="keep Windows power throttling (default: disabled for steady CPU speed)")
    a = p.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    cpu_mode = "default" if a.allow_throttling else steady_cpu()

    analyzer.app  # noqa: B018 - logging is configured when the app module is imported
    null = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115 - lives for the whole run
    for h in logging.getLogger().handlers:
        if isinstance(h, logging.StreamHandler):
            h.setStream(null)

    summaries, all_rows = [], []
    for rep in range(1, a.repeats + 1):
        for size in a.sizes:
            run_id = f"L{rep}s{size}"
            s, rows = run_batch(size, run_id, a.workload, a.duplicate_rate)
            s["repeat"] = rep
            summaries.append(s)
            all_rows += rows
            print(f"rep {rep} size {size:>6}: {s['throughput_events_per_s']:>8} ev/s  "
                  f"p50 {s['latency_ms_p50']} ms  p95 {s['latency_ms_p95']} ms  "
                  f"errors {s['errors']}  dup acked {s['duplicates_acknowledged']}/"
                  f"{s['duplicates_sent']}  findings {s['findings']}", file=sys.stderr)

    with (out / "local_summary.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(summaries[0]))
        w.writeheader()
        w.writerows(summaries)
    with (out / "local_latency.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(all_rows[0]))
        w.writeheader()
        w.writerows(all_rows)
    meta = {"started": datetime.now(UTC).isoformat(), "python": sys.version.split()[0],
            "platform": platform.platform(), "processor": platform.processor(),
            "cpu_count": os.cpu_count(), "cpu_mode": cpu_mode, "args": vars(a),
            "status": "OBSERVED (in-process, in-memory stores, one worker)"}
    (out / "local_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
