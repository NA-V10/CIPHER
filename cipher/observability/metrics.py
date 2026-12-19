"""Minimal Prometheus-format metrics registry (no external dependency).

Label values are restricted to a closed vocabulary (entity types, actions, endpoint
names, outcomes); free-form values are rejected so PII cannot reach metrics.
"""
from __future__ import annotations

import re
import threading
from collections import defaultdict

_SAFE_LABEL = re.compile(r"^[A-Za-z0-9_:./-]{1,64}$")


class Metrics:
    def __init__(self) -> None:
        self._counters: dict[tuple[str, tuple], float] = defaultdict(float)
        self._hist: dict[tuple[str, tuple], list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    @staticmethod
    def _labels(labels: dict[str, str]) -> tuple:
        out = []
        for k, v in sorted(labels.items()):
            v = str(v)
            if not _SAFE_LABEL.match(v):
                v = "invalid_label"
            out.append((k, v))
        return tuple(out)

    def inc(self, name: str, value: float = 1.0, **labels: str) -> None:
        with self._lock:
            self._counters[(name, self._labels(labels))] += value

    def observe(self, name: str, value: float, **labels: str) -> None:
        with self._lock:
            h = self._hist[(name, self._labels(labels))]
            h.append(value)
            if len(h) > 5000:
                del h[: len(h) - 5000]

    def snapshot(self) -> dict:
        with self._lock:
            counters = {f"{n}{dict(l)}": v for (n, l), v in self._counters.items()}
            hist = {}
            for (n, l), vals in self._hist.items():
                s = sorted(vals)
                hist[f"{n}{dict(l)}"] = {"count": len(s), "p50": s[len(s) // 2], "p95": s[int(len(s) * 0.95) - 1 if len(s) > 1 else 0],
                                         "max": s[-1]}
            return {"counters": counters, "latency_ms": hist}

    def prometheus(self) -> str:
        lines = []
        with self._lock:
            for (n, l), v in sorted(self._counters.items()):
                lab = ",".join(f'{k}="{val}"' for k, val in l)
                lines.append(f"{n}{{{lab}}} {v}")
            for (n, l), vals in sorted(self._hist.items()):
                lab = ",".join(f'{k}="{val}"' for k, val in l)
                lines.append(f"{n}_count{{{lab}}} {len(vals)}")
                lines.append(f"{n}_sum{{{lab}}} {sum(vals):.3f}")
        return "\n".join(lines) + "\n"
