"""Fusion-weight tuning on a *development* corpus: ``python -m bench.tune [--seed 7]``.

Uses a different seed from the evaluation run (42) so the reported evaluation is not
tuned on its own test queries. Writes ``bench/results/tuned_weights.json``.
"""
from __future__ import annotations

import argparse
import itertools
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench import datasets as ds  # noqa: E402
from bench.metrics import mrr, ndcg_at_k, recall_at_k  # noqa: E402
from bench.run import fresh_container  # noqa: E402
from cipher.security.auth import Principal  # noqa: E402

GRID = {"dense": (0.2, 0.35, 0.5), "bm25": (0.15, 0.25, 0.4), "entity": (0.15, 0.25, 0.4), "graph": (0.0, 0.1)}


def main(argv: list[str] | None = None) -> dict:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--people", type=int, default=30)
    ap.add_argument("--max-queries", type=int, default=80)
    args = ap.parse_args(argv)
    rng = random.Random(args.seed)
    ppl = ds.people(rng, args.people)
    docs, queries = ds.retrieval_corpus(rng, ppl)
    rng.shuffle(queries)
    queries = queries[: args.max_queries]
    c = fresh_container()
    tid = c.create_tenant("tune")
    p = Principal("tune-analyst-key0", tid, ("analyst",))
    m = {}
    for d in docs:
        rec, _ = c.ingestion.ingest(tid, "text", d.text)
        m[rec.id] = d.id
    rows = []
    for dense, bm25, ent, graph in itertools.product(*GRID.values()):
        w = {"dense": dense, "bm25": bm25, "entity": ent, "graph": graph, "metadata": 0.05}
        r5 = mr = nd = 0.0
        for q in queries:
            ranked = [m[x.document_id] for x in c.query.query(p, q.text, k=10, weights=w, generate_answer=False).retrieval.results]
            r5 += recall_at_k(ranked, q.relevant, 5)
            mr += mrr(ranked, q.relevant)
            nd += ndcg_at_k(ranked, q.relevant)
        n = len(queries)
        rows.append({"weights": w, "recall@5": round(r5 / n, 4), "mrr": round(mr / n, 4), "ndcg@10": round(nd / n, 4)})
    rows.sort(key=lambda r: (-r["ndcg@10"], -r["mrr"]))
    out = {"dev_seed": args.seed, "queries": len(queries), "best": rows[0], "top5": rows[:5],
           "default_weights": c.settings.weights,
           "default_rank": next(i for i, r in enumerate(rows, 1)
                                if all(abs(r["weights"][k] - c.settings.weights[k]) < 1e-9 for k in GRID))}
    path = ROOT / "bench" / "results" / "tuned_weights.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2))
    return out


if __name__ == "__main__":
    print(json.dumps(main(), indent=2)[:1500])
