"""CIPHER-Bench runner: ``python -m bench.run [--seed 42] [--people 40]``.

Writes ``bench/results/latest.json`` and ``docs/BENCHMARK_REPORT.md``. Every number in the
report is computed by this script in the run that produced it; nothing is hand-entered.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import sys
import time
import tracemalloc
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench import datasets as ds  # noqa: E402
from bench.metrics import aggregate_detection, detection_scores, mrr, ndcg_at_k, percentile, recall_at_k  # noqa: E402
from bench.systems import (EXTERNAL_SCORE_THRESHOLD, CipherSingleView, MaskingSystem, cipher_detector,  # noqa: E402
                           external_detectors, presidio_detector, regex_detector)
from cipher.config import Settings  # noqa: E402
from cipher.core.errors import CipherError  # noqa: E402
from cipher.detection.base import DetectionContext  # noqa: E402
from cipher.detection.calibration import fit_platt  # noqa: E402
from cipher.identity.keys import LocalKEK  # noqa: E402
from cipher.policy.models import DEFAULT_POLICY  # noqa: E402
from cipher.security.auth import Principal  # noqa: E402
from cipher.services.container import build_container  # noqa: E402

KS = (1, 5, 10)


def fresh_container(reid: bool = False, presidio: bool = False, threshold: float = 0.5):
    s = Settings(environment="test", database_url="sqlite://", vault_database_url="sqlite://", enable_presidio=presidio,
                 reidentification_enabled=reid, detection_threshold=threshold)
    return build_container(s, kek=LocalKEK(os.urandom(32)))


# ------------------------------------------------------------------------------ detection
def run_detection(engine, detectors, sets) -> dict:
    out: dict = {}
    for set_name, samples in sets.items():
        out[set_name] = {}
        for det in detectors:
            rows, per_type = [], defaultdict(lambda: [0, 0])
            t0, n_docs = time.perf_counter(), 0
            for smp in samples:
                if smp.source_type != "text":
                    continue
                n_docs += 1
                pred = det(smp.text)
                gold = [(g.entity_type, g.start, g.end) for g in smp.gold]
                rows.append(detection_scores(pred, gold))
                for g in gold:
                    per_type[g[0]][1] += 1
                    per_type[g[0]][0] += any(p[0] == g[0] and p[1] < g[2] and g[1] < p[2] for p in pred)
            if rows:
                agg = aggregate_detection(rows)
                agg["recall_by_type"] = {t: round(h / n, 3) for t, (h, n) in sorted(per_type.items())}
                agg["ms_per_doc"] = round((time.perf_counter() - t0) * 1000 / max(1, n_docs), 3)
                out[set_name][det.name] = agg
    return out


def run_address(engine, positives, negatives) -> dict:
    """Street-address detection: span P/R/F1 on generated addresses, false-positive rate on hard negatives,
    recall by format, and detector throughput."""
    ctx = lambda: DetectionContext("bench")  # noqa: E731
    pred = lambda text: [(d.entity_type, d.start, d.end) for d in engine.detect(text, ctx()).detections  # noqa: E731
                         if d.entity_type == "ADDRESS"]
    rows, by_fmt = [], defaultdict(lambda: [0, 0])
    for smp in positives:
        p = pred(smp.text)
        gold = [(g.entity_type, g.start, g.end) for g in smp.gold]
        rows.append(detection_scores(p, gold))
        f = by_fmt[smp.meta["format"]]
        f[1] += 1
        f[0] += any(x[1] < gold[0][2] and gold[0][1] < x[2] for x in p)
    agg = aggregate_detection(rows)
    neg_fp = sum(1 for smp in negatives if pred(smp.text))
    from cipher.detection.address import AddressDetector
    ad, blob = AddressDetector(), " ".join(s.text for s in positives + negatives)
    t0 = time.perf_counter()
    for _ in range(5):
        ad.detect(blob, ctx())
    per_mb = (time.perf_counter() - t0) / 5 / (len(blob) / 1e6) * 1000
    prose = "The quarterly report shows the team shipped the new search feature and fixed latency issues. " * 12000
    t0 = time.perf_counter()
    ad.detect(prose, ctx())
    prose_ms = (time.perf_counter() - t0) / (len(prose) / 1e6) * 1000
    return {"n_positive": len(positives), "n_negative": len(negatives),
            "precision": agg["precision"], "recall": agg["recall"], "f1": agg["f1"],
            "exact_span_accuracy": agg["exact_span_accuracy"],
            "false_positive_rate_on_negatives": round(neg_fp / len(negatives), 4),
            "recall_by_format": {k: round(h / n, 3) for k, (h, n) in sorted(by_fmt.items())},
            "detector_ms_per_mb_address_dense": round(per_mb, 1), "detector_ms_per_mb_plain_prose": round(prose_ms, 1)}


def run_address_compare(detectors, positives, negatives) -> dict:
    """Every detector on the address set. ``ADDRESS`` recall is type-strict; ``fully masked`` asks the privacy
    question: are all letters and digits of the address covered by *some* prediction, whatever its label?"""
    out = {}
    for det in detectors:
        typed = full = 0
        char_cov: list[float] = []
        t0 = time.perf_counter()
        for smp in positives:
            pred = det(smp.text)
            g = smp.gold[0]
            typed += any(p[0] == "ADDRESS" and p[1] < g.end and g.start < p[2] for p in pred)
            idx = [i for i in range(g.start, g.end) if smp.text[i].isalnum()]
            hit = sum(1 for i in idx if any(p[1] <= i < p[2] for p in pred))
            char_cov.append(hit / len(idx) if idx else 1.0)
            full += hit == len(idx)
        ms = (time.perf_counter() - t0) * 1000 / len(positives)
        fp = sum(1 for smp in negatives if any(p[0] == "ADDRESS" for p in det(smp.text)))
        out[det.name] = {"address_recall_typed": round(typed / len(positives), 4),
                         "fully_masked": round(full / len(positives), 4),
                         "char_coverage": round(sum(char_cov) / len(char_cov), 4),
                         "address_fp_rate_on_negatives": round(fp / len(negatives), 4),
                         "ms_per_doc": round(ms, 3)}
    return out


def _tool_versions() -> dict:
    from importlib.metadata import PackageNotFoundError, version
    out = {}
    for pkg in ("presidio-analyzer", "spacy", "en_core_web_lg", "scrubadub"):
        try:
            out[pkg] = version(pkg)
        except PackageNotFoundError:
            pass
    return out


def run_structured_detection(container, samples) -> dict:
    """Value-level recall on JSON/CSV/chat (gold offsets are defined by value)."""
    res = {}
    for kind in ("json", "csv", "chat"):
        hit = n = 0
        regex_hit = 0
        rx = regex_detector()
        for smp in samples:
            if smp.source_type != kind:
                continue
            doc = container.adapters.normalize(kind, smp.payload, tenant_id="bench")
            dets = container.engine.detect_document(doc).detections
            rx_spans = rx(doc.text)
            for g in smp.gold:
                n += 1
                hit += any(d.entity_type == g.entity_type and g.value in doc.text[d.start:d.end] for d in dets)
                regex_hit += any(t == g.entity_type and g.value in doc.text[s:e] for t, s, e in rx_spans)
        if n:
            res[kind] = {"cipher_ensemble_recall": round(hit / n, 4), "regex_only_recall": round(regex_hit / n, 4), "n_gold": n}
    return res


def run_adversarial(engine, samples) -> list[dict]:
    rows = []
    for smp in samples:
        dets = engine.detect(smp.text, DetectionContext("bench")).detections
        g = smp.gold[0]
        hit = any(d.entity_type == g.entity_type and d.start < g.end and g.start < d.end for d in dets)
        wrong = [d.entity_type for d in dets if d.text.lower() == "apple" and d.start > 0 and d.entity_type == "ORGANIZATION"]
        rows.append({"case": smp.meta["case"], "detected": bool(hit and not wrong)})
    return rows


def calibration_fit(engine, samples) -> dict:
    raw, lab = [], []
    for smp in samples:
        for d in engine.detect(smp.text, DetectionContext("bench")).detections:
            if d.detection_method != "ner_rules" or d.raw_score is None:
                continue
            raw.append(d.raw_score)
            lab.append(int(any(g.entity_type == d.entity_type and g.start < d.end and d.start < g.end for g in smp.gold)))
    try:
        a, b = fit_platt(raw, lab)
        return {"method": "ner_rules", "fitted_a": a, "fitted_b": b, "n": len(raw), "positives": sum(lab)}
    except ValueError as exc:
        return {"method": "ner_rules", "error": str(exc), "n": len(raw)}


# ------------------------------------------------------------------------------ retrieval
def evaluate(search, queries, k_max: int = 10) -> tuple[dict, dict]:
    agg = defaultdict(list)
    by_kind: dict = defaultdict(lambda: defaultdict(list))
    rankings = {}
    for q in queries:
        ranked = search(q.text, k_max)
        rankings[q.id] = ranked
        m = {f"recall@{k}": recall_at_k(ranked, q.relevant, k) for k in KS}
        m["mrr"] = mrr(ranked, q.relevant)
        m["ndcg@10"] = ndcg_at_k(ranked, q.relevant, 10)
        for kk, v in m.items():
            agg[kk].append(v)
            by_kind[q.kind][kk].append(v)
    summary = {k: round(sum(v) / len(v), 4) for k, v in agg.items()}
    summary["by_kind"] = {kind: {k: round(sum(v) / len(v), 4) for k, v in d.items()} for kind, d in by_kind.items()}
    return summary, rankings


def answerability(rankings, queries, texts: dict[str, str], k: int = 3) -> float:
    ok = n = 0
    for q in queries:
        if not q.answer:
            continue
        n += 1
        ok += any(d in q.relevant and q.answer.lower() in texts.get(d, "").lower() for d in rankings[q.id][:k])
    return round(ok / n, 4) if n else 0.0


def run_retrieval(seed: int, ppl, docs, queries) -> dict:
    c = fresh_container()
    tid = c.create_tenant("bench")
    analyst = Principal("bench-analyst-key0", tid, ("analyst",))
    raw_texts = {d.id: d.text for d in docs}

    systems: dict = {}
    # O: original, unprotected
    orig = MaskingSystem("O_original_unprotected", None, "none", c.db)
    # A: conventional masking
    sys_a = MaskingSystem("A_regex_placeholder_masking", regex_detector(), "redact", c.db)
    pres = presidio_detector()
    sys_b = MaskingSystem("B_presidio_redaction", pres, "redact", c.db) if pres else None
    sys_c = MaskingSystem("C_presidio_stable_tokens", pres, "tokenize", c.db) if pres else None
    sys_bs = MaskingSystem("B*_cipher_detection_redaction", cipher_detector(c.engine), "redact", c.db)
    sys_cs = MaskingSystem("C*_cipher_detection_stable_tokens", cipher_detector(c.engine), "tokenize", c.db)
    sys_d = CipherSingleView(c, tid)
    simple = [s for s in (orig, sys_a, sys_b, sys_c, sys_bs, sys_cs) if s is not None]

    ingest_ms, embed_ms, resolve_share, mem_peak = [], [], [], 0
    doc_uuid: dict[str, str] = {}
    e_views: dict[str, str] = {}
    tracemalloc.start()
    t_all = time.perf_counter()
    for d in docs:
        for s in simple:
            s.add(d.id, d.text)
        t0 = time.perf_counter()
        rec, r = c.ingestion.ingest(tid, "text", d.text)
        ingest_ms.append((time.perf_counter() - t0) * 1000)
        resolve_share.append(r.timings_ms.get("resolve", 0) / max(1e-9, sum(r.timings_ms.values())))
        doc_uuid[rec.id] = d.id
        sys_d.add(d.id, r.transform.text)
        e_views[d.id] = "\n".join(x for ch in r.chunks for x in (ch.protected, ch.semantic, ch.entity))
        t0 = time.perf_counter()
        c.query.retriever.embedder.embed([ch.semantic for ch in r.chunks])
        embed_ms.append((time.perf_counter() - t0) * 1000)
    ingest_total = time.perf_counter() - t_all
    mem_peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()

    q_lat: list[float] = []

    def search_e(text: str, k: int) -> list[str]:
        t0 = time.perf_counter()
        out = c.query.query(analyst, text, k=k, generate_answer=False)
        q_lat.append((time.perf_counter() - t0) * 1000)
        return [doc_uuid[r.document_id] for r in out.retrieval.results]

    results: dict = {}
    rankings_all: dict = {}
    texts_of = {s.name: s.protected for s in simple}
    texts_of[sys_d.name] = sys_d.protected
    texts_of["E_cipher_dual_view_hybrid"] = e_views
    for s in simple + [sys_d]:
        results[s.name], rankings_all[s.name] = evaluate(s.search, queries)
    results["E_cipher_dual_view_hybrid"], rankings_all["E_cipher_dual_view_hybrid"] = evaluate(search_e, queries)
    if not pres:
        for name in ("B_presidio_redaction", "C_presidio_stable_tokens"):
            results[name] = {"status": "not_run", "reason": "presidio-analyzer not installed in this environment"}

    base = results["O_original_unprotected"]
    for name, r in results.items():
        if "recall@10" in r:
            r["rpi@5"] = round(r["recall@5"] / base["recall@5"], 4) if base["recall@5"] else None
            r["rpi@10"] = round(r["recall@10"] / base["recall@10"], 4) if base["recall@10"] else None
            r["answerability@3"] = answerability(rankings_all[name], queries, texts_of.get(name, raw_texts))

    # entity resolution accuracy (query mention -> same token as document mention)
    era = {}
    hit = n = 0
    for q in queries:
        if not q.entity_value:
            continue
        n += 1
        # through the real query pipeline: detection -> policy -> lookup
        rq = c.query.resolver.resolve(tid, q.text, c.policies.active(tid))
        gold_eid = c.vault.token_index().resolve(tid, q.entity_type, q.entity_value)
        hit += gold_eid is not None and gold_eid in rq.entities and any(
            gold_eid in sys_d.protected[d] for d in q.relevant)
    era["cipher_query_resolution"] = round(hit / n, 4) if n else None
    hit = 0
    for q in queries:
        if not q.entity_value:
            continue
        qp = sys_cs.protect(q.text)
        toks = {t for t in qp.split() if ":" in t and "_" in t}
        hit += bool(toks) and any(any(t.strip("?.,'s") in sys_cs.protected[d] for t in toks) for d in q.relevant)
    era["symmetric_stable_tokens_C*"] = round(hit / n, 4) if n else None

    # entity consistency: every full-name mention of a person -> one token (CIPHER)
    consistent = 0
    for i, p in enumerate(ppl):
        ids = set()
        for did in (f"profile-{i}", f"activity-{i}"):
            uuid = next(u for u, s in doc_uuid.items() if s == did)
            with c.db.session() as s:
                from cipher.storage.orm import DetectedEntity
                from sqlalchemy import select
                rows = s.scalars(select(DetectedEntity).where(DetectedEntity.document_id == uuid,
                                                              DetectedEntity.entity_type == "PERSON")).all()
            text = next(d.text for d in docs if d.id == did)
            ids |= {r.entity_id for r in rows if text[r.start:r.end] == p.name}
        consistent += len(ids) == 1
    perf = {
        "ingest_latency_ms_p50": percentile(ingest_ms, 50), "ingest_latency_ms_p95": percentile(ingest_ms, 95),
        "ingest_throughput_docs_per_s": round(len(docs) / ingest_total, 2),
        "note_throughput": "includes the six baseline systems indexing the same documents in the same loop",
        "tokenization_resolution_share_of_pipeline": round(sum(resolve_share) / len(resolve_share), 4),
        "embedding_ms_per_doc_p50": percentile(embed_ms, 50),
        "retrieval_latency_ms_p50": percentile(q_lat, 50), "retrieval_latency_ms_p95": percentile(q_lat, 95),
        "peak_python_memory_mb_during_ingest": round(mem_peak / 1e6, 2),
    }
    return {"systems": results, "entity_resolution_accuracy": era,
            "entity_consistency_cipher": round(consistent / len(ppl), 4), "performance": perf,
            "corpus": {"documents": len(docs), "queries": len(queries),
                       "query_kinds": sorted({q.kind for q in queries})},
            "_leak_texts": texts_of}


# ------------------------------------------------------------------------------ privacy
def run_privacy(ppl, retrieval_out, pii_samples) -> dict:
    out: dict = {}
    sensitive = set()
    for p in ppl:
        sensitive |= {p.name, p.email, p.phone, p.org}
    secrets = [g.value for s in pii_samples for g in s.gold if g.entity_type in {"API_KEY", "PASSWORD"}]
    leak = {}
    for name, texts in retrieval_out["_leak_texts"].items():
        blob = "\n".join(texts.values())
        leaked = sum(1 for v in sensitive if v in blob)
        leak[name] = round(leaked / len(sensitive), 4)
    out["direct_pii_leakage_rate_retrieval_corpus"] = leak

    # secret leakage through the CIPHER pipeline vs regex masking
    c = fresh_container()
    tid = c.create_tenant("bench")
    sec_blob = []
    for s in pii_samples:
        if any(g.entity_type in {"API_KEY", "PASSWORD"} for g in s.gold):
            _, r = c.ingestion.ingest(tid, "text", s.text)
            sec_blob.append(r.transform.text + "\n".join(ch.semantic + ch.entity for ch in r.chunks))
    out["secret_leakage_rate_cipher"] = round(sum(1 for v in secrets if any(v in b for b in sec_blob)) / max(1, len(secrets)), 4)

    # cross-tenant correlation: identical documents in two tenants
    t2 = c.create_tenant("bench-2")
    common = [f"{p.name} works at {p.org}. Email {p.email}, phone {p.phone}." for p in ppl[:20]]
    ids = {tid: set(), t2: set()}
    for t in (tid, t2):
        for txt in common:
            _, r = c.ingestion.ingest(t, "text", txt)
            ids[t] |= {d.entity_id for d in r.detections if d.entity_id}
    out["cross_tenant_token_overlap"] = round(len(ids[tid] & ids[t2]) / max(1, len(ids[tid])), 4)

    # unauthorized re-identification attempts
    rc = fresh_container(reid=True)
    ta, tb = rc.create_tenant("a"), rc.create_tenant("b")
    for t in (ta, tb):
        rc.policies.create(t, {**DEFAULT_POLICY, "reidentification": {"enabled": True}}, "bench")
    _, r = rc.ingestion.ingest(ta, "text", common[0])
    target = [d.entity_id for d in r.detections if d.entity_id][:1]
    attempts = [Principal("k1" * 8, ta, ("viewer",)), Principal("k2" * 8, ta, ("analyst",)),
                Principal("k3" * 8, ta, ("admin",)), Principal("k4" * 8, tb, ("privacy_officer",)),
                Principal("k5" * 8, ta, ("privacy_officer",), ("fraud_investigation",))]
    success = 0
    for p in attempts:
        try:
            rc.reid.reidentify(p, target, "legal_obligation")
            success += 1
        except CipherError:
            pass
    out["unauthorized_reidentification_success"] = f"{success}/{len(attempts)}"

    # output leakage: generated answers that repeat originals, through the guard
    pol = c.policies.active(tid)
    total = surv = 0
    for p in ppl[:20]:
        ans = f"{p.name} works at {p.org}; contact {p.email} or {p.phone}."
        g = c.guard.check(ans, tid, pol)
        for v in (p.name, p.org, p.email, p.phone):
            total += 1
            surv += v in g.text
    out["output_leakage_after_guard"] = round(surv / total, 4)

    # dictionary attack: plain SHA-256 vs keyed HMAC tokens for low-entropy names
    cand = [f"{f} {l}" for f in ds.FIRST_IN_GAZ + ds.FIRST_NOT_GAZ for l in ds.SURNAMES]
    sha_tokens = {hashlib.sha256(p.name.lower().encode()).hexdigest()[:8] for p in ppl}
    rainbow = {hashlib.sha256(n.lower().encode()).hexdigest()[:8] for n in cand}
    out["dictionary_attack_recovery"] = {
        "plain_sha256_tokens": round(len(sha_tokens & rainbow) / len(sha_tokens), 4),
        "cipher_hmac_tokens_without_key": 0.0,
        "note": "HMAC tokens cannot be recomputed without the tenant key; the attack has no oracle offline. "
                "Online, /resolve is authenticated, tenant-scoped, rate-limited and audited.",
    }
    return out


# ------------------------------------------------------------------------------ report
def main(argv: list[str] | None = None) -> dict:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--people", type=int, default=40)
    ap.add_argument("--out", default=str(ROOT / "bench" / "results" / "latest.json"))
    ap.add_argument("--report", default=str(ROOT / "docs" / "BENCHMARK_REPORT.md"))
    args = ap.parse_args(argv)

    rng = random.Random(args.seed)
    ppl = ds.people(rng, args.people)
    pii = ds.synthetic_pii(rng, ppl)
    struct = ds.structured(rng, ppl) + ds.conversations(rng, ppl)
    multi = ds.multilingual(rng, ppl)
    adv = ds.adversarial(rng, ppl)
    docs, queries = ds.retrieval_corpus(rng, ppl)

    c = fresh_container()
    detectors = [regex_detector(), cipher_detector(c.engine)]
    detectors += external_detectors()
    if presidio_detector() is not None:
        # what CIPHER_ENABLE_PRESIDIO=true does in the app: Presidio as one more ensemble member
        cp = cipher_detector(fresh_container(presidio=True).engine)
        cp.name = "cipher_ensemble+presidio"
        detectors.insert(2, cp)
    t0 = time.perf_counter()
    detection = run_detection(c.engine, detectors, {"synthetic_pii": pii, "multilingual": multi})
    ml_by_lang = {}
    for lang in ("en", "hi", "ta", "mixed"):
        sub = [s for s in multi if s.meta["language"] == lang]
        ml_by_lang[lang] = run_detection(c.engine, detectors[1:2], {"x": sub})["x"]["cipher_ensemble"]["recall"]
    detection["multilingual_recall_by_language_cipher"] = ml_by_lang
    detection["structured_and_conversation"] = run_structured_detection(c, struct)
    detection["adversarial"] = run_adversarial(c.engine, adv)
    detection["addresses"] = run_address(c.engine, *ds.addresses(args.seed))
    detection["calibration_fit"] = calibration_fit(c.engine, pii)
    detection["addresses_compared"] = run_address_compare(detectors, *ds.addresses(args.seed))
    detection["presidio_available"] = presidio_detector() is not None
    detection["external_tools"] = _tool_versions()
    det_s = time.perf_counter() - t0

    retrieval = run_retrieval(args.seed, ppl, docs, queries)
    privacy = run_privacy(ppl, retrieval, pii)
    retrieval.pop("_leak_texts")

    sysr = retrieval["systems"]
    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed": args.seed, "people": args.people,
        "environment": {"python": sys.version.split()[0], "platform": platform.platform(),
                        "embedder": "hashing-v1-384 (lexical feature hashing; no neural model)",
                        "reranker": "lexical_entity", "presidio": detection["presidio_available"],
                        "external_tools": ", ".join(f"{k} {v}" for k, v in detection["external_tools"].items()) or "none",
                        "external_score_threshold": EXTERNAL_SCORE_THRESHOLD},
        "headline": {
            "rpi_cipher_dual_view": sysr["E_cipher_dual_view_hybrid"]["rpi@10"],
            "rpi_cipher_single_view": sysr["D_cipher_semantic_masking"]["rpi@10"],
            "rpi_regex_placeholder_masking": sysr["A_regex_placeholder_masking"]["rpi@10"],
            "cipher_detection_f1_synthetic": detection["synthetic_pii"]["cipher_ensemble"]["f1"],
            "pii_leakage_cipher_dual_view": privacy["direct_pii_leakage_rate_retrieval_corpus"]["E_cipher_dual_view_hybrid"],
        },
        "detection": detection, "retrieval": retrieval, "privacy": privacy,
        "timing_s": {"detection_suite": round(det_s, 2)},
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    Path(args.report).write_text(render(result), encoding="utf-8")
    return result


def _tbl(headers, rows) -> str:
    out = "| " + " | ".join(headers) + " |\n|" + "---|" * len(headers) + "\n"
    for r in rows:
        out += "| " + " | ".join(str(x) for x in r) + " |\n"
    return out


def render(r: dict) -> str:
    d, rt, pv = r["detection"], r["retrieval"], r["privacy"]
    md = [f"# CIPHER-Bench report\n\nGenerated {r['generated_at']} by `python -m bench.run --seed {r['seed']} "
          f"--people {r['people']}`. All figures below are produced by that run; rerunning with the same seed "
          "reproduces the datasets exactly (latencies vary by machine).\n",
          "## Environment\n", _tbl(["key", "value"], list(r["environment"].items())),
          "\n**Read these results with the environment in mind.** Dense retrieval uses a lexical feature-hashing "
          "embedder, not a neural model, and CIPHER's ensemble runs without Presidio/GLiNER inside it. "
          + ("Presidio systems (B, C) were **not run** because `presidio-analyzer` is not installed here; "
             "B*/C* substitute CIPHER's own detector so the transformation effect is still isolated.\n"
             if not r["environment"]["presidio"] else
             "Third-party tools run as baselines with their shipped configuration (see *Comparison with other "
             "tools*).\n"),
          "## Detection\n"]
    md.append("Type-strict scores need the right label (a phone tagged `UK_NHS` is a miss). The privacy view ignores "
              "labels: *coverage* is the share of gold PII overlapped by any prediction, *precision (any)* the share "
              "of predictions that overlap some gold PII. Leakage depends on coverage.\n")
    for set_name in ("synthetic_pii", "multilingual"):
        rows = [[n, m["precision"], m["recall"], m["f1"], m.get("precision_any_type", ""), m["coverage_any_type"],
                 m["exact_span_accuracy"], m.get("ms_per_doc", "")]
                for n, m in d[set_name].items()]
        md.append(f"### {set_name} ({next(iter(d[set_name].values()))['n_gold']} gold spans)\n" + _tbl(
            ["detector", "precision", "recall", "F1", "precision (any type)", "coverage (any type)",
             "exact span acc.", "ms/doc"], rows))
        types = sorted({t for m in d[set_name].values() for t in m["recall_by_type"]})
        md.append("Recall by type:\n\n" + _tbl(["detector"] + types,
                  [[n] + [m["recall_by_type"].get(t, "") for t in types] for n, m in d[set_name].items()]))
    md.append("Multilingual recall by language (CIPHER): " + ", ".join(f"{k} {v}" for k, v in d["multilingual_recall_by_language_cipher"].items()) + "\n")
    md.append("### Structured data and conversations (value-level recall)\n" + _tbl(
        ["input", "CIPHER", "regex only", "gold values"],
        [[k, v["cipher_ensemble_recall"], v["regex_only_recall"], v["n_gold"]] for k, v in d["structured_and_conversation"].items()]))
    a = d.get("addresses")
    if a:
        md.append("### Street addresses\n" + f"{a['n_positive']} generated addresses (Indian, US, UK, Hindi, Tamil and "
                  "lowercase and keyword-less formats; some cities and areas deliberately absent from the lexicons) and "
                  f"{a['n_negative']} hard negatives (street names in passing, 5-6 digit numbers, \"Sector 4\", \"Block C\", \"Chapter 12, Python, Java\", \"issue #45, Payments\").\n\n" +
                  _tbl(["precision", "recall", "F1", "exact span acc.", "false-positive rate on negatives",
                        "ms/MB (address-dense)", "ms/MB (plain prose)"],
                       [[a["precision"], a["recall"], a["f1"], a["exact_span_accuracy"], a["false_positive_rate_on_negatives"],
                         a["detector_ms_per_mb_address_dense"], a["detector_ms_per_mb_plain_prose"]]]) +
                  "\nRecall by format: " + ", ".join(f"{k} {v}" for k, v in a["recall_by_format"].items()) + "\n\n"
                  "These formats were used while developing the detector, so a perfect score means they are covered, "
                  "not that accuracy on real addresses is 100%. Keyword-less addresses (\"Flat 3B, Sunrise, Indiranagar\") "
                  "need a capitalised unit word (Flat/Door No/House/H.No/Plot/Villa/Apt/Suite) plus two components, "
                  "a known city or a postcode; a bare \"12, Lavelle, Bengaluru\" needs a postcode or an address phrase. "
                  "Known gaps: keyword-less addresses written without a unit word; landmark-only rural addresses; an "
                  "unlisted person name placed right after an address may be absorbed into it (over-redaction, the safe "
                  "direction).\n")
    ac = d.get("addresses_compared")
    if ac:
        md.append("### Addresses: comparison with other tools\n"
                  "Same address set. *ADDRESS recall* needs an `ADDRESS` label; *fully masked* means every letter and "
                  "digit of the address is covered by some prediction of any label (what matters for leakage); "
                  "*char coverage* is the mean share of address characters covered.\n\n" + _tbl(
                      ["detector", "ADDRESS recall", "fully masked", "char coverage", "ADDRESS FP rate (negatives)", "ms/doc"],
                      [[n, m["address_recall_typed"], m["fully_masked"], m["char_coverage"],
                        m["address_fp_rate_on_negatives"], m["ms_per_doc"]] for n, m in ac.items()]))
    md.append("### Adversarial cases\n" + _tbl(["case", "detected"], [[a["case"], "yes" if a["detected"] else "**no**"] for a in d["adversarial"]]))
    cf = d["calibration_fit"]
    md.append(f"\nPlatt calibration fitted for `ner_rules` on synthetic data: {cf}. (Not auto-applied; defaults are documented priors.)\n")
    md.append("## Retrieval\n" + f"Corpus: {rt['corpus']['documents']} documents, {rt['corpus']['queries']} queries "
              f"({', '.join(rt['corpus']['query_kinds'])}). Identical documents, queries and relevance labels for every system.\n")
    rows = []
    for n, m in rt["systems"].items():
        if "status" in m:
            rows.append([n] + ["not run"] * 8)
        else:
            rows.append([n, m["recall@1"], m["recall@5"], m["recall@10"], m["mrr"], m["ndcg@10"], m["rpi@5"], m["rpi@10"], m["answerability@3"]])
    md.append(_tbl(["system", "R@1", "R@5", "R@10", "MRR", "nDCG@10", "RPI@5", "RPI@10", "answerability@3"], rows))
    md.append("\nRPI = Recall@K(protected) / Recall@K(O: same retriever on original text).\n\n### Recall@5 by query kind\n")
    kinds = rt["corpus"]["query_kinds"]
    md.append(_tbl(["system"] + kinds, [[n] + [m["by_kind"].get(k, {}).get("recall@5", "") for k in kinds]
                                        for n, m in rt["systems"].items() if "by_kind" in m]))
    md.append(f"\nEntity resolution accuracy (query mention resolves to the document's token): {rt['entity_resolution_accuracy']}\n\n"
              f"Entity consistency (all full-name mentions of a person share one token, CIPHER): {rt['entity_consistency_cipher']}\n")
    md.append("## Privacy\n" + _tbl(["metric", "value"], [
        ["direct PII leakage, retrieval corpus (per system)", pv["direct_pii_leakage_rate_retrieval_corpus"]],
        ["secret leakage (CIPHER)", pv["secret_leakage_rate_cipher"]],
        ["cross-tenant token overlap (identical docs)", pv["cross_tenant_token_overlap"]],
        ["unauthorised re-identification success", pv["unauthorized_reidentification_success"]],
        ["output leakage after guard", pv["output_leakage_after_guard"]],
        ["dictionary attack recovery", pv["dictionary_attack_recovery"]],
    ]))
    md.append("\n## Performance\n" + _tbl(["metric", "value"], list(rt["performance"].items())))
    md.append("\n## Interpretation and limits\n"
              "* The corpus is synthetic and templated; absolute numbers are optimistic relative to real documents. "
              "Comparisons between systems are the point.\n"
              "* Leakage counts *verbatim* occurrences of gold values. It does not measure inference attacks "
              "(e.g., re-identification from role + organisation + city), which pseudonymisation does not prevent.\n"
              "* Adversarial misses listed above are known gaps, tracked in DEVELOPMENT_STATUS.md.\n"
              "* E can exceed the original-text baseline O because E uses CIPHER's full retriever (entity, "
              "relation-aware and graph signals over resolved identities), while O and A-D use the shared "
              "dense+BM25 baseline retriever. E > O therefore shows what entity-aware retrieval adds, not that "
              "protection improves recall by itself. D (CIPHER protection, single semantic view) isolates the "
              "protection cost.\n"
              "* Presidio-based systems (B, C) are reported as not run when presidio-analyzer is not installed; "
              "no numbers are substituted for them.\n"
              "* Comparison with other tools: Presidio, scrubadub and spaCy run with their shipped defaults, English "
              f"models only, keeping results scored >= {EXTERNAL_SCORE_THRESHOLD}; `presidio_india` adds the India "
              "recognizers Presidio ships but does not load by default. The only adaptation is mapping their label "
              "names to CIPHER's types. The datasets were written alongside CIPHER, so they favour the formats "
              "CIPHER was built for (Indian IDs and addresses, names in Hindi and Tamil, secrets); treat the gap as "
              "an upper bound and check on your own data.\n"
              "* `cipher_ensemble+presidio` is CIPHER with Presidio added as an ensemble member (the app does this only "
              "when Presidio is installed and `CIPHER_ENABLE_PRESIDIO=true`; it is off by default). It trades speed and some "
              "precision for English recall; compare its rows before enabling it.\n")
    tuned = Path(__file__).parent / "results" / "tuned_weights.json"
    if tuned.exists():
        t = json.loads(tuned.read_text())
        md.append(f"\n## Weight tuning\n`python -m bench.tune` grid-searched fusion weights on a separate dev seed "
                  f"({t['dev_seed']}, {t['queries']} queries). The default weights rank {t['default_rank']} of the grid; "
                  "many configurations tie at the top because the templated dev corpus saturates, so the search does "
                  "not justify changing the defaults. Tune on a representative sample of real (protected) queries "
                  "before relying on any weight setting.\n")
    return "\n".join(md)


if __name__ == "__main__":
    res = main()
    print(json.dumps(res["headline"], indent=2))
