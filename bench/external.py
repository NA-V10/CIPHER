"""Detection on third-party datasets that CIPHER was not developed against.

    python -m bench.external --download     # fetch and verify the data (once)
    python -m bench.external                # run; writes docs/BENCHMARK_EXTERNAL.md

Datasets (cached outside the repo, never committed; override with CIPHER_BENCH_DATA):

* Gretel ``gretelai/gretel-pii-masking-en-v1`` (Apache-2.0 per its dataset card): synthetic English
  documents in many domains, 42 PII types. Validation split for cutoffs, test split for results.
* AI4Bharat Naamapadam (dataset card: CC0-1.0; its loader script says CC BY-NC 4.0): Hindi and Tamil
  news sentences labelled PER/ORG/LOC. Validation for cutoffs, test for results. AI4Bharat notes the
  Tamil test set is silver-standard or small.
* Text Anonymization Benchmark (TAB, Norsk Regnesentral, MIT licence): 127 English court judgments
  (ECHR) in the test split, every mention marked DIRECT / QUASI / NO_MASK. **Held out**: no tool was
  developed or tuned on it. Each tool runs at the cutoff it got on Gretel validation, and only the test
  split is downloaded.

Fairness rules, fixed before the first run:

1. The gold-label mapping (``GRETEL_MAP``) and each tool's claimed types (``SUPPORTED``) are declared
   here, not chosen after looking at results.
2. Every tool with a score gets its cutoff chosen on the validation split by the same objective
   (F1 on its own supported types); the test split is then scored once with that cutoff.
3. CIPHER's lexicons and rules are not changed in response to test-split errors. If they ever are,
   that test split is no longer "unseen" and the report must say so.
4. Three views are reported: coverage of all gold PII by any prediction (privacy), F1 on each tool's
   own supported types, and F1 on the types CIPHER and Presidio both claim (head-to-head). Matching is
   by overlap; a strict view (same type, exact span after trimming whitespace and edge punctuation) is
   reported next to it.
5. 95% intervals come from a document-level bootstrap (1000 resamples).
6. Presidio is run twice: as shipped (``presidio``), and configured for the data
   (``presidio_tuned``, see ``bench/presidio_tuned.py``): a transformer NER model picked on validation,
   plus recognizers with the same label vocabulary CIPHER's identifier detector uses.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench.datasets import Gold, Sample  # noqa: E402
from bench.systems import _presidio_engine, scrubadub_detector, spacy_detector  # noqa: E402
from cipher.core.types import EntityType, normalize_type  # noqa: E402
from cipher.detection.base import DetectionContext  # noqa: E402

CACHE = Path(os.environ.get("CIPHER_BENCH_DATA", Path.home() / ".cache" / "cipher-bench"))
HF = "https://huggingface.co/datasets"
FILES = {  # sha256 = the Git LFS object id Hugging Face publishes for each file
    "gretel/validation.parquet": (f"{HF}/gretelai/gretel-pii-masking-en-v1/resolve/main/data/validation-00000-of-00001.parquet",
                                  "3de64be0dddd0dc8a6a1a1368533cc1efe8a9ec290f87feaa064e4e78a5d22b8"),
    "gretel/test.parquet": (f"{HF}/gretelai/gretel-pii-masking-en-v1/resolve/main/data/test-00000-of-00001.parquet",
                            "c89a6bffa838edb0f2fc6686bf35da4930944519ac97308b0b6e32298594b5b1"),
    "naamapadam/hi.zip": (f"{HF}/ai4bharat/naamapadam/resolve/main/data/hi_IndicNER_v1.0.zip",
                          "051cd8313d55204a84c2e5535147438a8314867c6a772cb45d9f64cb5768fe32"),
    "naamapadam/ta.zip": (f"{HF}/ai4bharat/naamapadam/resolve/main/data/ta_IndicNER_v1.0.zip",
                          "bb7e3d023462a4a61c5823581247f91e9706aada8149048ffac9b7829a8ff867"),
    # pinned to a commit; sha256 recorded at first download (the repo publishes no checksum)
    "tab/echr_test.json": ("https://raw.githubusercontent.com/NorskRegnesentral/text-anonymization-benchmark/"
                           "558e09e26d6b36f5f78440074e6a233946d98bd9/echr_test.json",
                           "cd0f0f15f84a8739654c7cf30c6be8ce27b051ef73974d39d792a0cb8c846379"),
}

# ---------------------------------------------------------------- declared mappings (rule 1)
GRETEL_MAP = {
    "first_name": "PERSON", "last_name": "PERSON", "name": "PERSON",
    "company_name": "ORGANIZATION",
    "city": "LOCATION", "country": "LOCATION", "state": "LOCATION",
    "street_address": "ADDRESS", "address": "ADDRESS", "postcode": "ADDRESS",
    "date": "DATE", "date_of_birth": "DATE", "date_time": "DATE", "time": "DATE",
    "email": "EMAIL", "phone_number": "PHONE", "credit_card_number": "CREDIT_CARD", "ssn": "US_SSN",
    "ipv4": "IP_ADDRESS", "ipv6": "IP_ADDRESS", "url": "URL", "api_key": "API_KEY", "password": "PASSWORD",
    "account_number": "BANK_ACCOUNT", "bank_routing_number": "BANK_ACCOUNT",
    "customer_id": "CUSTOMER_ID", "employee_id": "EMPLOYEE_ID",
    # added with CIPHER's labelled-ID detector (types none of the other tools claim)
    "medical_record_number": "MEDICAL_RECORD", "license_plate": "VEHICLE_ID", "vehicle_identifier": "VEHICLE_ID",
    "device_identifier": "DEVICE_ID", "national_id": "NATIONAL_ID", "tax_id": "TAX_ID", "user_name": "USERNAME",
    "certificate_license_number": "ID_NUMBER", "biometric_identifier": "ID_NUMBER", "unique_identifier": "ID_NUMBER",
    "health_plan_beneficiary_number": "ID_NUMBER",
}  # anything else (medical record numbers, licence plates, device ids...) keeps "gretel:<type>"
NAAMAPADAM_MAP = {"PER": "PERSON", "ORG": "ORGANIZATION", "LOC": "LOCATION"}
#: TAB entity types; CODE (case and application numbers), DEM, MISC and QUANTITY keep "tab:<type>"
TAB_MAP = {"PERSON": "PERSON", "ORG": "ORGANIZATION", "LOC": "LOCATION", "DATETIME": "DATE"}

_PRESIDIO = {"PERSON", "LOCATION", "DATE", "EMAIL", "PHONE", "CREDIT_CARD", "IBAN", "IP_ADDRESS", "URL",
             "US_SSN", "PASSPORT", "BANK_ACCOUNT"}
SUPPORTED = {  # the types each tool documents that it detects, in CIPHER's names
    "cipher": {t.value for t in EntityType} - {"CUSTOM"},
    "presidio": _PRESIDIO,
    "presidio_india": _PRESIDIO | {"AADHAAR", "PAN"},
    "scrubadub": {"EMAIL", "PHONE", "CREDIT_CARD", "URL", "US_SSN", "PASSWORD"},
    "spacy_ner": {"PERSON", "ORGANIZATION", "LOCATION", "DATE"},
}
SUPPORTED["cipher+presidio"] = SUPPORTED["cipher"]
from bench.presidio_tuned import SUPPORTED_TYPES as _PT  # noqa: E402
SUPPORTED["presidio_tuned"] = set(_PT)
SHARED = SUPPORTED["cipher"] & SUPPORTED["presidio"]
CUTOFFS = {"cipher": [0.35, 0.45, 0.5, 0.55, 0.65], "presidio": [0.0, 0.3, 0.4, 0.5, 0.6, 0.7]}


# ---------------------------------------------------------------- data
def download() -> None:
    for rel, (url, sha) in FILES.items():
        dest = CACHE / rel
        done = dest.with_suffix(".ok")
        if done.exists():
            print(f"ok      {rel}")
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        print(f"fetch   {rel}")
        urllib.request.urlretrieve(url, dest)
        h = hashlib.sha256(dest.read_bytes()).hexdigest()
        if h != sha:
            dest.unlink()
            raise SystemExit(f"checksum mismatch for {rel}: {h}")
        if dest.suffix == ".zip":
            lang = dest.stem
            with zipfile.ZipFile(dest) as z:  # only the small splits; train is 180-490 MB unpacked
                for name in (f"{lang}_test.json", f"{lang}_val.json"):
                    z.extract(name, dest.parent)
            dest.unlink()
        done.write_text(sha)


def gretel(split: str, limit: int | None = None) -> list[Sample]:
    import ast
    import pandas as pd
    df = pd.read_parquet(CACHE / "gretel" / f"{split}.parquet")
    out = []
    for r in df.itertuples():
        if limit and len(out) >= limit:
            break
        ents = ast.literal_eval(r.entities) if isinstance(r.entities, str) else list(r.entities)
        gold = []
        for e in ents:
            i = r.text.find(e["entity"])
            if i < 0:
                continue
            raw = list(e["types"])[0]
            gold.append(Gold(GRETEL_MAP.get(raw, f"gretel:{raw}"), i, i + len(e["entity"]), e["entity"], raw))
        out.append(Sample(f"gretel-{r.uid}", r.text, gold, meta={"domain": r.domain}))
    return out


def naamapadam(lang: str, split: str, limit: int | None = None, parity: int | None = None) -> list[Sample]:
    """``parity=1`` keeps odd lines only: the even validation lines built the Hindi name lexicon
    (bench.build_hi_names), so cutoffs are tuned on the odd ones."""
    path = CACHE / "naamapadam" / f"{lang}_{split}.json"
    out = []
    with path.open(encoding="utf-8") as f:
        for n, line in enumerate(f):
            if limit and len(out) >= limit:
                break
            if parity is not None and n % 2 != parity:
                continue
            d = json.loads(line)
            words, tags = d["words"], d["ner"]
            text, offs, pos = [], [], 0
            for w in words:
                offs.append((pos, pos + len(w)))
                text.append(w)
                pos += len(w) + 1
            gold, cur = [], None
            for (s, e), t in zip(offs, tags):
                if t.startswith("B-") or (t.startswith("I-") and (cur is None or cur[0] != t[2:])):
                    if cur:
                        gold.append(cur)
                    cur = [t[2:], s, e]
                elif t.startswith("I-"):
                    cur[2] = e
                else:
                    if cur:
                        gold.append(cur)
                    cur = None
            if cur:
                gold.append(cur)
            txt = " ".join(text)
            out.append(Sample(f"{lang}-{split}-{n}", txt,
                              [Gold(NAAMAPADAM_MAP[t], s, e, txt[s:e], t) for t, s, e in gold]))
    return out


def tab(limit: int | None = None) -> list[Sample]:
    """TAB test split. Gold = mentions the first annotator (in id order) marked DIRECT or QUASI, i.e.
    the ones that must be masked; the gold key is "<entity type>/<identifier type>"."""
    docs = json.loads((CACHE / "tab" / "echr_test.json").read_text(encoding="utf-8"))
    out = []
    for d in docs[:limit] if limit else docs:
        ann = d["annotations"][sorted(d["annotations"])[0]]
        gold = [Gold(TAB_MAP.get(m["entity_type"], f"tab:{m['entity_type']}"), m["start_offset"], m["end_offset"],
                     m["span_text"], f"{m['entity_type']}/{m['identifier_type']}")
                for m in ann["entity_mentions"] if m["identifier_type"] in ("DIRECT", "QUASI")]
        out.append(Sample(f"tab-{d['doc_id']}", d["text"], gold))
    return out


# ---------------------------------------------------------------- systems (scored where possible)
def _cipher_engine(threshold: float, presidio: bool = False):
    from bench.run import fresh_container
    return fresh_container(presidio=presidio, threshold=threshold).engine


def cipher_system(threshold: float, presidio: bool = False):
    eng = _cipher_engine(threshold, presidio)
    return lambda text: [(d.entity_type, d.start, d.end) for d in eng.detect(text, DetectionContext("bench")).detections]


class PresidioScored:
    """Runs Presidio once per text and filters by score afterwards (what its score_threshold does)."""

    def __init__(self, india: bool) -> None:
        self.eng = _presidio_engine(india)
        self.cache: dict[str, list] = {}

    def raw(self, text: str) -> list:
        if text not in self.cache:
            self.cache[text] = [(normalize_type(r.entity_type), r.start, r.end, r.score)
                                for r in self.eng.analyze(text=text, language="en")]
        return self.cache[text]

    def at(self, cutoff: float):
        return lambda text: [(t, s, e) for t, s, e, sc in self.raw(text) if sc >= cutoff]


class PresidioTuned(PresidioScored):
    """``bench.presidio_tuned``: transformer NER + ID recognizers, overlaps resolved after the cutoff."""

    def __init__(self, model: str) -> None:
        from bench.presidio_tuned import build_engine
        self.model, self.eng, self.cache = model, build_engine(model), {}

    def raw(self, text: str) -> list:
        from bench.presidio_tuned import to_cipher
        if text not in self.cache:
            self.cache[text] = [(to_cipher(r.entity_type), r.start, r.end, r.score)
                                for r in self.eng.analyze(text=text, language="en")]
        return self.cache[text]

    def at(self, cutoff: float):
        from bench.presidio_tuned import resolve
        return lambda text: resolve([x for x in self.raw(text) if x[3] >= cutoff])


# ---------------------------------------------------------------- scoring
def _ov(a, b) -> bool:
    return a[1] < b[2] and b[1] < a[2]


_EDGE = " \t\n\r.,;:!?\"'()[]{}*"


def _trim(text: str, s: int, e: int) -> tuple[int, int]:
    if e > len(text):  # no text given (unit tests): compare raw offsets
        return s, e
    while s < e and text[s] in _EDGE:
        s += 1
    while e > s and text[e - 1] in _EDGE:
        e -= 1
    return s, e


def doc_rows(pred, gold, supported: set[str], text: str = "") -> list[int]:
    """Per-document counts for the three views (see module docstring), plus strict-span counts."""
    g_all = gold
    r = [len(g_all), sum(any(_ov(p, g) for p in pred) for g in g_all),
         len(pred), sum(any(_ov(p, g) for g in g_all) for p in pred)]
    for types in (supported, SHARED & supported):
        gs = [g for g in gold if g[0] in types]
        ps = [p for p in pred if p[0] in types]
        r += [len(gs), sum(any(p[0] == g[0] and _ov(p, g) for p in ps) for g in gs),
              len(ps), sum(any(p[0] == g[0] and _ov(p, g) for g in gs) for p in ps)]
    # strict: same type and the same span once whitespace / edge punctuation is trimmed (supported types)
    gs = {(g[0],) + _trim(text, g[1], g[2]) for g in gold if g[0] in supported}
    ps = {(p[0],) + _trim(text, p[1], p[2]) for p in pred if p[0] in supported}
    r += [len(gs & ps), len(ps), len(gs)]
    return r


def _metrics(m: np.ndarray) -> dict:
    """m: (..., 12) summed counts -> metrics arrays."""
    def div(a, b):
        return np.divide(a, b, out=np.zeros_like(a, dtype=float), where=b > 0)

    def f1(c):
        p, r = div(m[..., c + 3], m[..., c + 2]), div(m[..., c + 1], m[..., c])
        return p, r, div(2 * p * r, p + r)
    out = {"coverage_any": div(m[..., 1], m[..., 0]), "precision_any": div(m[..., 3], m[..., 2])}
    for name, c in (("supported", 4), ("shared", 8)):
        p, r, f = f1(c)
        out[f"{name}_precision"], out[f"{name}_recall"], out[f"{name}_f1"] = p, r, f
    sp, sr = div(m[..., 12], m[..., 13]), div(m[..., 12], m[..., 14])
    out["strict_precision"], out["strict_recall"], out["strict_f1"] = sp, sr, div(2 * sp * sr, sp + sr)
    return out


def summarise(rows: np.ndarray, rng: np.random.Generator, n_boot: int = 1000) -> dict:
    point = {k: round(float(v), 4) for k, v in _metrics(rows.sum(0)).items()}
    idx = rng.integers(0, len(rows), size=(n_boot, len(rows)))
    boot = _metrics(rows[idx].sum(1))
    for k in ("coverage_any", "supported_f1", "shared_f1", "strict_f1"):
        lo, hi = np.percentile(boot[k], [2.5, 97.5])
        point[f"{k}_ci"] = [round(float(lo), 4), round(float(hi), 4)]
    return point


def score(system, samples, supported) -> tuple[np.ndarray, dict, float]:
    rows, by_type = [], {}
    t0 = time.perf_counter()
    for s in samples:
        pred = system(s.text)
        gold = [(g.entity_type, g.start, g.end, g.key) for g in s.gold]
        rows.append(doc_rows(pred, gold, supported, s.text))
        for g in gold:
            h = by_type.setdefault(g[3], [0, 0])
            h[1] += 1
            h[0] += any(_ov(p, g) for p in pred)
    ms = (time.perf_counter() - t0) * 1000 / max(1, len(samples))
    return np.array(rows, dtype=float), by_type, ms


def tune(make, cutoffs, val, supported) -> tuple[float, dict]:
    res = {c: float(_metrics(score(make(c), val, supported)[0].sum(0))["supported_f1"]) for c in cutoffs}
    best = max(res, key=lambda c: (round(res[c], 4), -abs(c - 0.5)))  # ties: closest to the shipped 0.5
    return best, {str(k): round(v, 4) for k, v in res.items()}


def run_dataset(name, val, test, rng, with_cipher_presidio: bool, english: bool = True,
                frozen: dict | None = None, tuned_model: str | None = None) -> dict:
    """Score every system on ``test``. Cutoffs are tuned on ``val``; for a held-out set (``val`` is None)
    each system uses the cutoff in ``frozen`` (what it got on another dataset's validation split)."""
    out = {"n_val_docs": len(val) if val else 0, "n_test_docs": len(test),
           "n_test_gold": sum(len(s.gold) for s in test), "held_out": val is None,
           "systems": {}, "coverage_by_gold_type": {}}

    def record(sys_name, fn, cutoff=None, grid=None, extra=None):
        rows, by_type, ms = score(fn, test, SUPPORTED[sys_name])
        r = summarise(rows, rng)
        r.update({"cutoff": cutoff, "validation_f1_by_cutoff": grid, "ms_per_doc": round(ms, 2), **(extra or {})})
        out["systems"][sys_name] = r
        for t, (h, n) in by_type.items():
            out["coverage_by_gold_type"].setdefault(t, {"n": n})[sys_name] = round(h / n, 3)
        print(f"  {name:<14} {sys_name:<16} cutoff={cutoff} supported F1={r['supported_f1']} strict F1={r['strict_f1']} "
              f"coverage={r['coverage_any']} ({ms:.1f} ms/doc)", flush=True)

    def cut(sys_name, make, grid_values):
        if val is None:
            return frozen[sys_name], None
        return tune(make, grid_values, val, SUPPORTED[sys_name])

    c_cut, c_grid = cut("cipher", cipher_system, CUTOFFS["cipher"])
    record("cipher", cipher_system(c_cut), c_cut, c_grid)
    if with_cipher_presidio and _presidio_engine(False) is not None:
        record("cipher+presidio", cipher_system(c_cut, presidio=True), c_cut, None)
    for india in (False, True):
        if _presidio_engine(india) is None:
            continue
        ps = PresidioScored(india)
        nm = "presidio_india" if india else "presidio"
        p_cut, p_grid = cut(nm, ps.at, CUTOFFS["presidio"])
        record(nm, ps.at(p_cut), p_cut, p_grid)
    if english and tuned_model:
        pt = PresidioTuned(tuned_model)
        t_cut, t_grid = cut("presidio_tuned", pt.at, CUTOFFS["presidio"])
        record("presidio_tuned", pt.at(t_cut), t_cut, t_grid, {"model": tuned_model})
    for nm, det in (("scrubadub", scrubadub_detector()), ("spacy_ner", spacy_detector())):
        if det is not None:
            record(nm, det, None, None)
    return out


def select_tuned_model(val, n: int = 300) -> tuple[str | None, dict]:
    """Pick Presidio's transformer model on the first ``n`` validation documents (best F1 over the grid)."""
    from bench.presidio_tuned import CANDIDATE_MODELS
    sub, scores = val[:n], {}
    for model in CANDIDATE_MODELS:
        try:
            pt = PresidioTuned(model)
        except Exception as e:  # model unavailable
            print(f"  presidio_tuned: {model} unavailable ({e})", flush=True)
            continue
        best, grid = tune(pt.at, CUTOFFS["presidio"], sub, SUPPORTED["presidio_tuned"])
        scores[model] = {"cutoff": best, "validation_f1": grid[str(best)]}
        print(f"  presidio_tuned candidate {model}: val F1 {grid[str(best)]} at {best}", flush=True)
        del pt
    pick = max(scores, key=lambda m: scores[m]["validation_f1"]) if scores else None
    return pick, scores


# ---------------------------------------------------------------- report
def _tbl(headers, rows) -> str:
    return ("| " + " | ".join(headers) + " |\n|" + "---|" * len(headers) + "\n"
            + "".join("| " + " | ".join(str(c) for c in r) + " |\n" for r in rows))


def _ci(v, ci) -> str:
    return f"{v} ({ci[0]}-{ci[1]})"


def _direct(d: dict, name: str) -> str:
    """Share of TAB DIRECT identifiers covered, pooled over entity types."""
    hit = n = 0
    for key, v in d["coverage_by_gold_type"].items():
        if key.endswith("/DIRECT") and name in v:
            hit += v[name] * v["n"]
            n += v["n"]
    return f"{hit / n:.3f}" if n else "-"


def render(res: dict) -> str:
    sel = res.get("presidio_tuned_selection") or {}
    md = [f"# CIPHER-Bench: third-party datasets\n\nGenerated {res['generated_at']} by `python -m bench.external`"
          f"{' --limit ' + str(res['limit']) if res['limit'] else ''}. Tools: {res['tools']}.\n",
          "None of these datasets was written by the CIPHER authors. **Read the development history first:** "
          "CIPHER's English rules (names, dates, street suffixes, labelled identifiers) were developed by "
          "studying Gretel's *validation* split; rules for people mentioned in passing were developed on the "
          "even-numbered sentences of Few-NERD's validation split (Wikipedia; not scored here); its Hindi name "
          "lexicon was learned from Naamapadam's Hindi validation split. Test splits were never used for "
          "development and were scored once. The choice to work on locations, prose dates, people mentioned "
          "in passing and nationalities came from earlier TAB results, but no TAB text was read and nothing "
          "was tuned on it. Nationality/religion predictions (`NRP`) count as false positives in every "
          "type-strict view, since no dataset here labels that type. Presidio as "
          "shipped was never adapted to any of this data, so on Gretel and Naamapadam CIPHER has a home "
          "advantage. Two things in this report exist to measure without it:\n",
          "1. **`presidio_tuned`**: Presidio configured for the data with the same knowledge CIPHER got "
          "(`bench/presidio_tuned.py`): a transformer NER model chosen on Gretel validation, the India "
          "recognizers, and pattern recognizers using CIPHER's own identifier label vocabulary as Presidio "
          "context words." + (f" Picked model: `{sel['picked']}`." if sel.get("picked") else "") + "\n"
          "2. **TAB (held out)**: court judgments that neither tool was developed or tuned on. Every tool "
          "runs at the cutoff it got on Gretel validation; nothing was chosen by looking at TAB.\n",
          "Ranges in brackets are 95% bootstrap intervals over documents.\n",
          "* **coverage (any)**: share of *all* gold PII overlapped by any prediction, whatever its label. "
          "This is what limits leakage.\n"
          "* **precision (any)**: share of predictions that overlap some gold PII. The datasets do not label "
          "every name or date, so this is a lower bound for every tool.\n"
          "* **F1 supported**: type-strict, on the gold types the tool documents that it detects; a "
          "prediction counts when it overlaps a gold span of the same type.\n"
          "* **F1 strict**: as F1 supported, but the span must match exactly after trimming whitespace and "
          "edge punctuation.\n"
          f"* **F1 shared**: type-strict, on the types CIPHER and Presidio both claim ({', '.join(sorted(SHARED))}).\n"]
    if sel.get("candidates"):
        md.append("Presidio model selection (first 300 Gretel validation documents, best cutoff each): " +
                  ", ".join(f"`{m}` F1 {v['validation_f1']}" for m, v in sel["candidates"].items()) +
                  (f" (selection made in the run of {sel['selected_in_run']} and reused via `--tuned-model`)"
                   if sel.get("selected_in_run") else "") + ".\n")
    for ds_name, d in res["datasets"].items():
        how = ("held out: cutoffs frozen from Gretel validation" if d.get("held_out")
               else f"cutoffs chosen on {d['n_val_docs']} validation documents")
        md.append(f"## {ds_name}\n{d['n_test_docs']} test documents, {d['n_test_gold']} gold spans ({how}).\n")
        rows = [[n, _ci(m["coverage_any"], m["coverage_any_ci"]), m["precision_any"],
                 _ci(m["supported_f1"], m["supported_f1_ci"]), _ci(m["strict_f1"], m["strict_f1_ci"]),
                 _ci(m["shared_f1"], m["shared_f1_ci"]),
                 m["cutoff"] if m["cutoff"] is not None else "-", m["ms_per_doc"]] for n, m in d["systems"].items()]
        md.append(_tbl(["system", "coverage (any)", "precision (any)", "F1 supported", "F1 strict", "F1 shared",
                        "cutoff", "ms/doc"], rows))
        if d.get("held_out"):
            md.append("\nDIRECT identifiers (names, case numbers and other values TAB says must always be "
                      "masked) covered by any prediction: " +
                      ", ".join(f"{n} {_direct(d, n)}" for n in d["systems"]) + ".\n")
        before = res.get("baseline", {}).get(ds_name, {}).get("cipher")
        if before:
            md.append(f"\nCIPHER before the date and Hindi-name changes (same test split, run {res['baseline_generated_at']}): "
                      f"coverage {_ci(before['coverage_any'], before['coverage_any_ci'])}, "
                      f"F1 supported {_ci(before['supported_f1'], before['supported_f1_ci'])}, "
                      f"F1 shared {_ci(before['shared_f1'], before['shared_f1_ci'])}.\n")
        names = list(d["systems"])
        cov = sorted(d["coverage_by_gold_type"].items(), key=lambda kv: -kv[1]["n"])
        md.append("\nCoverage by gold type (any label):\n\n" + _tbl(
            ["gold type", "n"] + names, [[t, v["n"]] + [v.get(n, "") for n in names] for t, v in cov]))
    md.append("\n## Reading these results\n"
              "* Gretel is synthetic, generated by Gretel, not by us. Many of its 42 types (medical record "
              "numbers, licence plates, device and biometric identifiers) are not claimed by Presidio as "
              "shipped; they appear in coverage only for it, and in F1 for CIPHER and `presidio_tuned`.\n"
              "* TAB is real English legal text annotated for anonymisation. Gold is the first annotator's "
              "DIRECT and QUASI mentions (dates, places, organisations, demographic and other details), so "
              "coverage there includes many quasi-identifiers that no PII detector is designed to find; "
              "compare tools with each other, not against 1.0. TAB's CODE, DEM, MISC and QUANTITY types map to "
              "no tool's types and count in coverage only. Court judgments name courts and governments that "
              "need no masking (NO_MASK); predictions on them lower precision (any).\n"
              "* Naamapadam is real Hindi/Tamil news text with PER/ORG/LOC labels. Presidio and spaCy are run "
              "with their shipped English models; they do not ship Hindi or Tamil NER, so low scores there "
              "reflect that, not a misconfiguration (`presidio_tuned` is English-only and not run there). "
              "AI4Bharat describes the Tamil test set as silver-standard or small.\n"
              "* Development history: after the first run, CIPHER's date rules, English name rules (US Census name "
              "lists, form labels such as \"Patient:\", name grammar such as \"I, <name>, born\") and numbered "
              "street suffixes (USPS Publication 28) were developed against Gretel *validation* documents; no list "
              "was extracted from Gretel itself. A later round added a labelled-identifier detector "
              "(\"MRN: …\", \"Employee ID: …\", \"VIN …\", \"Username: …\", UK NINO) and mapped Gretel's "
              "identifier labels (medical record, licence plate, vehicle, device, national id, tax id, "
              "user name, certificate, biometric, unique id, health-plan number) to the new CIPHER types; that "
              "mapping change alone moves the scores, so compare rows from before and after it with care. A Hindi "
              "name lexicon was learned from the even lines of Naamapadam's Hindi *validation* split "
              "(`python -m bench.build_hi_names`); cutoffs are tuned on the odd lines. No test document was used. "
              "Times written on their own (\"10:22 AM\") are deliberately not detected, which costs CIPHER "
              "Gretel's `time` labels.\n"
              "* Licences: Gretel's dataset card says Apache-2.0. Naamapadam's card says CC0-1.0 while its "
              "loader script says CC BY-NC 4.0. TAB is MIT-licensed. All data is used for evaluation only and "
              "is not redistributed.\n")
    return "\n".join(md)


def main(argv=None) -> dict:
    ap = argparse.ArgumentParser()
    ap.add_argument("--download", action="store_true")
    ap.add_argument("--limit", type=int, default=None, help="cap test documents per dataset")
    ap.add_argument("--val-limit", type=int, default=1000)
    ap.add_argument("--no-cipher-presidio", action="store_true")
    ap.add_argument("--no-tuned-presidio", action="store_true", help="skip the transformer Presidio configuration")
    ap.add_argument("--tuned-model", default=None, help="use this model instead of selecting one on validation")
    ap.add_argument("--out", default=str(ROOT / "bench" / "results" / "external.json"))
    ap.add_argument("--report", default=str(ROOT / "docs" / "BENCHMARK_EXTERNAL.md"))
    a = ap.parse_args(argv)
    if a.download:
        download()
        return {}
    missing = [p for p in FILES if not (CACHE / p).with_suffix(".ok").exists()]
    if missing:
        raise SystemExit(f"missing data {missing}; run: python -m bench.external --download")
    rng = np.random.default_rng(7)
    from bench.run import _tool_versions
    res = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "limit": a.limit,
           "tools": ", ".join(f"{k} {v}" for k, v in _tool_versions().items()) or "CIPHER only", "datasets": {}}
    g_val, g_test = gretel("validation", a.val_limit), gretel("test", a.limit)
    model, cand = None, {}
    if not a.no_tuned_presidio and _presidio_engine(False) is not None:
        model, cand = (a.tuned_model, {}) if a.tuned_model else select_tuned_model(g_val)
    res["presidio_tuned_selection"] = {"picked": model, "candidates": cand}
    g = res["datasets"]["Gretel PII masking EN v1"] = run_dataset(
        "Gretel", g_val, g_test, rng, not a.no_cipher_presidio, tuned_model=model)
    frozen = {n: m["cutoff"] for n, m in g["systems"].items()}
    res["datasets"]["TAB (held out)"] = run_dataset(
        "TAB", None, tab(a.limit), rng, not a.no_cipher_presidio, frozen=frozen, tuned_model=model)
    for lang, nm in (("hi", "Naamapadam Hindi"), ("ta", "Naamapadam Tamil")):
        res["datasets"][nm] = run_dataset(nm, naamapadam(lang, "val", a.val_limit, parity=1),
                                          naamapadam(lang, "test", a.limit), rng, not a.no_cipher_presidio,
                                          english=False)
    base = ROOT / "bench" / "results" / "external_baseline_before_fixes.json"
    if base.exists():
        b = json.loads(base.read_text(encoding="utf-8"))
        res["baseline_generated_at"] = b["generated_at"]
        res["baseline"] = {n: {"cipher": d["systems"].get("cipher")} for n, d in b["datasets"].items()}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    Path(a.report).write_text(render(res), encoding="utf-8")
    return res


if __name__ == "__main__":
    main()
