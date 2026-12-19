"""Detection on third-party datasets that CIPHER was not developed against.

    python -m bench.external --download     # fetch and verify the data (once)
    python -m bench.external                # run; writes docs/BENCHMARK_EXTERNAL.md

Datasets (cached outside the repo, never committed; override with CIPHER_BENCH_DATA):

* Gretel ``gretelai/gretel-pii-masking-en-v1`` (Apache-2.0 per its dataset card): synthetic English
  documents in many domains, 42 PII types. Validation split for cutoffs, test split for results.
* AI4Bharat Naamapadam (dataset card: CC0-1.0; its loader script says CC BY-NC 4.0): Hindi and Tamil
  news sentences labelled PER/ORG/LOC. Validation for cutoffs, test for results. AI4Bharat notes the
  Tamil test set is silver-standard or small.

Fairness rules, fixed before the first run:

1. The gold-label mapping (``GRETEL_MAP``) and each tool's claimed types (``SUPPORTED``) are declared
   here, not chosen after looking at results.
2. Every tool with a score gets its cutoff chosen on the validation split by the same objective
   (F1 on its own supported types); the test split is then scored once with that cutoff.
3. CIPHER's lexicons and rules are not changed in response to test-split errors. If they ever are,
   that test split is no longer "unseen" and the report must say so.
4. Three views are reported: coverage of all gold PII by any prediction (privacy), F1 on each tool's
   own supported types, and F1 on the types CIPHER and Presidio both claim (head-to-head).
5. 95% intervals come from a document-level bootstrap (1000 resamples).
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


# ---------------------------------------------------------------- scoring
def _ov(a, b) -> bool:
    return a[1] < b[2] and b[1] < a[2]


def doc_rows(pred, gold, supported: set[str]) -> list[int]:
    """Per-document counts for the three views (see module docstring)."""
    g_all = gold
    r = [len(g_all), sum(any(_ov(p, g) for p in pred) for g in g_all),
         len(pred), sum(any(_ov(p, g) for g in g_all) for p in pred)]
    for types in (supported, SHARED & supported):
        gs = [g for g in gold if g[0] in types]
        ps = [p for p in pred if p[0] in types]
        r += [len(gs), sum(any(p[0] == g[0] and _ov(p, g) for p in ps) for g in gs),
              len(ps), sum(any(p[0] == g[0] and _ov(p, g) for g in gs) for p in ps)]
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
    return out


def summarise(rows: np.ndarray, rng: np.random.Generator, n_boot: int = 1000) -> dict:
    point = {k: round(float(v), 4) for k, v in _metrics(rows.sum(0)).items()}
    idx = rng.integers(0, len(rows), size=(n_boot, len(rows)))
    boot = _metrics(rows[idx].sum(1))
    for k in ("coverage_any", "supported_f1", "shared_f1"):
        lo, hi = np.percentile(boot[k], [2.5, 97.5])
        point[f"{k}_ci"] = [round(float(lo), 4), round(float(hi), 4)]
    return point


def score(system, samples, supported) -> tuple[np.ndarray, dict, float]:
    rows, by_type = [], {}
    t0 = time.perf_counter()
    for s in samples:
        pred = system(s.text)
        gold = [(g.entity_type, g.start, g.end, g.key) for g in s.gold]
        rows.append(doc_rows(pred, gold, supported))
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


def run_dataset(name, val, test, rng, with_cipher_presidio: bool) -> dict:
    out = {"n_val_docs": len(val), "n_test_docs": len(test), "n_test_gold": sum(len(s.gold) for s in test),
           "systems": {}, "coverage_by_gold_type": {}}

    def record(sys_name, fn, cutoff=None, grid=None):
        rows, by_type, ms = score(fn, test, SUPPORTED[sys_name])
        r = summarise(rows, rng)
        r.update({"cutoff": cutoff, "validation_f1_by_cutoff": grid, "ms_per_doc": round(ms, 2)})
        out["systems"][sys_name] = r
        for t, (h, n) in by_type.items():
            out["coverage_by_gold_type"].setdefault(t, {"n": n})[sys_name] = round(h / n, 3)
        print(f"  {name:<14} {sys_name:<16} cutoff={cutoff} supported F1={r['supported_f1']} "
              f"coverage={r['coverage_any']} ({ms:.1f} ms/doc)", flush=True)

    c_cut, c_grid = tune(cipher_system, CUTOFFS["cipher"], val, SUPPORTED["cipher"])
    record("cipher", cipher_system(c_cut), c_cut, c_grid)
    if with_cipher_presidio and _presidio_engine(False) is not None:
        record("cipher+presidio", cipher_system(c_cut, presidio=True), c_cut, None)
    for india in (False, True):
        if _presidio_engine(india) is None:
            continue
        ps = PresidioScored(india)
        nm = "presidio_india" if india else "presidio"
        p_cut, p_grid = tune(ps.at, CUTOFFS["presidio"], val, SUPPORTED[nm])
        record(nm, ps.at(p_cut), p_cut, p_grid)
    for nm, det in (("scrubadub", scrubadub_detector()), ("spacy_ner", spacy_detector())):
        if det is not None:
            record(nm, det, None, None)
    return out


# ---------------------------------------------------------------- report
def _tbl(headers, rows) -> str:
    return ("| " + " | ".join(headers) + " |\n|" + "---|" * len(headers) + "\n"
            + "".join("| " + " | ".join(str(c) for c in r) + " |\n" for r in rows))


def _ci(v, ci) -> str:
    return f"{v} ({ci[0]}-{ci[1]})"


def render(res: dict) -> str:
    md = [f"# CIPHER-Bench: third-party datasets\n\nGenerated {res['generated_at']} by `python -m bench.external`"
          f"{' --limit ' + str(res['limit']) if res['limit'] else ''}. Tools: {res['tools']}.\n",
          "These datasets were **not** written by the CIPHER authors, and CIPHER was not tuned on them "
          "(see the rules in `bench/external.py`). Score cutoffs for CIPHER and Presidio were chosen on each "
          "dataset's validation split, then frozen for the test split. Ranges in brackets are 95% bootstrap "
          "intervals over documents.\n",
          "* **coverage (any)**: share of *all* gold PII overlapped by any prediction, whatever its label. "
          "This is what limits leakage.\n"
          "* **precision (any)**: share of predictions that overlap some gold PII. The datasets do not label "
          "every name or date, so this is a lower bound for every tool.\n"
          "* **F1 supported**: type-strict, on the gold types the tool documents that it detects.\n"
          f"* **F1 shared**: type-strict, on the types CIPHER and Presidio both claim ({', '.join(sorted(SHARED))}).\n"]
    for ds_name, d in res["datasets"].items():
        md.append(f"## {ds_name}\n{d['n_test_docs']} test documents, {d['n_test_gold']} gold spans "
                  f"(cutoffs chosen on {d['n_val_docs']} validation documents).\n")
        rows = [[n, _ci(m["coverage_any"], m["coverage_any_ci"]), m["precision_any"],
                 _ci(m["supported_f1"], m["supported_f1_ci"]), _ci(m["shared_f1"], m["shared_f1_ci"]),
                 m["cutoff"] if m["cutoff"] is not None else "-", m["ms_per_doc"]] for n, m in d["systems"].items()]
        md.append(_tbl(["system", "coverage (any)", "precision (any)", "F1 supported", "F1 shared", "cutoff", "ms/doc"], rows))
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
              "* Gretel is synthetic too, but generated by Gretel, not by us, in domains CIPHER was not designed "
              "around (healthcare, finance, blockchain, legal). Many of its 42 types (medical record numbers, "
              "licence plates, device and biometric identifiers) are claimed by none of the tools; they appear "
              "in coverage only.\n"
              "* Naamapadam is real Hindi/Tamil news text with PER/ORG/LOC labels. Presidio and spaCy are run "
              "with their shipped English models; they do not ship Hindi or Tamil NER, so low scores there "
              "reflect that, not a misconfiguration. AI4Bharat describes the Tamil test set as silver-standard "
              "or small.\n"
              "* Development history: after the first run, CIPHER's date rules, English name rules (US Census name "
              "lists, form labels such as \"Patient:\", name grammar such as \"I, <name>, born\") and numbered "
              "street suffixes (USPS Publication 28) were developed against Gretel *validation* documents; no list "
              "was extracted from Gretel itself. A later round added a labelled-identifier detector "
              "(\"MRN: …\", \"Employee ID: …\", \"VIN …\", \"Username: …\", UK NINO) and mapped Gretel's "
              "identifier labels (medical record, licence plate, vehicle, device, national id, tax id, "
              "user name, certificate, biometric, unique id, health-plan number) to the new CIPHER types; that "
              "mapping change alone moves the scores, so compare rows from before and after it with care. A Hindi name lexicon was learned from the even lines of "
              "Naamapadam's Hindi *validation* split (`python -m bench.build_hi_names`); cutoffs are tuned on the "
              "odd lines. No test document was used. Times written on their own (\"10:22 AM\") are deliberately not detected, "
              "which costs CIPHER Gretel's `time` labels.\n"
              "* Licences: Gretel's dataset card says Apache-2.0. Naamapadam's card says CC0-1.0 while its "
              "loader script says CC BY-NC 4.0; data is used here for evaluation only and is not redistributed.\n")
    return "\n".join(md)


def main(argv=None) -> dict:
    ap = argparse.ArgumentParser()
    ap.add_argument("--download", action="store_true")
    ap.add_argument("--limit", type=int, default=None, help="cap test documents per dataset")
    ap.add_argument("--val-limit", type=int, default=1000)
    ap.add_argument("--no-cipher-presidio", action="store_true")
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
    sets = {
        "Gretel PII masking EN v1": (gretel("validation", a.val_limit), gretel("test", a.limit)),
        "Naamapadam Hindi": (naamapadam("hi", "val", a.val_limit, parity=1), naamapadam("hi", "test", a.limit)),
        "Naamapadam Tamil": (naamapadam("ta", "val", a.val_limit, parity=1), naamapadam("ta", "test", a.limit)),
    }
    from bench.run import _tool_versions
    res = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "limit": a.limit,
           "tools": ", ".join(f"{k} {v}" for k, v in _tool_versions().items()) or "CIPHER only",
           "datasets": {n: run_dataset(n, v, t, rng, not a.no_cipher_presidio) for n, (v, t) in sets.items()}}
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
