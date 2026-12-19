"""Build the Hindi person-name lexicon used by the rule NER (cipher/detection/data/hi_person_names.json).

    python -m bench.build_hi_names

Source: AI4Bharat Naamapadam, Hindi **validation** split, **even-numbered lines only**. The odd lines are
held out (bench.external tunes cutoffs and reports dev scores on them) and the test split is never read.

For every Devanagari word the script counts how often it occurs and how often it is inside a PER span.
Words that are part of a name in at least ``MIN_PER_RATE`` of their occurrences become name words; the
detector joins adjacent name words into one PERSON. Words that occur at least ``COMMON_MIN`` times and
are rarely names are stored too, so the detector can tell "unseen word" from "ordinary word".

Licence: Naamapadam's dataset card says CC0-1.0; its loader script says CC BY-NC 4.0. Check which
applies before shipping this derived list in a commercial product (see DEVELOPMENT_STATUS.md).
"""
from __future__ import annotations

import collections
import json
from pathlib import Path

from bench.external import CACHE

MIN_PER_RATE = 0.6      # chosen on the held-out odd half (see bench.external report, dev section)
COMMON_MIN = 2
OUT = Path(__file__).resolve().parents[1] / "cipher" / "detection" / "data" / "hi_person_names.json"


def _deva(w: str) -> bool:
    return all("\u0900" <= c <= "\u097f" for c in w) and any("\u0915" <= c <= "\u0939" for c in w)


def build() -> dict:
    per, tot = collections.Counter(), collections.Counter()
    with (CACHE / "naamapadam" / "hi_val.json").open(encoding="utf-8") as f:
        for n, line in enumerate(f):
            if n % 2:
                continue
            d = json.loads(line)
            for w, t in zip(d["words"], d["ner"]):
                if _deva(w):
                    tot[w] += 1
                    per[w] += t.endswith("PER")
    names = {w: [round(per[w] / tot[w], 3), tot[w]] for w in per if per[w] / tot[w] >= MIN_PER_RATE}
    common = sorted(w for w, c in tot.items() if c >= COMMON_MIN and w not in names)
    return {"_provenance": {"source": "ai4bharat/naamapadam hi_val.json, even lines only",
                            "licence_note": "dataset card: CC0-1.0; loader script: CC BY-NC 4.0",
                            "min_per_rate": MIN_PER_RATE, "common_min": COMMON_MIN,
                            "built_by": "python -m bench.build_hi_names"},
            "names": dict(sorted(names.items())), "common": common}


if __name__ == "__main__":
    data = build()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"{len(data['names'])} name words, {len(data['common'])} common words -> {OUT} "
          f"({OUT.stat().st_size // 1024} KB)")
