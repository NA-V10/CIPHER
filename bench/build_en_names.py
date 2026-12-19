"""Build the English person-name lists used by the rule NER (cipher/detection/data/en_names.json).

    python -m bench.build_en_names

Sources (US government works, public domain), cached in ``$CIPHER_BENCH_DATA/names``:

* US Census Bureau 1990 first names: ``dist.female.first`` and ``dist.male.first``
  (https://www2.census.gov/topics/genealogy/1990surnames/)
* US Census Bureau 2010 surnames: ``names.zip`` -> ``Names_2010Census.csv``
  (https://www2.census.gov/topics/genealogy/2010surnames/), surnames held by at least
  ``SURNAME_MIN_COUNT`` people

A name that is also a frequent lowercase English word ("will", "mark", "rose", "young", "park") is
listed as *ambiguous*: it supports a PERSON only together with other evidence. Word frequency comes
from the rank of lowercase words in the spaCy ``en_core_web_lg`` vector table, which is ordered by
corpus frequency. No benchmark dataset is read.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

from bench.external import CACHE

SURNAME_MIN_COUNT = 300
COMMON_WORD_RANK = 25000     # names this common are "ambiguous"
WIDE_COMMON_RANK = 60000     # a capitalised run made only of these words, none a name, is not a name
SRC = CACHE / "names"
OUT = Path(__file__).resolve().parents[1] / "cipher" / "detection" / "data" / "en_names.json"


def common_words(limit: int = WIDE_COMMON_RANK) -> list[str]:
    import spacy  # type: ignore
    nlp = spacy.load("en_core_web_lg", exclude=["tagger", "parser", "ner", "lemmatizer", "attribute_ruler", "senter"])
    out: list[str] = []
    for key in nlp.vocab.vectors.keys():
        w = nlp.vocab.strings[key]
        if w.isalpha() and w.islower():
            out.append(w)
            if len(out) >= limit:
                break
    return out   # frequency order


def build() -> dict:
    first: set[str] = set()
    for fn in ("dist.female.first", "dist.male.first"):
        for line in (SRC / fn).read_text(encoding="ascii").splitlines():
            if line.strip():
                first.add(line.split()[0].lower())
    surnames: set[str] = set()
    with (SRC / "Names_2010Census.csv").open(encoding="utf-8") as f:
        for row in csv.DictReader(f):
            name = row["name"].lower()
            if name.isalpha() and row["count"].isdigit() and int(row["count"]) >= SURNAME_MIN_COUNT:
                surnames.add(name)
    ranked = common_words()
    common = set(ranked[:COMMON_WORD_RANK])
    return {"_provenance": {"first_names": "US Census Bureau 1990 dist.female.first + dist.male.first",
                            "surnames": f"US Census Bureau 2010 surnames, count >= {SURNAME_MIN_COUNT}",
                            "ambiguous": f"also among the {COMMON_WORD_RANK} most frequent lowercase words "
                                         "(spaCy en_core_web_lg vector table order)",
                            "licence": "US government works, public domain",
                            "built_by": "python -m bench.build_en_names"},
            "first": sorted(first), "surname": sorted(surnames),
            "ambiguous": sorted((first | surnames) & common), "common_ranked": ranked,
            "common_rank_cut": COMMON_WORD_RANK}


if __name__ == "__main__":
    data = build()
    OUT.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    print(f"{len(data['first'])} first names, {len(data['surname'])} surnames, {len(data['ambiguous'])} ambiguous, "
          f"{len(data['common_ranked'])} common words "
          f"-> {OUT} ({OUT.stat().st_size // 1024} KB)")
