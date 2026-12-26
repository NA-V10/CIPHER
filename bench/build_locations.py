"""Build cipher/detection/data/locations.json from GeoNames (CC BY 4.0, https://www.geonames.org/).

    python -m bench.build_locations     # needs the files below in ~/.cache/cipher-bench/geonames

Sources (download.geonames.org/export/dump/): countryInfo.txt, admin1CodesASCII.txt (states,
provinces, regions) and cities15000.zip (cities with at least 15,000 inhabitants). Only names, kind
and population are kept. Whether a name is ambiguous (also an English word or a person's name) is
decided at load time from CIPHER's English name data, not here.
"""
from __future__ import annotations

import io
import json
import os
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CACHE = Path(os.environ.get("CIPHER_BENCH_DATA", Path.home() / ".cache" / "cipher-bench")) / "geonames"
OUT = ROOT / "cipher" / "detection" / "data" / "locations.json"
RANK = {"country": 3, "admin1": 2, "city": 1}
#: formal or common English names GeoNames' short country names leave out
EXTRA_COUNTRIES = ["Russian Federation", "Republic of Moldova", "Republic of Korea", "Czech Republic",
                   "Great Britain", "Britain", "England", "Scotland", "Wales", "Northern Ireland",
                   "United States of America", "the Netherlands", "Holland", "Republic of Turkey",
                   "Türkiye", "Ivory Coast", "Burma", "Macedonia", "North Macedonia", "Bosnia",
                   "Herzegovina", "Moldova", "Kosovo", "Chechnya", "Dagestan", "Ingushetia", "Crimea",
                   "Transnistria", "Kurdistan", "Siberia", "Anatolia", "Balkans", "Caucasus"]


def _add(places: dict, name: str, kind: str, pop: int) -> None:
    key = name.strip().lower()
    if len(key) < 3 or not any(c.isalpha() for c in key):
        return
    old = places.get(key)
    if old is None or (RANK[kind], pop) > (RANK[old[0]], old[1]):
        places[key] = [kind, pop]


def build() -> dict:
    places: dict[str, list] = {}
    for line in (CACHE / "countryInfo.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        f = line.split("\t")
        _add(places, f[4], "country", int(f[7] or 0))
    for n in EXTRA_COUNTRIES:
        _add(places, n.removeprefix("the "), "country", 0)
    for line in (CACHE / "admin1CodesASCII.txt").read_text(encoding="utf-8").splitlines():
        f = line.split("\t")
        if len(f) >= 3:
            _add(places, f[1], "admin1", 0)
            _add(places, f[2], "admin1", 0)
    with zipfile.ZipFile(CACHE / "cities15000.zip") as z:
        with z.open("cities15000.txt") as fh:
            for line in io.TextIOWrapper(fh, encoding="utf-8"):
                f = line.rstrip("\n").split("\t")
                pop = int(f[14] or 0)
                _add(places, f[1], "city", pop)
                _add(places, f[2], "city", pop)
    return places


def main() -> None:
    places = build()
    data = {"_provenance": {"source": "GeoNames countryInfo, admin1CodesASCII, cities15000",
                            "licence": "CC BY 4.0, https://www.geonames.org/ (attribution required)",
                            "built_by": "python -m bench.build_locations"},
            "places": dict(sorted(places.items()))}
    OUT.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    kinds = {}
    for k, _ in places.values():
        kinds[k] = kinds.get(k, 0) + 1
    print(f"{len(places)} names {kinds} -> {OUT} ({OUT.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
