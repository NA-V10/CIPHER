"""Nationality, ethnicity and religion mentions (``NRP``, as Presidio calls them).

"a Turkish national", "of Chechen origin", "a practising Muslim", "two Moldovans": these say who a
person is and help re-identify them together with other details. Religion and ethnic origin are
special-category data under GDPR Art. 9.

The word list is hand-written from common English demonyms and group names (no dataset was used).
Rules keep the uses that are not about a person out:

* languages: "translated into English", "speaks Turkish", "the English version";
* states and their institutions: "the Turkish Government", "Russian authorities", "English law";
* proper-noun phrases: "Turkish Airlines", "Catholic Church", "Christian Bale" (another detector's job),
  except a run of group words ("Russian Orthodox", "Roman Catholic", "Turkish Kurds");
* fixed expressions: "French fries", "Russian roulette".
"""
from __future__ import annotations

import re

from cipher.core.models import Detection
from cipher.detection.base import DetectionContext, make
from cipher.detection.ner import _ROLE_NOUNS

# Country and regional adjectives. They describe things as often as people ("Japanese destroyer",
# "British rule"), so they count only with a person around them (see _person_context).
# Plural nouns are derived below where English forms them with -s.
_ADJ = """
Afghan Albanian Algerian American Andorran Angolan Argentine Argentinian Armenian Australian Austrian Azerbaijani
Azeri Bahraini Bangladeshi Barbadian Belarusian Belgian Belizean Beninese Bhutanese Bolivian Bosnian Bosniak
Botswanan Brazilian British Bruneian Bulgarian Burkinabe Burmese Burundian Cambodian Cameroonian Canadian
Chadian Chilean Chinese Colombian Congolese Croatian Cuban Cypriot Czech Danish Djiboutian Dominican Dutch
Ecuadorian Egyptian Emirati English Eritrean Estonian Ethiopian Fijian Filipino Finnish French Gabonese Gambian
Georgian German Ghanaian Greek Grenadian Guatemalan Guinean Guyanese Haitian Honduran Hungarian Icelandic Indian
Indonesian Iranian Iraqi Irish Israeli Italian Ivorian Jamaican Japanese Jordanian Kazakh Kazakhstani Kenyan
Korean Kosovar Kuwaiti Kyrgyz Lao Laotian Latvian Lebanese Liberian Libyan Liechtensteiner Lithuanian
Luxembourgish Macedonian Malagasy Malawian Malaysian Maldivian Malian Maltese Mauritanian Mauritian Mexican
Moldovan Monegasque Mongolian Montenegrin Moroccan Mozambican Namibian Nepalese Nepali Nicaraguan Nigerian
Nigerien Norwegian Omani Pakistani Palestinian Panamanian Paraguayan Peruvian Polish Portuguese Qatari Romanian
Russian Rwandan Salvadoran Samoan Saudi Scottish Senegalese Serbian Sierra Leonean Singaporean Slovak Slovakian
Slovenian Somali Somalian Sudanese Surinamese Swazi Swedish Swiss Syrian Taiwanese Tajik Tajikistani Tanzanian
Thai Togolese Tongan Trinidadian Tunisian Turkish Turkmen Ugandan Ukrainian Uruguayan Uzbek Venezuelan
Vietnamese Welsh Yemeni Zambian Zimbabwean
Basque Catalan Galician Flemish Walloon Frisian Sorbian Kashubian Rusyn Gagauz Aromanian Tamil Sinhalese Bengali
Punjabi Gujarati Telugu Marathi Malayalam Kannada Arab Persian Slavic
""".split()
# Ethnic groups and religions: personal whatever they describe ("Kurdish villages", "a Muslim").
_GROUP_ADJ = """
Kurdish Chechen Ingush Dagestani Ossetian Abkhaz Abkhazian Circassian Assyrian Yazidi Druze Alevi Roma Romani Sinti
Gypsy Hispanic Latino Latina Tatar Uyghur Uighur Pashtun Baloch Hazara Berber Amazigh Bedouin Hmong Rohingya Hutu
Tutsi Yoruba Igbo Hausa Zulu Xhosa Maori Inuit Sami Aboriginal Jewish Muslim Moslem Christian Catholic Protestant
Orthodox Evangelical Lutheran Anglican Methodist Baptist Pentecostal Mormon Hindu Sikh Buddhist Jain Sunni Shia
Shiite Salafi Wahhabi Sufi Zoroastrian Bahai Baha'i Coptic Maronite Hasidic Rastafarian Scientologist
""".split()
_NOUNS = """
Turk Turks Kurd Kurds Poles Danes Swede Swedes Finns Scot Scots Brit Brits Briton Britons Jew Jews
Serb Serbs Croat Croats Greeks Arabs Czechs Slovaks Uzbeks Kazakhs Tajiks Afghans Filipinos Filipina Filipinas
Basques Catalans Berbers Tatars Uyghurs Pashtuns Hazaras Bedouins Hutus Tutsis Somalis Zulus Thais Kosovars
Latinos Latinas Hispanics Gypsies Cypriots Englishman Englishmen Englishwoman Frenchman Frenchmen Frenchwoman
Irishman Irishmen Irishwoman Scotsman Scotsmen Scotswoman Welshman Welshmen Dutchman Dutchmen Muslims Moslems
Christians Catholics Protestants Evangelicals Lutherans Anglicans Methodists Baptists Pentecostals Mormons Hindus
Sikhs Buddhists Jains Sunnis Shias Shiites Salafis Sufis Zoroastrians Copts Maronites Rastafarians
Scientologists Yazidis Alevis Assyrians Chechens Ossetians Circassians Tamils Bengalis Punjabis Roma
""".split()
_TWO_WORD = ("Sierra Leonean", "Roman Catholic", "Roman Catholics", "Greek Catholic", "Jehovah's Witness",
             "Jehovah's Witnesses", "African American", "African Americans", "New Zealander", "New Zealanders",
             "South African", "South Africans", "North Korean", "North Koreans", "South Korean", "South Koreans",
             "Costa Rican", "Costa Ricans", "Puerto Rican", "Puerto Ricans", "Sri Lankan", "Sri Lankans")


def _plural(w: str) -> str | None:
    if w.endswith(("an", "ian", "ean", "i", "ar", "ot")) and not w.endswith("ish"):
        return w + "s"                                   # Russians, Moldovans, Pakistanis, Kosovars, Cypriots
    return None


_COUNTRY_ADJ = frozenset(_ADJ)
#: words that name a person or group by themselves: nouns ("Jews", "Moldovans"), ethnic and religious words
_SELF_STANDING = frozenset(set(_GROUP_ADJ) | set(_NOUNS) | {p for w in _ADJ + _GROUP_ADJ if (p := _plural(w))})
GROUP_WORDS: frozenset[str] = _COUNTRY_ADJ | _SELF_STANDING
_MULTI = sorted(_TWO_WORD, key=len, reverse=True)
_WORD_RE = re.compile(r"(?<![\w'’-])(?:" + "|".join(re.escape(m) for m in _MULTI) + r"|[A-Z][a-z'’]+)(?![\w-])")

#: words that are also languages; a language reading wins in these contexts
_LANG_BEFORE = re.compile(r"(?:^|\W)(?:(?:translat\w*|dubbed|rendered)\b[^.;]{0,30}\b(?:to|into)|in|into|from|speaks?|spoke|speaking|spoken|translated|translation|translate|"
                          r"fluent|fluently|learn|learned|learnt|learning|study|studied|studying|teach|taught|"
                          r"written|write|wrote|read|understand|understands|understood|interpreter|knowledge of)"
                          r"(?:\s+(?:only|fluent|good|basic|some|little|no|poor|native|perfect|broken|mostly))?\s+$",
                          re.I)
_LANG_AFTER = re.compile(r"^(?:[-\s]+(?:language|languages|translation|translations|version|versions|text|texts|"
                         r"speaker|speakers|speaking|word|words|dictionary|grammar|original|subtitles|dub|"
                         r"literature|poetry|alphabet|script|dialect|dialects)\b)", re.I)
#: states, their institutions and other non-personal uses: "the Turkish Government", "English law"
_NOT_PERSON_AFTER = frozenset("""
government governments authorities authority state states army armed military police gendarmerie navy court
courts judiciary parliament legislature ministry ministries minister ministers embassy consulate delegation
side law laws legislation constitution constitutional code criminal civil administration officials forces troops
border borders territory territories coast airspace economy market markets currency press media television
radio newspaper newspapers company companies airline airlines bank banks league championship cup team
fries toast cheese pastry delight roulette dressing horn bulldog shepherd breakfast cuisine food restaurant
""".split())
#: what an adjective can describe when it is about a person: "a Portuguese actor", "Turkish nationals",
#: "of Kurdish origin", "a Serbian retired tennis player"
_PERSON_NOUNS = frozenset("""
national nationals citizen citizens nationality origin origins descent ancestry background ethnicity man men woman
women girl girls boy boys child children people person persons family families community communities minority
minorities emigrant emigrants immigrant immigrants migrant migrants refugee refugees asylum-seeker asylum-seekers
seeker seekers worker workers resident residents parents believer believers faith convert converts
""".split()) | _ROLE_NOUNS | {r + "s" for r in _ROLE_NOUNS}
_PREDICATIVE = re.compile(r"(?:^|\W)(?:is|was|are|were|be|been|became|become|becomes|being|am|'s|’s)\s+$", re.I)
_FUNCTION_WORDS = frozenset("at in on with to for by from as of and or but the a an is was are were at home".split())
_SENTENCE_START = re.compile(r"(?:^|[.!?]\s+|\n\s*)$")
_EVERYDAY_AT_START = frozenset({"Polish"})
_PRECEDING_OK = frozenset({"Native", "Black", "White", "Ethnic", "Orthodox"})


def _person_context(before: str, after: str) -> bool:
    words = re.findall(r"[A-Za-z][\w'’-]*", after[:40])[:4]
    for w in words[:3]:
        if w[0].isupper() and w not in GROUP_WORDS:
            break
        if any(x.lower() in _PERSON_NOUNS for x in w.split("-")):
            return True
    return bool(_PREDICATIVE.search(before))


class DemographicDetector:
    """Nationalities, ethnic groups and religions (``NRP``)."""

    name = "demographic"

    def detect(self, text: str, ctx: DetectionContext) -> list[Detection]:
        out: list[Detection] = []
        i = 0
        while (m := _WORD_RE.search(text, i)) is not None:
            i = m.end()
            w = m.group(0)
            if w not in GROUP_WORDS and w not in _TWO_WORD:
                continue
            start, end = m.start(), m.end()
            # a run of group words is one mention: "Russian Orthodox", "Turkish Kurds"
            while (n := re.match(r" ([A-Z][a-z'’]+)\b", text[end:end + 30])) and n.group(1) in GROUP_WORDS:
                end += n.end()
            i = max(i, end)
            span = text[start:end]
            before = text[max(0, start - 40):start]
            after = text[end:end + 40]
            at_start = bool(_SENTENCE_START.search(before)) or start == 0
            if w in _EVERYDAY_AT_START and at_start:
                continue
            prev = re.search(r"([A-Z][\w'’-]*)[ \t]+$", before)
            if prev and not at_start and prev.group(1) not in _PRECEDING_OK \
                    and not _SENTENCE_START.search(before[:prev.start()]):
                continue                                     # "Burj Al Arab", "AS Roma": inside another name
            if re.match(r"[ \t]+[A-Z][\w'’-]", after):
                continue                                     # "Turkish Airlines", "Christian Bale", "Catholic Church"
            nxt = re.match(r"[\s-]+([A-Za-z]+)", after)
            if nxt and nxt.group(1).lower() in _NOT_PERSON_AFTER:
                continue
            if _LANG_AFTER.match(after):
                continue
            if _LANG_BEFORE.search(before) and not (nxt and nxt.group(1).islower()
                                                     and nxt.group(1) not in _FUNCTION_WORDS):
                continue                                     # "into English.", "spoke only English at home"
            self_standing = any(x in _SELF_STANDING for x in span.split()) or \
                span in ("Roman Catholic", "Roman Catholics", "Greek Catholic", "Jehovah's Witness",
                         "Jehovah's Witnesses", "African American", "African Americans") or span.endswith("s")
            personal = _person_context(before, after)
            if not (self_standing or personal):
                continue                                     # "the Japanese destroyer", "British rule"
            if span.lower() in ctx.allowlist:
                continue
            score = 0.8 if personal else 0.7
            d = make("NRP", start, end, text, score, self.name)
            d.context_signals = ["lexicon:group"] + (["person_context"] if personal else [])
            out.append(d)
        return out
