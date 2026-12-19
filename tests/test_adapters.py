"""Input normalisation keeps offsets aligned with the source."""
from __future__ import annotations

import io
import zipfile

import pytest

from cipher.core.errors import FeatureDisabled, ValidationFailed
from cipher.ingest.registry import AdapterRegistry

REG = AdapterRegistry()


def test_text_offsets_identity():
    doc = REG.normalize("text", "Hello Asha.", tenant_id="t")
    assert doc.locate(6, 10) == {"segment_kind": "text", "source_start": 6, "source_end": 10}


def test_markdown_preserves_offsets_and_sections():
    md = "# Intro\nAsha leads.\n## Team\nRavi helps."
    doc = REG.normalize("markdown", md, tenant_id="t")
    assert doc.text == md
    off = md.index("Ravi")
    assert doc.segment_at(off).section == "Team"
    assert doc.locate(off, off + 4)["source_start"] == off


def test_html_drops_script_and_tracks_source():
    html = "<html><body><h1>Profile</h1><p>Asha Rao</p><script>steal()</script></body></html>"
    doc = REG.normalize("html", html, tenant_id="t")
    assert "steal" not in doc.text and "Asha Rao" in doc.text
    s = doc.text.index("Asha")
    assert html[doc.locate(s, s + 8)["source_start"]:][:8] == "Asha Rao"


def test_json_field_paths():
    doc = REG.normalize("json", '{"a": {"b": [{"email": "x@example.com"}]}}', tenant_id="t")
    s = doc.text.index("x@example.com")
    assert doc.locate(s, s + 13)["field_path"] == "a.b[0].email"


def test_chat_speakers():
    doc = REG.normalize("chat", [{"role": "user", "content": "I am Asha"}, {"role": "assistant", "content": "Hi"}],
                        tenant_id="t")
    assert doc.segment_at(doc.text.index("Asha")).speaker == "user"


def test_docx_stdlib():
    xml = ('<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
           '<w:p><w:r><w:t>Asha Rao joined Zentrix Labs.</w:t></w:r></w:p></w:body></w:document>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", xml)
    doc = REG.normalize("docx", buf.getvalue(), tenant_id="t")
    assert doc.text == "Asha Rao joined Zentrix Labs."


def test_bad_inputs():
    with pytest.raises(ValidationFailed):
        REG.normalize("json", "{not json", tenant_id="t")
    with pytest.raises(ValidationFailed):
        REG.normalize("docx", b"not a zip", tenant_id="t")
    with pytest.raises(ValidationFailed):
        REG.normalize("image", "x", tenant_id="t")  # OCR not implemented: rejected, not faked


def test_pdf_requires_optional_dependency():
    try:
        import pypdf  # noqa: F401
    except ImportError:
        with pytest.raises(FeatureDisabled):
            REG.normalize("pdf", b"%PDF-1.4", tenant_id="t")


def test_deep_nesting_rejected():
    payload: dict = {}
    cur = payload
    for _ in range(40):
        cur["x"] = {}
        cur = cur["x"]
    cur["v"] = 1
    with pytest.raises(ValidationFailed):
        REG.normalize("json", payload, tenant_id="t")


def test_chunks_cover_text_without_splitting_sentences():
    text = " ".join(f"Sentence number {i} is here." for i in range(200))
    doc = REG.normalize("text", text, tenant_id="t")
    assert doc.chunks[0].start == 0 and doc.chunks[-1].end == len(text)
    for a, b in zip(doc.chunks, doc.chunks[1:]):
        assert a.end == b.start
        assert text[a.end - 2:a.end].strip().endswith(".") or text[a.end - 1] == " "
