import pytest

from adversary_atlas.indicators import classify
from adversary_atlas.models import Evidence, Indicator


@pytest.mark.parametrize(("raw", "kind", "expected"), [
    ("192.0.2.1", "ipv4", "192.0.2.1"),
    ("EXAMPLE.COM.", "domain", "example.com"),
    ("https://Example.com/path#fragment", "url", "https://example.com/path"),
    ("A" * 64, "sha256", "a" * 64),
    ("analyst@example.com", "email", "analyst@example.com"),
])
def test_classify(raw, kind, expected):
    assert classify(raw) == (kind, expected)


@pytest.mark.parametrize("raw", ["", "not a domain", "ftp://example.com", "999.999.1.1"])
def test_reject_invalid(raw):
    with pytest.raises(ValueError):
        classify(raw)


def test_evidence_validation():
    with pytest.raises(ValueError):
        Evidence(source="", confidence="high")
    with pytest.raises(ValueError):
        Evidence(source="feed", reference="javascript:alert(1)")


def test_indicator_normalizes_tags():
    item = Indicator("example.com", "domain", tags=["OSINT", "osint", ""])
    assert item.tags == ["osint"]
