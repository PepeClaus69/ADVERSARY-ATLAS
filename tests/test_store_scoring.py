from adversary_atlas.models import Evidence, Indicator
from adversary_atlas.scoring import score_indicator
from adversary_atlas.store import load_indicators, save_indicators


def test_atomic_store_round_trip(tmp_path):
    path = tmp_path / "nested" / "atlas.jsonl"
    original = [Indicator("example.com", "domain", [Evidence("test", confidence="high")])]
    save_indicators(path, original)
    loaded = load_indicators(path)
    assert loaded[0].to_dict() == original[0].to_dict()


def test_missing_store_is_empty(tmp_path):
    assert load_indicators(tmp_path / "missing.jsonl") == []


def test_score_is_explainable_and_bounded():
    item = Indicator("example.com", "domain", [Evidence("feed", confidence="high")],
                     tags=["reviewed"], context="Observed in a controlled lab report")
    result = score_indicator(item)
    assert 0 <= result.value <= 100
    assert result.level == "medium"
    assert result.reasons
