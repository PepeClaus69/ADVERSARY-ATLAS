import json

from adversary_atlas.cli import main


def test_cli_add_merge_list_and_export(tmp_path, monkeypatch, capsys):
    database = tmp_path / "atlas.jsonl"
    monkeypatch.setattr(
        "sys.argv",
        ["atlas", "--db", str(database), "add", "Example.COM", "--source", "unit-test",
         "--confidence", "high", "--tag", "phishing"],
    )
    assert main() == 0
    first = json.loads(capsys.readouterr().out)
    assert first["status"] == "saved"
    assert first["indicator"]["value"] == "example.com"

    monkeypatch.setattr(
        "sys.argv",
        ["atlas", "--db", str(database), "add", "example.com", "--source", "second-source"],
    )
    assert main() == 0
    second = json.loads(capsys.readouterr().out)
    assert len(second["indicator"]["evidence"]) == 2

    monkeypatch.setattr("sys.argv", ["atlas", "--db", str(database), "list"])
    assert main() == 0
    listed = capsys.readouterr().out
    assert "example.com" in listed

    output = tmp_path / "export.json"
    monkeypatch.setattr(
        "sys.argv", ["atlas", "--db", str(database), "export", "--output", str(output)]
    )
    assert main() == 0
    assert len(json.loads(output.read_text(encoding="utf-8"))) == 1


def test_cli_rejects_invalid_indicator(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv",
        ["atlas", "--db", str(tmp_path / "atlas.jsonl"), "add", "bad value", "--source", "test"],
    )
    assert main() == 2
    assert "error" in capsys.readouterr().err
