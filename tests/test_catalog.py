import json

import pytest

from adversary_atlas.catalog import export_catalog, import_catalog
from adversary_atlas.cli import main
from adversary_atlas.models import SecurityTool
from adversary_atlas.tool_store import load_tools, save_tools


def sample() -> SecurityTool:
    return SecurityTool(
        name="Example Framework",
        category="assessment",
        description="Test fixture.",
        source="project docs",
        license="MIT",
        website="https://example.org",
        capabilities=["inventory", "inventory"],
        risks=["authorization required"],
        defensive_uses=["validate internal controls"],
        tags=["LAB"],
        confidence="medium",
    )


def test_model_validation_and_normalization() -> None:
    item = sample()
    assert item.capabilities == ["inventory"]
    assert item.tags == ["lab"]
    with pytest.raises(ValueError):
        SecurityTool(name="", category="x", description="x", source="x")
    with pytest.raises(ValueError):
        SecurityTool(
            name="x",
            category="x",
            description="x",
            source="x",
            website="file:///etc/passwd",
        )


def test_store_round_trip(tmp_path) -> None:
    path = tmp_path / "nested" / "tools.jsonl"
    save_tools(path, [sample()])
    assert load_tools(path)[0].to_dict() == sample().to_dict()


def test_versioned_catalog_round_trip(tmp_path) -> None:
    path = tmp_path / "catalog.json"
    export_catalog([sample()], path)
    assert import_catalog(path)[0].name == "Example Framework"
    data = json.loads(path.read_text())
    data["schema_version"] = 999
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="Unsupported catalog schema"):
        import_catalog(path)


def test_cli_add_list_export_duplicate(tmp_path, monkeypatch, capsys) -> None:
    database = tmp_path / "tools.jsonl"
    add_args = [
        "atlas", "--tools-db", str(database), "tool", "add", "Test Tool",
        "--category", "analysis", "--description", "Test entry",
        "--source", "official docs", "--license", "Apache-2.0",
        "--capability", "static analysis", "--risk", "false positives",
        "--defensive-use", "review owned code",
    ]
    monkeypatch.setattr("sys.argv", add_args)
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["status"] == "saved"

    monkeypatch.setattr(
        "sys.argv", ["atlas", "--tools-db", str(database), "tool", "list"]
    )
    assert main() == 0
    assert "Test Tool" in capsys.readouterr().out

    output = tmp_path / "catalog.json"
    monkeypatch.setattr(
        "sys.argv",
        [
            "atlas", "--tools-db", str(database), "tool", "export",
            "--output", str(output),
        ],
    )
    assert main() == 0
    assert json.loads(output.read_text())["schema_version"] == 1

    monkeypatch.setattr(
        "sys.argv",
        [
            "atlas", "--tools-db", str(database), "tool", "add", "Test Tool",
            "--category", "analysis", "--description", "duplicate",
            "--source", "docs",
        ],
    )
    assert main() == 2
    assert "already exists" in capsys.readouterr().err


def test_cli_import(tmp_path, monkeypatch, capsys) -> None:
    source = tmp_path / "source.json"
    export_catalog([sample()], source)
    target = tmp_path / "target.jsonl"
    monkeypatch.setattr(
        "sys.argv",
        [
            "atlas", "--tools-db", str(target), "tool", "import",
            "--input", str(source),
        ],
    )
    assert main() == 0
    assert "Imported 1 tool(s)" in capsys.readouterr().out
    assert load_tools(target)[0].name == "Example Framework"
