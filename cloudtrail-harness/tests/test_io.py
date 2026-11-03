import json

import pytest

from cth.io import read_ndjson, sha256_json, write_json_atomic, write_ndjson_atomic


def test_sha256_json_is_key_order_independent():
    assert sha256_json({"a": 1, "b": 2}) == sha256_json({"b": 2, "a": 1})


def test_atomic_write_leaves_no_tmp_on_success(tmp_path):
    p = tmp_path / "x.json"
    write_json_atomic(p, {"a": 1})
    assert [f.name for f in tmp_path.iterdir()] == ["x.json"]


def test_atomic_write_keeps_old_file_when_serialization_fails(tmp_path):
    p = tmp_path / "x.json"
    write_json_atomic(p, {"a": 1})
    with pytest.raises(TypeError):
        write_json_atomic(p, {"a": object()})
    assert json.loads(p.read_text(encoding="utf-8")) == {"a": 1}
    assert [f.name for f in tmp_path.iterdir()] == ["x.json"]


def test_roundtrip_in_korean_space_dir(tmp_path):
    p = tmp_path / "보안 프로젝트" / "a b.ndjson"
    rows = [{"k": "한글"}, {"k": 2}]
    write_ndjson_atomic(p, rows)
    assert list(read_ndjson(p)) == rows
