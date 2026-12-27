"""비밀 설정(.env) 읽기와 유출 방지 설정 테스트."""

import os
from pathlib import Path

from scanner.localenv import DEFAULT_PATH, load_local_env

ROOT = Path(__file__).resolve().parents[1]


def test_loads_values_without_overriding(tmp_path, monkeypatch):
    f = tmp_path / ".env"
    f.write_text("# 주석\nWS_TEST_A=hello\nWS_TEST_B='quoted'\nWS_TEST_EMPTY=\nWS_TEST_KEEP=from-file\nnot a line\n",
                 encoding="utf-8")
    for k in ("WS_TEST_A", "WS_TEST_B", "WS_TEST_EMPTY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("WS_TEST_KEEP", "from-shell")

    names = load_local_env(f)
    assert names == ["WS_TEST_A", "WS_TEST_B"]          # 이름만 돌려줌 (값 아님)
    assert os.environ["WS_TEST_A"] == "hello" and os.environ["WS_TEST_B"] == "quoted"
    assert "WS_TEST_EMPTY" not in os.environ             # 빈 칸은 무시
    assert os.environ["WS_TEST_KEEP"] == "from-shell"    # 이미 있던 값은 덮지 않음
    for k in names:
        monkeypatch.delenv(k)


def test_missing_file_is_fine(tmp_path):
    assert load_local_env(tmp_path / "없음.env") == []


def test_env_file_is_excluded_everywhere():
    assert DEFAULT_PATH == ROOT / ".env"
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".env" in ignore                               # 저장소에 안 올라감
