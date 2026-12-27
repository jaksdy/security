"""LLM 참고 의견(assess) 테스트. 등급(grade)은 안 바뀌고 note 만 붙는지 본다."""

import pytest

from scanner.verify.assess import assess_findings, parse_answer
from scanner.verify.base import Finding


class FakeProvider:
    """ask() 로 고정 JSON 을 돌려주는 가짜 provider. 어떤 프롬프트가 왔는지도 기록."""
    name = "ollama"
    model = "qwen3:14b"

    def __init__(self, answer, disabled=False):
        self.answer = answer
        self.disabled = disabled
        self.prompts = []

    def ask(self, prompt):
        self.prompts.append(prompt)
        return self.answer


def cand(code="SI"):
    return Finding(code=code, url="http://a.test/x", title="t", evidence="근거", param="q", grade="signal")


def conf(code="XS"):
    return Finding(code=code, url="http://a.test/y", title="t", evidence="근거", param="q", grade="proven", proof_kind="content")


# ── parse_answer ─────────────────────────────────────

@pytest.mark.parametrize("text, expect", [
    ('{"verdict": "likely", "reason": "on* 흔적 없음"}', {"verdict": "likely", "reason": "on* 흔적 없음"}),
    ('앞 설명 {"verdict":"unlikely","reason":"방어 있음"} 뒤 설명', {"verdict": "unlikely", "reason": "방어 있음"}),
    ('{"verdict": "unsure", "reason": ""}', {"verdict": "unsure", "reason": ""}),
    ('{"verdict": "vulnerable", "reason": "x"}', None),   # 허용 안 된 verdict
    ('설명만 있고 JSON 없음', None),
    ('', None),
])
def test_parse_answer(text, expect):
    assert parse_answer(text) == expect


# ── assess_findings ──────────────────────────────────

def test_assess_attaches_only_to_signals_without_changing_grade():
    findings = [cand(), conf()]
    p = FakeProvider('{"verdict": "likely", "reason": "강한 신호"}')
    n = assess_findings(findings, p, "ollama:qwen3:14b")
    assert n == 1                                   # proven 은 평가 안 함
    assert findings[0].grade == "signal"            # 등급 불변
    assert findings[0].note == {"verdict": "likely", "reason": "강한 신호", "model": "ollama:qwen3:14b"}
    assert findings[1].note is None                 # proven 은 그대로
    assert len(p.prompts) == 1                       # 후보 1건에만 질의


def test_assess_noop_without_provider_or_when_disabled():
    f = cand()
    assert assess_findings([f], None, "x") == 0 and f.note is None
    assert assess_findings([f], FakeProvider("{}", disabled=True), "x") == 0 and f.note is None


def test_assess_skips_broken_answer():
    f = cand()
    assert assess_findings([f], FakeProvider("쓰레기 응답"), "ollama:qwen3:14b") == 0
    assert f.note is None                            # 깨진 응답이면 그냥 신호로 남음
