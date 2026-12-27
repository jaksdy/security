"""보고서(scanner/report.py) 테스트. 실제 스캔 없이 결과 파일 모양의 dict 로 만든다."""

import json

import pytest

from scanner import report
from scanner.__main__ import save_report
from scanner.catalog import ITEMS
from scanner.verify.base import Finding
from scanner.verify.engine import VerifyResult

PAYLOAD = '<script>alert(1)</script>"\'<img src=x onerror=alert(2)>'


def finding(code, grade="proven", evidence="근거", url="http://t/a", param="q"):
    f = Finding(code=code, url=url, title=f"{code} 제목", evidence=evidence, param=param, grade=grade,
                proof_kind="content" if grade == "proven" else "")
    return f.to_dict()


def result(findings, runs=None, skipped=None, **extra):
    data = {
        "meta": {"targets": ["http://t/index"], "allowed_hosts": ["t"], "llm": "none", "requests": 10,
                 "started_at": "2026-11-27T10:00:00+09:00", "finished_at": "2026-11-27T10:03:00+09:00"},
        "complete": True,
        "results": [{"endpoint": {}, "plan": []}],
        "verify": {"findings": findings, "skipped": skipped or [], "errors": [],
                   "runs_by_code": runs if runs is not None else {}},
        "catalog": [{k: it.get(k) for k in ("code", "name", "severity", "kisa", "owasp", "automation", "needs", "fix")}
                    for it in ITEMS],
    }
    data.update(extra)
    return data


def test_target_values_are_escaped():
    page = report.build_html(result([finding("XS", evidence=PAYLOAD, url=f"http://t/x?q={PAYLOAD}")],
                                    runs={"XS": 1}))
    assert "<script" not in page                      # 보고서에 스크립트가 하나도 없어야 함
    assert "<img src=x" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_item_status():
    data = result(
        [finding("SI"), finding("CF", grade="signal")],
        runs={"SI": 2, "CF": 3, "XS": 4},                      # XS 는 실행했지만 발견 없음, FD 는 실행 0회
        skipped=[{"code": "SF", "reason": "전제 조건 없음: oob"}],
    )
    items = {it["code"]: it["status"] for it in report.prepare(data)["items"]}
    assert items["SI"] == "vuln"
    assert items["CF"] == "signal"
    assert items["XS"] == "undetected"   # 발견 없음 = 미검출 (양호 아님)
    assert items["FD"] == "none"
    assert items["SF"] == "skipped"


def test_findings_numbered_by_severity():
    d = report.prepare(result([finding("OW-SH"), finding("SI"), finding("OW-OR")], runs={}))
    assert [(f["id"], f["code"]) for f in d["findings"]] == [("V-01", "SI"), ("V-02", "OW-OR"), ("V-03", "OW-SH")]


def test_fix_and_accuracy_sections():
    acc = {"target": "DVWA", "mode": "규칙만", "total": {"tp": 3, "fp": 1, "fn": 0},
           "levels": {"low": {"XS": {"tp": 3, "fp": 1, "fn": 0, "fp_items": ["a[b]"], "fn_items": [],
                                     "unsupported": ["DOM XSS 설명"]}}}}
    page = report.build_html(result([finding("SI")], runs={"SI": 1}), acc)
    assert "조치 방안" in page and "Prepared Statement" in page    # 카탈로그 fix 문구
    assert 'id="accuracy"' in page and "DOM XSS 설명" in page
    assert 'id="accuracy"' not in report.build_html(result([], runs={}))  # 안 주면 절이 없음


def test_old_result_without_catalog_or_runs():
    data = result([finding("SI")])
    del data["catalog"], data["meta"], data["verify"]["runs_by_code"]
    page = report.build_html(data)
    assert "기록 없음" in page                     # 메타가 없으면 그렇다고 표시
    statuses = {it["status"] for it in report.prepare(data)["items"]}
    assert "none" not in statuses                  # 실행 횟수를 모르면 '대상 없음'으로 단정하지 않음


def test_requires_verify():
    with pytest.raises(ValueError):
        report.build_html({"results": []})


def test_tidy_evidence():
    assert report.tidy("보낸 값: x\n\n\n\n            <pre>y</pre>\n\n") == "보낸 값: x\n\n  <pre>y</pre>"


def test_save_report_writes_meta_catalog_runs(tmp_path):
    vr = VerifyResult(runs_by_code={"SI": 2})
    out = tmp_path / "r.json"
    save_report([], str(out), True, [], vr, {"requests": 5})
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["meta"] == {"requests": 5}
    assert data["verify"]["runs_by_code"] == {"SI": 2}
    assert {c["code"] for c in data["catalog"]} == {it["code"] for it in ITEMS}
    assert all(c["fix"] for c in data["catalog"])   # 22개 항목 모두 조치 방안이 있음


# ── 대시보드 (scanner/report_dash.py) ──────────────────

from scanner import report_dash  # noqa: E402


def test_embed_json_cannot_close_script_block():
    s = report_dash.embed_json({"ev": "</script><script>alert(1)</script>&"})
    assert "<" not in s and ">" not in s and "&" not in s
    assert json.loads(s) == {"ev": "</script><script>alert(1)</script>&"}   # 값은 그대로 복원됨


def test_dashboard_keeps_payload_inert():
    data = result([finding("XS", evidence=PAYLOAD, url=f"http://t/x?q={PAYLOAD}", param=PAYLOAD)], runs={"XS": 1})
    page = report_dash.build_dashboard(data)
    assert "<script>alert" not in page and "<img src=x" not in page
    assert page.count("<script") == 2                 # 데이터 블록 + 대시보드 코드, 그 외 없음
    assert "innerHTML" not in page                    # 데이터는 textContent 로만 넣는다
    start = page.index('id="data">') + len('id="data">')
    payload = json.loads(page[start:page.index("</script>", start)])
    assert payload["findings"][0]["ev"] == PAYLOAD    # 원래 값은 데이터로 그대로 전달


def test_dashboard_data_shape():
    data = result([finding("SI", url="http://t/a/b?id=1", param="id"), finding("CF", grade="signal")],
                  runs={"SI": 1, "CF": 1, "XS": 1})
    data["results"] = [{"endpoint": {"method": "GET", "url": "http://t/a/b", "params": [{"name": "id"}]}, "plan": []}]
    p = report_dash.dashboard_data(data, None)
    assert p["endpoints"] == [{"m": "GET", "p": "/a/b", "q": ["id"]}]
    assert p["findings"][0]["path"] == "/a/b"         # 그래프에서 경로 노드에 붙일 때 쓰는 값
    st = {i["code"]: (i["status"], i["conf"], i["cand"]) for i in p["items"]}
    assert st["SI"] == ("vuln", 1, 0) and st["CF"] == ("signal", 0, 1) and st["XS"] == ("undetected", 0, 0)
    assert p["meta"]["host"] == "t" and p["acc"] is None


def signal_with_note():
    f = Finding(code="SI", url="http://t/a?id=1", title="SI 제목", evidence="근거", param="id", grade="signal")
    f.with_note("likely", "이스케이프 미적용으로 악용 가능", "ollama:qwen3:14b")
    return f.to_dict()


def test_reports_show_model_note():
    data = result([signal_with_note()], runs={"SI": 1})
    # 문서형: '모델 의견' 블록이 보이고, 판정이 아님을 표시
    doc = report.build_html(data)
    assert "모델 의견" in doc and "취약 가능성 높음" in doc and "ollama:qwen3:14b" in doc
    # 대시보드: note 는 데이터 블록(textContent)으로만 전달, innerHTML 없음
    dash = report_dash.build_dashboard(data)
    assert "innerHTML" not in dash
    start = dash.index('id="data">') + len('id="data">')
    payload = json.loads(dash[start:dash.index("</script>", start)])
    assert payload["findings"][0]["note"]["verdict"] == "likely"
