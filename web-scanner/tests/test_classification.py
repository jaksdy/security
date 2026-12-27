"""DVWA 실측에서 발견한 분류 문제 4건이 고쳐졌는지 확인하는 테스트."""

from bs4 import BeautifulSoup

from scanner.__main__ import print_skipped
from scanner.crawler import endpoint_from_url, endpoints_from_forms
from scanner.llm import planner
from scanner.llm.provider import NoLLM
from scanner.models import Endpoint, Param


def codes(ep: Endpoint) -> dict[str, tuple[str, set[str]]]:
    """{파라미터이름: (타입, 점검 코드 집합)}"""
    return {r["name"]: (r["type"], {c["code"] for c in r["checks"]})
            for r in planner.classify_endpoint(ep, NoLLM())}


def test_reflected_xss_name_param_gets_xs():
    # DVWA /vulnerabilities/xss_r/?name=  -> name 은 template 타입이지만 XS 점검이 붙어야 한다
    ep = endpoint_from_url("http://lab.test/vulnerabilities/xss_r/?name=a", "x")
    ptype, checks = codes(ep)["name"]
    assert ptype == "template"
    assert {"XS", "CI"} <= checks


def test_input_type_beats_name():
    html = """<form method="post" enctype="multipart/form-data">
      <input type="file" name="uploaded">
      <input type="password" name="pin">
      <textarea name="mtxMessage"></textarea>
      <input type="hidden" name="MAX_FILE_SIZE" value="100000">
    </form>"""
    ep = endpoints_from_forms(BeautifulSoup(html, "html.parser"), "http://lab.test/upload/")[0]
    result = codes(ep)
    assert result["uploaded"][0] == "file" and "FU" in result["uploaded"][1]
    assert result["pin"][0] == "credential"      # 이름(pin)으로는 몰라도 type=password 라서
    assert result["mtxMessage"][0] == "text"     # textarea 는 저장·출력되는 텍스트
    assert result["MAX_FILE_SIZE"][0] == "other"  # hidden 은 type 만으로는 판단하지 않음


def test_same_name_params_are_deduplicated():
    html = """<form><input type="radio" name="direction" value="enc" checked>
              <input type="radio" name="direction" value="dec"><input name="message"></form>"""
    ep = endpoints_from_forms(BeautifulSoup(html, "html.parser"), "http://lab.test/c/")[0]
    assert [p.name for p in ep.params] == ["direction", "message"]
    ep2 = endpoint_from_url("http://lab.test/a?x=1&x=2&y=3", "x")
    assert [p.name for p in ep2.params] == ["x", "y"]


def test_llm_type_adds_checks_instead_of_replacing():
    # 실측에서 발견한 문제의 재현: DVWA csp 의 'include' 는 이름으로 모호해 규칙은 'other'로
    # 남기고(그래서 XS 가 붙어 있음) 둔다. LLM 이 'file' 로 재분류하면, 전엔 XS 가 사라지고
    # FD/FU 만 남아 그 자리의 XSS 를 놓쳤다. 이제는 둘 다 남아야 한다.
    class FakeLLM:
        name, disabled = "fake", False
        def ask(self, prompt):
            return '{"params": [{"name": "include", "type": "file", "reason": "looks like a filename"}]}'

    ep = Endpoint("GET", "http://lab.test/vulnerabilities/csp/", [Param("include", "query", "default.php")])
    row = planner.classify_endpoint(ep, FakeLLM())[0]
    assert row["type"] == "file" and row["by"] == "llm+rule"
    assert "XS" in {c["code"] for c in row["checks"]}          # 규칙(other)이 주던 점검이 안 사라짐
    assert "FD" in {c["code"] for c in row["checks"]}           # LLM(file)이 주는 점검도 더해짐


def test_llm_same_type_as_rule_is_not_marked_combined():
    class FakeLLM:
        name, disabled = "fake", False
        def ask(self, prompt):
            return '{"params": [{"name": "name", "type": "template", "reason": "x"}]}'

    ep = endpoint_from_url("http://lab.test/vulnerabilities/xss_r/?name=a", "x")
    row = [r for r in planner.classify_endpoint(ep, FakeLLM()) if r["name"] == "name"][0]
    assert row["by"] == "llm"                                   # 같은 타입이면 그냥 llm (합친 게 아님)


def test_input_type_is_given_to_llm_prompt():
    ep = Endpoint("POST", "http://lab.test/u", [Param("uploaded", "form", "", "file")])
    assert "(입력칸: file)" in planner.build_prompt(ep, ep.params)


def test_classify_params_only_touches_given_params_and_tags_hidden():
    # OW-HP 가 되먹이는 새 파라미터만 분류하고, 엔드포인트의 다른 파라미터는 손대지 않는다
    ep = Endpoint("GET", "http://lab.test/list", [Param("page", "query", "1")])
    new_param = [Param("id", "query", "1")]
    rows = planner.classify_params(ep, new_param, NoLLM())
    assert [r["name"] for r in rows] == ["id"]
    assert rows[0]["by"] == "hidden+rule"
    assert "SI" in {c["code"] for c in rows[0]["checks"]}


def test_classify_params_empty_list_is_empty():
    ep = Endpoint("GET", "http://lab.test/list", [])
    assert planner.classify_params(ep, [], NoLLM()) == []


def test_skipped_hosts_are_summarized(capsys):
    skipped = [{"url": f"https://github.com/p{i}", "kind": "host", "reason": "허용되지 않은 호스트"} for i in range(30)]
    skipped += [{"url": "http://lab.test/setup.php", "kind": "path", "reason": "제외 경로: /setup.php"}]
    print_skipped(skipped)
    out = capsys.readouterr().out
    assert "setup.php" in out                          # 스코프 안에서 건너뛴 것은 하나씩
    assert "github.com 30" in out                      # 스코프 밖 호스트는 개수로 요약
    assert out.count("github.com/p") == 0              # 개별 URL 은 화면에 안 나옴
