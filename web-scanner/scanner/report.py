"""점검 결과(result.json)를 HTML 보고서로, 원하면 PDF 로도 만든다.

사용법
  python -m scanner.report work/result.json --out report.html
  python -m scanner.report work/result.json --accuracy labs/levels/accuracy.json --out report.html --pdf

보고서 구성 (주통 점검 결과 보고서 순서를 따름)
  표지     대상·기간·기준·도구
  1 요약   항목별 결과 개수, 중요도별 발견 건수, 항목별 발견 막대
  2 항목별 점검 결과   22개 항목마다 취약 / 확인 필요 / 미검출 / 대상 없음 / 미실행
  3 발견 상세   V-01 … 번호, 위치, 판정 근거, 조치 방안
  4 탐지 정확도  (--accuracy 를 줬을 때만) DVWA 수준별 정탐·오탐·미탐
  부록     건너뛴 점검, 에러, 판정 기준

안전
  - 응답에서 가져온 값(근거, URL)에는 XSS 페이로드가 들어 있을 수 있다 → 전부 html.escape 로 출력
  - 보고서에 스크립트는 없다 (HTML 한 파일, 인쇄·PDF 그대로 동작)
"""

import argparse
import html
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from .verify.base import VULN_GRADES, normalize_finding

SEV_ORDER = {"상": 0, "중": 1, "하": 2}
SEV_CLASS = {"상": "high", "중": "mid", "하": "low"}

# 항목별 결과. (표시 문구, css 클래스, 기호) — 색만으로 구분하지 않도록 기호와 글자를 같이 쓴다
# "양호" 는 없다: 블랙박스 점검은 안전을 증명할 수 없으므로 발견이 없으면 "미검출" 로만 쓴다 (판정 v2)
STATUS = {
    "vuln":       ("취약", "vuln", "✕"),
    "signal":     ("확인 필요", "cand", "?"),
    "undetected": ("미검출", "ok", "○"),
    "none":       ("대상 없음", "none", "–"),
    "skipped":    ("미실행", "skip", "–"),
}

# 발견 항목 등급 표시
GRADE_LABEL = {"proven": "증명", "ai_judged": "AI 판정", "signal": "신호"}
PROOF_LABEL = {"exec": "실행", "observed": "직접 관찰", "oob": "외부 콜백", "timing": "시간 지연",
               "content": "고유 내용", "response": "응답 비교"}


def is_vuln(f: dict) -> bool:
    return f["grade"] in VULN_GRADES


def tried_text(t: dict | None) -> str:
    """미검출 칸 비고: 무엇을 얼마나 시도했나. 시도 기록이 없는 예전 결과면 빈 문자열."""
    if not t:
        return ""
    fams = " · ".join(f"{k} {v}" for k, v in t["families"].items())
    return f'대상 {t["targets"]}개 · 요청 {t["requests"]}회' + (f" ({fams})" if fams else "")


def esc(v) -> str:
    """대상 서버에서 온 값을 그대로 넣지 않고 HTML 특수문자를 바꿔서 넣는다 (보고서 자체 XSS 방지)."""
    return html.escape("" if v is None else str(v), quote=True)


def tidy(evidence: str) -> str:
    """보고서 표시용으로만 근거 텍스트를 정리한다 (result.json 원본은 그대로).
    응답 조각에 딸려 온 빈 줄과 깊은 들여쓰기를 줄여서 읽기 좋게 만든다."""
    lines = [ln.rstrip() for ln in evidence.split("\n")]
    out = []
    for ln in lines:
        if not ln.strip() and (not out or not out[-1].strip()):
            continue  # 빈 줄이 연달아 나오면 하나만
        out.append(ln[:2] + ln[2:].lstrip() if len(ln) - len(ln.lstrip()) > 4 else ln)
    return "\n".join(out).strip()


# ── 데이터 정리 ─────────────────────────────────────────

def item_status(item: dict, findings: list[dict], runs: int, skip_reason: str | None) -> str:
    if skip_reason:
        return "skipped"
    if any(is_vuln(f) for f in findings):
        return "vuln"
    if findings:
        return "signal"
    return "undetected" if runs else "none"


def prepare(data: dict) -> dict:
    """result.json 을 보고서에 쓰기 좋은 모양으로 바꾼다."""
    verify = data.get("verify")
    if verify is None:
        raise ValueError("결과 파일에 verify 가 없습니다. 스캐너를 --verify 로 실행한 결과가 필요합니다.")
    catalog = data.get("catalog")
    if not catalog:  # 예전 결과 파일: 카탈로그 요약이 없으면 지금 카탈로그로 채운다
        from .catalog import ITEMS
        catalog = ITEMS

    findings = sorted(
        [normalize_finding(f) for f in verify["findings"]],  # 예전 결과 파일(confidence)도 읽는다
        key=lambda f: (SEV_ORDER.get(f["severity"], 9),
                       [c["code"] for c in catalog].index(f["code"]) if any(c["code"] == f["code"] for c in catalog) else 99,
                       not is_vuln(f), f["url"], f["param"]),
    )
    for n, f in enumerate(findings, start=1):
        f["id"] = f"V-{n:02d}"

    by_code = defaultdict(list)
    for f in findings:
        by_code[f["code"]].append(f)

    # 전제 조건 때문에 통째로 건너뛴 점검 (target 없는 skipped)
    skip_reason = {s["code"]: s["reason"] for s in verify["skipped"] if "target" not in s}
    runs = verify.get("runs_by_code", {})
    tried = verify.get("attempts_by_code", {})

    items = []
    for it in catalog:
        fs = by_code.get(it["code"], [])
        st = item_status(it, fs, runs.get(it["code"], 0), skip_reason.get(it["code"]))
        items.append({**it, "status": st, "findings": fs, "runs": runs.get(it["code"]),
                      "skip_reason": skip_reason.get(it["code"]), "tried": tried.get(it["code"])})

    # 결과 파일에 runs_by_code 가 없으면(예전 파일) 발견 없는 항목을 미검출/대상없음으로 가를 수 없다
    if "runs_by_code" not in verify:
        for it in items:
            if it["status"] in ("undetected", "none"):
                it["status"] = "undetected"

    return {
        "meta": data.get("meta", {}),
        "complete": data.get("complete", True),
        "endpoints": len(data.get("results", [])),
        "findings": findings,
        "items": items,
        "skipped_targets": [s for s in verify["skipped"] if "target" in s],
        "errors": verify["errors"],
    }


# ── 조각 만들기 ─────────────────────────────────────────

def sev_chip(sev: str) -> str:
    return f'<span class="sev sev-{SEV_CLASS.get(sev, "low")}"><i aria-hidden="true"></i>{esc(sev)}</span>'


def grade_chip(f: dict) -> str:
    """발견 항목의 등급 표시. 증명이면 무엇으로 증명했는지도 붙인다."""
    if f["grade"] == "proven":
        kind = PROOF_LABEL.get(f.get("proof_kind"), "")
        return f'<span class="conf conf-yes">증명{" · " + esc(kind) if kind else ""}</span>'
    if f["grade"] == "ai_judged":
        return '<span class="conf conf-yes">AI 판정</span>'
    return '<span class="conf conf-cand">신호 · 수동 확인</span>'


ASSESS_LABEL = {"likely": "취약 가능성 높음", "unlikely": "가능성 낮음", "unsure": "판단 보류"}


def assess_block(f: dict) -> str:
    """신호에 붙은 'LLM 참고 의견'. 등급이 아니라 참고 의견임을 분명히 표시한다. 없으면 빈 문자열."""
    a = f.get("note")
    if not a:
        return ""
    label = ASSESS_LABEL.get(a.get("verdict"), esc(str(a.get("verdict"))))
    return (f'<p class="assess"><b>모델 의견</b> (판정 아님, {esc(a.get("model", ""))}): '
            f'{esc(label)} — {esc(a.get("reason", ""))}</p>')


def status_chip(st: str) -> str:
    label, cls, mark = STATUS[st]
    return f'<span class="st st-{cls}"><b aria-hidden="true">{mark}</b>{label}</span>'


def tags(it: dict) -> str:
    kisa = "·".join(it.get("kisa") or []) or "—"
    owasp = " ".join(it.get("owasp") or [])
    return f'<span class="tag" title="주요정보통신기반시설 상세가이드 코드">주통 {esc(kisa)}</span>' \
           f'<span class="tag" title="OWASP Top 10:2025">{esc(owasp)}</span>'


def fmt_period(meta: dict) -> str:
    try:
        a = datetime.fromisoformat(meta["started_at"])
        b = datetime.fromisoformat(meta["finished_at"])
    except (KeyError, ValueError):
        return "기록 없음"
    mins = max(1, round((b - a).total_seconds() / 60))
    end = b.strftime("%H:%M") if a.date() == b.date() else b.strftime("%Y-%m-%d %H:%M")
    return f"{a.strftime('%Y-%m-%d %H:%M')} ~ {end} (약 {mins}분)"


def cover(d: dict) -> str:
    m = d["meta"]
    targets = m.get("targets") or []
    host = targets[0].split("://")[-1].split("/")[0] if targets else "대상 미기록"
    flags = []
    if m:
        flags.append("로그인 세션 사용" if m.get("authenticated") else "비로그인")
        if m.get("second_account"):
            flags.append("2계정(접근 제어)")
        if m.get("oob"):
            flags.append("OOB 콜백(SSRF)")
        if m.get("submit_forms"):
            flags.append("POST 폼 제출 허용")
        if m.get("upload_files"):
            flags.append("파일 업로드 허용")
    llm = m.get("llm")
    mode = "규칙 기반 (LLM 없음)" if llm in (None, "none") else f"규칙 + LLM 보조 ({llm})"
    rows = [
        ("점검 대상", "<br>".join(f'<code>{esc(t)}</code>' for t in targets) or "기록 없음"),
        ("허용 범위", " ".join(f'<code>{esc(h)}</code>' for h in m.get("allowed_hosts", [])) or "기록 없음"),
        ("점검 일시", esc(fmt_period(m))),
        ("점검 기준", "주요정보통신기반시설 기술적 취약점 분석·평가 상세가이드(2026) Web Application · OWASP Top 10:2025"),
        ("점검 방식", f"블랙박스 · 탐지 전용(비파괴) · {esc(mode)}"),
        ("점검 조건", esc(" · ".join(flags)) or "기록 없음"),
        ("수집 규모", f"엔드포인트 {d['endpoints']}개 · 요청 {esc(m.get('requests', '?'))}회"),
    ]
    dl = "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in rows)
    partial = "" if d["complete"] else '<p class="warn">점검이 중간에 중단되어 결과가 일부만 포함되어 있습니다.</p>'
    return f"""
<header class="cover">
  <div class="wrap">
    <p class="eyebrow">웹 애플리케이션 취약점 점검 결과 보고서</p>
    <h1>{esc(host)}</h1>
    {partial}
    <dl class="meta">{dl}</dl>
    <p class="tool">{esc(m.get("tool", "webscanner"))} · 보고서 생성 {datetime.now().strftime("%Y-%m-%d %H:%M")}</p>
  </div>
</header>"""


def summary(d: dict) -> str:
    items, findings = d["items"], d["findings"]
    st = Counter(it["status"] for it in items)
    checked = len(items) - st["skipped"]

    # 결과 개수 띠: 취약 / 확인 필요 / 미검출 / 대상 없음 / 미실행
    tiles = "".join(
        f'<div class="tile tile-{STATUS[k][1]}"><span class="num">{st[k]}</span>'
        f'<span class="lbl"><b aria-hidden="true">{STATUS[k][2]}</b>{STATUS[k][0]}</span></div>'
        for k in ("vuln", "signal", "undetected", "none", "skipped"))

    sev = Counter((f["severity"], is_vuln(f)) for f in findings)
    sev_rows = "".join(
        f"<tr><td>{sev_chip(s)}</td><td class='n'>{sev[(s, True)]}</td>"
        f"<td class='n'>{sev[(s, False)]}</td><td class='n'><b>{sev[(s, True)] + sev[(s, False)]}</b></td></tr>"
        for s in ("상", "중", "하"))

    vuln_names = [f'{esc(it["code"])} {esc(it["name"])}' for it in items if it["status"] == "vuln"]
    lead = (f"점검 가능한 {checked}개 항목 중 <strong>{st['vuln']}개 항목이 취약</strong>하고, "
            f"{st['signal']}개 항목은 사람이 확인해야 할 신호가 있습니다. "
            f"발견 {len(findings)}건 중 증거로 확인한 취약점이 "
            f"{sum(is_vuln(f) for f in findings)}건, "
            f"신호가 {sum(not is_vuln(f) for f in findings)}건입니다. "
            f"미검출 {st['undetected']}개 항목은 시도한 범위에서 못 찾았다는 뜻이며 안전을 뜻하지 않습니다.")
    worst = (f'<p class="lead-sub">취약 항목: {", ".join(vuln_names)}</p>' if vuln_names else "")

    return f"""
<section id="summary">
  <h2><span class="secno">1</span>점검 요약</h2>
  <p class="lead">{lead}</p>
  {worst}
  <div class="tiles" role="list">{tiles}</div>
  <div class="split">
    <div class="block">
      <h3>중요도별 발견 건수</h3>
      <table class="sevtable">
        <thead><tr><th>중요도</th><th class="n">취약</th><th class="n">신호</th><th class="n">합계</th></tr></thead>
        <tbody>{sev_rows}</tbody>
      </table>
    </div>
    <div class="block grow">
      <h3>항목별 발견 건수</h3>
      {bars(items)}
    </div>
  </div>
</section>"""


def bars(items: list[dict]) -> str:
    """항목별 발견 건수 막대. 취약(증명·AI 판정)은 꽉 찬 막대, 신호는 빗금 막대 (색 + 무늬로 구분)."""
    rows = [it for it in items if it["findings"]]
    if not rows:
        return '<p class="empty">발견된 항목이 없습니다.</p>'
    peak = max(len(it["findings"]) for it in rows)
    out = []
    for it in rows:
        conf = sum(is_vuln(f) for f in it["findings"])
        cand = len(it["findings"]) - conf
        cls = SEV_CLASS.get(it["severity"], "low")
        seg = ""
        if conf:
            seg += f'<span class="seg seg-{cls}" style="width:{conf / peak * 100:.2f}%" title="취약 {conf}건"></span>'
        if cand:
            seg += f'<span class="seg seg-{cls} hatch" style="width:{cand / peak * 100:.2f}%" title="신호 {cand}건"></span>'
        out.append(
            f'<div class="bar"><span class="bl"><code>{esc(it["code"])}</code> {esc(it["name"])}</span>'
            f'<span class="track">{seg}</span><span class="bv">{conf + cand}</span></div>')
    legend = ('<div class="legend"><span><i class="sw solid"></i>취약</span>'
              '<span><i class="sw hatch"></i>신호</span><span>색: 중요도 (상·중·하)</span></div>')
    return legend + '<div class="bars">' + "".join(out) + "</div>"


def item_table(d: dict) -> str:
    rows = []
    for it in d["items"]:
        note = ""
        if it["status"] == "skipped":
            note = esc(it["skip_reason"])
        elif it["status"] == "none":
            note = "점검할 대상(파라미터·폼)이 수집되지 않음"
        elif it["status"] == "undetected":
            note = esc(tried_text(it.get("tried")))
        elif it["findings"]:
            ids = [f["id"] for f in it["findings"]]
            note = f'<a href="#{ids[0]}">{esc(ids[0])}</a>' + (f" 외 {len(ids) - 1}건" if len(ids) > 1 else "")
        rows.append(
            f'<tr class="row-{STATUS[it["status"]][1]}"><td><code>{esc(it["code"])}</code></td>'
            f'<td>{esc(it["name"])}</td><td><span class="tags">{tags(it)}</span></td><td>{sev_chip(it["severity"])}</td>'
            f'<td>{status_chip(it["status"])}</td><td class="note">{note}</td></tr>')
    return f"""
<section id="items">
  <h2><span class="secno">2</span>항목별 점검 결과</h2>
  <p class="intro">주통 Web Application 항목(정책 성격의 BF·PR·AU 3개 제외, IA·IN 은 접근 제어 AC 로 통합)과
  주통에 없는 OWASP 기술 항목(OW-)을 더해 총 23개입니다. <em>미검출</em>은 비고에 적은 범위만큼 시도했지만 찾지 못했다는 뜻이며,
  블랙박스 점검 특성상 취약점이 없음을 뜻하지 않습니다.</p>
  <div class="scroll">
  <table class="items">
    <thead><tr><th>코드</th><th>점검 항목</th><th>기준</th><th>중요도</th><th>결과</th><th>비고</th></tr></thead>
    <tbody>{"".join(rows)}</tbody>
  </table>
  </div>
</section>"""


def details(d: dict) -> str:
    if not d["findings"]:
        return '<section id="details"><h2><span class="secno">3</span>발견 상세</h2><p class="empty">발견된 취약점이 없습니다.</p></section>'
    groups = []
    for it in d["items"]:
        if not it["findings"]:
            continue
        cards = []
        for f in it["findings"]:
            where = f'<code class="url">{esc(f["url"])}</code>'
            if f["param"]:
                where += f' <span class="param">파라미터 <code>{esc(f["param"])}</code></span>'
            cards.append(f"""
      <article class="finding grade-{esc(f["grade"])}" id="{esc(f["id"])}">
        <header><span class="fid">{esc(f["id"])}</span><h4>{esc(f["title"])}</h4>{grade_chip(f)}</header>
        <p class="where">{where}</p>
        <pre class="evidence">{esc(tidy(f["evidence"]))}</pre>
        {assess_block(f)}
      </article>""")
        fix = f'<div class="fix"><h4>조치 방안</h4><p>{esc(it["fix"])}</p></div>' if it.get("fix") else ""
        groups.append(f"""
    <div class="group sevline-{SEV_CLASS.get(it["severity"], "low")}">
      <div class="ghead"><h3><code>{esc(it["code"])}</code> {esc(it["name"])}</h3>
        <div class="gmeta">{sev_chip(it["severity"])}{tags(it)}<span class="count">{len(it["findings"])}건</span></div></div>
      {"".join(cards)}
      {fix}
    </div>""")
    return f"""
<section id="details">
  <h2><span class="secno">3</span>발견 상세</h2>
  <p class="intro"><em>확인됨</em>은 점검 값을 보내 응답·시간·콜백으로 결과를 코드가 직접 확인한 것,
  <em>후보</em>는 구조상 취약해 보이지만 실제 피해 여부를 사람이 확인해야 하는 것입니다.
  근거는 응답에서 실제로 관찰한 내용이며, 개인정보는 일부를 가려 표시합니다.</p>
  {"".join(groups)}
</section>"""


def accuracy(acc: dict | None, n: int) -> str:
    if not acc:
        return ""
    levels = acc["levels"]
    codes = list(next(iter(levels.values())).keys())
    head = "".join(f"<th>{esc(c)}</th>" for c in codes)
    body, notes = [], []
    for level, row in levels.items():
        cells = []
        for c in codes:
            r = row[c]
            cls = "bad" if r["fp"] or r["fn"] else ("zero" if not r["tp"] else "good")
            cells.append(f'<td class="acc {cls}"><span title="정탐">{r["tp"]}</span>'
                         f'<span class="sl">/</span><span title="오탐">{r["fp"]}</span>'
                         f'<span class="sl">/</span><span title="미탐">{r["fn"]}</span></td>')
            notes += [(level, c, u) for u in r.get("unsupported", [])]
        body.append(f"<tr><th scope='row'>{esc(level)}</th>{''.join(cells)}</tr>")
    t = acc["total"]
    note_list = "".join(f"<li><code>{esc(lv)}·{esc(c)}</code> {esc(u)}</li>" for lv, c, u in notes)
    return f"""
<section id="accuracy">
  <h2><span class="secno">{n}</span>탐지 정확도 검증</h2>
  <p class="intro">같은 스캐너를 {esc(acc.get("target", ""))} 의 보안 수준별로 실행해, 소스 코드 기준 정답과 비교했습니다
  ({esc(acc.get("mode", ""))}). impossible 수준은 안전하게 만든 버전이라 여기서 나온 발견은 모두 오탐입니다.
  칸의 숫자는 <strong>정탐 / 오탐 / 미탐</strong>입니다.</p>
  <div class="acc-total"><span><b>{t["tp"]}</b> 정탐</span><span><b>{t["fp"]}</b> 오탐</span><span><b>{t["fn"]}</b> 미탐</span></div>
  <div class="scroll"><table class="acctable"><thead><tr><th>수준</th>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>
  {f'<h3>정답에서 제외한 취약점 (현재 방식으로 원리상 탐지 불가)</h3><ul class="notes">{note_list}</ul>' if notes else ""}
</section>"""


def appendix(d: dict, n: int) -> str:
    skipped = "".join(f"<tr><td><code>{esc(s['code'])}</code></td><td><code>{esc(s['target'])}</code></td>"
                      f"<td>{esc(s['reason'])}</td></tr>" for s in d["skipped_targets"])
    errors = "".join(f"<tr><td><code>{esc(e['code'])}</code></td><td><code>{esc(e['target'])}</code></td>"
                     f"<td>{esc(e['error'])}</td></tr>" for e in d["errors"])
    return f"""
<section id="appendix">
  <h2><span class="secno">{n}</span>부록</h2>
  <h3>판정 기준</h3>
  <ul class="notes">
    <li>모든 점검은 <strong>탐지만</strong> 합니다. 데이터 삭제·변경, 비밀번호 폼 제출, 내부망 접근은 하지 않습니다.</li>
    <li>취약 여부 판정은 항상 정해진 규칙(코드)으로 합니다. LLM 을 쓰는 경우에도 LLM 은 다음 시도할 입력을 제안할 뿐 판정하지 않습니다.</li>
    <li>점검 요청은 허용 범위(호스트) 밖으로 나가지 않도록 코드에서 강제합니다.</li>
  </ul>
  <h3>안전 규칙으로 건너뛴 대상 ({len(d["skipped_targets"])}건)</h3>
  {f'<div class="scroll"><table class="plain"><thead><tr><th>점검</th><th>대상</th><th>이유</th></tr></thead><tbody>{skipped}</tbody></table></div>' if skipped else '<p class="empty">없음</p>'}
  <h3>점검 중 오류 ({len(d["errors"])}건)</h3>
  {f'<div class="scroll"><table class="plain"><thead><tr><th>점검</th><th>대상</th><th>오류</th></tr></thead><tbody>{errors}</tbody></table></div>' if errors else '<p class="empty">없음</p>'}
</section>"""


def build_html(data: dict, acc: dict | None = None) -> str:
    d = prepare(data)
    host = (d["meta"].get("targets") or ["대상"])[0].split("://")[-1].split("/")[0]
    n_app = 5 if acc else 4
    toc = [("summary", "점검 요약"), ("items", "항목별 점검 결과"), ("details", "발견 상세")]
    if acc:
        toc.append(("accuracy", "탐지 정확도 검증"))
    toc.append(("appendix", "부록"))
    nav = "".join(f'<li><a href="#{k}">{v}</a></li>' for k, v in toc)
    return f"""<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>점검 보고서 · {esc(host)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans+KR:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500&display=swap">
<style>{CSS}</style>
</head>
<body>
{cover(d)}
<main class="wrap">
  <nav class="toc" aria-label="목차"><ol>{nav}</ol></nav>
  {summary(d)}
  {item_table(d)}
  {details(d)}
  {accuracy(acc, 4)}
  {appendix(d, n_app)}
</main>
</body>
</html>"""


# ── 스타일 ────────────────────────────────────────────
# 레이아웃: A4 한 단 문서. 표지 띠 → 번호 붙은 절. 화면에선 가운데 860px 단, 인쇄에선 A4 여백.
CSS = """
:root {
  --paper: #f6f7f9;  --sheet: #ffffff;  --ink: #161a20;  --ink-2: #4a5361;  --ink-3: #7a8391;
  --rule: #dfe3e8;   --rule-2: #c9ced6; --navy: #1d3a5f;  --navy-soft: #e8eef6;  --code-bg: #f1f3f6;
  --high: #d03b3b;   --mid: #ec835a;    --low: #fab219;   --good: #0ca30c;  --good-ink: #006300;
  --high-ink: #a32424; --mid-ink: #a64a22; --low-ink: #7a5300;
  --f-head: "IBM Plex Sans KR", "Malgun Gothic", "Apple SD Gothic Neo", sans-serif;
  --f-body: "IBM Plex Sans KR", "Malgun Gothic", "Apple SD Gothic Neo", sans-serif;
  --f-mono: "IBM Plex Mono", Consolas, "D2Coding", monospace;
  color-scheme: light;
}
@media (prefers-color-scheme: dark) { @media screen { :root:not([data-theme="light"]) {
  --paper: #12151a; --sheet: #191d23; --ink: #e8ebef; --ink-2: #b3bbc6; --ink-3: #8790a0;
  --rule: #2a3039; --rule-2: #39404b; --navy: #8fb4e3; --navy-soft: #1e2a3a; --code-bg: #222831;
  --good-ink: #3fc23f; --high-ink: #f08080; --mid-ink: #f2a483; --low-ink: #f5c75a;
  color-scheme: dark; } } }
@media screen { :root[data-theme="dark"] {
  --paper: #12151a; --sheet: #191d23; --ink: #e8ebef; --ink-2: #b3bbc6; --ink-3: #8790a0;
  --rule: #2a3039; --rule-2: #39404b; --navy: #8fb4e3; --navy-soft: #1e2a3a; --code-bg: #222831;
  --good-ink: #3fc23f; --high-ink: #f08080; --mid-ink: #f2a483; --low-ink: #f5c75a;
  color-scheme: dark; } }

* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--paper); color: var(--ink); font: 15px/1.65 var(--f-body);
  -webkit-print-color-adjust: exact; print-color-adjust: exact; }
.wrap { max-width: 860px; margin: 0 auto;
  padding-left: max(16px, env(safe-area-inset-left, 0px)); padding-right: max(16px, env(safe-area-inset-right, 0px)); }
code, pre { font-family: var(--f-mono); font-size: .86em; }
code { background: var(--code-bg); padding: .05em .35em; border-radius: 3px; overflow-wrap: anywhere; }
a { color: var(--navy); }
a:focus-visible { outline: 2px solid var(--navy); outline-offset: 2px; }
h1, h2, h3, h4 { font-family: var(--f-head); text-wrap: balance; line-height: 1.3; margin: 0; }
h2 { font-size: 1.45rem; font-weight: 700; display: flex; align-items: baseline; gap: .6rem;
  padding-bottom: .5rem; border-bottom: 2px solid var(--ink); margin-bottom: 1rem; }
h3 { font-size: 1.02rem; font-weight: 600; margin: 1.4rem 0 .6rem; }
h4 { font-size: .95rem; font-weight: 600; }
.secno { font-family: var(--f-mono); font-size: .85rem; color: var(--navy); font-weight: 500; }
section { padding-block: 2.2rem .4rem; }
.intro, .lead { max-width: 68ch; color: var(--ink-2); }
.lead { color: var(--ink); font-size: 1.05rem; }
.lead-sub { color: var(--ink-2); font-size: .92rem; margin-top: -.4rem; }
.empty { color: var(--ink-3); }
em { font-style: normal; font-weight: 600; color: var(--ink); }

/* 표지 */
.cover { background: var(--navy); color: #fff; padding-block: 2.6rem 2rem; }
.cover .eyebrow { margin: 0 0 .4rem; font-size: .82rem; letter-spacing: .08em; opacity: .8; }
.cover h1 { font-size: clamp(1.7rem, 5vw, 2.4rem); font-weight: 700; font-family: var(--f-mono); letter-spacing: -.01em; overflow-wrap: anywhere; }
.cover .meta { display: grid; grid-template-columns: 1fr 1fr; gap: .9rem 2rem; margin: 1.8rem 0 1.2rem; }
.cover .meta div { min-width: 0; border-top: 1px solid rgba(255,255,255,.25); padding-top: .45rem; }
.cover dt { font-size: .74rem; letter-spacing: .06em; opacity: .7; }
.cover dd { margin: .15rem 0 0; font-size: .9rem; }
.cover code { background: rgba(255,255,255,.12); color: #fff; }
.cover .tool { margin: 0; font-size: .78rem; opacity: .65; font-family: var(--f-mono); }
.cover .warn { background: var(--low); color: #2a1d00; padding: .4rem .7rem; border-radius: 3px; display: inline-block; margin-top: .8rem; }
@media screen and (prefers-color-scheme: dark) { :root:not([data-theme="light"]) .cover { background: #1b2a3f; } }
@media screen { :root[data-theme="dark"] .cover { background: #1b2a3f; } }

.toc { margin-top: 1.6rem; border: 1px solid var(--rule); background: var(--sheet); padding: .7rem 1rem; border-radius: 4px; }
.toc ol { margin: 0; padding-left: 1.3rem; display: flex; flex-wrap: wrap; gap: .2rem 1.6rem; font-size: .9rem; }

/* 결과 개수 띠 */
.tiles { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 1px; background: var(--rule);
  border: 1px solid var(--rule); border-radius: 4px; overflow: hidden; margin: 1.2rem 0 .4rem; }
.tile { background: var(--sheet); padding: .8rem .9rem; display: flex; flex-direction: column; gap: .1rem; }
.tile .num { font-family: var(--f-mono); font-size: 1.9rem; font-weight: 500; line-height: 1.1; font-variant-numeric: tabular-nums; }
.tile .lbl { font-size: .82rem; color: var(--ink-2); display: flex; gap: .35rem; align-items: center; }
.tile .lbl b { font-size: .8rem; }
.tile-vuln { box-shadow: inset 0 3px 0 var(--high); } .tile-vuln .num { color: var(--high-ink); }
.tile-cand { box-shadow: inset 0 3px 0 var(--mid); }
.tile-ok { box-shadow: inset 0 3px 0 var(--ink-2); }
.tile-none, .tile-skip { box-shadow: inset 0 3px 0 var(--rule-2); } .tile-none .num, .tile-skip .num { color: var(--ink-3); }

.split { display: grid; grid-template-columns: 15rem minmax(0, 1fr); gap: 2rem; align-items: start; }
.block { min-width: 0; }

table { border-collapse: collapse; width: 100%; font-size: .88rem; }
th { text-align: left; font-weight: 600; color: var(--ink-2); font-size: .78rem; letter-spacing: .03em; }
th, td { padding: .45rem .5rem; border-bottom: 1px solid var(--rule); vertical-align: top; }
td.n, th.n { text-align: right; font-variant-numeric: tabular-nums; font-family: var(--f-mono); }
.scroll { overflow-x: auto; }

/* 중요도·판정 표시 (색 + 글자) */
.sev { display: inline-flex; align-items: center; gap: .3rem; font-weight: 600; font-size: .82rem; white-space: nowrap; }
.sev i { width: .62rem; height: .62rem; border-radius: 2px; display: inline-block; }
.sev-high i { background: var(--high); } .sev-high { color: var(--high-ink); }
.sev-mid i { background: var(--mid); } .sev-mid { color: var(--mid-ink); }
.sev-low i { background: var(--low); } .sev-low { color: var(--low-ink); }
.st { display: inline-flex; align-items: center; gap: .3rem; font-size: .8rem; font-weight: 600; white-space: nowrap;
  padding: .08rem .45rem; border-radius: 3px; border: 1px solid; }
.st b { font-weight: 700; }
.st-vuln { color: var(--high-ink); border-color: var(--high); }
.st-cand { color: var(--mid-ink); border-color: var(--mid); border-style: dashed; }
.st-ok { color: var(--ink-2); border-color: var(--ink-2); border-style: dotted; }
.st-none, .st-skip { color: var(--ink-3); border-color: var(--rule-2); }
.conf { font-size: .74rem; font-weight: 600; padding: .05rem .45rem; border-radius: 3px; white-space: nowrap; }
.conf-yes { background: var(--ink); color: var(--sheet); }
.conf-cand { border: 1px dashed var(--ink-2); color: var(--ink-2); }
.tag { font-family: var(--f-mono); font-size: .72rem; color: var(--ink-2); border: 1px solid var(--rule-2);
  border-radius: 3px; padding: 0 .3rem; white-space: nowrap; }
.tags { display: flex; gap: .25rem; flex-wrap: wrap; }

table.items td:first-child code { font-weight: 500; }
table.items .note { font-size: .82rem; color: var(--ink-2); }
table.items tr.row-none td, table.items tr.row-skip td { color: var(--ink-3); }

/* 항목별 발견 막대 (HTML 막대: 좁은 화면·인쇄에서도 글자 크기 유지) */
.legend { display: flex; flex-wrap: wrap; gap: .3rem 1rem; font-size: .76rem; color: var(--ink-2); margin-bottom: .5rem; }
.legend span { display: inline-flex; align-items: center; gap: .35rem; }
.sw { width: 1.1rem; height: .62rem; display: inline-block; border-radius: 1px; background: var(--ink-3); }
.bars { display: grid; gap: .3rem; }
.bar { display: grid; grid-template-columns: minmax(0, 11.5rem) minmax(0, 1fr) 2rem; gap: .6rem; align-items: center; font-size: .82rem; }
.bl { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.bl code { background: none; padding: 0; font-weight: 500; }
.track { display: flex; gap: 2px; height: .8rem; border-left: 1px solid var(--rule-2); }
.seg { height: 100%; border-radius: 0 3px 3px 0; }
.seg-high { --c: var(--high); } .seg-mid { --c: var(--mid); } .seg-low { --c: var(--low); }
.seg { background: var(--c); }
.hatch, .seg.hatch { background: repeating-linear-gradient(135deg, var(--c, var(--ink-3)) 0 2px, transparent 2px 5px);
  box-shadow: inset 0 0 0 1px var(--c, var(--ink-3)); }
.bv { font-family: var(--f-mono); font-variant-numeric: tabular-nums; color: var(--ink-2); }

/* 발견 상세 */
.group { background: var(--sheet); border: 1px solid var(--rule); border-radius: 4px; margin: 1.1rem 0; padding: 1rem 1.1rem;
  border-left: 4px solid var(--c); }
.sevline-high { --c: var(--high); } .sevline-mid { --c: var(--mid); } .sevline-low { --c: var(--low); }
.ghead { display: flex; flex-wrap: wrap; justify-content: space-between; gap: .4rem 1rem; align-items: baseline; margin-bottom: .4rem; }
.ghead h3 { margin: 0; }
.ghead h3 code { background: none; padding: 0; color: var(--navy); }
.gmeta { display: flex; gap: .4rem; align-items: center; flex-wrap: wrap; }
.count { font-family: var(--f-mono); font-size: .8rem; color: var(--ink-2); }
.finding { border-top: 1px solid var(--rule); padding-top: .75rem; margin-top: .75rem; min-width: 0; }
.finding header { display: flex; gap: .6rem; align-items: baseline; flex-wrap: wrap; }
.finding h4 { flex: 1 1 16rem; min-width: 0; }
.fid { font-family: var(--f-mono); font-size: .8rem; color: var(--navy); font-weight: 500; }
.where { margin: .35rem 0; font-size: .86rem; color: var(--ink-2); overflow-wrap: anywhere; }
.param { white-space: nowrap; }
.evidence { margin: .3rem 0 0; background: var(--code-bg); border-radius: 3px; padding: .6rem .75rem; font-size: .8rem;
  line-height: 1.55; white-space: pre-wrap; overflow-wrap: anywhere; color: var(--ink); }
.assess { margin: .4rem 0 0; font-size: .8rem; color: var(--ink-2); border-left: 2px dashed var(--ink-3, #9aa);
  padding: .1rem 0 .1rem .6rem; }
.assess b { color: var(--ink); }
.fix { margin-top: .9rem; background: var(--navy-soft); border-radius: 3px; padding: .65rem .8rem; }
.fix h4 { font-size: .8rem; letter-spacing: .04em; color: var(--navy); margin-bottom: .2rem; }
.fix p { margin: 0; font-size: .88rem; max-width: 72ch; }

/* 정확도 */
.acc-total { display: flex; gap: 1.6rem; margin: .6rem 0 1rem; font-size: .9rem; color: var(--ink-2); }
.acc-total b { font-family: var(--f-mono); font-size: 1.5rem; color: var(--ink); font-weight: 500; margin-right: .2rem; }
.acctable td.acc { font-family: var(--f-mono); font-variant-numeric: tabular-nums; white-space: nowrap; }
.acctable .sl { color: var(--rule-2); margin: 0 .15rem; }
.acctable td.good span:first-child { color: var(--good-ink); font-weight: 500; }
.acctable td.bad { color: var(--high-ink); font-weight: 600; }
.acctable td.zero { color: var(--ink-3); }
.notes { padding-left: 1.2rem; font-size: .86rem; color: var(--ink-2); max-width: 75ch; }
.notes li + li { margin-top: .3rem; }
table.plain { font-size: .8rem; }
main { padding-bottom: 3rem; }

@media (max-width: 640px) {
  .cover .meta { grid-template-columns: 1fr; }
  .tiles { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .split { grid-template-columns: 1fr; gap: .5rem; }
  .bar { grid-template-columns: minmax(0, 8rem) minmax(0, 1fr) 1.6rem; }
}

@page { size: A4; margin: 14mm 13mm; }
@media print {
  body { background: #fff; font-size: 10pt; }
  .wrap { max-width: none; padding: 0; }
  .cover { padding: 8mm 9mm 6mm; margin-bottom: 4mm; }
  .toc { display: none; }
  section { padding-block: 5mm 0; }
  h2 { break-after: avoid; }
  #items, #details, #accuracy, #appendix { break-before: page; }
  .group { break-inside: auto; }
  .finding, .fix, .tiles, .split, tr { break-inside: avoid; }
  a { color: inherit; text-decoration: none; }
}
@media (prefers-reduced-motion: reduce) { * { scroll-behavior: auto; } }
"""


# ── PDF ──────────────────────────────────────────────

def find_browser() -> str | None:
    """PDF 변환에 쓸 Edge/Chrome 실행 파일. 없으면 None."""
    for name in ("msedge", "chrome", "google-chrome", "chromium"):
        if shutil.which(name):
            return shutil.which(name)
    for base in (os.environ.get("ProgramFiles(x86)", ""), os.environ.get("ProgramFiles", ""),
                 os.environ.get("LOCALAPPDATA", "")):
        for rel in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"):
            p = Path(base) / rel
            if base and p.exists():
                return str(p)
    return None


def to_pdf(html_path: Path, pdf_path: Path) -> None:
    """헤드리스 브라우저의 '인쇄 → PDF' 로 변환한다 (HTML 과 같은 디자인을 그대로 씀)."""
    browser = find_browser()
    if not browser:
        raise RuntimeError("Edge 나 Chrome 을 찾지 못해 PDF 를 만들 수 없습니다. HTML 을 브라우저에서 열어 PDF 로 인쇄하세요.")
    with tempfile.TemporaryDirectory() as profile:  # 사용 중인 브라우저 프로필과 겹치지 않게 임시 프로필
        subprocess.run([
            browser, "--headless=new", "--disable-gpu", "--no-first-run", f"--user-data-dir={profile}",
            "--no-pdf-header-footer", "--virtual-time-budget=10000",  # 웹폰트 로딩 기다림
            f"--print-to-pdf={pdf_path.resolve()}", html_path.resolve().as_uri(),
        ], check=True, capture_output=True, timeout=120)
    if not pdf_path.exists():
        raise RuntimeError("브라우저가 PDF 를 만들지 못했습니다.")


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except AttributeError:
            pass
    ap = argparse.ArgumentParser(description="점검 결과(result.json)로 HTML 대시보드·PDF 보고서 만들기")
    ap.add_argument("result", help="스캐너 결과 파일 (--verify 로 실행한 것)")
    ap.add_argument("--accuracy", help="labs/dvwa_levels.py 가 만든 accuracy.json (선택)")
    ap.add_argument("--out", default="report.html", help="HTML 대시보드 저장 경로 (화면용, 터미널 디자인)")
    ap.add_argument("--pdf", action="store_true", help="같은 이름의 PDF 도 만든다 (문서형 보고서 디자인)")
    ap.add_argument("--doc", action="store_true", help="PDF 의 원본인 문서형 HTML 도 <이름>.doc.html 로 저장")
    args = ap.parse_args()

    from .report_dash import build_dashboard  # 대시보드는 report.py 의 데이터 정리 함수를 같이 쓴다

    data = json.loads(Path(args.result).read_text(encoding="utf-8"))
    acc = json.loads(Path(args.accuracy).read_text(encoding="utf-8")) if args.accuracy else None
    try:
        dash = build_dashboard(data, acc)
        doc = build_html(data, acc) if (args.pdf or args.doc) else None
    except ValueError as e:
        raise SystemExit(f"[!] {e}")
    out = Path(args.out)
    out.write_text(dash, encoding="utf-8")
    print(f"[*] HTML 대시보드: {out}")
    if args.doc:
        doc_path = out.with_suffix(".doc.html")
        doc_path.write_text(doc, encoding="utf-8")
        print(f"[*] 문서형 HTML: {doc_path}")
    if args.pdf:
        pdf = out.with_suffix(".pdf")
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "report.doc.html"
            src.write_text(doc, encoding="utf-8")
            try:
                to_pdf(src, pdf)
                print(f"[*] PDF 보고서: {pdf}")
            except (RuntimeError, subprocess.SubprocessError) as e:
                raise SystemExit(f"[!] PDF 변환 실패: {e}")


if __name__ == "__main__":
    main()
