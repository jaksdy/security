"""점검 결과 대시보드 (HTML, 터미널 화면 느낌).

PDF 는 report.py 의 문서형 보고서를 그대로 쓰고, 화면용 HTML 은 이 대시보드를 쓴다.
  01 ATTACK-SURFACE  수집한 경로를 트리 그래프로 (취약한 곳은 중요도 색으로 깜빡임, 신호 점이 링크를 따라 이동)
  02 SEVERITY        발견 건수 도넛 (취약 꽉 찬 조각 / 신호 빗금 조각)
  03 FINDINGS        발견 목록 (중요도·판정 필터, 클릭하면 04 에 표시)
  04 INSPECT         선택한 발견의 근거·조치 방안 (파일 뷰어처럼 줄 번호)
  05 ACCURACY        DVWA 수준별 정확도 (accuracy.json 이 있을 때) / 없으면 안전 규칙 기록
  06 CHECKS          23개 점검 항목 상태 (정렬 바꾸기)
  07 SCOPE           점검 명령과 조건 (터미널에 찍히는 것처럼)

안전
  - 결과 데이터는 <script type="application/json"> 안에 넣고, '<' 를 \\u003c 로 바꿔서 넣는다
    (근거 안의 </script> 같은 문자열이 블록을 끝내지 못하게)
  - 화면에 그릴 때는 textContent 로만 넣는다 (innerHTML 에 데이터를 넣지 않음) → 근거 속 XSS 페이로드가 실행되지 않음
  - 외부 라이브러리 없음 (폰트만 Google Fonts, 없으면 시스템 고정폭 글꼴)
"""

import json
from datetime import datetime
from urllib.parse import urlsplit

from .report import STATUS, fmt_period, is_vuln, prepare, tidy, tried_text


def embed_json(obj) -> str:
    """HTML 안에 안전하게 넣을 JSON 문자열. '<', '>', '&' 를 유니코드 이스케이프로 바꾼다."""
    s = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return s.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def path_of(url: str) -> str:
    p = urlsplit(url).path or "/"
    return p


def dashboard_data(data: dict, acc: dict | None) -> dict:
    """대시보드가 쓸 데이터만 추려서 작게 만든다."""
    d = prepare(data)
    m = d["meta"]
    targets = m.get("targets") or []
    host = targets[0].split("://")[-1].split("/")[0] if targets else "target"

    conditions = []
    if m:
        conditions.append("auth" if m.get("authenticated") else "anonymous")
        for key, label in (("second_account", "2-account"), ("oob", "oob-callback"),
                           ("submit_forms", "submit-forms"), ("upload_files", "upload-files")):
            if m.get(key):
                conditions.append(label)

    endpoints = []
    for row in data.get("results", []):
        ep = row.get("endpoint") or {}
        if not ep.get("url"):
            continue
        endpoints.append({"m": ep.get("method", "GET"), "p": path_of(ep["url"]),
                          "q": [p["name"] for p in ep.get("params", [])]})

    items = []
    for it in d["items"]:
        fs = it["findings"]
        items.append({
            "code": it["code"], "name": it["name"], "sev": it["severity"],
            "kisa": it.get("kisa") or [], "owasp": it.get("owasp") or [],
            "status": it["status"], "label": STATUS[it["status"]][0],
            "conf": sum(is_vuln(f) for f in fs),
            "cand": sum(not is_vuln(f) for f in fs),
            "tried": tried_text(it.get("tried")),
            "runs": it.get("runs") or 0, "skip": it.get("skip_reason") or "",
            "fix": it.get("fix") or "",
        })

    findings = [{
        "id": f["id"], "code": f["code"], "name": f["name"], "sev": f["severity"],
        # conf 는 화면 필터용 두 갈래(vuln/signal), grade·proof 는 상세 표시용
        "conf": "vuln" if is_vuln(f) else "signal", "grade": f["grade"], "proof": f.get("proof_kind") or "",
        "title": f["title"], "url": f["url"], "path": path_of(f["url"]),
        "param": f["param"], "kisa": f.get("kisa") or [], "owasp": f.get("owasp") or [],
        "ev": tidy(f["evidence"]), "note": f.get("note"),
    } for f in d["findings"]]

    return {
        "meta": {
            "host": host, "targets": targets, "allowed": m.get("allowed_hosts", []),
            "period": fmt_period(m), "llm": m.get("llm") or "none", "requests": m.get("requests"),
            "tool": m.get("tool", "webscanner"), "conditions": conditions, "complete": d["complete"],
            "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
        },
        "endpoints": endpoints,
        "items": items,
        "findings": findings,
        "acc": acc,
        "skipped": [{"code": s["code"], "target": s["target"], "reason": s["reason"]} for s in d["skipped_targets"]],
        "errors": [{"code": e["code"], "target": e["target"], "error": e["error"]} for e in d["errors"]],
    }


def build_dashboard(data: dict, acc: dict | None = None) -> str:
    payload = dashboard_data(data, acc)
    title = f"scan · {payload['meta']['host']}"
    return (PAGE.replace("__TITLE__", title.replace("<", "&lt;").replace("&", "&amp;"))
                .replace("__CSS__", CSS)
                .replace("__DATA__", embed_json(payload))
                .replace("__JS__", JS))


PAGE = """<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>__TITLE__</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700;800&family=Nanum+Gothic+Coding:wght@400;700&display=swap">
<style>__CSS__</style>
</head>
<body>
<header class="top">
  <div class="brand"><b>WEBSCANNER</b><span>SCAN REPORT</span></div>
  <div class="headline">
    <h1 id="h-host"></h1>
    <p id="h-sub"></p>
  </div>
  <dl class="stats" id="stats"></dl>
</header>

<main class="grid">
  <section class="panel p-surface c1" aria-labelledby="t1">
    <div class="ph"><span class="no">01</span><h2 id="t1">ATTACK-SURFACE</h2><span class="desc">수집한 경로 · 취약 지점</span><span class="right" id="r1"></span></div>
    <div class="pb graphwrap">
      <canvas id="graph" aria-label="수집한 경로 그래프"></canvas>
      <ol class="graph-legend" id="glegend"></ol>
      <div class="tip" id="tip" hidden></div>
      <p class="gfoot" id="gfoot"></p>
    </div>
  </section>

  <section class="panel p-sev c2" aria-labelledby="t2">
    <div class="ph"><span class="no">02</span><h2 id="t2">SEVERITY</h2><span class="right" id="r2"></span></div>
    <div class="pb ringwrap">
      <svg id="ring" viewBox="0 0 220 220" role="img" aria-label="중요도별 발견 건수"></svg>
      <ul class="ringleg" id="ringleg"></ul>
    </div>
  </section>

  <section class="panel p-find c3" aria-labelledby="t3">
    <div class="ph"><span class="no">03</span><h2 id="t3">FINDINGS</h2><span class="right" id="r3"></span></div>
    <div class="pb">
      <div class="filters" id="filters" role="group" aria-label="발견 필터"></div>
      <ol class="flist" id="flist"></ol>
    </div>
  </section>

  <section class="panel p-insp c4" aria-labelledby="t4">
    <div class="ph"><span class="no">04</span><h2 id="t4">INSPECT</h2><span class="desc" id="d4"></span><span class="right" id="r4"></span></div>
    <div class="pb">
      <div class="viewer"><ol class="code" id="viewer"></ol></div>
      <div class="vnav"><button id="prev" type="button">← prev</button><span id="vpos"></span><button id="next" type="button">next →</button><span class="hint">j / k</span></div>
    </div>
  </section>

  <section class="panel p-acc c5" aria-labelledby="t5">
    <div class="ph"><span class="no">05</span><h2 id="t5"></h2><span class="right" id="r5"></span></div>
    <div class="pb" id="accbody"></div>
  </section>

  <section class="panel p-checks c6" aria-labelledby="t6">
    <div class="ph"><span class="no">06</span><h2 id="t6">CHECKS</h2><span class="desc">주통 Web + OWASP</span>
      <button class="right sortbtn" id="sort" type="button"></button></div>
    <div class="pb"><ol class="checks" id="checks"></ol></div>
  </section>

  <section class="panel p-scope c7" aria-labelledby="t7">
    <div class="ph"><span class="no">07</span><h2 id="t7">SCOPE</h2><span class="desc">명령 · 조건</span><span class="right" id="r7"></span></div>
    <div class="pb"><pre class="term" id="term"></pre></div>
  </section>
</main>

<footer class="ticker" aria-hidden="true"><div class="track" id="ticker"></div></footer>

<script type="application/json" id="data">__DATA__</script>
<script>__JS__</script>
</body>
</html>"""


# 레이아웃: 검은 콘솔 바탕에 번호 붙은 패널 7개(12칸 그리드), 위 상태줄·아래 흐르는 티커.
# 한 가지 어두운 세계로만 디자인 (밝은 테마 없음 — 인쇄용은 PDF 문서형이 따로 있음)
CSS = r"""
:root {
  --bg: #07090c; --panel: #0d1015; --panel-2: #12161d; --line: #1f252e; --line-2: #2b333e;
  --fg: #d7dce3; --fg-2: #9aa3b0; --fg-3: #5f6875;
  --brand: #e8835f;
  --c1: #e8835f; --c2: #4fc3a1; --c3: #7c8cf0; --c4: #b98af0; --c5: #e6c15a; --c6: #5aa9e6; --c7: #e06ba8;
  --high: #ef5757; --mid: #f0905f; --low: #f2c14e; --good: #3fc26b;
  --mono: "JetBrains Mono", "Nanum Gothic Coding", "D2Coding", Consolas, "Malgun Gothic", monospace;
  --kr: "Nanum Gothic Coding", "JetBrains Mono", "Malgun Gothic", monospace;
  color-scheme: dark;
}
* { box-sizing: border-box; }
html, body { background: var(--bg); color: var(--fg); }
body { margin: 0; font: 13px/1.55 var(--mono); min-height: 100%;
  padding-left: max(14px, env(safe-area-inset-left, 0px)); padding-right: max(14px, env(safe-area-inset-right, 0px));
  padding-block: 14px 0; }
button { font: inherit; color: inherit; background: none; border: 1px solid var(--line-2); border-radius: 3px; cursor: pointer; padding: 2px 8px; }
button:hover { border-color: var(--fg-3); background: var(--panel-2); }
:focus-visible { outline: 2px solid var(--c6); outline-offset: 2px; }

/* 상단 상태줄 */
.top { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; gap: 18px; align-items: center;
  padding-bottom: 12px; border-bottom: 1px solid var(--line); }
.brand { background: var(--brand); color: #1a0d07; padding: 8px 16px; border-radius: 2px; display: flex; flex-direction: column;
  align-items: center; line-height: 1.15; box-shadow: 0 0 0 1px #f3a184 inset; }
.brand b { font-size: 17px; font-weight: 800; letter-spacing: .04em; }
.brand span { font-size: 10px; letter-spacing: .16em; font-weight: 700; }
.headline { min-width: 0; }
.headline h1 { margin: 0; font-size: 17px; font-weight: 800; letter-spacing: .02em; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.headline p { margin: 2px 0 0; color: var(--fg-2); font-size: 11.5px; font-family: var(--kr); }
.stats { display: flex; gap: 26px; margin: 0; }
.stats div { display: flex; flex-direction: column; }
.stats dt { font-size: 9.5px; letter-spacing: .14em; color: var(--fg-3); }
.stats dd { margin: 0; font-size: 26px; font-weight: 800; line-height: 1.05; font-variant-numeric: tabular-nums; }
.stats small { font-size: 10px; color: var(--fg-3); font-weight: 400; }

/* 패널 그리드 */
.grid { display: grid; grid-template-columns: repeat(12, minmax(0, 1fr)); gap: 12px; padding-block: 12px; }
.panel { --c: var(--c1); position: relative; background: var(--panel); border: 1px solid var(--line); min-width: 0;
  display: flex; flex-direction: column; }
/* 모서리 눈금 (패널 색) */
.panel::before, .panel::after { content: ""; position: absolute; width: 9px; height: 9px; pointer-events: none; }
.panel::before { top: -1px; left: -1px; border-top: 2px solid var(--c); border-left: 2px solid var(--c); }
.panel::after { bottom: -1px; right: -1px; border-bottom: 2px solid var(--c); border-right: 2px solid var(--c); }
.c1 { --c: var(--c1); grid-column: span 8; } .c2 { --c: var(--c2); grid-column: span 4; }
.c3 { --c: var(--c3); grid-column: span 4; } .c4 { --c: var(--c4); grid-column: span 5; } .c5 { --c: var(--c5); grid-column: span 3; }
.c6 { --c: var(--c6); grid-column: span 7; } .c7 { --c: var(--c7); grid-column: span 5; }
.ph { display: flex; align-items: center; gap: 10px; padding: 8px 12px; border-bottom: 1px solid var(--line); min-width: 0; }
.ph .no { background: var(--c); color: #0b0b0b; font-weight: 800; font-size: 11px; padding: 0 5px; border-radius: 2px; }
.ph h2 { margin: 0; font-size: 12.5px; font-weight: 800; letter-spacing: .08em; white-space: nowrap; }
.ph .desc { color: var(--fg-3); font-size: 11px; font-family: var(--kr); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; min-width: 0; }
.ph .desc::before { content: "· "; }
.ph .right { margin-left: auto; font-size: 11px; color: var(--fg-2); white-space: nowrap; }
.ph .right b { color: var(--c); font-weight: 700; letter-spacing: .06em; }
.pb { padding: 10px 12px 12px; min-width: 0; flex: 1; }

/* 01 그래프 */
.graphwrap { position: relative; padding: 0; min-height: 430px; }
#graph { position: absolute; inset: 0; width: 100%; height: 100%; display: block; cursor: crosshair; }
.graph-legend { position: absolute; top: 12px; left: 12px; margin: 0; padding: 9px 11px; list-style: none;
  background: rgba(13,16,21,.88); border: 1px solid var(--line-2); font-size: 11px; display: grid; gap: 2px; min-width: 190px; }
.graph-legend li { display: flex; align-items: center; gap: 8px; }
.graph-legend i { width: 8px; height: 8px; border-radius: 50%; flex: none; }
.graph-legend span { flex: 1; color: var(--fg-2); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 150px; }
.graph-legend b { color: var(--c5); font-weight: 500; }
.graph-legend .sep { border-top: 1px solid var(--line-2); margin: 4px 0 2px; }
.gfoot { position: absolute; bottom: 8px; right: 12px; margin: 0; font-size: 10.5px; color: var(--fg-3); }
.tip { position: absolute; pointer-events: none; background: #0a0c10; border: 1px solid var(--line-2); padding: 6px 9px;
  font-size: 11px; max-width: 300px; z-index: 2; box-shadow: 0 6px 18px rgba(0,0,0,.5); }
.tip b { display: block; color: var(--fg); overflow-wrap: anywhere; }
.tip span { display: block; color: var(--fg-2); font-family: var(--kr); }

/* 02 도넛 */
.ringwrap { display: flex; flex-direction: column; align-items: center; gap: 10px; }
#ring { width: min(100%, 250px); height: auto; }
#ring text { font-family: var(--mono); }
.ringleg { list-style: none; margin: 0; padding: 0; width: 100%; display: grid; gap: 4px; font-size: 11.5px; }
.ringleg li { display: grid; grid-template-columns: 12px auto 1fr auto; gap: 8px; align-items: center; }
.ringleg .bar { height: 5px; background: var(--line); position: relative; }
.ringleg .bar i { position: absolute; inset: 0 auto 0 0; }
.ringleg .n { font-variant-numeric: tabular-nums; color: var(--fg-2); }

/* 칩·점 */
.dot { width: 9px; height: 9px; border-radius: 2px; display: inline-block; }
.s-상 { --s: var(--high); } .s-중 { --s: var(--mid); } .s-하 { --s: var(--low); }
.sev { color: var(--s); font-weight: 700; }
.st { font-size: 10.5px; padding: 0 6px; border: 1px solid; border-radius: 2px; white-space: nowrap; font-family: var(--kr); }
.st-vuln { color: var(--high); border-color: var(--high); }
.st-signal { color: var(--mid); border-color: var(--mid); border-style: dashed; }
.st-undetected { color: var(--fg-3); border-color: var(--fg-3); border-style: dotted; }
.st-none, .st-skipped { color: var(--fg-3); border-color: var(--line-2); }

/* 03 발견 목록 */
.filters { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 8px; }
.filters button { font-size: 11px; padding: 1px 8px; color: var(--fg-3); }
.filters button[aria-pressed="true"] { color: var(--fg); border-color: var(--c3); background: rgba(124,140,240,.12); }
.flist { list-style: none; margin: 0; padding: 0; max-height: 330px; overflow-y: auto; scrollbar-width: thin; scrollbar-color: var(--line-2) transparent; }
.flist li button { width: 100%; border: 0; border-left: 2px solid transparent; border-radius: 0; text-align: left; display: grid;
  grid-template-columns: 40px 18px 46px minmax(0, 1fr) 14px; gap: 6px; padding: 3px 6px; align-items: center; font-size: 11.5px; }
.flist li button:hover { background: var(--panel-2); }
.flist li button[aria-current="true"] { background: rgba(185,138,240,.12); border-left-color: var(--c4); }
.flist .fid { color: var(--fg-3); }
.flist .loc { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; color: var(--fg-2); }
.flist .cf { text-align: center; color: var(--good); }
.flist .cf.cand { color: var(--mid); }
.flist .empty { color: var(--fg-3); padding: 8px 6px; font-family: var(--kr); }

/* 04 뷰어 */
.viewer { background: #090b0f; border: 1px solid var(--line); max-height: 330px; overflow: auto; scrollbar-width: thin; scrollbar-color: var(--line-2) transparent; }
.code { list-style: none; margin: 0; padding: 6px 0; counter-reset: ln; font-size: 11.5px; }
.code li { counter-increment: ln; display: grid; grid-template-columns: 34px minmax(0, 1fr); white-space: pre-wrap; overflow-wrap: anywhere; }
.code li::before { content: counter(ln); color: var(--fg-3); text-align: right; padding-right: 10px; user-select: none; }
.code li > span { padding-right: 10px; font-family: var(--kr); }
.code .k { color: var(--c4); } .code .v { color: var(--fg); } .code .h { color: var(--c5); font-weight: 700; }
.code .mute { color: var(--fg-3); } .code .fix { color: #9fe0c6; }
.code .cur { background: rgba(185,138,240,.10); }
.vnav { display: flex; align-items: center; gap: 10px; margin-top: 8px; font-size: 11px; color: var(--fg-3); }
.vnav .hint { margin-left: auto; }

/* 05 정확도 / 안전 */
.pipe { list-style: none; margin: 0 0 10px; padding: 0; display: grid; gap: 7px; }
.pipe li { display: grid; grid-template-columns: 16px 1fr auto; gap: 8px; align-items: center; font-size: 12px; }
.box { width: 13px; height: 13px; border: 1px solid var(--line-2); border-radius: 2px; display: grid; place-items: center; font-size: 10px; color: #0b0b0b; }
.pipe li.on .box { background: var(--c5); border-color: var(--c5); }
.pipe li.bad .box { background: var(--high); border-color: var(--high); }
.pipe .tfn { color: var(--fg-2); font-variant-numeric: tabular-nums; }
.meter { border: 1px solid var(--line-2); padding: 8px 10px; }
.meter b { display: block; font-size: 12px; margin-bottom: 4px; }
.meter small { color: var(--fg-3); }
.meter .track { height: 6px; background: var(--line); margin-top: 6px; position: relative; overflow: hidden; }
.meter .track i { position: absolute; inset: 0 auto 0 0; background: var(--c5); width: 0; transition: width 1.2s ease-out; }
.note { color: var(--fg-3); font-size: 10.5px; font-family: var(--kr); margin: 8px 0 0; }

/* 06 점검 항목 */
.checks { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 2px 22px; }
.checks li { display: grid; grid-template-columns: 46px minmax(0, 1fr) 70px 20px auto; gap: 8px; align-items: center; font-size: 11.5px; padding: 2px 0; }
.checks .cname { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-family: var(--kr); color: var(--fg-2); }
.checks .cbar { height: 6px; background: var(--line); position: relative; }
.checks .cbar i { position: absolute; inset: 0 auto 0 0; background: var(--s); }
.checks .cbar i + i { background: repeating-linear-gradient(135deg, var(--s) 0 2px, transparent 2px 4px); }
.checks .cn { text-align: right; color: var(--fg-2); font-variant-numeric: tabular-nums; }
.sortbtn { font-size: 10.5px; }

/* 07 터미널 */
.term { margin: 0; background: #090b0f; border: 1px solid var(--line); padding: 10px 12px; font-size: 11.5px; line-height: 1.6;
  white-space: pre-wrap; overflow-wrap: anywhere; min-height: 220px; font-family: var(--kr); }
.term .p { color: var(--c2); } .term .k { color: var(--fg-3); } .term .ok { color: var(--good); } .term .w { color: var(--mid); }
.caret { display: inline-block; width: .6em; height: 1.05em; background: var(--fg); vertical-align: -2px; animation: blink 1s steps(1) infinite; }
@keyframes blink { 50% { opacity: 0; } }

/* 티커 */
.ticker { border-top: 1px solid var(--line); overflow: hidden; white-space: nowrap; padding: 7px 0 calc(7px + env(safe-area-inset-bottom, 0px)); font-size: 11.5px; }
.ticker .track { display: inline-block; animation: tick 60s linear infinite; padding-left: 100%; }
.ticker span { margin-right: 26px; color: var(--fg-2); }
.ticker span::before { content: "■ "; color: var(--brand); }
.ticker span.hot { color: var(--fg); }
.ticker span.hot::before { color: var(--high); }
@keyframes tick { to { transform: translateX(-100%); } }

@media (max-width: 1100px) {
  .c1 { grid-column: span 12; } .c2 { grid-column: span 5; } .c3 { grid-column: span 7; }
  .c4 { grid-column: span 7; } .c5 { grid-column: span 5; } .c6, .c7 { grid-column: span 12; }
  .stats { gap: 16px; } .stats dd { font-size: 21px; }
}
@media (max-width: 760px) {
  .top { grid-template-columns: 1fr; gap: 10px; }
  .brand { flex-direction: row; gap: 10px; justify-content: center; }
  .stats { flex-wrap: wrap; gap: 10px 18px; }
  .grid > .panel { grid-column: 1 / -1; }
  .graphwrap { min-height: 0; }
  #graph { position: relative; height: 340px; }
  .graph-legend { position: static; margin: 0 10px 10px; }
  .gfoot { position: static; padding: 0 12px 10px; text-align: right; }
  .checks { grid-template-columns: 1fr; }
  .flist li button { grid-template-columns: 40px 16px 44px minmax(0, 1fr) 14px; }
}
@media (prefers-reduced-motion: reduce) {
  .ticker .track, .caret { animation: none; }
  .meter .track i { transition: none; }
}
"""


JS = r"""
(() => {
  "use strict";
  const D = JSON.parse(document.getElementById("data").textContent);
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const $ = (id) => document.getElementById(id);
  const css = getComputedStyle(document.documentElement);
  const C = (name) => css.getPropertyValue(name).trim();
  const SEV = { "상": C("--high"), "중": C("--mid"), "하": C("--low") };
  const SEV_RANK = { "상": 0, "중": 1, "하": 2 };

  // 데이터는 항상 textContent 로 넣는다 (근거 안 XSS 페이로드가 실행되지 않게)
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function svg(tag, attrs) {
    const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    return e;
  }
  function countUp(node, to, ms) {
    if (reduce || !Number.isFinite(to)) { node.textContent = String(to); return; }
    const t0 = performance.now();
    const step = (t) => {
      const k = Math.min(1, (t - t0) / ms);
      node.textContent = String(Math.round(to * (1 - Math.pow(1 - k, 3))));
      if (k < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  const M = D.meta, F = D.findings, I = D.items;
  const confirmed = F.filter((f) => f.conf === "vuln").length;
  const vulnItems = I.filter((i) => i.status === "vuln").length;
  const ranItems = I.filter((i) => i.status !== "skipped").length;

  // ── 상단 ─────────────────────────────────────────
  $("h-host").textContent = M.host + "  ·  BLACKBOX SCAN";
  $("h-sub").textContent = `${M.period}  ·  ${M.llm === "none" ? "규칙 기반" : "규칙 + LLM(" + M.llm + ")"}  ·  탐지 전용  ·  주통 2026 Web + OWASP 2025` + (M.complete ? "" : "  ·  ⚠ 중단됨");
  const stats = [
    ["ENDPOINTS", D.endpoints.length, `${new Set(D.endpoints.map((e) => e.p)).size} paths`, "--c2"],
    ["REQUESTS", M.requests ?? "?", "scan total", "--c6"],
    ["FINDINGS", F.length, `${confirmed} vulnerable`, "--c1"],
    ["VULN ITEMS", vulnItems, `of ${ranItems} checked`, "--high"],
  ];
  if (D.acc) stats.push(["ACCURACY", D.acc.total.tp, `fp ${D.acc.total.fp} · fn ${D.acc.total.fn}`, "--c5"]);
  for (const [k, v, sub, color] of stats) {
    const box = el("div"); const dt = el("dt", "", k); const dd = el("dd"); dd.style.color = C(color);
    const num = el("span"); dd.append(num, el("br"), el("small", "", sub));
    box.append(dt, dd); $("stats").append(box);
    typeof v === "number" ? countUp(num, v, 900) : (num.textContent = v);
  }

  // ── 03 발견 목록 + 04 뷰어 ─────────────────────────
  const filt = { sev: new Set(["상", "중", "하"]), conf: new Set(["vuln", "signal"]) };
  let shown = [], cur = -1;
  const filterDefs = [["sev", "상"], ["sev", "중"], ["sev", "하"], ["conf", "vuln"], ["conf", "signal"]];
  for (const [kind, val] of filterDefs) {
    const b = el("button", "", kind === "conf" ? (val === "vuln" ? "✓ 취약" : "? 신호") : "● " + val);
    if (kind === "sev") b.style.setProperty("--s", SEV[val]);
    b.type = "button"; b.setAttribute("aria-pressed", "true");
    const n = F.filter((f) => (kind === "sev" ? f.sev : f.conf) === val).length;
    b.append(el("span", "", " " + n));
    b.addEventListener("click", () => {
      const set = filt[kind];
      set.has(val) ? set.delete(val) : set.add(val);
      b.setAttribute("aria-pressed", String(set.has(val)));
      renderList();
    });
    $("filters").append(b);
  }
  function renderList() {
    const keep = F.filter((f) => filt.sev.has(f.sev) && filt.conf.has(f.conf));
    const list = $("flist"); list.replaceChildren();
    shown = keep;
    if (!keep.length) { list.append(el("li", "empty", F.length ? "필터에 맞는 발견이 없습니다." : "발견된 취약점이 없습니다.")); select(-1); return; }
    keep.forEach((f, i) => {
      const li = el("li"); const b = el("button"); b.type = "button";
      const dot = el("span", "dot"); dot.style.background = SEV[f.sev];
      b.append(el("span", "fid", f.id), dot, el("span", "", f.code),
               el("span", "loc", f.path + (f.param ? "  [" + f.param + "]" : "")),
               el("span", "cf" + (f.conf === "vuln" ? "" : " cand"), f.conf === "vuln" ? "✓" : "?"));
      b.title = f.title;
      b.addEventListener("click", () => select(i));
      li.append(b); list.append(li);
    });
    const keepCur = shown.findIndex((f) => f.id === (lastId || ""));
    select(keepCur >= 0 ? keepCur : 0, true);
    $("r3").replaceChildren(el("b", "", "VISIBLE"), document.createTextNode(` ${keep.length}/${F.length}`));
  }
  let lastId = null;
  function select(i, quiet) {
    cur = i;
    [...$("flist").querySelectorAll("button")].forEach((b, j) => b.setAttribute("aria-current", String(j === i)));
    const v = $("viewer"); v.replaceChildren();
    if (i < 0 || !shown[i]) { $("vpos").textContent = "0/0"; $("d4").textContent = ""; $("r4").textContent = ""; return; }
    const f = shown[i]; lastId = f.id;
    const item = I.find((x) => x.code === f.code) || {};
    const line = (parts, cls) => {
      const li = el("li", cls || "");
      const s = el("span");
      for (const [c, t] of parts) s.append(el("span", c, t));
      li.append(s); v.append(li);
    };
    line([["mute", "---"]]);
    line([["k", "id: "], ["v", f.id]]);
    line([["k", "check: "], ["v", `${f.code} ${f.name}`]]);
    line([["k", "tags: "], ["v", `주통 ${f.kisa.join("·") || "—"} · OWASP ${f.owasp.join(" ")}`]]);
    line([["k", "severity: "], ["v", f.sev]]);
    const GL = { proven: "proven (증거로 증명)", ai_judged: "ai_judged (AI 판정)", signal: "signal (수동 확인 필요)" };
    line([["k", "grade: "], ["v", (GL[f.grade] || f.grade) + (f.proof ? ` · ${f.proof}` : "")]]);
    if (f.note) {
      const AV = { likely: "취약 가능성 높음", unlikely: "가능성 낮음", unsure: "판단 보류" };
      const a = f.note;
      line([["k", "model: "], ["v", `${AV[a.verdict] || a.verdict} — ${a.reason} (${a.model})`]]);
    }
    line([["k", "url: "], ["v", f.url]]);
    if (f.param) line([["k", "param: "], ["v", f.param]]);
    line([["mute", "---"]]);
    line([["h", "# " + f.title]], "cur");
    line([["mute", ""]]);
    line([["h", "## 근거"]]);
    for (const ln of f.ev.split("\n")) line([["v", ln]]);
    if (item.fix) {
      line([["mute", ""]]);
      line([["h", "## 조치 방안"]]);
      line([["fix", item.fix]]);
    }
    $("vpos").textContent = `${i + 1}/${shown.length}`;
    $("d4").textContent = `evidence/${f.id}.md`;
    const bytes = new Blob([f.ev]).size;
    $("r4").replaceChildren(document.createTextNode(`${(bytes / 1024).toFixed(1)} KB  `), el("b", "", f.grade.toUpperCase()));
    const btn = $("flist").querySelectorAll("button")[i];
    if (btn && !quiet) btn.scrollIntoView({ block: "nearest" });
    v.parentElement.scrollTop = 0;
    graph && graph.focus(f);
  }
  $("prev").addEventListener("click", () => shown.length && select((cur - 1 + shown.length) % shown.length));
  $("next").addEventListener("click", () => shown.length && select((cur + 1) % shown.length));
  addEventListener("keydown", (e) => {
    if (e.target.closest && e.target.closest("input, textarea")) return;
    if (e.key === "j") $("next").click();
    if (e.key === "k") $("prev").click();
  });

  // ── 02 도넛 ──────────────────────────────────────
  (function ring() {
    const R = 84, W = 16, cx = 110, cy = 110, circ = 2 * Math.PI * R, gap = F.length > 1 ? 2 : 0;
    const root = $("ring");
    const defs = svg("defs", {});
    for (const s of ["상", "중", "하"]) {
      const p = svg("pattern", { id: "h" + SEV_RANK[s], width: 5, height: 5, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" });
      p.append(svg("rect", { width: 5, height: 5, fill: C("--panel") }), svg("rect", { width: 2, height: 5, fill: SEV[s] }));
      defs.append(p);
    }
    root.append(defs);
    root.append(svg("circle", { cx, cy, r: R, fill: "none", stroke: C("--line"), "stroke-width": W }));
    // 눈금
    for (let k = 0; k < 60; k++) {
      const a = (k / 60) * 2 * Math.PI - Math.PI / 2, r1 = R + W / 2 + 4, r2 = r1 + (k % 5 ? 3 : 6);
      root.append(svg("line", { x1: cx + r1 * Math.cos(a), y1: cy + r1 * Math.sin(a), x2: cx + r2 * Math.cos(a), y2: cy + r2 * Math.sin(a),
        stroke: C("--line-2"), "stroke-width": 1 }));
    }
    const segs = [];
    for (const s of ["상", "중", "하"]) for (const c of ["vuln", "signal"]) {
      const n = F.filter((f) => f.sev === s && f.conf === c).length;
      if (n) segs.push({ s, c, n });
    }
    let off = 0;
    for (const g of segs) {
      const len = (g.n / F.length) * circ - gap;
      const arc = svg("circle", { cx, cy, r: R, fill: "none", "stroke-width": W,
        stroke: g.c === "vuln" ? SEV[g.s] : `url(#h${SEV_RANK[g.s]})`,
        "stroke-dasharray": `${Math.max(len, 0.5)} ${circ}`, "stroke-dashoffset": -off, transform: `rotate(-90 ${cx} ${cy})` });
      const t = svg("title", {}); t.textContent = `${g.s} · ${g.c === "vuln" ? "취약" : "신호"} ${g.n}건`; arc.append(t);
      if (!reduce) { arc.style.strokeDasharray = `0 ${circ}`; arc.style.transition = "stroke-dasharray 1.1s cubic-bezier(.2,.7,.2,1)";
        requestAnimationFrame(() => requestAnimationFrame(() => { arc.style.strokeDasharray = `${Math.max(len, 0.5)} ${circ}`; })); }
      root.append(arc);
      off += len + gap;
    }
    const big = svg("text", { x: cx, y: cy + 6, "text-anchor": "middle", "font-size": 44, "font-weight": 800, fill: C("--c6") });
    root.append(big); countUp(big, F.length, 900);
    const sub = svg("text", { x: cx, y: cy + 28, "text-anchor": "middle", "font-size": 11, fill: C("--fg-3") });
    sub.textContent = "findings"; root.append(sub);
    const leg = $("ringleg");
    for (const s of ["상", "중", "하"]) {
      const a = F.filter((f) => f.sev === s && f.conf === "vuln").length, b = F.filter((f) => f.sev === s && f.conf !== "vuln").length;
      const li = el("li"); const d = el("span", "dot"); d.style.background = SEV[s];
      const bar = el("span", "bar"); const i1 = el("i"); i1.style.width = (F.length ? (a / F.length) * 100 : 0) + "%"; i1.style.background = SEV[s];
      const i2 = el("i"); i2.style.left = i1.style.width; i2.style.width = (F.length ? (b / F.length) * 100 : 0) + "%";
      i2.style.background = `repeating-linear-gradient(135deg, ${SEV[s]} 0 2px, transparent 2px 4px)`;
      bar.append(i1, i2);
      li.append(d, el("span", "", `${s}`), bar, el("span", "n", `${a} ✓  ${b} ?`));
      leg.append(li);
    }
    $("r2").replaceChildren(el("b", "", "VERIFIED"), document.createTextNode(` ${F.length ? Math.round((confirmed / F.length) * 100) : 0}%`));
  })();

  // ── 05 정확도 / 안전 기록 ─────────────────────────
  (function acc() {
    const body = $("accbody");
    if (D.acc) {
      $("t5").textContent = "ACCURACY";
      const lv = Object.entries(D.acc.levels);
      const ol = el("ol", "pipe");
      lv.forEach(([name, row], k) => {
        const tp = Object.values(row).reduce((a, r) => a + r.tp, 0), fp = Object.values(row).reduce((a, r) => a + r.fp, 0),
              fn = Object.values(row).reduce((a, r) => a + r.fn, 0);
        const li = el("li"); li.append(el("span", "box"), el("span", "", name), el("span", "tfn", `${tp} / ${fp} / ${fn}`));
        li.title = Object.entries(row).map(([c, r]) => `${c} ${r.tp}/${r.fp}/${r.fn}`).join("  ");
        ol.append(li);
        const done = () => { li.classList.add(fp || fn ? "bad" : "on"); li.querySelector(".box").textContent = fp || fn ? "!" : "✓"; };
        reduce ? done() : setTimeout(done, 350 + k * 380);
      });
      const t = D.acc.total, all = t.tp + t.fn;
      const meter = el("div", "meter");
      meter.append(el("b", "", "DVWA 정답 대비 탐지"), el("small", "", `정탐 ${t.tp}/${all} · 오탐 ${t.fp} · 미탐 ${t.fn}`));
      const tr = el("div", "track"); const bar = el("i"); tr.append(bar); meter.append(tr);
      requestAnimationFrame(() => requestAnimationFrame(() => { bar.style.width = (all ? (t.tp / all) * 100 : 0) + "%"; }));
      body.append(el("p", "note", "수준별 정탐 / 오탐 / 미탐 · " + (D.acc.mode || "")), ol, meter);
      $("r5").replaceChildren(el("b", "", "PRECISION"), document.createTextNode(` ${t.tp + t.fp ? Math.round((t.tp / (t.tp + t.fp)) * 100) : 0}%`));
    } else {
      $("t5").textContent = "SAFETY";
      const ol = el("ol", "pipe");
      const rows = [["안전 규칙으로 건너뜀", D.skipped.length], ["점검 오류", D.errors.length], ["스코프 밖 요청", 0]];
      for (const [k, n] of rows) { const li = el("li", n ? "" : "on"); li.append(el("span", "box", n ? "" : "✓"), el("span", "", k), el("span", "tfn", n)); ol.append(li); }
      body.append(ol);
      for (const s of D.skipped.slice(0, 4)) body.append(el("p", "note", `${s.code} · ${s.reason}`));
      $("r5").replaceChildren(el("b", "", "DETECT-ONLY"));
    }
  })();

  // ── 06 점검 항목 ─────────────────────────────────
  (function checks() {
    const ORDER = { vuln: 0, signal: 1, undetected: 2, none: 3, skipped: 4 };
    const modes = [["status", (a, b) => ORDER[a.status] - ORDER[b.status] || SEV_RANK[a.sev] - SEV_RANK[b.sev]],
                   ["count", (a, b) => (b.conf + b.cand) - (a.conf + a.cand) || ORDER[a.status] - ORDER[b.status]],
                   ["code", () => 0]];
    let m = 0;
    const peak = Math.max(1, ...I.map((i) => i.conf + i.cand));
    function render() {
      const list = $("checks"); list.replaceChildren();
      for (const it of [...I].sort(modes[m][1])) {
        const li = el("li", "s-" + it.sev);
        const code = el("span", "sev", it.code);
        const bar = el("span", "cbar"); const a = el("i"); a.style.width = (it.conf / peak) * 100 + "%";
        const b = el("i"); b.style.left = a.style.width; b.style.width = (it.cand / peak) * 100 + "%"; bar.append(a, b);
        const st = el("span", "st st-" + it.status, it.label);
        li.title = it.skip || `${it.name} · ${it.tried || "실행 " + it.runs + "회"}`;  // 미검출이면 시도 범위
        li.append(code, el("span", "cname", it.name), bar, el("span", "cn", it.conf + it.cand || ""), st);
        list.append(li);
      }
      $("sort").textContent = "sort: " + modes[m][0] + " ▾";
    }
    $("sort").addEventListener("click", () => { m = (m + 1) % modes.length; render(); });
    render();
  })();

  // ── 07 터미널 ────────────────────────────────────
  (function term() {
    const lines = [
      [["p", "$ "], ["", `python -m scanner --scope scope.yaml --verify${M.llm === "none" ? " --no-llm" : ""}`]],
      [["k", "  targets   "], ["", M.targets.join(", ") || "-"]],
      [["k", "  allowed   "], ["", M.allowed.join(", ") || "-"]],
      [["k", "  llm       "], ["", M.llm]],
      [["k", "  options   "], ["", M.conditions.join(" · ") || "-"]],
      [["k", "  window    "], ["", M.period]],
      [["ok", "✓ "], ["", `crawl    ${D.endpoints.length} endpoints`]],
      [["ok", "✓ "], ["", `verify   ${I.length - I.filter((i) => i.status === "skipped").length}/${I.length} checks · ${M.requests ?? "?"} requests`]],
      [[F.length ? "w" : "ok", F.length ? "! " : "✓ "], ["", `result   ${F.length} findings · ${vulnItems} vulnerable items`]],
      [["ok", "✓ "], ["", `report   ${M.generated} · ${M.tool}`]],
      [["p", "$ "]],
    ];
    const pre = $("term");
    const caret = el("span", "caret");
    const done = () => { pre.append(caret); $("r7").replaceChildren(el("b", "", "DONE"), document.createTextNode(` ${M.complete ? "exit 0" : "interrupted"}`)); };
    if (reduce) {
      lines.forEach((ln, i) => { for (const [c, t] of ln) pre.append(el("span", c, t)); if (i < lines.length - 1) pre.append("\n"); });
      return done();
    }
    let li = 0, pi = 0, ci = 0, node = null;
    const tick = () => {
      if (li >= lines.length) return done();
      const part = lines[li][pi];
      if (!node) { node = el("span", part[0], ""); pre.append(node); }
      const step = li === 0 ? 2 : 6;  // 첫 줄은 타자 치듯, 나머지는 빠르게
      node.textContent = part[1].slice(0, ci += step);
      if (ci >= part[1].length) {
        node = null; ci = 0; pi++;
        if (pi >= lines[li].length) { pi = 0; li++; if (li < lines.length) pre.append("\n"); }
      }
      setTimeout(tick, li === 0 ? 18 : 10);
    };
    pre.append(caret); setTimeout(() => { caret.remove(); tick(); }, 300);
  })();

  // ── 티커 ─────────────────────────────────────────
  (function ticker() {
    const t = $("ticker");
    const msgs = I.filter((i) => i.status === "vuln" || i.status === "signal")
      .map((i) => [`${i.code} ${i.name} · ${i.label} ${i.conf + i.cand}건`, true]);
    msgs.push(["탐지만 한다 — 데이터 변경·내부망 접근 없음", false], ["판정은 결정적 코드(oracle), LLM 은 다음 시도만 제안", false],
              ["스코프 밖 요청은 코드에서 차단", false], [`${M.host} · ${M.period}`, false]);
    for (let r = 0; r < 2; r++) for (const [m, hot] of msgs) t.append(el("span", hot ? "hot" : "", m));
  })();

  // ── 01 그래프 ────────────────────────────────────
  var graph = (function graphPanel() {
    const canvas = $("graph"), ctx = canvas.getContext("2d");
    // 경로 트리: host → 폴더 → 페이지 → 파라미터
    const nodes = [], links = [], byKey = new Map();
    const add = (key, o) => { if (byKey.has(key)) return byKey.get(key); const n = { key, x: 0, y: 0, vx: 0, vy: 0, ...o, i: nodes.length }; nodes.push(n); byKey.set(key, n); return n; };
    const host = add("/", { kind: "host", label: M.host, r: 13, depth: 0 });
    const pathNode = (p) => {
      const segs = p.split("/").filter(Boolean);
      let parent = host, key = "";
      segs.forEach((s, k) => {
        key += "/" + s;
        const isNew = !byKey.has(key);
        const n = add(key, { kind: "page", label: s, r: 4.5, depth: k + 1, top: segs[0] });
        if (isNew) links.push({ a: parent, b: n });
        parent = n;
      });
      return parent;
    };
    for (const e of D.endpoints) {
      const pn = pathNode(e.p); pn.ep = true;
      for (const q of e.q) { const k = e.p + "#" + q; if (!byKey.has(k)) { const qn = add(k, { kind: "param", label: q, r: 2.6, depth: pn.depth + 1, top: pn.top }); links.push({ a: pn, b: qn }); } }
    }
    // 발견을 노드에 붙인다 (파라미터 > 경로 > host 순)
    for (const f of F) {
      let n = byKey.get(f.path + "#" + f.param) || byKey.get(f.path) || byKey.get(f.path.replace(/\/$/, "")) || host;
      if (n === host && f.path !== "/") n = pathNode(f.path);
      (n.f = n.f || []).push(f);
      const s = n.sev; if (!s || SEV_RANK[f.sev] < SEV_RANK[s]) n.sev = f.sev;
    }
    // 가지 색: 노드가 많은 위쪽 가지부터 정해진 순서로 6색, 나머지는 회색 (색을 돌려 쓰지 않음)
    const PAL = ["--c1", "--c3", "--c2", "--c7", "--c5", "--c6"].map(C);
    const sizes = new Map(); for (const n of nodes) if (n.top) sizes.set(n.top, (sizes.get(n.top) || 0) + 1);
    const tops = [...sizes].filter(([, c]) => c > 1).sort((a, b) => b[1] - a[1]).slice(0, PAL.length);
    const topColor = new Map(tops.map(([t], k) => [t, PAL[k]]));
    const OTHER = C("--fg-3");
    for (const n of nodes) n.color = n.kind === "host" ? C("--brand") : topColor.get(n.top) || OTHER;
    for (const n of nodes) if (n.kind === "page" && (n.depth === 1 || n.f)) n.r = n.depth === 1 && sizes.get(n.top) > 3 ? 7 : 5;

    // 범례 (가지별 노드 수)
    const leg = $("glegend");
    for (const [t, c] of tops) { const li = el("li"); const i = el("i"); i.style.background = topColor.get(t); li.append(i, el("span", "", t + "/"), el("b", "", c)); leg.append(li); }
    const others = [...sizes].filter(([t]) => !topColor.has(t)).reduce((a, [, c]) => a + c, 0);
    if (others) { const li = el("li"); const i = el("i"); i.style.background = OTHER; li.append(i, el("span", "", "기타 파일"), el("b", "", others)); leg.append(li); }
    leg.append(el("li", "sep"));
    for (const s of ["상", "중", "하"]) { const n = nodes.filter((x) => x.sev === s).length; if (!n) continue;
      const li = el("li"); const i = el("i"); i.style.background = "transparent"; i.style.boxShadow = `0 0 0 2px ${SEV[s]}`; li.append(i, el("span", "", `취약 지점 · ${s}`), el("b", "", n)); leg.append(li); }

    // 처음 위치: host 를 가운데, 가지별로 각도를 나눠 둔다 (힘 계산이 빨리 안정되게)
    const topsAll = [...sizes.keys()];
    for (const n of nodes) {
      if (n === host) continue;
      const k = topsAll.indexOf(n.top), a = (k / Math.max(1, topsAll.length)) * Math.PI * 2 + Math.random() * 0.6;
      const d = 60 * n.depth + Math.random() * 30;
      n.x = Math.cos(a) * d; n.y = Math.sin(a) * d;
    }
    let alpha = 1;
    function tickSim() {
      const n = nodes.length;
      for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) {
        const A = nodes[i], B = nodes[j]; let dx = B.x - A.x, dy = B.y - A.y, d2 = dx * dx + dy * dy + 0.01;
        if (d2 > 90000) continue;
        const f = (A.kind === "param" || B.kind === "param" ? 380 : 1700) * alpha / d2;
        dx *= f; dy *= f; A.vx -= dx; A.vy -= dy; B.vx += dx; B.vy += dy;
      }
      for (const { a, b } of links) {
        const rest = b.kind === "param" ? 20 : a === host ? 95 : 50;
        const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1, k = ((d - rest) / d) * 0.12 * alpha;
        a.vx += dx * k; a.vy += dy * k; b.vx -= dx * k; b.vy -= dy * k;
      }
      for (const v of nodes) {
        if (v === host) { v.x = v.y = v.vx = v.vy = 0; continue; }
        v.vx -= v.x * 0.004 * alpha; v.vy -= v.y * 0.004 * alpha;
        v.vx *= 0.82; v.vy *= 0.82; v.x += v.vx; v.y += v.vy;
      }
      alpha = Math.max(0.02, alpha * 0.985);
    }

    // 신호 점: host 에서 바깥으로 링크를 타고 이동. 취약 지점으로 가는 길이면 중요도 색
    const signals = [];
    const pathTo = new Map(); // 노드 → host 에서 그 노드까지 링크 목록
    for (const l of links) pathTo.set(l.b, [...(pathTo.get(l.a) || []), l]);
    const hot = nodes.filter((x) => x.sev);
    function spawn() {
      const useHot = hot.length && Math.random() < 0.55;
      const target = useHot ? hot[(Math.random() * hot.length) | 0] : nodes[1 + ((Math.random() * (nodes.length - 1)) | 0)];
      const route = pathTo.get(target); if (!route) return;
      signals.push({ route, k: 0, t: 0, speed: 0.025 + Math.random() * 0.03, color: target.sev ? SEV[target.sev] : "#cfd6df" });
    }

    let W = 0, H = 0, dpr = 1, view = { s: 1, x: 0, y: 0 }, hover = null, focusNode = null;
    function resize() {
      const r = canvas.getBoundingClientRect(); dpr = Math.min(2, devicePixelRatio || 1);
      W = r.width; H = r.height; canvas.width = W * dpr; canvas.height = H * dpr;
    }
    function fit() {
      let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
      for (const n of nodes) { x0 = Math.min(x0, n.x); y0 = Math.min(y0, n.y); x1 = Math.max(x1, n.x); y1 = Math.max(y1, n.y); }
      const legendW = W > 760 ? 200 : 0, pad = 40;
      const s = Math.min((W - legendW - pad * 2) / Math.max(1, x1 - x0), (H - pad * 2) / Math.max(1, y1 - y0), 2.2);
      const t = { s, x: legendW / 2 + W / 2 - ((x0 + x1) / 2) * s, y: H / 2 - ((y0 + y1) / 2) * s };
      view.s += (t.s - view.s) * 0.08; view.x += (t.x - view.x) * 0.08; view.y += (t.y - view.y) * 0.08;
    }
    const sx = (n) => n.x * view.s + view.x, sy = (n) => n.y * view.s + view.y;

    let frame = 0;
    function draw() {
      frame++;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, W, H);
      // 배경 점 격자
      ctx.fillStyle = "rgba(255,255,255,0.035)";
      for (let x = 12; x < W; x += 22) for (let y = 12; y < H; y += 22) ctx.fillRect(x, y, 1, 1);
      // 링크
      ctx.lineWidth = 1;
      for (const { a, b } of links) {
        ctx.strokeStyle = b.sev ? hexA(SEV[b.sev], 0.45) : hexA(b.color, 0.22);
        ctx.beginPath(); ctx.moveTo(sx(a), sy(a)); ctx.lineTo(sx(b), sy(b)); ctx.stroke();
      }
      // 신호
      for (const g of signals) {
        const l = g.route[g.k]; if (!l) continue;
        const x = sx(l.a) + (sx(l.b) - sx(l.a)) * g.t, y = sy(l.a) + (sy(l.b) - sy(l.a)) * g.t;
        ctx.fillStyle = g.color; ctx.shadowColor = g.color; ctx.shadowBlur = 8;
        ctx.beginPath(); ctx.arc(x, y, 1.8, 0, 7); ctx.fill(); ctx.shadowBlur = 0;
      }
      // 노드
      const pulse = reduce ? 0.5 : (Math.sin(frame / 14) + 1) / 2;
      for (const n of nodes) {
        const x = sx(n), y = sy(n), r = n.r * Math.min(1.4, Math.max(0.8, view.s));
        if (n.sev) {
          ctx.strokeStyle = hexA(SEV[n.sev], 0.25 + 0.45 * pulse); ctx.lineWidth = 1.5;
          ctx.beginPath(); ctx.arc(x, y, r + 4 + pulse * 4, 0, 7); ctx.stroke();
        }
        ctx.fillStyle = n.sev && n.kind === "param" ? SEV[n.sev] : n.color;
        ctx.globalAlpha = n.kind === "param" && !n.sev ? 0.6 : 1;
        ctx.beginPath(); ctx.arc(x, y, r, 0, 7); ctx.fill(); ctx.globalAlpha = 1;
        if (n.sev) { ctx.strokeStyle = SEV[n.sev]; ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(x, y, r + 1.5, 0, 7); ctx.stroke(); }
        if (n === focusNode || n === hover) { ctx.strokeStyle = "#fff"; ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(x, y, r + 9, 0, 7); ctx.stroke(); }
      }
      // host 글자
      ctx.font = `800 ${12}px ${C("--mono")}`; ctx.fillStyle = "#1a0d07"; ctx.textAlign = "center"; ctx.textBaseline = "middle";
      ctx.fillText("W", sx(host), sy(host) + 0.5);
      // 이름표: 선택한 노드 > host > 취약 지점(중요도 순) > 큰 가지. 앞에 그린 이름표와 겹치면 건너뛴다
      const prio = (n) => n === focusNode ? -1 : n === host ? 0 : n.sev ? 1 + SEV_RANK[n.sev] : 5;
      const labeled = nodes.filter((n) => n === host || (n.kind === "page" && n.depth === 1 && sizes.get(n.top) > 3) || (n.f && n.kind !== "param") || n === focusNode)
        .sort((a, b) => prio(a) - prio(b));
      ctx.font = `500 10.5px ${C("--mono")}`; ctx.textAlign = "left";
      const placed = [];
      for (const n of labeled) {
        const text = n === host ? M.host : n.kind === "param" ? n.label : n.label + "/";
        const w = ctx.measureText(text).width + 10;
        let x = sx(n) + n.r + 8;
        if (x + w > W - 4) x = Math.max(4, sx(n) - n.r - 8 - w);   // 오른쪽 끝에서 잘리면 노드 왼쪽에 붙인다
        const y = Math.max(12, sy(n) - n.r - 8);
        const box = [x - 2, y - 10, x + w + 2, y + 10];
        if (n !== focusNode && placed.some((p) => box[0] < p[2] && box[2] > p[0] && box[1] < p[3] && box[3] > p[1])) continue;
        placed.push(box);
        ctx.fillStyle = "rgba(9,11,15,0.86)"; ctx.strokeStyle = n.sev ? SEV[n.sev] : hexA(n.color, 0.7); ctx.lineWidth = 1;
        roundRect(x, y - 8, w, 16, 3); ctx.fill(); ctx.stroke();
        ctx.fillStyle = n.sev ? SEV[n.sev] : "#e6eaf0"; ctx.textBaseline = "middle"; ctx.fillText(text, x + 5, y);
      }
    }
    function roundRect(x, y, w, h, r) { ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r); ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath(); }
    function hexA(c, a) {
      if (c.startsWith("#") && c.length === 7) return `rgba(${parseInt(c.slice(1, 3), 16)},${parseInt(c.slice(3, 5), 16)},${parseInt(c.slice(5, 7), 16)},${a})`;
      return c;
    }

    function loop() {
      if (alpha > 0.021) for (let k = 0; k < 2; k++) tickSim();
      fit();
      if (signals.length < 26 && Math.random() < 0.35) spawn();
      for (let i = signals.length - 1; i >= 0; i--) {
        const g = signals[i]; g.t += g.speed;
        if (g.t >= 1) { g.t = 0; g.k++; if (g.k >= g.route.length) signals.splice(i, 1); }
      }
      draw();
      $("gfoot").textContent = `zoom ${Math.round(view.s * 100)}% · nodes ${nodes.length} · links ${links.length} · signals ${signals.length}`;
      requestAnimationFrame(loop);
    }
    resize();
    addEventListener("resize", resize);
    if (reduce) {
      for (let k = 0; k < 400; k++) tickSim();
      for (let k = 0; k < 120; k++) fit();
      draw(); $("gfoot").textContent = `nodes ${nodes.length} · links ${links.length}`;
      addEventListener("resize", () => { for (let k = 0; k < 120; k++) fit(); draw(); });
    } else {
      for (let k = 0; k < 120; k++) tickSim();   // 첫 화면부터 모양이 잡혀 있게 미리 계산
      for (let k = 0; k < 60; k++) fit();
      requestAnimationFrame(loop);
    }
    $("r1").replaceChildren(el("b", "", "MAPPED"), document.createTextNode(` ${hot.length} hot`));

    // 마우스: 가까운 노드 이름표 / 클릭하면 그 지점의 첫 발견을 연다
    function nearest(ev) {
      const r = canvas.getBoundingClientRect(), mx = ev.clientX - r.left, my = ev.clientY - r.top;
      let best = null, bd = 14 * 14;
      for (const n of nodes) { const dx = sx(n) - mx, dy = sy(n) - my, d = dx * dx + dy * dy; if (d < bd) { bd = d; best = n; } }
      return [best, mx, my];
    }
    canvas.addEventListener("mousemove", (ev) => {
      const [n, mx, my] = nearest(ev); hover = n; const tip = $("tip");
      if (!n) { tip.hidden = true; if (reduce) draw(); return; }
      tip.replaceChildren(el("b", "", n === host ? M.host : n.kind === "param" ? `${n.key.split("#")[0]}  [${n.label}]` : n.key),
        el("span", "", n.f ? n.f.map((f) => `${f.id} ${f.code} · ${f.title}`).join("\n") : n.kind === "param" ? "파라미터" : n.ep ? "엔드포인트" : "경로"));
      tip.querySelector("span").style.whiteSpace = "pre-line";
      tip.hidden = false;
      tip.style.left = Math.min(mx + 14, W - 310) + "px"; tip.style.top = Math.min(my + 14, H - 80) + "px";
      canvas.style.cursor = n.f ? "pointer" : "crosshair";
      if (reduce) draw();
    });
    canvas.addEventListener("mouseleave", () => { hover = null; $("tip").hidden = true; if (reduce) draw(); });
    canvas.addEventListener("click", (ev) => {
      const [n] = nearest(ev); if (!n || !n.f) return;
      const idx = shown.findIndex((f) => f.id === n.f[0].id);
      if (idx >= 0) select(idx);
    });
    return { focus(f) { focusNode = nodes.find((n) => n.f && n.f.some((x) => x.id === f.id)) || null; if (reduce) draw(); } };
  })();

  renderList();
})();
"""
