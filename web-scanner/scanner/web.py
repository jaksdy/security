"""브라우저 점검 화면 (웹 UI).

실행:  py -m scanner.web            → 브라우저에서 http://127.0.0.1:8800
       py -m scanner.web --port 8900

흐름
  1) 화면에서 대상 URL (필요하면 로그인 정보)을 넣고 시작
  2) 서버가 그 URL 의 호스트만 허용하는 scope 파일을 만들고, 스캐너를 자식 프로세스로 실행
     (py -m scanner --scope ... --verify --progress)
  3) 스캐너가 찍는 진행 신호(@@ json)와 로그를 화면이 1초마다 받아 가서 그린다
  4) 끝나면 같은 결과로 대시보드 보고서(HTML)·문서형 PDF 를 만들어 링크를 띄운다

이 서버 자체의 안전 장치 (내 PC 에서 다른 사이트를 점검하는 도구이므로 남이 조종하지 못하게)
  - 127.0.0.1 에만 묶는다 → 같은 와이파이의 다른 PC 에서 접속 불가
  - Host 헤더가 127.0.0.1/localhost 가 아니면 거절 → DNS 리바인딩(남의 도메인을 내 PC 로 돌려 붙는 공격) 차단
  - 상태를 바꾸는 요청(POST)은 Origin 이 이 화면 자신일 때 + JSON 일 때만 받음
      → 내가 다른 사이트를 보다가 그 사이트가 몰래 "점검 시작"을 보내는 CSRF 차단
  - 비밀번호는 파일에 쓰지 않는다: 자식 프로세스의 환경변수로만 넘기고(scope 의 password_env), 화면·결과 파일에도 안 남김
  - 점검은 한 번에 하나만, 권한 확인 체크를 해야 시작
  - 보고서 화면은 결과 데이터를 textContent 로만 그린다 (report_dash 와 같은 규칙)
"""

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .report_dash import CSS as DASH_CSS

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "work" / "web"          # .gitignore 의 work/ 아래 → 저장소에 안 올라감
MAX_LOG = 4000                        # 화면에 보낼 로그 줄 수 상한 (메모리 보호)
JOB_ID = re.compile(r"^[0-9a-f]{16}$")
OLLAMA = "http://127.0.0.1:11434"
MODEL_NAME = re.compile(r"^[a-z0-9][a-z0-9._:/-]{0,80}$", re.I)


def ollama_models() -> list[str]:
    """이 PC 의 Ollama 에 받아 둔 모델 이름 목록. Ollama 가 꺼져 있으면 빈 목록."""
    import httpx
    try:
        r = httpx.get(f"{OLLAMA}/api/tags", timeout=2)
        return sorted(m["name"] for m in r.json().get("models", []) if MODEL_NAME.match(m.get("name", "")))
    except Exception:
        return []


# ── 점검 작업 ─────────────────────────────────────────

class Job:
    """점검 한 건. 자식 프로세스 하나와 그 출력(진행 신호·로그)을 들고 있다."""

    def __init__(self, job_id: str, target: str, options: dict):
        self.id = job_id
        self.target = target
        self.options = options              # 화면에 다시 보여줄 설정 (비밀번호 없음)
        self.dir = WORK / job_id
        self.events: list[dict] = []
        self.log: list[str] = []
        self.state = "running"              # running / done / stopped / error
        self.error = ""
        self.started = time.time()
        self.ended: float | None = None
        self.proc: subprocess.Popen | None = None
        self.lock = threading.Lock()

    @property
    def result(self) -> Path:
        return self.dir / "result.json"

    def summary(self) -> dict:
        return {"id": self.id, "target": self.target, "state": self.state, "error": self.error,
                "started": datetime.fromtimestamp(self.started).astimezone().isoformat(timespec="seconds"),
                "elapsed": round((self.ended or time.time()) - self.started, 1), "options": self.options,
                "report": self.state in ("done", "stopped") and self.result.exists()}

    def save_summary(self) -> None:
        (self.dir / "job.json").write_text(json.dumps(self.summary(), ensure_ascii=False, indent=2), encoding="utf-8")


JOBS: dict[str, Job] = {}
JOBS_LOCK = threading.Lock()


def load_old_jobs() -> None:
    """서버를 다시 켜도 예전 점검 목록·보고서는 볼 수 있게 job.json 을 읽어 둔다."""
    if not WORK.exists():
        return
    for d in WORK.iterdir():
        f = d / "job.json"
        if not (JOB_ID.match(d.name) and f.exists()):
            continue
        try:
            s = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        job = Job(d.name, s.get("target", ""), s.get("options", {}))
        job.state = s.get("state", "error") if s.get("state") != "running" else "stopped"
        job.error = s.get("error", "")
        try:
            job.started = datetime.fromisoformat(s["started"]).timestamp()
            job.ended = job.started + float(s.get("elapsed", 0))
        except (KeyError, ValueError):
            job.ended = job.started
        JOBS[job.id] = job


def running_job() -> Job | None:
    return next((j for j in JOBS.values() if j.state == "running"), None)


class BadRequest(ValueError):
    pass


def _text(form: dict, key: str, limit: int = 300) -> str:
    v = form.get(key, "")
    if not isinstance(v, str):
        raise BadRequest(f"{key} 값이 올바르지 않습니다.")
    v = v.strip()
    if len(v) > limit:
        raise BadRequest(f"{key} 값이 너무 깁니다.")
    return v


def _http_url(v: str, what: str) -> str:
    p = urlsplit(v)
    if p.scheme not in ("http", "https") or not p.netloc:
        raise BadRequest(f"{what}은(는) http:// 또는 https:// 로 시작하는 주소여야 합니다.")
    return v


def build_scope(form: dict) -> tuple[dict, dict, dict, dict]:
    """화면 입력 → (scope 내용, 자식 프로세스 환경변수, 화면 표시용 설정, 시작 URL).

    비밀번호는 scope 에 넣지 않고 password_env 로 이름만 적는다.
    """
    if form.get("authorized") is not True:
        raise BadRequest("점검 권한이 있는 대상인지 확인 체크가 필요합니다.")
    target = _http_url(_text(form, "url", 2000), "대상 URL")
    host = urlsplit(target).netloc.lower()
    try:
        max_pages = int(form.get("max_pages", 60))
    except (TypeError, ValueError):
        raise BadRequest("최대 페이지 수는 숫자여야 합니다.")
    if not 1 <= max_pages <= 500:
        raise BadRequest("최대 페이지 수는 1~500 사이여야 합니다.")

    scope = {
        "targets": [target],
        "allowed_hosts": [host],             # 입력한 URL 의 호스트만. 다른 도메인 링크는 따라가지 않음
        "max_requests_per_second": 10,
        "max_pages": max_pages,
        "submit_forms": form.get("submit_forms") is True,
        "upload_files": form.get("upload_files") is True,
        "llm": {"provider": "none"},
    }
    llm = _text(form, "llm", 100) or "none"
    if llm != "none":
        if not llm.startswith("ollama:") or llm[7:] not in ollama_models():
            raise BadRequest("LLM 은 이 PC 의 Ollama 에 받아 둔 모델만 고를 수 있습니다.")
        scope["llm"] = {"provider": "ollama", "model": llm[7:]}
    env: dict[str, str] = {}
    shown = {"max_pages": max_pages, "llm": llm, "submit_forms": scope["submit_forms"], "upload_files": scope["upload_files"],
             "login": False, "second_account": False}

    username = _text(form, "username", 100)
    if username:
        login_url = _http_url(_text(form, "login_url", 2000), "로그인 페이지 URL")
        if urlsplit(login_url).netloc.lower() != host:
            raise BadRequest("로그인 페이지는 대상 URL 과 같은 호스트여야 합니다.")
        base = {
            "login_url": login_url,
            "username_field": _text(form, "username_field", 60) or "username",
            "password_field": _text(form, "password_field", 60) or "password",
            "success_text": _text(form, "success_text", 100),
        }
        scope["auth"] = {**base, "username": username, "password_env": "WS_WEB_PW_A"}
        env["WS_WEB_PW_A"] = _text(form, "password", 200)
        logout = _text(form, "logout_url", 2000)
        if logout:
            if urlsplit(_http_url(logout, "로그아웃 URL")).netloc.lower() != host:
                raise BadRequest("로그아웃 URL 은 대상 URL 과 같은 호스트여야 합니다.")
            scope["auth"]["logout_url"] = logout
        shown.update(login=True, username=username)

        username_b = _text(form, "username_b", 100)
        if username_b:
            scope["second_account"] = {**base, "username": username_b, "password_env": "WS_WEB_PW_B"}
            env["WS_WEB_PW_B"] = _text(form, "password_b", 200)
            shown.update(second_account=True, username_b=username_b)

    return scope, env, shown, {"target": target}


def start_job(form: dict) -> Job:
    with JOBS_LOCK:
        if running_job():
            raise BadRequest("이미 진행 중인 점검이 있습니다. 끝나거나 중지한 뒤 시작하세요.")
        scope, secret_env, shown, info = build_scope(form)
        job = Job(secrets.token_hex(8), info["target"], shown)
        job.dir.mkdir(parents=True, exist_ok=True)
        scope_path = job.dir / "scope.yaml"
        # JSON 은 YAML 의 부분집합이라 그대로 scope 파일로 읽힌다 (비밀번호 없음)
        scope_path.write_text(json.dumps(scope, ensure_ascii=False, indent=2), encoding="utf-8")
        JOBS[job.id] = job
        job.save_summary()

    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1", **secret_env}
    cmd = [sys.executable, "-m", "scanner", "--scope", str(scope_path), "--verify",
           "--progress", "--out", str(job.result)]
    if scope["llm"]["provider"] == "none":
        cmd.append("--no-llm")
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    job.proc = subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding="utf-8", errors="replace", creationflags=flags)
    threading.Thread(target=_pump, args=(job,), daemon=True).start()
    return job


def _pump(job: Job) -> None:
    """자식 프로세스 출력을 한 줄씩 읽어 진행 신호와 로그로 나눈다."""
    assert job.proc and job.proc.stdout
    for raw in job.proc.stdout:
        line = raw.rstrip("\n")
        with job.lock:
            if line.startswith("@@ "):
                try:
                    job.events.append(json.loads(line[3:]))
                except ValueError:
                    pass
            elif len(job.log) < MAX_LOG:
                job.log.append(line)
    code = job.proc.wait()
    with job.lock:
        job.ended = time.time()
        if job.state == "stopped":
            pass
        elif code == 0 and job.result.exists():
            job.state = "done"
        else:
            job.state = "error"
            last = next((ln for ln in reversed(job.log) if ln.strip()), "")
            job.error = last[:300] or f"스캐너가 코드 {code} 로 끝났습니다."
        job.save_summary()


def stop_job(job: Job) -> None:
    with job.lock:
        if job.state != "running" or not job.proc:
            return
        job.state = "stopped"
    # 윈도우: 새 프로세스 그룹에 Ctrl+Break → 스캐너의 KeyboardInterrupt 처리(지금까지 결과 저장)가 돈다
    try:
        if os.name == "nt":
            job.proc.send_signal(__import__("signal").CTRL_BREAK_EVENT)
        else:
            job.proc.send_signal(__import__("signal").SIGINT)
        job.proc.wait(timeout=8)
    except Exception:
        job.proc.kill()


# ── 보고서 ───────────────────────────────────────────

def report_html(job: Job) -> Path:
    out = job.dir / "report.html"
    if not out.exists():
        from .report_dash import build_dashboard
        data = json.loads(job.result.read_text(encoding="utf-8"))
        out.write_text(build_dashboard(data), encoding="utf-8")
    return out


def report_pdf(job: Job) -> Path:
    out = job.dir / "report.pdf"
    if not out.exists():
        from .report import build_html, to_pdf
        data = json.loads(job.result.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "report.doc.html"
            src.write_text(build_html(data), encoding="utf-8")
            to_pdf(src, out)
    return out


# ── HTTP ─────────────────────────────────────────────

CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


class Handler(BaseHTTPRequestHandler):
    server_version = "webscanner-ui"
    sys_version = ""

    def log_message(self, fmt, *args):  # 콘솔을 조용하게 (요청마다 한 줄씩 찍지 않음)
        pass

    # 공통 검사 ---------------------------------------------------
    def _allowed_host(self) -> bool:
        port = self.server.server_address[1]
        return self.headers.get("Host", "") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _same_origin(self) -> bool:
        port = self.server.server_address[1]
        return self.headers.get("Origin", "") in (f"http://127.0.0.1:{port}", f"http://localhost:{port}")

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", CSP)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _job(self, job_id: str) -> Job | None:
        return JOBS.get(job_id) if JOB_ID.match(job_id) else None

    # GET ---------------------------------------------------------
    def do_GET(self):
        if not self._allowed_host():
            return self._send(403, b"forbidden host", "text/plain")
        url = urlsplit(self.path)
        parts = [p for p in url.path.split("/") if p]

        if url.path == "/":
            return self._send(200, ui_page().encode("utf-8"), "text/html; charset=utf-8")
        if parts == ["api", "models"]:
            return self._json(200, ollama_models())
        if parts == ["api", "jobs"]:
            jobs = sorted(JOBS.values(), key=lambda j: j.started, reverse=True)[:20]
            return self._json(200, [j.summary() for j in jobs])
        if len(parts) == 3 and parts[:2] == ["api", "scan"]:
            job = self._job(parts[2])
            if not job:
                return self._json(404, {"error": "없는 점검입니다."})
            q = parse_qs(url.query)
            try:
                ev_from = int(q.get("ev", ["0"])[0]); log_from = int(q.get("log", ["0"])[0])
            except ValueError:
                ev_from = log_from = 0
            with job.lock:
                body = {**job.summary(), "events": job.events[ev_from:], "ev": len(job.events),
                        "log": job.log[log_from:], "logn": len(job.log)}
            return self._json(200, body)
        if len(parts) == 3 and parts[0] == "scan":
            job = self._job(parts[1])
            if not job or not job.result.exists():
                return self._send(404, "보고서가 아직 없습니다.".encode("utf-8"), "text/plain; charset=utf-8")
            try:
                if parts[2] == "report":
                    return self._send(200, report_html(job).read_bytes(), "text/html; charset=utf-8")
                if parts[2] == "report.pdf":
                    name = f"webscanner-{job.id}.pdf"
                    return self._send(200, report_pdf(job).read_bytes(), "application/pdf",
                                      {"Content-Disposition": f'attachment; filename="{name}"'})
                if parts[2] == "result.json":
                    return self._send(200, job.result.read_bytes(), "application/json; charset=utf-8",
                                      {"Content-Disposition": f'attachment; filename="result-{job.id}.json"'})
            except Exception as e:  # PDF 변환 실패 등
                return self._send(500, f"보고서를 만들지 못했습니다: {e}".encode("utf-8"), "text/plain; charset=utf-8")
        return self._send(404, b"not found", "text/plain")

    # POST --------------------------------------------------------
    def do_POST(self):
        if not self._allowed_host():
            return self._send(403, b"forbidden host", "text/plain")
        if not self._same_origin() or not self.headers.get("Content-Type", "").startswith("application/json"):
            return self._json(403, {"error": "이 화면에서 보낸 요청만 받습니다."})
        parts = [p for p in urlsplit(self.path).path.split("/") if p]
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 64 * 1024)
            form = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(form, dict):
                raise ValueError
        except ValueError:
            return self._json(400, {"error": "요청 형식이 올바르지 않습니다."})

        if parts == ["api", "scan"]:
            try:
                job = start_job(form)
            except BadRequest as e:
                return self._json(400, {"error": str(e)})
            return self._json(200, {"id": job.id})
        if len(parts) == 4 and parts[:2] == ["api", "scan"] and parts[3] == "stop":
            job = self._job(parts[2])
            if not job:
                return self._json(404, {"error": "없는 점검입니다."})
            threading.Thread(target=stop_job, args=(job,), daemon=True).start()
            return self._json(200, {"ok": True})
        return self._json(404, {"error": "not found"})


def ui_page() -> str:
    return PAGE.replace("__DASH_CSS__", DASH_CSS).replace("__CSS__", CSS).replace("__JS__", JS)


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except AttributeError:
            pass
    ap = argparse.ArgumentParser(description="브라우저 점검 화면")
    ap.add_argument("--port", type=int, default=8800)
    args = ap.parse_args()
    WORK.mkdir(parents=True, exist_ok=True)
    load_old_jobs()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)   # 내 PC 에서만
    print(f"[*] 점검 화면: http://127.0.0.1:{args.port}   (끄려면 Ctrl+C)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] 종료합니다.")
        job = running_job()
        if job:
            stop_job(job)
    finally:
        server.server_close()


# ── 화면 ─────────────────────────────────────────────
# 보고서 대시보드(report_dash)의 CSS 를 그대로 깔고, 이 화면에만 필요한 것만 덧붙인다.

PAGE = """<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>webscanner · live</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700;800&family=Nanum+Gothic+Coding:wght@400;700&display=swap">
<style>__DASH_CSS__</style>
<style>__CSS__</style>
</head>
<body>
<header class="top">
  <div class="brand"><b>WEBSCANNER</b><span>LIVE SCAN</span></div>
  <div class="headline">
    <h1 id="h-host">새 점검</h1>
    <p id="h-sub">대상 URL 을 넣고 시작하면 진행 상황이 여기에 실시간으로 나옵니다.</p>
  </div>
  <dl class="stats">
    <div><dt>REQUESTS</dt><dd id="s-req">0</dd></div>
    <div><dt>PAGES</dt><dd id="s-pages">0</dd></div>
    <div><dt>FINDINGS</dt><dd id="s-find">0</dd></div>
    <div><dt>ELAPSED</dt><dd id="s-time">0<small>s</small></dd></div>
  </dl>
</header>

<main class="grid">
  <section class="panel c1 p-form" aria-labelledby="t1">
    <div class="ph"><span class="no">01</span><h2 id="t1">TARGET</h2><span class="desc">대상 · 조건</span><span class="right" id="r1"></span></div>
    <form class="pb" id="form" autocomplete="off">
      <label class="fld"><span>대상 URL</span><input name="url" type="url" required placeholder="http://127.0.0.1:4300/index.jsp" spellcheck="false"></label>
      <div class="row2">
        <label class="fld"><span>최대 페이지</span><input name="max_pages" type="number" min="1" max="500" value="60"></label>
        <div class="toggles">
          <label><input type="checkbox" name="submit_forms"> POST 폼 제출 <small>(게시글·주문이 실제로 등록됨)</small></label>
          <label><input type="checkbox" name="upload_files"> 파일 업로드 <small>(무해 마커 파일)</small></label>
        </div>
      </div>
      <label class="fld"><span>LLM 보조 <small>(로컬 Ollama · 판정은 항상 코드가 함)</small></span>
        <select name="llm" id="llm"><option value="none">사용 안 함 (규칙만)</option></select></label>
      <details class="auth">
        <summary>로그인 정보 <small>(선택 · 저장하지 않음)</small></summary>
        <label class="fld"><span>로그인 페이지 URL</span><input name="login_url" type="url" placeholder="http://127.0.0.1:4300/login.jsp" spellcheck="false"></label>
        <div class="row2">
          <label class="fld"><span>아이디</span><input name="username" autocomplete="off"></label>
          <label class="fld"><span>비밀번호</span><input name="password" type="password" autocomplete="new-password"></label>
        </div>
        <div class="row2">
          <label class="fld"><span>로그인 성공 문구</span><input name="success_text" placeholder="예) 로그아웃"></label>
          <label class="fld"><span>로그아웃 URL <small>(세션 점검)</small></span><input name="logout_url" type="url" spellcheck="false"></label>
        </div>
        <div class="row2">
          <label class="fld"><span>아이디 칸 name</span><input name="username_field" value="username"></label>
          <label class="fld"><span>비밀번호 칸 name</span><input name="password_field" value="password"></label>
        </div>
        <p class="hint2">둘째 계정을 넣으면 다른 사람의 데이터가 보이는지(IDOR)도 점검합니다.</p>
        <div class="row2">
          <label class="fld"><span>둘째 계정 아이디</span><input name="username_b" autocomplete="off"></label>
          <label class="fld"><span>둘째 계정 비밀번호</span><input name="password_b" type="password" autocomplete="new-password"></label>
        </div>
      </details>
      <label class="consent"><input type="checkbox" name="authorized"> 점검 권한이 있는 대상입니다 <small>(내 서버·허가받은 서버만)</small></label>
      <div class="actions">
        <button class="go" id="go" type="submit">▶ 점검 시작</button>
        <button id="stop" type="button" hidden>■ 중지</button>
        <span class="msg" id="msg" role="status"></span>
      </div>
    </form>
  </section>

  <section class="panel c2 p-live" aria-labelledby="t2">
    <div class="ph"><span class="no">02</span><h2 id="t2">PIPELINE</h2><span class="desc" id="d2">대기 중</span><span class="right" id="r2"></span></div>
    <div class="pb">
      <ol class="stages" id="stages">
        <li data-k="login"><b>LOGIN</b><span>로그인</span></li>
        <li data-k="crawl"><b>CRAWL</b><span>페이지 수집</span></li>
        <li data-k="classify"><b>CLASSIFY</b><span>파라미터 분류</span></li>
        <li data-k="verify"><b>VERIFY</b><span>점검 실행</span></li>
        <li data-k="done"><b>REPORT</b><span>보고서</span></li>
      </ol>
      <div class="bigbar"><i id="bar"></i><span id="bar-t">0%</span></div>
      <p class="now" id="now">—</p>
      <div class="livewrap"><canvas id="live" aria-label="수집한 경로 실시간 그래프"></canvas><p class="gfoot" id="gfoot"></p></div>
      <div class="ready" id="ready" hidden>
        <b>REPORT READY</b>
        <a class="btn" id="open" target="_blank" rel="noopener">대시보드 보고서 열기 ↗</a>
        <a class="btn" id="pdf">PDF 받기</a>
        <a class="btn" id="raw">result.json</a>
      </div>
    </div>
  </section>

  <section class="panel c7 p-log" aria-labelledby="t3">
    <div class="ph"><span class="no">03</span><h2 id="t3">CONSOLE</h2><span class="desc">스캐너 출력</span><span class="right" id="r3"></span></div>
    <div class="pb"><pre class="term" id="log"><span class="k">$ </span>대기 중<span class="caret"></span></pre></div>
  </section>

  <section class="panel c3 p-find" aria-labelledby="t4">
    <div class="ph"><span class="no">04</span><h2 id="t4">FINDINGS</h2><span class="desc">발견 즉시 표시</span><span class="right" id="r4"></span></div>
    <div class="pb"><ol class="live-f" id="finds"><li class="empty">아직 없음</li></ol></div>
  </section>

  <section class="panel c6 p-hist" aria-labelledby="t5">
    <div class="ph"><span class="no">05</span><h2 id="t5">HISTORY</h2><span class="desc">최근 점검 (work/web)</span></div>
    <div class="pb"><ol class="hist" id="hist"></ol></div>
  </section>
</main>

<footer class="ticker" aria-hidden="true"><div class="track" id="ticker"><span>webscanner live console · 127.0.0.1 전용</span></div></footer>
<script>__JS__</script>
</body>
</html>"""

CSS = r"""
[hidden] { display: none !important; }
.p-form { grid-column: span 5; } .p-live { grid-column: span 7; }
.p-log { grid-column: span 7; } .p-find { grid-column: span 5; } .p-hist { grid-column: span 12; }
.fld { display: grid; gap: 3px; margin-bottom: 9px; min-width: 0; }
.fld > span { font-size: 10.5px; letter-spacing: .08em; color: var(--fg-3); font-family: var(--kr); }
.fld small, .toggles small, .consent small, .auth summary small { color: var(--fg-3); font-family: var(--kr); }
input[type=url], input[type=number], input:not([type]), input[type=password] {
  width: 100%; min-width: 0; font: inherit; color: var(--fg); background: #090b0f; border: 1px solid var(--line-2);
  border-radius: 2px; padding: 7px 9px; }
select { width: 100%; font: inherit; color: var(--fg); background: #090b0f; border: 1px solid var(--line-2); border-radius: 2px; padding: 7px 9px; }
input:focus { outline: none; border-color: var(--c1); box-shadow: 0 0 0 1px var(--c1); }
input[name=url] { font-size: 14px; padding: 9px 10px; border-color: var(--c1); }
.row2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.toggles { display: grid; gap: 4px; align-content: center; font-size: 12px; font-family: var(--kr); }
input[type=checkbox] { accent-color: var(--c1); }
.auth { border: 1px dashed var(--line-2); padding: 6px 10px; margin: 4px 0 10px; }
.auth summary { cursor: pointer; font-size: 12px; font-family: var(--kr); color: var(--fg-2); }
.auth[open] summary { margin-bottom: 8px; }
.hint2 { margin: 2px 0 6px; font-size: 11px; color: var(--fg-3); font-family: var(--kr); }
.consent { display: block; font-size: 12px; font-family: var(--kr); margin-bottom: 10px; }
.actions { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.go { background: var(--c1); color: #1a0d07; border-color: var(--c1); font-weight: 800; padding: 6px 16px; letter-spacing: .04em; }
.go:hover { background: #f09a79; border-color: #f09a79; }
.go:disabled { opacity: .4; cursor: not-allowed; }
.msg { font-size: 11.5px; font-family: var(--kr); color: var(--fg-2); }
.msg.bad { color: var(--high); }

.stages { list-style: none; margin: 0 0 12px; padding: 0; display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 6px; }
.stages li { border: 1px solid var(--line-2); padding: 6px 8px; display: grid; gap: 1px; position: relative; overflow: hidden; }
.stages b { font-size: 11px; letter-spacing: .1em; color: var(--fg-3); }
.stages span { font-size: 10.5px; color: var(--fg-3); font-family: var(--kr); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.stages li.done { border-color: rgba(79,195,161,.5); } .stages li.done b { color: var(--c2); }
.stages li.done b::after { content: " ✓"; }
.stages li.on { border-color: var(--c2); background: rgba(79,195,161,.08); } .stages li.on b { color: var(--fg); }
.stages li.on::after { content: ""; position: absolute; left: 0; bottom: 0; height: 2px; width: 40%; background: var(--c2);
  animation: sweep 1.2s linear infinite; }
.stages li.skip { opacity: .45; } .stages li.skip b::after { content: " —"; }
.stages li.bad { border-color: var(--high); } .stages li.bad b { color: var(--high); }
@keyframes sweep { from { transform: translateX(-100%); } to { transform: translateX(250%); } }
.bigbar { position: relative; height: 18px; background: #090b0f; border: 1px solid var(--line-2); }
.bigbar i { position: absolute; inset: 0 auto 0 0; width: 0; background: repeating-linear-gradient(135deg, var(--c2) 0 6px, #3aa587 6px 12px);
  transition: width .5s ease-out; }
.bigbar span { position: absolute; inset: 0; display: grid; place-items: center; font-size: 11px; font-weight: 700; color: var(--fg);
  text-shadow: 0 0 3px #000; }
.now { margin: 6px 0 8px; font-size: 11.5px; color: var(--fg-2); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.now .code { color: var(--c5); }
.livewrap { position: relative; height: 300px; border: 1px solid var(--line); background: #090b0f; }
#live { position: absolute; inset: 0; width: 100%; height: 100%; display: block; }
.ready { margin-top: 10px; display: flex; flex-wrap: wrap; gap: 8px; align-items: center; border: 1px solid var(--good);
  padding: 8px 10px; background: rgba(63,194,107,.07); }
.ready b { color: var(--good); letter-spacing: .1em; margin-right: 6px; }
.btn { border: 1px solid var(--line-2); padding: 3px 10px; text-decoration: none; color: var(--fg); font-size: 12px; }
.btn:hover { border-color: var(--good); }

.p-log .term { height: 330px; overflow-y: auto; white-space: pre-wrap; overflow-wrap: anywhere; font-family: var(--kr);
  scrollbar-width: thin; scrollbar-color: var(--line-2) transparent; }
.term .hi { color: var(--high); } .term .mi { color: var(--mid); } .term .lo { color: var(--low); }
.live-f { list-style: none; margin: 0; padding: 0; height: 330px; overflow-y: auto; scrollbar-width: thin; scrollbar-color: var(--line-2) transparent; }
.live-f li { display: grid; grid-template-columns: 22px 48px minmax(0, 1fr); gap: 6px; padding: 5px 4px; border-bottom: 1px solid var(--line);
  font-size: 11.5px; align-items: start; animation: pop .9s ease-out; }
.live-f li.empty { display: block; color: var(--fg-3); font-family: var(--kr); border: 0; animation: none; }
.live-f .t { font-family: var(--kr); overflow-wrap: anywhere; }
.live-f .u { display: block; color: var(--fg-3); font-size: 10.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.live-f .cand { color: var(--mid); font-size: 10px; border: 1px dashed var(--mid); padding: 0 4px; margin-left: 4px; }
@keyframes pop { from { background: rgba(239,87,87,.25); } to { background: transparent; } }
.hist { list-style: none; margin: 0; padding: 0; display: grid; gap: 2px; }
.hist li { display: grid; grid-template-columns: 150px 70px minmax(0, 1fr) auto; gap: 12px; font-size: 11.5px; padding: 3px 0; align-items: center; }
.hist .when { color: var(--fg-3); } .hist .tg { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.hist .state { font-size: 10.5px; } .hist .done { color: var(--good); } .hist .error { color: var(--high); } .hist .stopped { color: var(--mid); }
.hist .running { color: var(--c2); }
.hist a { color: var(--c6); margin-left: 8px; }
.hist .empty { color: var(--fg-3); font-family: var(--kr); display: block; }
@media (max-width: 1100px) { .p-form, .p-live, .p-log, .p-find, .p-hist { grid-column: span 12; } }
@media (max-width: 760px) { .row2, .stages { grid-template-columns: minmax(0, 1fr); } .hist li { grid-template-columns: minmax(0, 1fr); gap: 0; } }
"""

JS = r"""
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const SEV = { "상": "#ef5757", "중": "#f0905f", "하": "#f2c14e" };
  const ORDER = ["login", "crawl", "classify", "verify", "done"];
  let job = null, evN = 0, logN = 0, timer = null, finds = 0, pages = 0, reqs = 0, total = 0, done = 0, phase = "", logged = false;

  // ── 실시간 경로 그래프 (보고서 01 ATTACK-SURFACE 를 줄인 것) ──
  const cv = $("live"), g = cv.getContext("2d");
  let nodes = new Map(), signals = [];
  function resetGraph() { nodes = new Map(); signals = []; }
  function addPath(url, sev) {
    let u; try { u = new URL(url); } catch (e) { return; }
    const segs = u.pathname.split("/").filter(Boolean);
    let key = u.host, parent = null;
    if (!nodes.has(key)) nodes.set(key, { key, label: u.host, depth: 0, parent: null, born: performance.now() });
    parent = key;
    segs.forEach((s, i) => {
      key += "/" + s;
      if (!nodes.has(key)) nodes.set(key, { key, label: s, depth: i + 1, parent, born: performance.now() });
      parent = key;
    });
    const leaf = nodes.get(parent);
    if (sev && (!leaf.sev || "상중하".indexOf(sev) < "상중하".indexOf(leaf.sev))) leaf.sev = sev;
    const route = []; let n = leaf; while (n) { route.unshift(n); n = nodes.get(n.parent); }
    if (route.length > 1) signals.push({ route, t: 0, color: sev ? SEV[sev] : "#4fc3a1" });
    if (signals.length > 40) signals.shift();
  }
  function layout(W, H) {
    const list = [...nodes.values()], byDepth = {};
    list.forEach((n) => (byDepth[n.depth] = byDepth[n.depth] || []).push(n));
    const depths = Object.keys(byDepth).map(Number), maxD = Math.max(1, ...depths);
    // 같은 부모끼리 붙도록 key 순서로 세움
    depths.forEach((d) => {
      const col = byDepth[d].sort((a, b) => a.key.localeCompare(b.key));
      col.forEach((n, i) => { n.tx = 30 + (W - 200) * (d / maxD); n.ty = H * (i + 1) / (col.length + 1);
        n.x = n.x == null ? n.tx : n.x + (n.tx - n.x) * 0.15; n.y = n.y == null ? n.ty : n.y + (n.ty - n.y) * 0.15; });
    });
    return list;
  }
  function draw(now) {
    const r = cv.getBoundingClientRect(), dpr = window.devicePixelRatio || 1;
    if (cv.width !== Math.round(r.width * dpr)) { cv.width = Math.round(r.width * dpr); cv.height = Math.round(r.height * dpr); }
    g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, r.width, r.height);
    const list = layout(r.width, r.height);
    g.lineWidth = 1;
    list.forEach((n) => { const p = nodes.get(n.parent); if (!p) return;
      g.strokeStyle = n.sev ? SEV[n.sev] + "77" : "#2b333e"; g.beginPath(); g.moveTo(p.x, p.y);
      const mx = (p.x + n.x) / 2; g.bezierCurveTo(mx, p.y, mx, n.y, n.x, n.y); g.stroke(); });
    signals.forEach((s) => { s.t += 0.03; const k = Math.min(s.route.length - 2, Math.floor(s.t)); const f = s.t - k;
      const a = s.route[k], b = s.route[k + 1]; if (!a || !b) return;
      g.fillStyle = s.color; g.beginPath(); g.arc(a.x + (b.x - a.x) * f, a.y + (b.y - a.y) * f, 2.4, 0, 7); g.fill(); });
    signals = signals.filter((s) => s.t < s.route.length - 1);
    g.font = "10.5px 'JetBrains Mono', Consolas, monospace"; g.textBaseline = "middle";
    list.forEach((n) => {
      const age = Math.min(1, (now - n.born) / 600), pulse = 0.5 + 0.5 * Math.sin(now / 260);
      if (n.sev) { g.strokeStyle = SEV[n.sev]; g.globalAlpha = 0.3 + 0.5 * pulse; g.beginPath(); g.arc(n.x, n.y, 7 + 3 * pulse, 0, 7); g.stroke(); g.globalAlpha = 1; }
      g.fillStyle = n.sev ? SEV[n.sev] : n.depth === 0 ? "#e8835f" : "#7c8cf0"; g.globalAlpha = age;
      g.beginPath(); g.arc(n.x, n.y, n.depth === 0 ? 5 : 3.2, 0, 7); g.fill();
      if (list.length < 45 || n.sev || n.depth < 2) { g.fillStyle = n.sev ? "#d7dce3" : "#9aa3b0"; g.fillText(n.label.slice(0, 22), n.x + 7, n.y); }
      g.globalAlpha = 1;
    });
    $("gfoot").textContent = nodes.size ? `${nodes.size} nodes` : "";
    requestAnimationFrame(draw);
  }
  requestAnimationFrame(draw);

  // ── 화면 갱신 ──
  function setStage(p) {
    phase = p;
    const idx = ORDER.indexOf(p);
    document.querySelectorAll("#stages li").forEach((li) => {
      const i = ORDER.indexOf(li.dataset.k);
      li.className = i < idx ? (li.dataset.k === "login" && !logged ? "skip" : "done") : i === idx ? (p === "done" ? "done" : "on") : "";
    });
    $("d2").textContent = { login: "로그인 중", crawl: "페이지 수집 중", classify: "파라미터 분류 중", verify: "점검 실행 중",
                            done: "완료", stopped: "중지됨" }[p] || p;
  }
  function setBar(pct) { pct = Math.max(0, Math.min(100, pct)); $("bar").style.width = pct + "%"; $("bar-t").textContent = Math.round(pct) + "%"; }
  function ticker(text, hot) {
    const t = $("ticker"); const s = el("span", hot ? "hot" : "", text); t.appendChild(s);
    while (t.children.length > 14) t.removeChild(t.firstChild);
  }
  function addFinding(f) {
    const ul = $("finds"); if (!finds) ul.textContent = "";
    finds++; $("s-find").textContent = finds; $("r4").textContent = finds + " 건";
    const li = el("li"); const d = el("span", "dot"); d.style.background = SEV[f.severity] || "#888";
    li.append(d, el("span", "sev s-" + f.severity, f.code));
    const t = el("span", "t", f.title);
    if (f.grade === "signal") t.appendChild(el("span", "cand", "신호"));  // 증명·AI 판정은 표시 없음
    t.appendChild(el("span", "u", f.url + (f.param ? `  [${f.param}]` : "")));
    li.appendChild(t); ul.prepend(li);
    addPath(f.url, f.severity);
    ticker(`${f.code} ${f.title}`, true);
  }
  function onEvent(e) {
    if (e.requests != null) { reqs = e.requests; $("s-req").textContent = reqs; }
    if (e.ev === "phase") {
      if (e.phase === "login") logged = true;
      setStage(e.phase);
      if (e.phase === "classify") setBar(30); if (e.phase === "verify") setBar(35); if (e.phase === "done") setBar(100);
      ticker("phase · " + e.phase);
    } else if (e.ev === "page") {
      pages++; $("s-pages").textContent = pages; addPath(e.url);
      if (phase === "crawl") setBar(Math.min(28, pages / Math.max(1, job.options.max_pages || 60) * 28));
      $("now").textContent = `GET ${e.status} ${e.url}`;
    } else if (e.ev === "endpoints") {
      $("r2").textContent = `${e.n} endpoints`;
    } else if (e.ev === "check") {
      done = e.done; total = e.total; setBar(35 + 63 * done / total);
      appendLog([`  · [${e.code}] ${done}/${total} ${e.target}`], "k");
      $("now").textContent = ""; $("now").append(el("span", "code", `[${e.code}] `), document.createTextNode(`${done}/${total}  ${e.target}`));
    } else if (e.ev === "finding") {
      addFinding(e);
      appendLog([`  ▲ [${e.severity}] ${e.code} ${e.title}`]);
    }
  }
  function appendLog(lines, cls) {
    const pre = $("log"); const stick = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 30;
    const caret = pre.querySelector(".caret"); if (caret) caret.remove();
    for (const ln of lines) {
      const m = ln.match(/^\s*(?:▲ )?\[(상|중|하)\]/);
      const span = el("span", cls || (m ? { "상": "hi", "중": "mi", "하": "lo" }[m[1]] : /^\[\*\]/.test(ln) ? "p" : /^\[!\]|에러/.test(ln) ? "w" : ""), ln + "\n");
      pre.appendChild(span);
    }
    pre.appendChild(el("span", "caret"));
    while (pre.childNodes.length > 3000) pre.removeChild(pre.firstChild);
    if (stick) pre.scrollTop = pre.scrollHeight;
  }

  async function poll() {
    if (!job) return;
    let r;
    try { r = await (await fetch(`/api/scan/${job.id}?ev=${evN}&log=${logN}`)).json(); } catch (e) { timer = setTimeout(poll, 2000); return; }
    evN = r.ev; logN = r.logn;
    r.events.forEach(onEvent);
    if (r.log.length) appendLog(r.log);
    $("s-time").textContent = ""; $("s-time").append(document.createTextNode(Math.round(r.elapsed)), el("small", "", "s"));
    $("r3").textContent = logN + " lines";
    if (r.state === "running") { timer = setTimeout(poll, 1000); return; }
    finish(r);
  }
  function finish(r) {
    $("go").disabled = false; $("stop").hidden = true;
    const ok = r.report;
    if (r.state === "error") { document.querySelectorAll("#stages li.on").forEach((li) => (li.className = "bad"));
      $("d2").textContent = "실패"; msg(r.error || "점검이 실패했습니다.", true); }
    else if (r.state === "stopped") { setStage("stopped"); msg("중지했습니다." + (ok ? " 지금까지의 결과로 보고서를 볼 수 있습니다." : ""), false); }
    else { setStage("done"); setBar(100); msg("점검 완료", false); }
    if (ok) { $("ready").hidden = false; $("open").href = `/scan/${r.id}/report`; $("pdf").href = `/scan/${r.id}/report.pdf`; $("raw").href = `/scan/${r.id}/result.json`; }
    loadHistory();
  }
  function msg(t, bad) { $("msg").textContent = t; $("msg").className = "msg" + (bad ? " bad" : ""); }

  function resetView(target) {
    evN = logN = finds = pages = reqs = total = done = 0; phase = ""; logged = false;
    resetGraph(); setBar(0); setStage(""); $("d2").textContent = "시작 중";
    $("finds").textContent = ""; $("finds").appendChild(el("li", "empty", "아직 없음"));
    $("log").textContent = ""; $("ready").hidden = true; $("now").textContent = "—";
    ["s-req", "s-pages", "s-find"].forEach((id) => ($(id).textContent = "0")); $("r4").textContent = ""; $("r2").textContent = "";
    $("h-host").textContent = target; document.title = "scan · " + target;
  }

  $("form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target, data = {};
    for (const inp of f.querySelectorAll("input")) data[inp.name] = inp.type === "checkbox" ? inp.checked : inp.value;
    data.llm = $("llm").value;
    if (!data.authorized) { msg("점검 권한이 있는 대상인지 확인 체크가 필요합니다.", true); return; }
    $("go").disabled = true; msg("시작 중…", false);
    let r;
    try {
      const resp = await fetch("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) });
      r = await resp.json(); if (!resp.ok) throw new Error(r.error || resp.status);
    } catch (e) { $("go").disabled = false; msg(String(e.message || e), true); return; }
    // 비밀번호 칸은 시작하자마자 비운다 (화면에도 남기지 않음)
    f.querySelectorAll("input[type=password]").forEach((i) => (i.value = ""));
    job = { id: r.id, options: { max_pages: Number(data.max_pages) || 60 } };
    resetView(data.url);
    $("h-sub").textContent = `job ${r.id} · ${data.username ? "로그인 " + data.username : "비로그인"} · 폼 제출 ${data.submit_forms ? "ON" : "OFF"} · LLM ${data.llm === "none" ? "OFF" : data.llm.slice(7)}`;
    $("stop").hidden = false; msg("진행 중", false);
    poll();
  });
  $("stop").addEventListener("click", async () => {
    if (!job) return; $("stop").disabled = true;
    await fetch(`/api/scan/${job.id}/stop`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    $("stop").disabled = false;
  });

  async function loadHistory() {
    let list = []; try { list = await (await fetch("/api/jobs")).json(); } catch (e) { }
    const ol = $("hist"); ol.textContent = "";
    if (!list.length) { ol.appendChild(el("li", "empty", "아직 점검 기록이 없습니다.")); return; }
    for (const j of list) {
      const li = el("li");
      li.append(el("span", "when", j.started.replace("T", " ").slice(0, 19)), el("span", "state " + j.state, j.state.toUpperCase()), el("span", "tg", j.target));
      const links = el("span");
      if (j.report) {
        const a = el("a", "", "report ↗"); a.href = `/scan/${j.id}/report`; a.target = "_blank"; a.rel = "noopener";
        const p = el("a", "", "pdf"); p.href = `/scan/${j.id}/report.pdf`;
        links.append(a, p);
      } else if (j.state === "running") {
        const a = el("a", "", "보기"); a.href = "#"; a.addEventListener("click", (e) => { e.preventDefault(); attach(j); }); links.append(a);
      }
      li.appendChild(links); ol.appendChild(li);
    }
    // 새로고침했을 때 진행 중인 점검이 있으면 다시 붙는다
    const run = list.find((j) => j.state === "running"); if (run && !job) attach(run);
  }
  function attach(j) {
    job = { id: j.id, options: j.options || {} }; resetView(j.target);
    $("go").disabled = true; $("stop").hidden = false; msg("진행 중", false); poll();
  }
  loadHistory();
  fetch("/api/models").then((r) => r.json()).then((list) => {
    for (const m of list) { const o = el("option", "", "Ollama · " + m); o.value = "ollama:" + m; $("llm").appendChild(o); }
  }).catch(() => {});
})();
"""


if __name__ == "__main__":
    main()
