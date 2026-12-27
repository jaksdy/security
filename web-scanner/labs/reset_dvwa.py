"""로컬 DVWA(127.0.0.1:4280) DB 초기화. setup.php 의 "Create / Reset Database" 버튼과 같다.

submit_forms: true 로 점검하면 방명록 등에 마커가 남으므로 점검 전후에 실행한다.
사용법:  python labs/reset_dvwa.py
"""

import re
import subprocess

import httpx

BASE = "http://127.0.0.1:4280"  # 로컬 실습용 DVWA 전용. 다른 주소로 바꾸지 말 것
CONTAINER = "labs-dvwa-1"
UPLOAD_DIR = "/var/www/html/hackable/uploads"
MARKER_PREFIX = "wsmark_"        # FU 점검이 올리는 파일 이름 접두사 (scanner/verify/checks/session.py)


def reset() -> bool:
    with httpx.Client(follow_redirects=True, timeout=30) as c:
        page = c.get(f"{BASE}/setup.php").text
        data = {"create_db": "Create / Reset Database"}
        m = re.search(r"name=['\"]user_token['\"] value=['\"]([^'\"]+)", page)
        if m:
            data["user_token"] = m.group(1)
        return "Setup successful" in c.post(f"{BASE}/setup.php", data=data).text


def cleanup_uploads() -> bool:
    """FU 점검이 올린 마커 파일만 지운다 (접두사로 한정 — 다른 파일은 건드리지 않음)."""
    cmd = ["docker", "exec", CONTAINER, "sh", "-c", f"rm -f {UPLOAD_DIR}/{MARKER_PREFIX}*"]
    try:
        return subprocess.run(cmd, capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


if __name__ == "__main__":
    print("DVWA 초기화", "성공" if reset() else "실패 — DVWA 가 켜져 있는지 확인")
    print("업로드 마커 정리", "성공" if cleanup_uploads() else "실패 — docker 컨테이너 이름 확인")
