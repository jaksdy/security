"""악성 파일 업로드 점검 (FU). 탐지만 — 무해한 마커 파일만 쓴다.

방법
  확장자를 우회해(.php, 이중확장자, 대소문자) '상수 하나만 echo 하는' PHP 마커 파일을 올린다.
  업로드 응답에서 저장 경로를 찾아 그 경로를 GET 해서:
    - 마커가 '실행된 결과'(WSMARK…)로 나오면  -> 업로드 파일이 코드로 실행됨 (proven, 심각)
    - 파일 원본(<?php …)이 그대로 보이면       -> 위험 확장자가 저장·노출됨 (signal)

안전 규칙
  - 시스템 명령·파일 조작은 절대 넣지 않는다. 마커는 고정 문자열을 echo 할 뿐이다.
  - scope 의 upload_files: true 일 때만 업로드한다 (서버에 파일이 남으므로). 꺼져 있으면 건너뜀.
  - 파일 이름은 'wsmark_' 로 시작한다 -> labs/reset_dvwa.py 가 이 접두사만 지운다.
"""

import secrets
from urllib.parse import urljoin

from .. import oracle
from ..base import Check, Context, Finding, Target
from ..request import UnsafeRequest, send

# 확장자 검증 우회 변형. 값 하나하나가 (파일명 접미사, Content-Type) 이다.
EXT_VARIANTS = [
    (".php", "application/x-php"),
    (".php.jpg", "image/jpeg"),      # 이중 확장자
    (".pHp", "image/jpeg"),          # 대소문자
    (".phtml", "image/jpeg"),
]


class FileUpload(Check):
    code = "FU"
    proof_kind = "exec"
    unit = "param"

    def applies(self, target: Target) -> bool:
        # 실제 파일 선택 칸(input type=file)만 대상. file 로 분류된 텍스트 파라미터(page= 등)는 FD 몫.
        return target.param is not None and target.param.input_type == "file"

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        if not ctx.client.config.upload_files:
            raise UnsafeRequest("파일 업로드가 꺼져 있음 (scope 의 upload_files: true 로 허용)")

        marker = "WSMARK" + secrets.token_hex(3)
        # 소스에는 "WS"."MARK…" 로 쪼개 두고, 실행되면 이어 붙어 marker 가 된다.
        php = f'<?php echo "WS"."{marker[2:]}"; ?>'.encode()

        for suffix, content_type in EXT_VARIANTS:
            fname = "wsmark_" + secrets.token_hex(4) + suffix
            try:
                resp = send(ctx, target.endpoint, {}, files={target.param.name: (fname, php, content_type)})
            except UnsafeRequest:
                raise
            except Exception:
                continue

            path = oracle.uploaded_path(resp.text, fname)
            if not path:
                continue
            # 저장 경로가 '../../hackable/uploads/…' 처럼 상대경로일 수 있어 업로드 URL 기준으로 푼다
            full = path if path.startswith("http") else urljoin(target.endpoint.url, path)
            got = ctx.client.get(full)
            body = got.text
            if marker in body and "<?php" not in body:
                return [self.finding(
                    target, title=f"악성 파일 업로드 — 업로드한 파일이 실행됨 ({suffix})",
                    evidence=f"{fname} 업로드 후 {path} 요청 시 마커가 실행된 결과로 나타남 (코드 실행 가능)",
                    url=full,
                )]
            if got.status_code == 200 and "<?php" in body:
                return [self.finding(
                    target, title=f"악성 파일 업로드 — 위험 확장자 저장·노출 ({suffix})",
                    evidence=f"{fname} 이 {path} 에 저장되어 원본이 그대로 노출됨 (실행은 확인 안 됨)",
                    url=full, grade="signal",
                )]
        return []
