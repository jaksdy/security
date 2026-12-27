"""이 PC 에만 있는 비밀 설정 파일(.env)을 읽어 환경변수로 넣는다.

왜 따로 두나
  - API 키를 코드·scope.yaml·노트에 적으면 GitHub·옵시디언 볼트로 같이 올라간다.
  - .env 는 .gitignore 에 걸려 있어 커밋되지 않는다 → 이 PC 밖으로 나가지 않는다.

파일 형식 (한 줄에 하나, # 은 주석)
  ANTHROPIC_API_KEY=sk-ant-...

규칙
  - 이미 설정된 환경변수는 덮어쓰지 않는다 (명령줄에서 직접 준 값이 우선)
  - 값을 화면·로그에 절대 출력하지 않는다 (어떤 이름을 읽었는지만 돌려줌)
  - 파일이 없으면 아무것도 안 한다
"""

import os
from pathlib import Path

# webscanner 폴더 바로 아래의 .env  (scanner/ 의 한 단계 위)
DEFAULT_PATH = Path(__file__).resolve().parents[1] / ".env"


def load_local_env(path: Path = DEFAULT_PATH) -> list[str]:
    """path 의 KEY=VALUE 를 환경변수로 넣고, 새로 넣은 '이름' 목록을 돌려준다 (값은 돌려주지 않음)."""
    if not path.exists():
        return []
    loaded = []
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if not key or not value:      # 빈 값(아직 안 채운 칸)은 건너뜀
            continue
        if key in os.environ:          # 이미 있으면 그대로 둔다
            continue
        os.environ[key] = value
        loaded.append(key)
    return loaded
