"""JW SHOP(labs/shop) 점검 흔적 정리: 스캐너가 등록한 리뷰·주문·가입 회원을 지운다.

기본 데이터는 리뷰·주문·회원 1~3 이라 그보다 큰 번호만 지운다.
처음 상태로 완전히 되돌리려면:  docker compose -f labs/compose.yaml down -v  (DVWA DB 도 같이 지워짐 주의)
"""

import subprocess
from pathlib import Path

COMPOSE = Path(__file__).resolve().parent / "compose.yaml"
SQL = "DELETE FROM reviews WHERE id > 3; DELETE FROM orders WHERE no > 3; DELETE FROM members WHERE id > 3;"


def reset() -> bool:
    r = subprocess.run(["docker", "compose", "-f", str(COMPOSE), "exec", "-T", "shop-db",
                        "mariadb", "-ushop", "-pshop", "shop", "-e", SQL],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stderr.strip())
    return r.returncode == 0


if __name__ == "__main__":
    print("정리 완료" if reset() else "정리 실패 — shop-db 컨테이너가 켜져 있는지 확인하세요.")
