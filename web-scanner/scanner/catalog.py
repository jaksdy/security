"""점검 항목 목록(checks/web_checks.yaml)을 읽어 두는 공용 모듈.

분류기(planner)와 검증기(verify)가 같은 목록을 보도록 한 곳에서 읽는다.
"""

from pathlib import Path

import yaml

# catalog.py 위치(scanner/)에서 한 단계 위(webscanner) 아래의 checks 폴더
CHECKS_FILE = Path(__file__).resolve().parents[1] / "checks" / "web_checks.yaml"


def load_catalog(path: Path = CHECKS_FILE) -> dict:
    # utf-8-sig: 윈도우에서 파일 앞에 붙는 BOM 을 무시하고 읽음
    return yaml.safe_load(path.read_text(encoding="utf-8-sig"))


CATALOG = load_catalog()
PARAM_TYPES: dict[str, str] = CATALOG["param_types"]      # {"url": "설명", ...}
ITEMS: list[dict] = CATALOG["items"]
BY_CODE: dict[str, dict] = {it["code"]: it for it in ITEMS}  # "XS" -> 항목 전체

# 타입 -> 그 타입과 관련된 점검 항목 목록   예) "id" -> [SI 항목, AC 항목]
TYPE_TO_ITEMS: dict[str, list[dict]] = {t: [] for t in PARAM_TYPES}
for _item in ITEMS:
    for _t in _item["param_types"]:
        TYPE_TO_ITEMS[_t].append(_item)
