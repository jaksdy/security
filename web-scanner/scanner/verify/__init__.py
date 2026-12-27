"""검증 엔진. 분류기가 정한 점검 계획을 실제로 실행하고, 결정적 코드로 취약 여부를 판정한다."""

from .base import Check, Context, Finding, Target
from .engine import Engine, VerifyResult
