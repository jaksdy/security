"""등록된 점검 목록. 새 점검을 만들면 여기 all_checks() 에 추가한다."""

from .access import AccessControl
from .ci import CommandInjection
from .content import InformationLeak, OpenRedirect, VulnerableComponents
from .fd import PathTraversal
from .headers import CookieFlags, PlaintextCredential, SecurityHeaders
from .hidden_params import HiddenParameter
from .session import Csrf, SessionManagement
from .upload import FileUpload
from .logic import CookieTampering, ProcessValidation
from .server import AdminPageExposed, CorsMisconfig, DirectoryIndexing, ErrorPageLeak, UnsafeMethods
from .sqli import SQLInjection
from .ssrf import Ssrf
from .xss import ReflectedXSS


def all_checks():
    """점검 객체를 새로 만들어 돌려준다. (만들 때 카탈로그 코드 오타를 검사함)"""
    return [
        SecurityHeaders(), CookieFlags(), PlaintextCredential(),
        ReflectedXSS(), SQLInjection(), PathTraversal(), CommandInjection(),
        DirectoryIndexing(), ErrorPageLeak(), AdminPageExposed(), UnsafeMethods(), CorsMisconfig(),
        OpenRedirect(), VulnerableComponents(), InformationLeak(),
        SessionManagement(), Csrf(),
        FileUpload(), CookieTampering(), ProcessValidation(),
        AccessControl(), Ssrf(), HiddenParameter(),
    ]
