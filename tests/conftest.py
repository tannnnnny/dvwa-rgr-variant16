"""Спільні фікстури регресійних тестів РГР (варіант 16).

Тести працюють ВИКЛЮЧНО з локальним ізольованим стендом (deploy/compose.yml):
  VULN  = http://127.0.0.1:4280 - оригінальний DVWA (вразливий код);
  FIXED = http://127.0.0.1:4281 - DVWA з виправленнями з fixes/overlay.
Той самий експлойт запускається проти обох стендів на ОДНАКОВОМУ рівні
безпеки (low): на VULN він має спрацювати, на FIXED - бути заблокованим.
"""
import os
import re

import pytest
import requests

VULN = os.environ.get("DVWA_VULN", "http://127.0.0.1:4280")
FIXED = os.environ.get("DVWA_FIXED", "http://127.0.0.1:4281")
ADMIN_PW = "password"
_db_ready = set()


def token(html: str) -> str:
    m = re.search(r"name='user_token' value='([0-9a-f]+)'", html)
    return m.group(1) if m else ""


def set_level(s: requests.Session, level: str) -> None:
    s.cookies.set("security", level, domain="127.0.0.1", path="/")


def reset_db(base: str) -> None:
    s = requests.Session()
    r = s.get(f"{base}/setup.php")
    s.post(f"{base}/setup.php",
           data={"create_db": "Create / Reset Database", "user_token": token(r.text)})


def login(base: str, user: str = "admin", pw: str = ADMIN_PW,
          s: requests.Session | None = None, level: str = "low") -> requests.Session:
    """Вхід у DVWA. Повертає сесію; атрибут .login_response - відповідь на POST."""
    s = s or requests.Session()
    set_level(s, level)
    r = s.get(f"{base}/login.php")
    r = s.post(f"{base}/login.php", data={"username": user, "password": pw,
               "Login": "Login", "user_token": token(r.text)})
    s.login_response = r
    return s


def logged_in(r: requests.Response) -> bool:
    return r.url.endswith("/index.php") and "Logout" in r.text


def can_login(base: str, pw: str) -> bool:
    return logged_in(login(base, pw=pw).login_response)


def set_cookie_headers(r: requests.Response) -> list[str]:
    """Усі заголовки Set-Cookie з ланцюжка редиректів і фінальної відповіді."""
    out = []
    for x in [*r.history, r]:
        out += x.raw.headers.getlist("Set-Cookie") if hasattr(x.raw.headers, "getlist") else []
    return out


def ensure_db(base: str) -> None:
    if base not in _db_ready:
        reset_db(base)
        _db_ready.add(base)


def on_page(r: requests.Response, module: str) -> requests.Response:
    """Запобіжник від «порожніх» тестів: відповідь має прийти саме зі сторінки
    модуля (а не редирект на login.php чи index.php), інакше тест не рахується."""
    assert f"/vulnerabilities/{module}/" in r.url, f"не сторінка модуля: {r.url}"
    return r


def _auth(base: str) -> requests.Session:
    ensure_db(base)
    s = login(base)
    assert logged_in(s.login_response), f"не вдалося увійти на {base}"
    return s


@pytest.fixture()
def vuln():
    return _auth(VULN)


@pytest.fixture()
def fixed():
    return _auth(FIXED)
