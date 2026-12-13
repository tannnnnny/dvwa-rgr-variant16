"""Спільні фікстури регресійних тестів РГР.
Працюють ВИКЛЮЧНО з локальною ізольованою ціллю DVWA (127.0.0.1:4280)."""
import re, pytest, requests

BASE = "http://127.0.0.1:4280"

def _token(html):
    m = re.search(r"user_token'\s*value='([0-9a-f]+)'", html)
    return m.group(1) if m else ""

def _login():
    s = requests.Session()
    r = s.get(f"{BASE}/setup.php")
    s.post(f"{BASE}/setup.php", data={"create_db": "Create / Reset Database", "user_token": _token(r.text)})
    r = s.get(f"{BASE}/login.php")
    s.post(f"{BASE}/login.php", data={"username": "admin", "password": "password",
            "Login": "Login", "user_token": _token(r.text)})
    return s

def set_level(s, level):
    s.cookies.set("security", level, domain="127.0.0.1", path="/")

@pytest.fixture(scope="session")
def base():
    return BASE

@pytest.fixture()
def sess():
    return _login()

@pytest.fixture()
def page_token():
    return _token
