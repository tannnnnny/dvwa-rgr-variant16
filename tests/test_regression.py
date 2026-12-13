"""Регресійні тести «до/після» для підтверджених вразливостей варіанта 16.

Кожна вразливість має пару тестів:
  *_vulnerable - експлойт проти VULN (оригінальний код) МАЄ спрацювати:
                 доводить, що тест справді ловить дефект (тест не «порожній»);
  *_fixed      - той самий експлойт проти FIXED (fixes/overlay) МАЄ бути
                 заблокований; якщо виправлення відкотять, тест упаде.
Тести *_works - позитивний контроль: легітимна дія на FIXED і далі працює,
тобто блокування спричинене захистом, а не поламаною сторінкою.
Усе виконується лише проти локального стенда 127.0.0.1.
"""
import re

import pytest
import requests

from conftest import (ADMIN_PW, FIXED, VULN, can_login, ensure_db, logged_in,
                      login, on_page, set_cookie_headers, set_level, token)

def flags(header: str) -> set[str]:
    return {p.strip().split("=")[0].lower() for p in header.split(";")[1:]}


def samesite(header: str) -> str:
    m = re.search(r"samesite=(\w+)", header, re.I)
    return m.group(1).lower() if m else ""


# ============================ F1. CSRF =================================
FORGED = {"password_new": "pwned16", "password_conf": "pwned16", "Change": "Change"}


def forged_csrf(s: requests.Session, base: str) -> requests.Response:
    """Запит, який браузер жертви надіслав би зі сторінки зловмисника:
    без анти-CSRF токена й без поточного пароля (зловмисник їх не знає)."""
    return on_page(s.get(f"{base}/vulnerabilities/csrf/", params=FORGED), "csrf")


def test_csrf_vulnerable(vuln):
    r = forged_csrf(vuln, VULN)
    assert "Password Changed" in r.text
    assert can_login(VULN, "pwned16")                    # пароль справді змінено
    vuln.get(f"{VULN}/vulnerabilities/csrf/",             # відкат
             params={"password_new": ADMIN_PW, "password_conf": ADMIN_PW, "Change": "Change"})
    assert can_login(VULN, ADMIN_PW)


def test_csrf_fixed_forged_get(fixed):
    r = forged_csrf(fixed, FIXED)
    assert "Password Changed" not in r.text
    assert can_login(FIXED, ADMIN_PW) and not can_login(FIXED, "pwned16")


def test_csrf_fixed_forged_post_form(fixed):
    # форма зловмисника: <form method=POST action=".../csrf/?password_new=...&Change=Change">
    # навіть із правильним поточним паролем, але без анти-CSRF токена - відхиляється
    r = fixed.post(f"{FIXED}/vulnerabilities/csrf/", params=FORGED,
                   data={**FORGED, "password_current": ADMIN_PW})
    assert "Password Changed" not in r.text
    assert can_login(FIXED, ADMIN_PW) and not can_login(FIXED, "pwned16")


def test_csrf_fixed_legit_change_works(fixed):
    def change(s, cur, new):
        t = token(s.get(f"{FIXED}/vulnerabilities/csrf/").text)
        return s.post(f"{FIXED}/vulnerabilities/csrf/",
                      data={"password_current": cur, "password_new": new,
                            "password_conf": new, "Change": "Change", "user_token": t})
    assert "Password Changed" in change(fixed, ADMIN_PW, "legit16").text
    assert can_login(FIXED, "legit16")
    s = login(FIXED, pw="legit16")
    assert "Password Changed" in change(s, "legit16", ADMIN_PW).text   # відкат


def test_csrf_token_vulnerable_is_md5():
    # оригінал: md5(uniqid()) - 32 hex, похідне від часу
    assert re.fullmatch(r"[0-9a-f]{32}", token(requests.get(f"{VULN}/login.php").text))


def test_csrf_token_fixed_is_random_256bit():
    toks = [token(requests.get(f"{FIXED}/login.php").text) for _ in range(5)]
    assert all(re.fullmatch(r"[0-9a-f]{64}", t) for t in toks)
    assert len(set(toks)) == len(toks)


# ==================== F2. Слабкі ідентифікатори сесії ==================
def dvwa_session_values(s: requests.Session, base: str, n: int = 5) -> list[str]:
    vals = []
    for _ in range(n):
        r = on_page(s.post(f"{base}/vulnerabilities/weak_id/"), "weak_id")
        m = re.search(r"dvwaSession=([^;]+)", r.headers.get("Set-Cookie", ""))
        assert m, "сервер не видав dvwaSession"
        vals.append(m.group(1))
    return vals


def test_weak_session_vulnerable(vuln):
    vals = dvwa_session_values(vuln, VULN)
    assert all(v.isdigit() for v in vals)
    assert {int(b) - int(a) for a, b in zip(vals, vals[1:])} == {1}   # лічильник


def test_weak_session_fixed(fixed):
    vals = dvwa_session_values(fixed, FIXED)
    assert all(re.fullmatch(r"[0-9a-f]{64}", v) for v in vals)        # 256 біт
    assert len(set(vals)) == len(vals)


# ==================== F3. Атрибути захисту cookie ======================
def test_cookie_flags_vulnerable():
    s = login(VULN)
    sess = [h for h in set_cookie_headers(s.login_response) if h.startswith("PHPSESSID=")]
    assert sess and all("httponly" not in flags(h) and not samesite(h) for h in sess)
    r = s.post(f"{VULN}/vulnerabilities/weak_id/")
    assert "httponly" not in flags(r.headers["Set-Cookie"])


def test_cookie_flags_fixed():
    ensure_db(FIXED)
    anon = requests.get(f"{FIXED}/login.php").headers.get("Set-Cookie", "")
    assert "httponly" in flags(anon) and samesite(anon) == "strict"    # ще до входу
    s = login(FIXED)
    sess = [h for h in set_cookie_headers(s.login_response) if h.startswith("PHPSESSID=")]
    assert sess and all("httponly" in flags(h) and samesite(h) == "strict" for h in sess)
    r = s.post(f"{FIXED}/vulnerabilities/weak_id/")
    assert "httponly" in flags(r.headers["Set-Cookie"])
    assert samesite(r.headers["Set-Cookie"]) == "strict"


# ==================== F7. Фіксація сесії ===============================
ATTACKER_SID = "rgr16fixationattack0000000000001"
# DVWA ставить Domain=127.0.0.1 -> у cookie-jar це ключ ".127.0.0.1"
DOM = ".127.0.0.1"


def fixation_attack(base: str) -> tuple[requests.Session, requests.Response]:
    """Зловмисник нав'язує жертві свій ідентифікатор, жертва входить,
    зловмисник звертається до застосунку з тим самим ідентифікатором."""
    ensure_db(base)
    victim = requests.Session()
    victim.cookies.set("PHPSESSID", ATTACKER_SID, domain=DOM, path="/")
    login(base, s=victim)
    attacker = requests.Session()
    attacker.cookies.set("PHPSESSID", ATTACKER_SID, domain=DOM, path="/")
    set_level(attacker, "low")
    return victim, attacker.get(f"{base}/index.php")


def test_session_fixation_vulnerable():
    victim, r = fixation_attack(VULN)
    assert victim.cookies.get("PHPSESSID", domain=DOM) == ATTACKER_SID   # ID не змінився
    assert logged_in(r)                                      # зловмисник у сесії admin


def test_session_fixation_fixed():
    victim, r = fixation_attack(FIXED)
    assert victim.cookies.get("PHPSESSID", domain=DOM) != ATTACKER_SID   # новий ID після входу
    assert logged_in(victim.get(f"{FIXED}/index.php"))       # жертва працює далі
    assert not logged_in(r) and r.url.endswith("/login.php")


# ========================= F4. SQL-ін'єкція ===========================
UNION = "UNION SELECT user, password FROM users"
HASH = r"Surname: [0-9a-f]{32}"


def sqli(s, base, payload, level="low"):
    set_level(s, level)
    return on_page(s.get(f"{base}/vulnerabilities/sqli/",
                         params={"id": payload, "Submit": "Submit"}), "sqli")


def sqli_union(s, base, level):
    """UNION-експлойт через вхідний канал, який використовує даний рівень:
    low - GET (рядковий контекст), medium - POST (числовий контекст),
    high - значення в сесії через session-input.php."""
    set_level(s, level)
    url = f"{base}/vulnerabilities/sqli/"
    if level == "low":
        return on_page(s.get(url, params={"id": f"1' {UNION} -- -", "Submit": "Submit"}), "sqli")
    if level == "medium":
        return on_page(s.post(url, data={"id": f"1 {UNION}", "Submit": "Submit"}), "sqli")
    s.post(url + "session-input.php", data={"id": f"1' {UNION} -- -", "Submit": "Submit"})
    return on_page(s.get(url), "sqli")


def test_sqli_vulnerable(vuln):
    assert sqli(vuln, VULN, "1' OR '1'='1").text.count("First name") == 5


@pytest.mark.parametrize("level", ["low", "medium", "high"])
def test_sqli_union_vulnerable(vuln, level):
    assert len(re.findall(HASH, sqli_union(vuln, VULN, level).text)) == 5   # хеші паролів


def test_sqli_fixed(fixed):
    assert "First name" not in sqli(fixed, FIXED, "1' OR '1'='1").text


@pytest.mark.parametrize("level", ["low", "medium", "high"])  # рівень у cookie не повертає вразливий код (T-07)
def test_sqli_union_fixed(fixed, level):
    assert not re.search(HASH, sqli_union(fixed, FIXED, level).text)


def test_sqli_fixed_legit_query_works(fixed):
    r = sqli(fixed, FIXED, "1")
    assert r.text.count("First name") == 1 and "First name: admin" in r.text


# ====================== F5. Відбите XSS ===============================
XSS = "<script>alert('rgr16')</script>"
XSS_ESC = "&lt;script&gt;alert(&apos;rgr16&apos;)&lt;/script&gt;"


def xss_r(s, base):
    return on_page(s.get(f"{base}/vulnerabilities/xss_r/", params={"name": XSS}), "xss_r")


def test_xss_reflected_vulnerable(vuln):
    assert XSS in xss_r(vuln, VULN).text


def test_xss_reflected_fixed(fixed):
    r = xss_r(fixed, FIXED)
    assert XSS not in r.text and f"Hello {XSS_ESC}" in r.text    # екрановано, а не відкинуто


# ====================== F6. Збережене XSS =============================
def xss_s(s, base, msg):
    s.post(f"{base}/vulnerabilities/xss_s/",
           data={"txtName": "rgr16", "mtxMessage": msg, "btnSign": "Sign Guestbook"})
    return on_page(s.get(f"{base}/vulnerabilities/xss_s/"), "xss_s")


def test_xss_stored_vulnerable(vuln):
    assert XSS in xss_s(vuln, VULN, XSS).text


def test_xss_stored_fixed(fixed):
    r = xss_s(fixed, FIXED, XSS)
    assert XSS not in r.text and f"Message: {XSS_ESC}" in r.text  # збережено, але виведено безпечно
