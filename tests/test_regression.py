"""Регресійні тести «до/після» для підтверджених вразливостей варіанта 16.

Для кожної вразливості перевіряємо два стани того самого коду застосунку:
  * level=low        — вразливий варіант: експлойт МАЄ спрацьовувати;
  * level=impossible — виправлений варіант: експлойт МАЄ бути заблокований.
Якщо після виправлення дефект повернеться (регресія), тест із суфіксом
_fixed впаде. Усе виконується лише проти локального стенда 127.0.0.1:4280.
"""
import re, requests, pytest
from conftest import set_level, _token, BASE


# ============================ F1. CSRF =================================
def _csrf_change(sess, level, newpass):
    set_level(sess, level)
    params = {"password_new": newpass, "password_conf": newpass, "Change": "Change"}
    if level == "impossible":
        # навіть «чесний» запит без дійсного токена/поточного пароля має бути відхилено
        return sess.get(f"{BASE}/vulnerabilities/csrf/", params=params)
    return sess.get(f"{BASE}/vulnerabilities/csrf/", params=params)

def test_csrf_vulnerable_low(sess):
    r = _csrf_change(sess, "low", "attacker1")
    assert "Password Changed" in r.text          # дефект присутній
    _csrf_change(sess, "low", "password")         # відкат

def test_csrf_fixed_impossible(sess):
    r = _csrf_change(sess, "impossible", "attacker2")
    # виправлений код вимагає поточний пароль і дійсний анти-CSRF токен,
    # тому «сліпа» CSRF-спроба НЕ змінює пароль
    assert "Password Changed" not in r.text


# ==================== F2. Слабкі ідентифікатори сесії ==================
def _collect_dvwa_session(sess, level, n=4):
    set_level(sess, level)
    vals = []
    for _ in range(n):
        r = sess.post(f"{BASE}/vulnerabilities/weak_id/")
        m = re.search(r"dvwaSession=([^;]+)", r.headers.get("Set-Cookie", ""))
        if m:
            vals.append(m.group(1))
    return vals

def test_weak_session_vulnerable_low(sess):
    vals = _collect_dvwa_session(sess, "low")
    assert all(v.isdigit() for v in vals)
    deltas = {int(b) - int(a) for a, b in zip(vals, vals[1:])}
    assert deltas == {1}                           # передбачуваний інкремент

def test_weak_session_fixed_impossible(sess):
    vals = _collect_dvwa_session(sess, "impossible")
    # виправлений код використовує random_bytes(20) -> 40 hex-символів, непередбачувано
    assert all(re.fullmatch(r"[0-9a-f]{40}", v) for v in vals)
    assert len(set(vals)) == len(vals)             # без повторень/послідовності


# ==================== F3. Прапорці cookie сесії =======================
def _dvwa_session_setcookie(sess, level):
    set_level(sess, level)
    r = sess.post(f"{BASE}/vulnerabilities/weak_id/")
    return r.headers.get("Set-Cookie", "")

def test_cookie_flags_vulnerable_low(sess):
    sc = _dvwa_session_setcookie(sess, "low")
    assert "httponly" not in sc.lower() and "samesite" not in sc.lower()  # прапорці відсутні

def test_cookie_flags_fixed_impossible(sess):
    sc = _dvwa_session_setcookie(sess, "impossible")
    assert "httponly" in sc.lower()                        # виправлено
    assert "secure" in sc.lower()


# ========================= F4. SQL-ін'єкція ===========================
def _sqli(sess, level, payload):
    set_level(sess, level)
    return sess.get(f"{BASE}/vulnerabilities/sqli/", params={"id": payload, "Submit": "Submit"})

def test_sqli_vulnerable_low(sess):
    r = _sqli(sess, "low", "1' OR '1'='1")
    assert r.text.count("First name") > 1          # повернуто всю таблицю

def test_sqli_fixed_impossible(sess):
    r = _sqli(sess, "impossible", "1' OR '1'='1")
    # параметризований запит -> ін'єкція не спрацьовує (0 рядків)
    assert r.text.count("First name") == 0


# ====================== F5. Відбите XSS ===============================
def _xss_r(sess, level, payload):
    set_level(sess, level)
    return sess.get(f"{BASE}/vulnerabilities/xss_r/", params={"name": payload})

def test_xss_r_vulnerable_low(sess):
    r = _xss_r(sess, "low", "<script>alert(16)</script>")
    assert "<script>alert(16)</script>" in r.text   # без екранування

def test_xss_r_fixed_impossible(sess):
    r = _xss_r(sess, "impossible", "<script>alert(16)</script>")
    assert "<script>alert(16)</script>" not in r.text  # екрановано/відхилено


# ====================== F6. Збережене XSS =============================
def _xss_s_post(sess, level, msg):
    set_level(sess, level)
    sess.post(f"{BASE}/vulnerabilities/xss_s/",
              data={"txtName": "u16", "mtxMessage": msg, "btnSign": "Sign Guestbook"})
    return sess.get(f"{BASE}/vulnerabilities/xss_s/")

def test_xss_s_vulnerable_low(sess):
    r = _xss_s_post(sess, "low", "<script>alert('s16')</script>")
    assert "<script>alert('s16')</script>" in r.text

def test_xss_s_fixed_impossible(sess):
    # очистити гостьову книгу від попереднього запису недоцільно; перевіряємо,
    # що НОВЕ навантаження на виправленому рівні зберігається екранованим
    r = _xss_s_post(sess, "impossible", "<script>alert('s16b')</script>")
    assert "<script>alert('s16b')</script>" not in r.text
