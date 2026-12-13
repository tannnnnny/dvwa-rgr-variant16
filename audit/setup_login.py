"""Ініціалізація локальної ізольованої цілі DVWA та автентифікація.
Призначено виключно для власного навчального стенда (127.0.0.1:4280)."""
import re, sys, requests

BASE = "http://127.0.0.1:4280"

def token(html):
    m = re.search(r"user_token'\s*value='([0-9a-f]+)'", html)
    return m.group(1) if m else None

def main():
    s = requests.Session()
    # 1. Отримати CSRF-токен сторінки setup і створити/скинути БД
    r = s.get(f"{BASE}/setup.php")
    r = s.post(f"{BASE}/setup.php", data={"create_db": "Create / Reset Database",
                                          "user_token": token(r.text)})
    print("setup status:", r.status_code, "| 'Database has been created' in page:",
          "Setup successful" in r.text or "created" in r.text.lower())
    # 2. Логін admin/password
    r = s.get(f"{BASE}/login.php")
    r = s.post(f"{BASE}/login.php",
               data={"username": "admin", "password": "password",
                     "Login": "Login", "user_token": token(r.text)},
               allow_redirects=True)
    logged = "Welcome to Damn Vulnerable" in r.text or "Logout" in r.text
    print("login ok:", logged)
    # 3. Встановити рівень безпеки low (ціль аудиту)
    s.cookies.set("security", "low", domain="127.0.0.1", path="/")
    print("session cookie PHPSESSID:", s.cookies.get("PHPSESSID"))
    print("security cookie:", s.cookies.get("security"))
    return s

if __name__ == "__main__":
    main()
