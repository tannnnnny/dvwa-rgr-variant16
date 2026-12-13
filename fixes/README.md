# Виправлення вразливостей (варіант 16)

Виправлення накладаються поверх оригінального образу DVWA
(`deploy/Dockerfile.fixed`) і працюють на виправленому стенді `127.0.0.1:4281`.
Вразливий стенд `127.0.0.1:4280` запускає той самий образ без змін - тож
кожен регресійний тест порівнює один і той самий запит на коді «до» і «після».

| Каталог | Зміст |
|---|---|
| `original/` | оригінальні файли DVWA з образу (база для порівняння) |
| `overlay/`  | виправлені файли; копіюються в `/var/www/html` образу `dvwa-rgr16-fixed` |
| `diff/`     | різниця `original` → `overlay` (уніфікований diff) для звіту |

Файл `overlay/vulnerabilities/<модуль>/source/fixed.php` під час збирання
образу копіюється на **всі** рівні (`low`, `medium`, `high`, `impossible`):
рівень безпеки береться з cookie `security`, яким керує клієнт (загроза T-07),
тому виправлений код не повинен залежати від нього.

| ID | Вразливість | CWE | Файли |
|---|---|---|---|
| F1 | CSRF при зміні пароля | CWE-352, CWE-330 | `csrf/source/fixed.php`, `csrf/index.php`, `dvwaPage.inc.php` (токен) |
| F2 | Передбачувані ідентифікатори сесії | CWE-330, CWE-341 | `weak_id/source/fixed.php` |
| F3 | Відсутні HttpOnly / SameSite / Secure | CWE-1004, CWE-1275, CWE-614 | `dvwaPage.inc.php` |
| F4 | SQL-ін'єкція | CWE-89 | `sqli/source/fixed.php` |
| F5 | Відбите XSS | CWE-79 | `xss_r/source/fixed.php` |
| F6 | Збережене XSS | CWE-79 | `xss_s/source/fixed.php`, `dvwaPage.inc.php` (`dvwaGuestbook`) |
| F7 | Фіксація сесії | CWE-384 | `dvwaPage.inc.php` (`dvwa_start_session`, `dvwaLogin`, `dvwaLogout`) |

Усі зміни в коді позначено коментарем `[РГР-16 FIX Fn]`.
