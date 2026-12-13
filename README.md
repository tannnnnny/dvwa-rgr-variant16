# РГР «Безпека програмного забезпечення» — варіант 16

**Ціль аудиту:** DVWA (Damn Vulnerable Web Application), PHP.
**Профіль:** CSRF та керування сесіями.
**Автор:** Понзель Тетяна Юріївна, гр. ІП-31.

> Аудит виконано виключно над власною ціллю, розгорнутою локально в
> ізольованому середовищі.
> Усі облікові дані в репозиторії синтетичні й діють лише на стенді.

## Стенд

| Сервіс | Адреса | Що це |
|---|---|---|
| `dvwa` | http://127.0.0.1:4280 | оригінальний DVWA — код **до** виправлень |
| `dvwa-fixed` | http://127.0.0.1:4281 | DVWA + `fixes/overlay` — код **після** виправлень |

Ізоляція: DVWA і MariaDB під'єднано лише до мережі Docker `internal: true`
(немає маршруту назовні); з хоста стенд доступний тільки через проксі nginx,
порти якого опубліковано лише на `127.0.0.1`.

```bash
docker compose -f deploy/compose.yml up -d --build
# перевірка ізоляції (очікується «NO EGRESS»):
docker exec dvwa-rgr16-dvwa-1 php -r 'echo @file_get_contents("http://1.1.1.1")===false?"NO EGRESS\n":"EGRESS\n";'
```

## Регресійні тести

```bash
pip install -r tests/requirements.txt
cd tests
pytest -v                    # 25 passed
python mutation_check.py     # кожен тест *_fixed падає на вразливому коді: 12/12
```

Кожна вразливість має пару тестів: `*_vulnerable` (експлойт проти 4280 має
спрацювати) і `*_fixed` (той самий експлойт проти 4281 має бути заблокований),
а також позитивні тести `*_works` (легітимна дія на 4281 працює).

## Інструменти «до / після»

```bash
bash scans/run_scans.sh      # Semgrep (+ власні правила), Gitleaks, Trivy (SCA) + SBOM CycloneDX
```

| Інструмент | До | Після |
|---|---|---|
| Semgrep, усього (p/php + p/security-audit + `scans/rules`) | 55 | 44 |
| Semgrep, у модулях обсягу аудиту | 11 | **0** |
| Gitleaks (код застосунку) | 1 (FP) | 1 (FP) |
| Gitleaks (цей репозиторій з історією) | — | 0 |
| Trivy SCA: composer / ОС-пакети образу | 0 / 4078 | без змін (базовий образ) |

## Структура

```
deploy/      compose.yml, Dockerfile.fixed, nginx.conf - стенд «до/після»
fixes/       original/, overlay/, diff/ - виправлення F1-F7 (див. fixes/README.md)
tests/       conftest.py, test_regression.py, mutation_check.py
audit/       collect_evidence.py, screens.py, attacker/csrf_attack.html,
             evidence/*.txt (докази F1-F7, протоколи тестів), screens/*.png
scans/       rules/ (власні правила Semgrep), run_scans.sh, summarize.py,
             before/, after/, sca/ (повні звіти), summary.txt
docs/        threat_model/ - DFD, перелік загроз, калькулятор CVSS
```

## Відповідність етапам РГР

1. Модель загроз — `docs/threat_model/`, розділ 1 звіту.
2. Автоматизований аналіз і тріаж — `scans/`, розділ 2 звіту.
3. Підтвердження 7 вразливостей — `audit/`, розділ 3 звіту.
4. Виправлення, регресійні тести, повторний прогін — `fixes/`, `tests/`, `scans/after/`, розділ 4.
5. Рекомендації та план усунення — розділ 5 звіту.
