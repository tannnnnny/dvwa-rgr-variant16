"""Перевірка, що регресійні тести не «порожні» (аналог мутаційного тестування).

Кожен тест *_fixed запускається окремо проти ВРАЗЛИВОГО стенда (DVWA_FIXED
підмінено на 4280), перед кожним запуском БД скидається. Очікування: КОЖЕН
такий тест падає - отже, він справді розпізнає вразливий код.
Тести *_works (позитивний контроль легітимних дій) сюди не входять.
Запуск:  python mutation_check.py
"""
import os, subprocess, sys
import conftest

ids = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-k", "fixed and not works",
                      "-p", "no:cacheprovider"], capture_output=True, text=True).stdout.split()
ids = [i for i in ids if "::" in i]
env = {**os.environ, "DVWA_FIXED": conftest.VULN}
caught = 0
for t in ids:
    conftest.reset_db(conftest.VULN)
    rc = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", t],
                        env=env, capture_output=True).returncode
    caught += rc != 0
    print(f"{'FAILED (дефект виявлено)' if rc else 'PASSED (!) тест порожній'}  {t}")
conftest.reset_db(conftest.VULN)
print(f"\nТестів *_fixed: {len(ids)}; падають на вразливому коді: {caught}")
sys.exit(0 if caught == len(ids) else 1)
