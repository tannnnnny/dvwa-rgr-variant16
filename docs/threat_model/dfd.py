# Побудова DFD (рисунок 1.1 звіту): python docs/threat_model/dfd.py
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle, FancyArrowPatch

plt.rcParams["font.family"] = "DejaVu Sans"
fig, ax = plt.subplots(figsize=(12, 7.2))
ax.set_xlim(0, 120); ax.set_ylim(0, 72); ax.axis("off")
FS = 10


def proc(x, y, w, h, t):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.3,rounding_size=2.5",
                                fc="#eef3fb", ec="#2a4d7a", lw=1.6))
    ax.text(x + w / 2, y + h / 2, t, ha="center", va="center", fontsize=FS)


def ext(x, y, w, h, t):
    ax.add_patch(Rectangle((x, y), w, h, fc="#f3f0e8", ec="#555", lw=1.6))
    ax.text(x + w / 2, y + h / 2, t, ha="center", va="center", fontsize=FS)


def store(x, y, w, h, t):
    ax.add_patch(Rectangle((x, y), w, h, fc="#eaf5ec", ec="none"))
    ax.plot([x, x + w], [y, y], color="#2e6b3a", lw=1.8)
    ax.plot([x, x + w], [y + h, y + h], color="#2e6b3a", lw=1.8)
    ax.text(x + w / 2, y + h / 2, t, ha="center", va="center", fontsize=FS)


def arrow(p1, p2, rad=0.0, color="#333"):
    ax.add_patch(FancyArrowPatch(p1, p2, arrowstyle="-|>", mutation_scale=14, lw=1.3,
                                 color=color, connectionstyle=f"arc3,rad={rad}"))


def label(x, y, t, ha="center", color="#1a1a1a"):
    ax.text(x, y, t, ha=ha, va="center", fontsize=8.8, color=color,
            bbox=dict(fc="white", ec="none", pad=0.6))


def boundary(x, y, w, h, t):
    ax.add_patch(Rectangle((x, y), w, h, fill=False, ec="#b22", lw=1.5, ls=(0, (6, 4))))
    ax.text(x + 1.2, y + h - 2, t, ha="left", va="center", fontsize=8.8, color="#b22", style="italic")


# межі довіри
boundary(30, 4, 88, 64, "МД-1: ізольований стенд (Docker, лише 127.0.0.1)")
boundary(50, 8, 40, 54, "МД-2: контейнер DVWA")
boundary(95, 8, 21, 26, "МД-3: контейнер БД")

# зовнішні сутності
ext(2, 46, 18, 10, "Браузер\nкористувача\n(admin)")
ext(2, 14, 18, 10, "Сайт / URL\nзловмисника")
# процеси
proc(33, 46, 13, 9, "Шлюз nginx\n:4280/:4281")
proc(56, 46, 22, 9, "Вебсервер\nApache + PHP")
proc(56, 24, 22, 9, "Прикладна логіка\nDVWA (модулі)")
# сховища
store(54, 11, 26, 7, "Сховище сесій PHP\n(PHPSESSID → $_SESSION)")
store(97, 14, 17, 9, "MariaDB\n(users, guestbook)")

# потоки
arrow((20, 53), (33, 53)); label(26.5, 55.6, "HTTP-запит\n+ cookie сесії")
arrow((33, 48), (20, 48)); label(26.5, 45.6, "HTML +\nSet-Cookie")
arrow((46, 50.5), (56, 50.5)); label(51, 53, "проксі")
arrow((63, 46), (63, 33)); label(61.5, 39.5, "виклик\nобробника", ha="right")
arrow((71, 33), (71, 46)); label(72.5, 39.5, "HTML\nсторінки", ha="left")
arrow((67, 24), (67, 18)); label(68.5, 21, "читання/запис сесії", ha="left")
arrow((78, 30), (97, 21)); label(88, 29.5, "SQL-запит")
arrow((97, 17), (78, 26)); label(88, 17.5, "рядки даних")
arrow((8, 24), (8, 46), color="#a33"); label(8, 35, "сторінка з\nавто-формою\n(CSRF)", color="#a33")
arrow((16, 46), (37, 46), rad=0.45, color="#a33"); label(26.5, 38.5, "міжсайтовий запит\nз cookie жертви", color="#a33")

ax.text(2, 1.5, "прямокутник – зовнішня сутність;  заокруглений – процес;  дві лінії – сховище;  "
        "пунктир – межа довіри (МД);  червоні потоки – дії зловмисника", fontsize=8, color="#444")
plt.savefig(os.path.join(os.path.dirname(os.path.abspath(__file__)), "dfd.png"), dpi=170, bbox_inches="tight")
print("dfd saved")
