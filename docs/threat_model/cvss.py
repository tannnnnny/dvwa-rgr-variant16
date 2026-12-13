# Мінімальний калькулятор CVSS 3.1 Base Score (для таблиці оцінювання загроз).
def base_score(v):
    m=dict(p.split(":") for p in v.split("/") if ":" in p)
    AV={"N":0.85,"A":0.62,"L":0.55,"P":0.2}[m["AV"]]
    AC={"L":0.77,"H":0.44}[m["AC"]]
    ui={"N":0.85,"R":0.62}[m["UI"]]
    scope=m["S"]
    PRv={"N":0.85,"L":0.62,"H":0.27}
    PR=PRv[m["PR"]]
    if scope=="C" and m["PR"]!="N": PR={"L":0.68,"H":0.5}[m["PR"]]
    imp={"N":0,"L":0.22,"H":0.56}
    C,I,A=imp[m["C"]],imp[m["I"]],imp[m["A"]]
    iss=1-(1-C)*(1-I)*(1-A)
    if scope=="U": impact=6.42*iss
    else: impact=7.52*(iss-0.029)-3.25*(iss-0.02)**15
    expl=8.22*AV*AC*PR*ui
    if impact<=0: return 0.0
    import math
    if scope=="U": bs=min(impact+expl,10)
    else: bs=min(1.08*(impact+expl),10)
    return math.ceil(bs*10)/10
if __name__=="__main__":
    import sys
    tests=["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"]
    for t in tests: print(t, base_score(t))
