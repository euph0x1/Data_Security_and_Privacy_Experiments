"""Part (b): k-anonymity via full-domain generalisation + record suppression, with risk metrics (ARX-style)."""
import itertools
import numpy as np
import pandas as pd


# --- generalisation hierarchies: (function(value, level), max_level)
def gen_age(a, l):
    a = int(a)
    if l == 0: return str(a)
    if l == 4: return "*"
    w = {1: 5, 2: 10, 3: 20}[l]; lo = (a // w) * w
    return f"{lo}-{lo + w - 1}"


def gen_pin(z, l):
    z = str(z)
    return z if l == 0 else z[:len(z) - l] + "*" * l


def gen_gender(g, l):
    return g if l == 0 else "*"


HIER = {"age": (gen_age, 4), "pincode": (gen_pin, 6), "gender": (gen_gender, 1)}
HIER_DESC = {"age": "exact → 5-yr → 10-yr → 20-yr → *", "pincode": "560001 → 56000* → … → ******",
             "gender": "Male/Female → *"}


def risk_metrics(df: pd.DataFrame, qis, sensitive="diagnosis") -> dict:
    size = df.groupby(qis)[qis[0]].transform("size")
    risk = 1 / size
    div = df.groupby(qis)[sensitive].nunique()
    return {"records": len(df), "equivalence_classes": int(df.groupby(qis).ngroups), "k_achieved (min class size)": int(size.min()),
            "max_risk": float(risk.max()), "avg_risk (prosecutor)": float(risk.mean()),
            "unique_records": int((size == 1).sum()), "pct_unique": float((size == 1).mean()),
            "pct_records_risk>20%": float((risk > 0.2).mean()),
            "l_diversity (min distinct diagnoses/class)": int(div.min()),
            "pct_classes_homogeneous": float((div == 1).mean())}, size


def anonymize(df: pd.DataFrame, qis, k: int, max_suppress=0.05, keep=("diagnosis", "bill_amount")):
    """Search every combination of generalisation levels; keep the one satisfying k with least information loss."""
    cache = {(c, l): df[c].map(lambda v, c=c, l=l: HIER[c][0](v, l)) for c in qis for l in range(HIER[c][1] + 1)}
    best = None
    for lv in itertools.product(*[range(HIER[c][1] + 1) for c in qis]):
        g = pd.DataFrame({c: cache[(c, l)] for c, l in zip(qis, lv)})
        ok = g.groupby(qis)[qis[0]].transform("size") >= k
        sup = 1 - ok.mean()
        if sup > max_suppress: continue
        loss = float(np.mean([(l / HIER[c][1]) ** 2 for c, l in zip(qis, lv)]))   # squared: avoid wiping out one attribute
        score = loss + sup
        if best is None or score < best[0]:
            best = (score, lv, g, ok, loss, sup)
    if best is None: return None
    _, lv, g, ok, loss, sup = best
    out = pd.concat([g[ok], df.loc[ok, [c for c in keep if c in df.columns]]], axis=1)
    return {"data": out, "levels": dict(zip(qis, lv)), "info_loss": loss, "suppression": sup,
            "suppressed_rows": int((~ok).sum())}


def generalise_value(col, val, level):
    return HIER[col][0](val, level)
