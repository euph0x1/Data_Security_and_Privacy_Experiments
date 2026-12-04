import json
import pandas as pd
import streamlit as st
from sample_data import make_dataset, SAMPLE_TEXT
from classifier import (classify_columns, detect_structure, find_pii, highlight_html, classify_state, state_demo,
                        STATE_INFO, ASSETS, CAT_COLOR, CAT_LABEL)
from anonymization import anonymize, risk_metrics, generalise_value, HIER, HIER_DESC

st.set_page_config(page_title="Q9 · PII Classification & k-Anonymity", page_icon="🛡️", layout="wide")


@st.cache_data
def sample():
    return make_dataset()


st.title("11 · Identifying & Classifying PII, and k-Anonymity")
with st.sidebar:
    st.header("Dataset")
    src = st.radio("Source", ["Built-in synthetic healthcare data", "Upload my own CSV"])
    df = sample()
    if src.startswith("Upload"):
        up = st.file_uploader("CSV file", type="csv")
        if up: df = pd.read_csv(up)
        else: st.info("Using the built-in data until you upload a file.")
    st.caption(f"{len(df)} rows × {len(df.columns)} columns (all values are fake)")

tabs = st.tabs(["📐 Architecture", "📂 Dataset", "🔍 (a) Classify PII", "🛡️ (b) k-Anonymity & risk", "📖 Terms"])

# ============================================================ ARCHITECTURE
with tabs[0]:
    st.subheader("System architecture")
    st.graphviz_chart('''
    digraph G { rankdir=LR; node [shape=box, style="rounded,filled", fontname=Helvetica, fillcolor="#e8f0fe"];
      D [label="Dataset\\n(synthetic healthcare CSV\\nor uploaded CSV)", fillcolor="#fef7e0"];
      subgraph cluster_a { label="Part (a) classifier.py"; style=dashed;
        T [label="Type detector\\nstructured / semi / unstructured"];
        P [label="PII detector\\nregex + Luhn + column-name hints\\n→ direct / quasi / sensitive", fillcolor="#e6f4ea"];
        S [label="State classifier\\nin-transit / at-rest / in-use\\n+ recommended controls"]; }
      subgraph cluster_b { label="Part (b) anonymization.py"; style=dashed;
        G [label="Drop direct identifiers"];
        L [label="Generalisation lattice search\\n(age, gender, pincode) + suppression", fillcolor="#e6f4ea"];
        R [label="Risk engine\\nprosecutor risk, uniqueness,\\nl-diversity", fillcolor="#fce8e6"]; G -> L -> R; }
      UI [label="Streamlit UI (app.py)\\nhighlighted tables, charts,\\nbefore / after comparison", fillcolor="#fef7e0"];
      D -> T; D -> P; D -> S; D -> G; T -> UI; P -> UI; S -> UI; R -> UI; }''')
    st.markdown("""
### Explanation
**Part (a) – Identify & classify.** The classifier looks at every column twice: its *name* (e.g. `email`) and its *content* (does ≥60 % of
the data match an e-mail/phone/Aadhaar/PAN pattern? are card numbers Luhn-valid?). Free-text columns are scanned value-by-value for embedded PII.
Each finding is placed in a category: **direct identifier** (identifies alone), **quasi-identifier** (identifies in combination),
**sensitive attribute** (harmful if linked, e.g. diagnosis). The data is also labelled by **type** and **state**.

**Part (b) – k-anonymity.** A table is *k-anonymous* if every combination of quasi-identifiers (age, gender, pincode) is shared by **at least k records**,
so an attacker who knows a person's QIs can only narrow them down to a group of ≥k people. The algorithm drops direct identifiers, then tries every
*generalisation level* combination (e.g. age 34 → 30-34 → 30-39 → 20-39 → *) and picks the one that satisfies k with the **least information loss**,
suppressing a few outlier rows if allowed (same idea as the ARX tool). **Re-identification risk** = 1 / (size of the record's group), measured before and after.

**Limitation to mention in viva:** k-anonymity does not stop a *homogeneity attack* (everyone in a group has the same diagnosis) – that is why we also report **l-diversity**.
""")

# ============================================================ DATASET
with tabs[1]:
    st.subheader("Raw dataset (contains PII)")
    st.dataframe(df.head(25))

# ============================================================ (a) CLASSIFY
with tabs[2]:
    cls = classify_columns(df)

    st.subheader("1️⃣ Data TYPE: structured vs semi-structured vs unstructured")
    c1, c2, c3 = st.columns(3)
    text_cols = cls[cls.structure == "Unstructured text"].column.tolist()
    c1.metric("Structured fields", int((cls.structure == "Structured field").sum()), detect_structure(df))
    c1.caption("Rows & columns with a fixed schema")
    rec = json.dumps(df.head(1).drop(columns=text_cols).to_dict("records")[0])
    c2.metric("JSON record sample", detect_structure(rec)); c2.code(rec[:200] + "…", language="json")
    note = str(df[text_cols[0]].iloc[0]) if text_cols else SAMPLE_TEXT[:120]
    c3.metric("Free-text sample", detect_structure(note)); c3.write(f"“{note}”")

    st.subheader("2️⃣ PII detection per column")
    show = cls[["column", "structure", "detected_type", "classification", "is_pii", "confidence", "example"]]
    cat_of = dict(zip(cls.column, cls.category))
    st.dataframe(show.style.apply(lambda r: [f"background-color:{CAT_COLOR[cat_of[r['column']]]};color:#000"] * len(r), axis=1),
                 hide_index=True)
    lg = st.columns(4)
    for col, k in zip(lg, ["DIRECT", "QUASI", "SENSITIVE", "EMBEDDED"]):
        col.markdown(f'<div style="background:{CAT_COLOR[k]};color:#000;padding:6px;border-radius:6px;text-align:center">{CAT_LABEL[k]}</div>',
                     unsafe_allow_html=True)
    m = st.columns(4)
    m[0].metric("PII columns", int(cls.is_pii.sum()), f"of {len(cls)}")
    for i, k in enumerate(["DIRECT", "QUASI", "SENSITIVE"]): m[i + 1].metric(CAT_LABEL[k], int((cls.category == k).sum()))

    st.markdown("**Highlighted data preview**")
    styler = df.head(12).style
    for c in df.columns:
        styler = styler.apply(lambda s, colr=CAT_COLOR[cat_of[c]]: [f"background-color:{colr};color:#000"] * len(s), subset=[c])
    st.dataframe(styler)
    st.download_button("⬇️ Download PII classification report (CSV)", show.to_csv(index=False), "pii_report.csv")

    st.subheader("3️⃣ Highlight PII inside unstructured text")
    txt = st.text_area("Paste any text (e-mail, notes, chat log…)", SAMPLE_TEXT, height=190)
    st.markdown(highlight_html(txt), unsafe_allow_html=True)
    hits = find_pii(txt)
    if hits:
        st.dataframe(pd.DataFrame([{"type": h[2], "category": CAT_LABEL[h[3]], "value": h[4]} for h in hits]),
                     hide_index=True)
        st.caption("Regex is good for formatted IDs; names need NER models (spaCy / Microsoft Presidio) in production.")

    st.subheader("4️⃣ Data STATE: in-transit, at-rest, in-use")
    inv = pd.DataFrame([{"asset": a, "where it lives": loc, "state": classify_state(loc),
                         "recommended controls": STATE_INFO.get(classify_state(loc), ("", "—"))[1]} for a, loc in ASSETS])
    st.dataframe(inv, hide_index=True)
    for s, (d, ctl) in STATE_INFO.items(): st.markdown(f"- **{s}** – {d}")
    custom = st.text_input("Try your own location (e.g. 'SFTP upload', 'MySQL database', 'RAM')", "Kafka queue")
    st.info(f"“{custom}” → **{classify_state(custom)}**")
    with st.expander("🔬 Live demo of the three states with this dataset"):
        d = state_demo(df)
        a, b, c = st.columns(3)
        a.markdown("**At-rest**"); a.write(f"Saved as `{d['path']}` – {d['file_bytes']:,} bytes"); a.code(d["plain_sample"], language="text")
        a.caption("Encrypted version (Fernet/AES):"); a.code(d["at_rest_encrypted_sample"], language="text")
        b.markdown("**In-use**"); b.metric("RAM used by DataFrame", f"{d['memory_bytes']/1024:,.0f} KB")
        b.caption("Data is decrypted in memory while processed → protect with access control, masking, audit logs.")
        c.markdown("**In-transit**"); c.caption("Plain JSON payload (sniffable):"); c.code(d["payload"], language="json")
        c.caption("Same payload encrypted:"); c.code(d["payload_encrypted"], language="text")

# ============================================================ (b) k-ANONYMITY
with tabs[3]:
    st.subheader("Configure anonymization")
    avail = [q for q in HIER if q in df.columns]
    if len(avail) < 1 or "diagnosis" not in df.columns:
        st.error("Dataset needs columns age / gender / pincode and diagnosis for this demo."); st.stop()
    c1, c2, c3 = st.columns(3)
    qis = c1.multiselect("Quasi-identifiers", avail, default=avail) or avail[:1]
    k = c2.slider("k (minimum group size)", 2, 30, 5)
    sup = c3.slider("Max records we may suppress (%)", 0, 20, 5) / 100
    st.caption("Direct identifiers (name, e-mail, phone, Aadhaar, patient_id, dob, free-text notes) are removed. " +
               "Hierarchies – " + " | ".join(f"{q}: {HIER_DESC[q]}" for q in qis))

    res = anonymize(df, qis, k, sup)
    if res is None:
        st.error("No generalisation reaches this k within the suppression limit – raise the limit or lower k."); st.stop()
    after_df = res["data"]
    before, size_b = risk_metrics(df, qis)
    after, size_a = risk_metrics(after_df, qis)

    st.success(f"Chosen generalisation levels: {res['levels']} · suppressed {res['suppressed_rows']} rows · "
               f"information loss {res['info_loss']:.0%}")
    l, r = st.columns(2)
    l.markdown("**Before (original QIs)**"); l.dataframe(df[qis + ["diagnosis"]].head(10), hide_index=True)
    r.markdown("**After (k-anonymous release)**"); r.dataframe(after_df.head(10), hide_index=True)

    st.subheader("Re-identification risk: before vs after")
    keys = list(before)
    fmt = lambda key, v: f"{v:.1%}" if ("risk" in key or "pct" in key) else str(v)
    st.table(pd.DataFrame({"Metric": keys, "Before": [fmt(x, before[x]) for x in keys], "After": [fmt(x, after[x]) for x in keys]}).set_index("Metric"))
    m = st.columns(3)
    m[0].metric("Average risk", f"{after['avg_risk (prosecutor)']:.1%}", f"{after['avg_risk (prosecutor)'] - before['avg_risk (prosecutor)']:.1%}", delta_color="inverse")
    m[1].metric("Max risk", f"{after['max_risk']:.1%}", f"{after['max_risk'] - before['max_risk']:.1%}", delta_color="inverse")
    m[2].metric("Unique (1-in-1) records", after["unique_records"], after["unique_records"] - before["unique_records"], delta_color="inverse")

    bins = [0, 1, 4, 9, 19, 10**6]; labels = ["1 (unique)", "2-4", "5-9", "10-19", "20+"]
    dist = pd.DataFrame({"Before": pd.cut(size_b, bins, labels=labels).value_counts(normalize=True),
                         "After": pd.cut(size_a, bins, labels=labels).value_counts(normalize=True)}).reindex(labels).fillna(0)
    st.markdown("**Share of records by group size** (bigger groups = safer)"); st.bar_chart(dist)

    if after["pct_classes_homogeneous"] > 0:
        st.warning(f"⚠️ {after['pct_classes_homogeneous']:.0%} of groups contain only ONE diagnosis – an attacker learns the diagnosis "
                   "even without identifying the person (homogeneity attack). Consider l-diversity.")

    st.subheader("🎯 Linkage-attack simulation")
    pid = st.selectbox("Attacker targets patient", df["patient_id"].head(60) if "patient_id" in df else df.index[:60])
    row = df[df["patient_id"] == pid].iloc[0] if "patient_id" in df else df.loc[pid]
    mb = df[(df[qis] == row[qis]).all(axis=1)]
    gen = {q: generalise_value(q, row[q], res["levels"][q]) for q in qis}
    ma = after_df[(after_df[qis] == pd.Series(gen)).all(axis=1)]
    a1, a2 = st.columns(2)
    a1.markdown(f"**Before:** attacker knows {dict(row[qis])}")
    a1.error(f"{len(mb)} matching record(s)" + (" → diagnosis exposed: " + mb.diagnosis.iloc[0] if len(mb) == 1 else ""))
    a2.markdown(f"**After:** same person appears as {gen}")
    if len(ma) == 0: a2.success("Record suppressed – cannot be linked")
    else: a2.success(f"{len(ma)} candidates; diagnoses in group: {sorted(ma.diagnosis.unique())}")

    st.subheader("📈 Privacy vs utility trade-off (sweep over k)")
    rows = []
    for kk in [1, 2, 3, 5, 10, 20, 30]:
        rr = anonymize(df, qis, kk, sup)
        if rr: rows.append({"k": kk, "avg risk": risk_metrics(rr["data"], qis)[0]["avg_risk (prosecutor)"], "information loss": rr["info_loss"]})
    st.line_chart(pd.DataFrame(rows).set_index("k"))
    st.download_button("⬇️ Download anonymized dataset", after_df.to_csv(index=False), "anonymized.csv")
    st.caption("Using ARX instead? Load the CSV, mark pincode/age/gender as *quasi-identifying*, diagnosis as *sensitive*, add a k-anonymity model, and compare the same risk numbers.")

# ============================================================ TERMS
with tabs[4]:
    st.markdown("""
| Term | Meaning |
|---|---|
| **PII** | Personally Identifiable Information – data that identifies, or can be linked to, a person |
| **Direct identifier** | Identifies alone: name, e-mail, phone, Aadhaar, PAN, patient ID |
| **Quasi-identifier (QI)** | Harmless alone, identifying in combination: age + gender + pincode (87 % of people are unique on ZIP+DOB+sex – Sweeney) |
| **Sensitive attribute** | What an attacker wants to learn: diagnosis, income |
| **Structured / semi / unstructured** | Table with schema / JSON-XML with tags / free text, images, audio |
| **At-rest / in-transit / in-use** | Stored / moving over a network / being processed in memory |
| **Generalisation** | Replace exact value by a broader one (34 → 30-39) |
| **Suppression** | Remove outlier records or values (*) |
| **Equivalence class** | Group of records with identical QIs |
| **k-anonymity** | Every equivalence class has ≥ k records |
| **l-diversity** | Every class has ≥ l distinct sensitive values (fixes homogeneity attack) |
| **Prosecutor risk** | Attacker knows the target is in the data: risk = 1 / class size |
| **Information loss** | Utility sacrificed by generalisation/suppression |
| **Pseudonymisation vs anonymisation** | Replacing IDs with tokens (reversible) vs irreversible removal of identifiability |
| **Luhn check** | Checksum that separates real card numbers from random digits |
""")
