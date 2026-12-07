from datetime import datetime, date, time
import pandas as pd
import streamlit as st
from content import PRINCIPLES, PROVISIONS, COVERAGE, ROLES, DPO_TASKS, DPO_REQUIREMENTS
from incident import build_report, assess, BREACH_TYPES, DATA_CATEGORIES

st.set_page_config(page_title="Q12 · GDPR vs DPDP Act 2023", page_icon="⚖️", layout="wide")
st.title("⚖️ Q12git · Case Study: GDPR vs India's DPDP Act 2023")
tabs = st.tabs(["📐 Architecture", "📊 Comparative chart", "👥 Roles & DPO", "🚨 Incident report", "📖 Terms"])

# ============================================================ ARCHITECTURE
with tabs[0]:
    st.subheader("System architecture & case-study scope")
    st.graphviz_chart('''
    digraph G { rankdir=LR; node [shape=box, style="rounded,filled", fontname=Helvetica, fillcolor="#e8f0fe"];
      subgraph cluster_data { label="Content layer"; style=dashed;
        C [label="content.py\\nprinciples · provisions ·\\ncoverage matrix · roles · DPO", fillcolor="#fef7e0"];
        I [label="incident.py\\nrisk scoring + report template\\n(GDPR Art 33 / DPDP Rule 7 / CERT-In)", fillcolor="#fef7e0"]; }
      subgraph cluster_ui { label="Streamlit UI (app.py)"; style=dashed;
        T1 [label="Comparative tables\\n+ coverage chart", fillcolor="#e6f4ea"];
        T2 [label="Roles & DPO\\nmapping diagrams", fillcolor="#e6f4ea"];
        T3 [label="Incident form →\\nreport generator", fillcolor="#e6f4ea"]; }
      U [label="Student / evaluator", fillcolor="#fce8e6"]; D [label="Download\\nincident_report.md", fillcolor="#fce8e6"];
      C -> T1; C -> T2; I -> T3; T1 -> U; T2 -> U; U -> T3 [label="incident facts"]; T3 -> D; }''')
    st.markdown("""
**What this case study covers**
1. **Comparative chart** – the 7 core data-protection principles side by side for GDPR and DPDP, 16 other key provisions, and a coverage matrix showing which rights/duties exist in each law.
2. **Roles** – mapping of GDPR roles (Controller, Processor, DPO…) to DPDP roles (Data Fiduciary, Significant Data Fiduciary, Consent Manager…) with a deep-dive on the **Data Protection Officer**.
3. **Incident report** – a fill-in form that scores the breach, works out the legal deadlines for GDPR / DPDP / CERT-In and generates a downloadable report in a standard format.

**The two laws in one paragraph.** *GDPR* (EU, in force 25 May 2018) is a rights-based, extraterritorial law with six legal bases, special categories of data and fines up to 4 % of global turnover.
*DPDP Act 2023* (India) is a consent-centric law for **digital** personal data with a short list of "legitimate uses", duties for Data Fiduciaries, a Data Protection Board, and penalties up to ₹250 crore.

**DPDP rollout status (as notified Nov 2025 – please re-check MeitY for updates):** DPDP Rules 2025 were notified on 13–14 Nov 2025 in three phases –
the Data Protection Board provisions took effect immediately, Consent Manager provisions follow after 12 months (Nov 2026), and the main obligations
(notice/consent, breach reporting, children's data, SDF duties) apply after 18 months (**14 May 2027**).
""")

# ============================================================ COMPARISON
with tabs[1]:
    st.subheader("A. The core principles – GDPR vs DPDP")
    st.dataframe(pd.DataFrame(PRINCIPLES, columns=["Principle", "GDPR (EU)", "DPDP Act 2023 (India)", "How they compare"]),
                 hide_index=True, height=360)

    st.subheader("B. Other key provisions")
    q = st.text_input("🔎 Filter (e.g. breach, children, penalty)")
    prov = pd.DataFrame(PROVISIONS, columns=["Topic", "GDPR (EU)", "DPDP Act 2023 (India)", "Verdict"])
    if q: prov = prov[prov.apply(lambda r: q.lower() in " ".join(r.astype(str)).lower(), axis=1)]
    st.dataframe(prov, hide_index=True, height=420)

    st.subheader("C. Coverage matrix")
    sym = {2: "✅ Full", 1: "🟡 Limited", 0: "❌ Absent"}
    cov = pd.DataFrame(COVERAGE, columns=["Feature", "GDPR", "DPDP"])
    st.dataframe(cov.assign(GDPR=cov.GDPR.map(sym), DPDP=cov.DPDP.map(sym)), hide_index=True, height=360)
    st.bar_chart(cov.set_index("Feature"))
    st.caption("Score: 2 = provided in full, 1 = limited/partial, 0 = absent. Summary of the statutory text, not legal advice.")
    c1, c2 = st.columns(2)
    c1.metric("GDPR coverage score", f"{cov.GDPR.sum()}/{len(cov)*2}")
    c2.metric("DPDP coverage score", f"{cov.DPDP.sum()}/{len(cov)*2}")

    st.subheader("D. Breach-notification timelines")
    st.graphviz_chart('''
    digraph G { rankdir=LR; node [shape=box, style="rounded,filled", fontname=Helvetica];
      A [label="Breach detected\\n(t = 0)", fillcolor="#fce8e6"];
      subgraph cluster_g { label="GDPR"; style=dashed; G1 [label="≤ 72 h: notify supervisory\\nauthority (if risk)", fillcolor="#e8f0fe"];
        G2 [label="Without undue delay:\\nnotify individuals\\n(only if HIGH risk)", fillcolor="#e8f0fe"]; }
      subgraph cluster_d { label="DPDP Act + Rules 2025"; style=dashed; D1 [label="Without delay:\\ninitial intimation to Board", fillcolor="#e6f4ea"];
        D2 [label="≤ 72 h: detailed report\\nto Board", fillcolor="#e6f4ea"]; D3 [label="Without delay: notify EVERY\\naffected Data Principal", fillcolor="#e6f4ea"]; D1 -> D2; }
      C [label="CERT-In: ≤ 6 h\\n(cyber incidents, India)", fillcolor="#fef7e0"];
      A -> G1; A -> G2; A -> D1; A -> D3; A -> C; }''')

# ============================================================ ROLES & DPO
with tabs[2]:
    st.subheader("Role mapping")
    st.dataframe(pd.DataFrame(ROLES, columns=["Function", "GDPR term", "DPDP term"]), hide_index=True)
    st.graphviz_chart('''
    digraph G { rankdir=TB; node [shape=box, style="rounded,filled", fontname=Helvetica];
      subgraph cluster_g { label="GDPR"; style=dashed;
        DS [label="Data Subject", fillcolor="#fce8e6"]; CO [label="Controller", fillcolor="#e8f0fe"];
        PR [label="Processor", fillcolor="#e8f0fe"]; DPO1 [label="DPO", fillcolor="#e6f4ea"]; SA [label="Supervisory\\nAuthority", fillcolor="#fef7e0"];
        DS -> CO [label="rights"]; CO -> PR [label="contract"]; DPO1 -> CO [label="advises", style=dashed]; DPO1 -> SA [label="contact point"]; SA -> CO [label="supervises"]; }
      subgraph cluster_d { label="DPDP Act 2023"; style=dashed;
        DP [label="Data Principal", fillcolor="#fce8e6"]; CM [label="Consent\\nManager", fillcolor="#e6f4ea"]; DF [label="Data Fiduciary\\n(SDF if notified)", fillcolor="#e8f0fe"];
        DPr [label="Data Processor", fillcolor="#e8f0fe"]; DPO2 [label="DPO (SDF only,\\nbased in India)", fillcolor="#e6f4ea"]; BD [label="Data Protection\\nBoard of India", fillcolor="#fef7e0"];
        DP -> CM [label="manages consent"]; CM -> DF; DP -> DF [label="rights / grievance"]; DF -> DPr [label="contract"]; DPO2 -> DF [label="advises", style=dashed]; DPO2 -> BD [label="contact point"]; BD -> DF [label="penalises"]; } }''')

    st.subheader("The Data Protection Officer (DPO) in depth")
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Tasks** (GDPR Art 39; mirrored for SDFs under DPDP)")
        for t in DPO_TASKS: st.markdown(f"- {t}")
        st.markdown("**When is a DPO mandatory?**")
        st.markdown("- **GDPR:** public authority · large-scale regular & systematic monitoring · large-scale special-category / criminal data\n"
                    "- **DPDP:** only **Significant Data Fiduciaries** (based on data volume/sensitivity, risk to rights, national security etc.); "
                    "all other fiduciaries must still publish a contact person who can answer Data Principals' questions")
    with c2:
        st.markdown("**Requirements & safeguards**")
        st.dataframe(pd.DataFrame(DPO_REQUIREMENTS, columns=["Aspect", "Requirement"]), hide_index=True)
    st.markdown("**Other roles**")
    st.markdown("""
- **Data Fiduciary / Controller** – decides purposes and means; legally accountable even if a processor is used.
- **Significant Data Fiduciary** – DPDP category with extra duties: DPO in India, independent auditor, periodic DPIA & audit, algorithmic due diligence.
- **Processor** – acts only on documented instructions; fiduciary stays liable.
- **Consent Manager** – DPDP-only: registered intermediary giving the person one interoperable dashboard to give, review and withdraw consent.
- **Regulator** – national DPAs (GDPR) / Data Protection Board of India (DPDP).
""")

# ============================================================ INCIDENT REPORT
with tabs[3]:
    st.subheader("Mock incident report generator")
    st.caption("Pre-filled with a fictional scenario (CityCare Hospital ransomware). Edit any field, then generate.")
    with st.form("inc"):
        a, b, c = st.columns(3)
        incident_id = a.text_input("Incident ID", "INC-2026-0042")
        org = b.text_input("Organisation", "CityCare Hospitals Pvt Ltd")
        status = c.selectbox("Status", ["Open – investigating", "Contained", "Closed"])
        a, b, c = st.columns(3)
        reporter = a.text_input("Reported by", "Priya Nair, Security Analyst")
        dpo = b.text_input("DPO / Grievance officer", "Dr. Anil Menon (dpo@citycare.example)")
        btype = c.selectbox("Breach type", BREACH_TYPES)
        a, b = st.columns(2)
        occ_d, occ_t = a.date_input("Occurred – date", date(2026, 10, 3)), a.time_input("Occurred – time", time(22, 15))
        det_d, det_t = b.date_input("Detected – date", date(2026, 10, 4)), b.time_input("Detected – time", time(6, 40))
        desc = st.text_area("Description", "Ransomware encrypted the patient-records server after an employee opened a phishing e-mail. Attacker claims to have copied data.")
        systems = st.text_input("Systems affected", "EMR database server, file share, billing portal")
        a, b = st.columns(2)
        cats = a.multiselect("Data categories", DATA_CATEGORIES, ["Names", "Contact details", "Government IDs (Aadhaar/PAN/passport)", "Health data"])
        cia = b.multiselect("Security property affected", ["Confidentiality", "Integrity", "Availability"], ["Confidentiality", "Availability"])
        a, b, c, d = st.columns(4)
        people = a.number_input("Individuals affected", 0, 100_000_000, 12500)
        enc = b.checkbox("Data was encrypted", False)
        cont = c.checkbox("Breach contained", True)
        cyber = d.checkbox("Cyber incident (CERT-In)", True)
        cons = st.text_input("Likely consequences", "Identity theft, medical-privacy harm, fraud, distress")
        act = st.text_area("Actions taken", "Servers isolated, credentials reset, backups verified, forensic firm engaged, police complaint filed.")
        prev = st.text_input("Preventive measures", "MFA for all staff, e-mail filtering, phishing training, offline backups, network segmentation")
        sector = st.checkbox("Sector regulator applies (RBI / IRDAI / health authority)", False)
        go = st.form_submit_button("📝 Generate incident report", type="primary")
    if go:
        data = dict(incident_id=incident_id, org=org, status=status, reporter=reporter, dpo=dpo, btype=btype,
                    occurred_at=datetime.combine(occ_d, occ_t), detected_at=datetime.combine(det_d, det_t),
                    description=desc, systems=systems, categories=cats, cia=cia, people=int(people), encrypted=enc,
                    contained=cont, cyber=cyber, consequences=cons, actions=act, prevention=prev, sector=sector)
        score, level = assess(cats, int(people), enc, cont)
        m = st.columns(3)
        m[0].metric("Risk score", f"{score}/9"); m[1].metric("Risk level", level)
        m[2].metric("GDPR 72h deadline", (data["detected_at"] + pd.Timedelta(hours=72)).strftime("%d %b %H:%M"))
        rpt = build_report(data)
        st.markdown(rpt)
        st.download_button("⬇️ Download report (.md)", rpt, f"{incident_id}.md")
    with st.expander("Blank incident-report format (what every report must contain)"):
        st.markdown("""
1. **Reporter & contacts** (organisation, reporter, DPO)  2. **Timeline** (occurred, detected, deadlines)  3. **Nature** (type, description, systems, C-I-A impact)
4. **Data involved** (categories, number of individuals, encryption)  5. **Risk assessment** (score, consequences)  6. **Containment & remediation**
7. **Notification decisions** (regulator, individuals, CERT-In, sector regulator)  8. **Sign-off** and lessons learned.
""")

# ============================================================ TERMS
with tabs[4]:
    st.markdown("""
| Term | Meaning |
|---|---|
| **GDPR** | General Data Protection Regulation (EU) 2016/679 – applies from 25 May 2018 |
| **DPDP Act 2023** | Digital Personal Data Protection Act, India – consent-based law for digital personal data; Rules notified Nov 2025 |
| **Personal data** | Any information about an identifiable individual |
| **Data Subject / Data Principal** | The person the data is about |
| **Controller / Data Fiduciary** | Decides purpose and means of processing |
| **Processor / Data Processor** | Processes data on behalf of the controller/fiduciary |
| **SDF** | Significant Data Fiduciary – notified by the Government on volume, sensitivity, risk |
| **DPO** | Data Protection Officer – independent compliance adviser and regulator contact |
| **Consent Manager** | DPDP-registered platform to give/withdraw consent |
| **Data Protection Board** | DPDP regulator/adjudicator |
| **Legitimate uses** | DPDP s.7 situations where consent is not required |
| **DPIA** | Data Protection Impact Assessment – risk study before high-risk processing |
| **Special category data** | GDPR's sensitive data classes (health, biometric, religion…) |
| **Data breach** | Security incident leading to loss, alteration, disclosure of or access to personal data |
| **Adequacy decision / SCCs** | GDPR tools allowing transfers outside the EU |
| **Right to be forgotten** | Right to erasure (GDPR Art 17; DPDP s.12) |
| **CERT-In** | Indian Computer Emergency Response Team – cyber incidents reported within 6 hours |
""")
