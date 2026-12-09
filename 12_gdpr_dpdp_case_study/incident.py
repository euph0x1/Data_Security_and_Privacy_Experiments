"""Mock personal-data-breach incident report generator (GDPR Art 33 + DPDP s.8(6)/Rule 7 + CERT-In)."""
from datetime import datetime, timedelta

BREACH_TYPES = ["Ransomware / malware", "Phishing / credential theft", "Misconfigured cloud storage (public bucket)",
                "Lost / stolen laptop or phone", "Email sent to wrong recipient", "Insider misuse", "SQL injection / web-app attack",
                "Third-party / processor compromise", "Other"]
DATA_CATEGORIES = ["Names", "Contact details", "Government IDs (Aadhaar/PAN/passport)", "Health data", "Financial / card data",
                   "Login credentials", "Biometrics", "Children's data", "Location data"]
SENSITIVE = {"Government IDs (Aadhaar/PAN/passport)", "Health data", "Financial / card data", "Login credentials", "Biometrics", "Children's data"}


def assess(categories, n_people, encrypted, contained):
    score = 0
    score += min(3, len([c for c in categories if c in SENSITIVE]))
    score += 3 if n_people > 10000 else 2 if n_people > 1000 else 1 if n_people > 100 else 0
    score += 0 if encrypted else 2
    score += 0 if contained else 1
    level = "Low" if score <= 2 else "Medium" if score <= 4 else "High" if score <= 6 else "Critical"
    return score, level


def build_report(d: dict) -> str:
    detected = d["detected_at"]
    score, level = assess(d["categories"], d["people"], d["encrypted"], d["contained"])
    gdpr_notify = level != "Low"
    gdpr_individuals = level in ("High", "Critical")
    dl_gdpr = detected + timedelta(hours=72)
    f = lambda t: t.strftime("%d %b %Y, %H:%M")
    return f"""# PERSONAL DATA BREACH – INCIDENT REPORT
**Incident ID:** {d['incident_id']}      **Status:** {d['status']}      **Report version:** 1.0

## 1. Reporter & contacts
| Field | Detail |
|---|---|
| Organisation | {d['org']} |
| Reported by | {d['reporter']} |
| DPO / Grievance officer | {d['dpo']} |

## 2. Timeline
| Event | Date & time |
|---|---|
| Breach occurred (estimated) | {f(d['occurred_at'])} |
| **Detected / became aware** (clock starts) | **{f(detected)}** |
| GDPR 72-hour deadline (supervisory authority) | {f(dl_gdpr)} |
| DPDP initial intimation to Board | Without delay |
| DPDP detailed report to Board | {f(dl_gdpr)} (within 72 h, unless Board allows longer) |
| CERT-In report (cyber incident, 6 h direction) | {f(detected + timedelta(hours=6))} |

## 3. Nature of the breach
- **Type:** {d['btype']}
- **Description:** {d['description']}
- **Systems / assets affected:** {d['systems']}
- **Confidentiality / Integrity / Availability affected:** {', '.join(d['cia']) or 'Not yet known'}

## 4. Data involved
- **Categories:** {', '.join(d['categories']) or 'Unknown'}
- **Approx. number of individuals (Data Subjects / Data Principals):** {d['people']:,}
- **Data encrypted at time of breach:** {'Yes' if d['encrypted'] else 'No'}

## 5. Risk assessment
- **Risk score:** {score}/9 → **{level}**
- **Likely consequences:** {d['consequences']}

## 6. Containment & remediation
- **Actions taken:** {d['actions']}
- **Breach contained:** {'Yes' if d['contained'] else 'No – ongoing'}
- **Planned preventive measures:** {d['prevention']}

## 7. Notification decisions
| Obligation | Required? | Deadline / note |
|---|---|---|
| GDPR – Supervisory Authority (Art 33) | {'**Yes**' if gdpr_notify else 'Not required if unlikely to risk rights (document the reasoning)'} | by {f(dl_gdpr)} |
| GDPR – Data Subjects (Art 34) | {'**Yes** (high risk)' if gdpr_individuals else 'No'} | without undue delay, plain language |
| DPDP – Data Protection Board (Rule 7) | **Yes** (every personal data breach) | immediate + detailed within 72 h |
| DPDP – each affected Data Principal | **Yes** | without delay: what happened, consequences, mitigation, contact person |
| CERT-In (India) | {'**Yes**' if d['cyber'] else 'If it is a cyber incident'} | within 6 hours |
| Law-enforcement / sector regulator (RBI, IRDAI…) | {'Yes' if d['sector'] else 'Check sector rules'} | per sector rules |

## 8. Sign-off
| Role | Name | Signature / date |
|---|---|---|
| Incident Response Lead | | |
| Data Protection Officer | {d['dpo']} | |
| Senior management | | |

*Lessons learned (post-incident review): _______________________________*
"""
