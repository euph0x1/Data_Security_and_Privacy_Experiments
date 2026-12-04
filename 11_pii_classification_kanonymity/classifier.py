"""Part (a): classify data TYPE (structured/semi/unstructured), STATE (in-transit/at-rest/in-use) and find PII."""
import io, json, os, re, tempfile, hashlib
import pandas as pd
from cryptography.fernet import Fernet

# ---------------------------------------------------------------- PII patterns (name -> regex, category)
PATTERNS = {
    "EMAIL": (r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b", "DIRECT"),
    "PAN": (r"\b[A-Z]{5}\d{4}[A-Z]\b", "DIRECT"),
    "PHONE": (r"(?<!\d)(?:\+91[ -]?)?[6-9]\d{4}[ -]?\d{5}(?!\d)", "DIRECT"),
    "CREDIT_CARD": (r"\b(?:\d{4}[ -]?){3}\d{4}\b", "DIRECT"),
    "AADHAAR": (r"\b[2-9]\d{3}[ -]\d{4}[ -]\d{4}\b", "DIRECT"),
    "IP_ADDRESS": (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "DIRECT"),
    "DATE_OF_BIRTH/DATE": (r"\b(?:\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4})\b", "QUASI"),
    "PINCODE": (r"(?i)(?:pin(?:code)?|zip)[:\s-]*([1-9]\d{5})\b", "QUASI"),
    "PERSON_NAME": (r"\b(?:Mr|Mrs|Ms|Dr|Patient)\.?:?\s+[A-Z][a-z]+(?:\s[A-Z][a-z]+)?", "DIRECT"),
}
CAT_LABEL = {"DIRECT": "Direct identifier", "QUASI": "Quasi-identifier", "SENSITIVE": "Sensitive attribute",
             "EMBEDDED": "Embedded PII (free text)", "NONE": "Non-PII"}
CAT_COLOR = {"DIRECT": "#ffb3b3", "QUASI": "#ffd59e", "SENSITIVE": "#d9c2ff", "EMBEDDED": "#ffe08a", "NONE": "#ffffff"}


def luhn_ok(s: str) -> bool:
    d = [int(c) for c in re.sub(r"\D", "", s)][::-1]
    return len(d) >= 13 and sum(x if i % 2 == 0 else (x * 2 - 9 if x * 2 > 9 else x * 2) for i, x in enumerate(d)) % 10 == 0


def find_pii(text: str):
    """Return non-overlapping matches [(start, end, type, category, value)] – earlier patterns win overlaps."""
    cands = []
    for prio, (name, (rx, cat)) in enumerate(PATTERNS.items()):
        for m in re.finditer(rx, text):
            g = 1 if m.groups() else 0
            if name == "CREDIT_CARD" and not luhn_ok(m.group(0)): continue
            if name == "IP_ADDRESS" and any(int(x) > 255 for x in m.group(0).split(".")): continue
            cands.append((prio, m.start(g), m.end(g), name, cat, m.group(g)))
    taken, out = [], []
    for prio, s, e, name, cat, val in sorted(cands, key=lambda c: (c[0], -(c[2] - c[1]))):
        if all(e <= ts or s >= te for ts, te in taken):
            taken.append((s, e)); out.append((s, e, name, cat, val))
    return sorted(out)


def highlight_html(text: str) -> str:
    import html
    out, pos = [], 0
    for s, e, name, cat, val in find_pii(text):
        out.append(html.escape(text[pos:s]))
        out.append(f'<mark style="background:{CAT_COLOR[cat]};color:#000;padding:1px 3px;border-radius:3px" '
                   f'title="{name}">{html.escape(val)}<sup style="font-size:9px"> {name}</sup></mark>')
        pos = e
    out.append(html.escape(text[pos:]))
    return '<div style="white-space:pre-wrap;line-height:1.9;font-family:monospace">' + "".join(out) + "</div>"


# ---------------------------------------------------------------- data TYPE
def detect_structure(obj) -> str:
    """Structured (tabular) / Semi-structured (JSON/XML-like) / Unstructured (free text)."""
    if isinstance(obj, pd.DataFrame): return "Structured"
    if isinstance(obj, (dict, list)): return "Semi-structured"
    s = str(obj).strip()
    try:
        json.loads(s); return "Semi-structured"
    except Exception: pass
    if s.startswith("<") and s.endswith(">"): return "Semi-structured"
    if len(s.splitlines()) > 1 and len(set(l.count(",") for l in s.splitlines()[:5])) == 1 and s.count(",") > 3:
        return "Structured"
    return "Unstructured"


def is_free_text(series: pd.Series) -> bool:
    s = series.dropna().astype(str).head(100)
    return len(s) > 0 and s.str.len().mean() > 50 and s.str.split().str.len().mean() >= 8


# ---------------------------------------------------------------- column classification
NAME_HINTS = [
    (r"e-?mail", "EMAIL", "DIRECT"), (r"phone|mobile|contact_?no", "PHONE", "DIRECT"),
    (r"aadhaar|aadhar|uid", "AADHAAR", "DIRECT"), (r"(^|_)pan($|_)", "PAN", "DIRECT"),
    (r"name", "PERSON_NAME", "DIRECT"), (r"patient_?id|(^|_)id$|mrn", "UNIQUE_ID", "DIRECT"),
    (r"dob|birth", "DATE_OF_BIRTH", "QUASI"), (r"^age", "AGE", "QUASI"), (r"gender|sex", "GENDER", "QUASI"),
    (r"pin|zip|postal", "PINCODE", "QUASI"), (r"city|district|location", "LOCATION", "QUASI"),
    (r"date", "DATE", "QUASI"), (r"diagnos|disease|condition|treatment|medicat", "HEALTH_DATA", "SENSITIVE"),
    (r"bill|salary|income|amount|balance", "FINANCIAL_DATA", "SENSITIVE"),
]


def classify_columns(df: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for c in df.columns:
        vals = df[c].dropna().astype(str).head(200)
        free = is_free_text(df[c])
        hint = next(((t, cat) for rx, t, cat in NAME_HINTS if re.search(rx, c.lower())), None)
        content = None
        if not free and len(vals):
            for name, (rx, cat) in PATTERNS.items():
                if name in ("PINCODE", "PERSON_NAME"): continue
                frac = vals.map(lambda v: bool(re.fullmatch(rx, v.strip()))).mean()
                if frac >= 0.6: content = (name, cat); break
        embedded = 0
        if free:
            embedded = sum(len(find_pii(v)) for v in vals)
        if free and embedded:
            t, cat, conf = "FREE_TEXT_WITH_PII", "EMBEDDED", f"High: {embedded} PII hits found by regex scan"
        elif free:
            t, cat, conf = "FREE_TEXT", "NONE", "Medium: no PII pattern found"
        elif content and hint: t, cat, conf = content[0], content[1], "High: name + content agree"
        elif content: t, cat, conf = content[0], content[1], "Medium: content pattern only"
        elif hint: t, cat, conf = hint[0], hint[1], "Medium: column-name hint only"
        else: t, cat, conf = "-", "NONE", "Low"
        rows.append({"column": c, "structure": "Unstructured text" if free else "Structured field",
                     "detected_type": t, "category": cat, "classification": CAT_LABEL[cat],
                     "is_pii": cat != "NONE", "confidence": conf, "example": str(vals.iloc[0])[:45] if len(vals) else ""})
    return pd.DataFrame(rows)


# ---------------------------------------------------------------- data STATE
STATE_RULES = [
    ("In-transit", ["https", "http", "api", "email", "smtp", "ftp", "sftp", "network", "upload", "download",
                    "kafka", "queue", "vpn", "wifi", "webhook", "socket"]),
    ("In-use", ["ram", "memory", "dataframe", "excel", "spreadsheet", "cache", "query result", "analytics",
                "screen", "jupyter", "dashboard", "print", "application server"]),
    ("At-rest", ["disk", "database", "db", "backup", "s3", "bucket", "usb", "tape", "archive", "file server",
                 "warehouse", "laptop", "nas", "ssd", "csv file"]),
]
STATE_INFO = {
    "At-rest": ("Stored on a medium and not moving or being processed.",
                "Disk/volume encryption (AES-256), DB encryption (TDE), key management/HSM, access control, encrypted backups"),
    "In-transit": ("Moving across a network between systems.",
                   "TLS 1.2/1.3, VPN, SFTP, signed & encrypted email, certificate validation"),
    "In-use": ("Loaded in memory / being read or processed by an application or person.",
               "Role-based access, masking/tokenisation, least privilege, screen & session controls, audit logs, confidential computing"),
}
ASSETS = [("Patient master table", "PostgreSQL database"), ("Nightly backup", "S3 bucket archive"),
          ("Lab report PDF", "Email attachment over SMTP"), ("Billing API payload", "HTTPS API call to insurer"),
          ("Analyst working copy", "Pandas DataFrame in RAM"), ("Quarterly report", "Excel spreadsheet open on screen"),
          ("Exported CSV", "USB drive"), ("Doctor notes sync", "Mobile app over WiFi")]


def classify_state(location: str) -> str:
    l = location.lower()
    for state, kws in STATE_RULES:
        if any(re.search(rf"\b{re.escape(k)}\b", l) for k in kws): return state
    return "Unknown"


def state_demo(df: pd.DataFrame) -> dict:
    """Make the three states concrete with real measurements."""
    csv = df.to_csv(index=False).encode()
    path = os.path.join(tempfile.gettempdir(), "q9_patients_demo.csv")
    open(path, "wb").write(csv)
    f = Fernet(Fernet.generate_key())
    payload = df.head(3).to_json(orient="records").encode()
    return {"path": path, "file_bytes": len(csv), "sha256": hashlib.sha256(csv).hexdigest(),
            "at_rest_encrypted_sample": f.encrypt(csv[:60]).decode()[:80], "plain_sample": csv[:60].decode(errors="ignore"),
            "memory_bytes": int(df.memory_usage(deep=True).sum()), "payload": payload[:120].decode(),
            "payload_encrypted": f.encrypt(payload).decode()[:80]}
