"""Synthetic healthcare dataset (100% fake) + sample unstructured / semi-structured artefacts."""
import random
from datetime import date, timedelta
import pandas as pd

FIRST = ["Aarav", "Vivaan", "Aditya", "Rohan", "Kiran", "Priya", "Ananya", "Diya", "Meera", "Sneha",
         "Arjun", "Rahul", "Neha", "Pooja", "Suresh", "Ramesh", "Lakshmi", "Divya", "Karthik", "Isha"]
LAST = ["Sharma", "Reddy", "Nair", "Iyer", "Gowda", "Patel", "Singh", "Kumar", "Rao", "Menon", "Das", "Joshi"]
CITIES = {"Bengaluru": range(560001, 560005), "Mysuru": range(570001, 570004), "Chennai": range(600001, 600005),
          "Mumbai": range(400001, 400005), "Hyderabad": range(500001, 500005)}
DIAG = ["Diabetes", "Hypertension", "Asthma", "Heart Disease", "Cancer", "Depression", "Arthritis", "Flu", "Thyroid Disorder"]
NOTE_TPL = [
    "Patient {n} reported symptoms of {d}. Contact on {p} or {e}. Follow-up in 2 weeks.",
    "Dr. Rao reviewed {n}. Diagnosis: {d}. Aadhaar {a} verified at reception.",
    "Discharge summary for {n}: stable, {d} under control. Call {p} for appointment.",
]


def make_dataset(n=400, seed=42) -> pd.DataFrame:
    rnd, rows = random.Random(seed), []
    for i in range(1, n + 1):
        name = f"{rnd.choice(FIRST)} {rnd.choice(LAST)}"
        age = int(min(90, max(18, rnd.gauss(46, 17))))
        city = rnd.choice(list(CITIES)); pin = rnd.choice(list(CITIES[city]))
        dob = date(2026 - age, rnd.randint(1, 12), rnd.randint(1, 28))
        phone = f"+91 {rnd.choice('6789')}{rnd.randint(1000, 9999)} {rnd.randint(10000, 99999)}"
        email = f"{name.lower().replace(' ', '.')}{rnd.randint(1, 99)}@example.com"
        aad = f"{rnd.randint(2000, 9999)} {rnd.randint(1000, 9999)} {rnd.randint(1000, 9999)}"
        diag = rnd.choice(DIAG)
        note = rnd.choice(NOTE_TPL).format(n=name, d=diag, p=phone, e=email, a=aad)
        rows.append({"patient_id": f"P{i:04d}", "full_name": name, "email": email, "phone": phone, "aadhaar": aad,
                     "dob": dob.isoformat(), "age": age, "gender": rnd.choice(["Male", "Female"]),
                     "pincode": str(pin), "city": city, "diagnosis": diag,
                     "admission_date": (date(2026, 1, 1) + timedelta(days=rnd.randint(0, 250))).isoformat(),
                     "bill_amount": round(rnd.uniform(2000, 250000), 2), "doctor_notes": note})
    return pd.DataFrame(rows)


SAMPLE_TEXT = """From: reception@citycare.example
Subject: Referral for Mr. Ramesh Gowda

Dear Dr. Menon, please see Mr. Ramesh Gowda (DOB 1975-03-14), PIN 560034, for chronic hypertension.
He can be reached at +91 98450 12345 or ramesh.gowda@mail.example. Aadhaar: 4821 7733 9015, PAN: ABCPG1234K.
Insurance premium was paid with card 4111 1111 1111 1111. Last login from IP 192.168.10.45.
Patient: Sneha Iyer called on 12/08/2026 asking for her reports; mobile 9812345678."""
