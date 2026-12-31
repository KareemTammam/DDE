"""Train a column-level PII classifier using synthetic data.

Generates synthetic "column samples" (name + values) for PII and safe classes,
extracts features, trains a LogisticRegression model, and saves it to models/.
"""

from __future__ import annotations

import os
import random
import string
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from model import extract_features, features_to_frame

RANDOM_SEED = 42
random.seed(RANDOM_SEED)
np.random.seed(RANDOM_SEED)


# -----------------------------
# Synthetic data generators
# -----------------------------

FIRST_NAMES = ["Ahmed", "Mohamed", "Sara", "Mona", "Omar", "Ali", "Fatma", "Youssef", "Nour", "Hassan", "Laila", "Khaled", "Mariam", "John", "Jane", "Michael", "Emily", "David", "Anna", "Chris"]
LAST_NAMES = ["Hassan", "Ibrahim", "Ali", "Mahmoud", "Said", "Kamal", "Mostafa", "Adel", "Smith", "Johnson", "Brown", "Taylor", "Anderson", "Lee", "Martin"]
CITIES = ["Cairo", "Giza", "Alexandria", "Mansoura", "Tanta", "Aswan", "Luxor", "Dubai", "Riyadh", "London", "New York", "Berlin"]
STREETS = ["Nile St", "Tahrir Sq", "King Fahd Rd", "Oxford St", "Main St", "El Nasr Rd", "Corniche", "Airport Rd"]
DOMAINS = ["gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "company.com", "example.org", "proton.me"]
PRODUCTS = ["Laptop", "Phone", "Headphones", "Keyboard", "Mouse", "Monitor", "Desk", "Chair", "Backpack", "Bottle"]
CATEGORIES = ["Electronics", "Furniture", "Clothing", "Food", "Books", "Sports", "Toys", "Beauty"]
STATUSES = ["pending", "shipped", "delivered", "cancelled", "returned", "processing"]
COLORS = ["red", "blue", "green", "black", "white", "yellow", "gray", "orange"]


def _rand_digits(n: int) -> str:
    return "".join(random.choice(string.digits) for _ in range(n))


def _rand_hex(n: int) -> str:
    return "".join(random.choice("0123456789abcdef") for _ in range(n))


def _rand_token(n: int) -> str:
    chars = string.ascii_letters + string.digits + "-_"
    return "".join(random.choice(chars) for _ in range(n))


def gen_emails(k: int) -> List[str]:
    out = []
    for _ in range(k):
        fn = random.choice(FIRST_NAMES).lower()
        ln = random.choice(LAST_NAMES).lower()
        sep = random.choice([".", "_", "", ""])
        num = random.choice(["", "", str(random.randint(1, 999))])
        domain = random.choice(DOMAINS)
        out.append(f"{fn}{sep}{ln}{num}@{domain}")
    return out


def gen_phones(k: int) -> List[str]:
    out = []
    for _ in range(k):
        style = random.choice(["eg_local", "eg_intl", "intl", "us"])
        if style == "eg_local":
            prefix = random.choice(["010", "011", "012", "015"])
            out.append(prefix + _rand_digits(8))
        elif style == "eg_intl":
            prefix = random.choice(["+2010", "+2011", "+2012", "+2015"])
            out.append(prefix + _rand_digits(8))
        elif style == "intl":
            cc = random.choice(["+44", "+971", "+966", "+1", "+33", "+49"])
            rest = _rand_digits(random.randint(9, 10))
            sep = random.choice(["", " ", "-"])
            out.append(cc + sep + rest)
        else:
            out.append(f"+1-{random.randint(200,999)}-{random.randint(200,999)}-{random.randint(1000,9999)}")
    return out


def gen_names(k: int) -> List[str]:
    return [f"{random.choice(FIRST_NAMES)} {random.choice(LAST_NAMES)}" for _ in range(k)]


def gen_addresses(k: int) -> List[str]:
    return [f"{random.randint(1, 999)} {random.choice(STREETS)}, {random.choice(CITIES)}" for _ in range(k)]


def gen_nids(k: int) -> List[str]:
    out = []
    for _ in range(k):
        century = random.choice(["2", "3"])
        yy = f"{random.randint(60, 99):02d}" if century == "2" else f"{random.randint(0, 25):02d}"
        mm = f"{random.randint(1, 12):02d}"
        dd = f"{random.randint(1, 28):02d}"
        gov = f"{random.randint(1, 28):02d}"
        serial = _rand_digits(4)
        check = _rand_digits(1)
        out.append(century + yy + mm + dd + gov + serial + check)
    return out


def _luhn_make(prefix: str, length: int = 16) -> str:
    digits = [int(c) for c in prefix]
    while len(digits) < length - 1:
        digits.append(random.randint(0, 9))
    # compute check digit
    total = 0
    parity = (len(digits) + 1) % 2
    for i, d in enumerate(digits):
        x = d
        if i % 2 == parity:
            x *= 2
            if x > 9:
                x -= 9
        total += x
    check = (10 - (total % 10)) % 10
    digits.append(check)
    return "".join(str(d) for d in digits)


def gen_cards(k: int) -> List[str]:
    out = []
    for _ in range(k):
        prefix = random.choice(["4", "51", "52", "53", "54", "55", "34", "37"])
        num = _luhn_make(prefix, 16)
        style = random.choice(["plain", "spaces", "dashes"])
        if style == "spaces":
            num = " ".join([num[i:i+4] for i in range(0, 16, 4)])
        elif style == "dashes":
            num = "-".join([num[i:i+4] for i in range(0, 16, 4)])
        out.append(num)
    return out


def gen_ibans(k: int) -> List[str]:
    # simple synthetic IBAN-like (not all will pass mod97, but some will; we also include valid ones)
    countries = ["DE", "GB", "FR", "EG", "SA", "AE"]
    out = []
    for _ in range(k):
        cc = random.choice(countries)
        # make a plausible one (checksum not guaranteed) - good enough for training signals
        out.append(cc + f"{random.randint(10,99):02d}" + "".join(random.choice(string.ascii_uppercase + string.digits) for _ in range(18)))
    return out


def gen_secrets(k: int) -> List[str]:
    out = []
    for _ in range(k):
        kind = random.choice(["aws", "github", "stripe", "jwt", "generic", "kv"])
        if kind == "aws":
            out.append("AKIA" + "".join(random.choice(string.ascii_uppercase + string.digits) for _ in range(16)))
        elif kind == "github":
            out.append("ghp_" + _rand_token(36))
        elif kind == "stripe":
            out.append("sk_live_" + _rand_token(24))
        elif kind == "jwt":
            out.append("eyJ" + _rand_token(20) + ".eyJ" + _rand_token(30) + "." + _rand_token(22))
        elif kind == "kv":
            key = random.choice(["api_key", "token", "secret", "password"])
            out.append(f"{key}={_rand_token(random.randint(16, 32))}")
        else:
            out.append(_rand_token(random.randint(32, 48)))
    return out


def gen_ipv4(k: int) -> List[str]:
    return [f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}" for _ in range(k)]


def gen_ssn(k: int) -> List[str]:
    out = []
    for _ in range(k):
        a = random.randint(100, 899)
        if a == 666:
            a = 667
        b = random.randint(10, 99)
        c = random.randint(1000, 9999)
        out.append(f"{a:03d}-{b:02d}-{c:04d}")
    return out


# Safe generators

def gen_products(k: int) -> List[str]:
    return [random.choice(PRODUCTS) for _ in range(k)]


def gen_categories(k: int) -> List[str]:
    return [random.choice(CATEGORIES) for _ in range(k)]


def gen_prices(k: int) -> List[str]:
    return [f"{random.randint(1, 5000)}.{random.randint(0,99):02d}" for _ in range(k)]


def gen_quantities(k: int) -> List[str]:
    return [str(random.randint(0, 500)) for _ in range(k)]


def gen_dates(k: int) -> List[str]:
    out = []
    for _ in range(k):
        y = random.randint(2018, 2026)
        m = random.randint(1, 12)
        d = random.randint(1, 28)
        out.append(f"{y}-{m:02d}-{d:02d}")
    return out


def gen_statuses(k: int) -> List[str]:
    return [random.choice(STATUSES) for _ in range(k)]


def gen_colors(k: int) -> List[str]:
    return [random.choice(COLORS) for _ in range(k)]


def gen_ids(k: int) -> List[str]:
    # generic non-PII ids
    return [f"{random.randint(1000,999999)}" for _ in range(k)]


def gen_order_codes(k: int) -> List[str]:
    return [f"ORD-{random.randint(10000,99999)}" for _ in range(k)]


def gen_skus(k: int) -> List[str]:
    return [f"SKU-{random.choice(string.ascii_uppercase)}{random.randint(100,999)}" for _ in range(k)]


def gen_percentages(k: int) -> List[str]:
    return [f"{random.randint(0,100)}%" for _ in range(k)]


def gen_booleans(k: int) -> List[str]:
    return [random.choice(["true", "false", "0", "1", "yes", "no"]) for _ in range(k)]


def gen_city_names(k: int) -> List[str]:
    # city alone is borderline; in training we'll treat plain city column as safe-ish context
    # but address is PII. We'll include city as safe to avoid overflagging.
    return [random.choice(CITIES) for _ in range(k)]


def gen_company_names(k: int) -> List[str]:
    bases = ["Acme", "Globex", "Initech", "Umbrella", "Stark", "Wayne", "Nile", "Delta", "Orbit", "Vertex"]
    suffix = ["Inc", "LLC", "Ltd", "Group", "Co", "Corp"]
    return [f"{random.choice(bases)} {random.choice(suffix)}" for _ in range(k)]


def gen_notes(k: int) -> List[str]:
    notes = [
        "Customer requested fast shipping",
        "No issues reported",
        "Follow up next week",
        "Approved by manager",
        "Pending review",
        "Delivered successfully",
        "Refund processed",
        "Out of stock",
        "Quality checked",
        "Awaiting confirmation",
    ]
    return [random.choice(notes) for _ in range(k)]


# -----------------------------
# Build training dataset
# -----------------------------

PII_SPECS: List[Tuple[List[str], Any, str]] = [
    (["email", "email_address", "user_email", "customer_email", "contact_email", "mail", "e_mail"], gen_emails, "pii"),
    (["phone", "phone_number", "mobile", "mobile_number", "tel", "contact_number", "cell_phone", "whatsapp"], gen_phones, "pii"),
    (["full_name", "customer_name", "name", "first_name", "last_name", "client_name", "employee_name"], gen_names, "pii"),
    (["address", "street_address", "home_address", "shipping_address", "billing_address", "addr"], gen_addresses, "pii"),
    (["national_id", "nid", "ssn", "id_number", "passport_number", "identity_no"], gen_nids, "pii"),
    (["national_id", "ssn_number", "social_security_number"], gen_ssn, "pii"),
    (["credit_card", "card_number", "cc_number", "pan", "payment_card"], gen_cards, "pii"),
    (["iban", "bank_account", "account_number_iban"], gen_ibans, "pii"),
    (["api_key", "secret", "token", "access_token", "password", "api_secret", "private_key"], gen_secrets, "pii"),
    (["ip_address", "ip", "client_ip", "ipv4"], gen_ipv4, "pii"),
    # ambiguous / obfuscated names but PII content
    (["col1", "col_a", "field_3", "value", "data_1", "x1", "attr_5"], gen_emails, "pii"),
    (["col2", "field7", "info", "c2", "v2"], gen_phones, "pii"),
    (["col3", "a", "b", "c", "misc"], gen_cards, "pii"),
    (["c1", "x", "data", "val"], gen_secrets, "pii"),
]

SAFE_SPECS: List[Tuple[List[str], Any, str]] = [
    (["product", "product_name", "item", "item_name"], gen_products, "safe"),
    (["category", "product_category", "type"], gen_categories, "safe"),
    (["price", "unit_price", "amount", "total", "cost"], gen_prices, "safe"),
    (["quantity", "qty", "stock", "units", "count"], gen_quantities, "safe"),
    (["order_date", "created_at", "updated_at", "date", "ship_date"], gen_dates, "safe"),
    (["status", "order_status", "payment_status"], gen_statuses, "safe"),
    (["color", "colour"], gen_colors, "safe"),
    (["id", "order_id", "product_id", "row_id", "index"], gen_ids, "safe"),
    (["order_code", "reference", "ref_code"], gen_order_codes, "safe"),
    (["sku", "product_code", "item_code"], gen_skus, "safe"),
    (["discount", "tax_rate", "rate", "percentage"], gen_percentages, "safe"),
    (["is_active", "enabled", "flag", "opt_in"], gen_booleans, "safe"),
    (["city", "country", "region"], gen_city_names, "safe"),
    (["company", "vendor", "supplier", "brand"], gen_company_names, "safe"),
    (["notes", "comment", "description", "remarks"], gen_notes, "safe"),
]


def make_dataset(samples_per_spec: int = 60, values_per_column: int = 80) -> Tuple[List[Dict[str, float]], List[int], List[str]]:
    X: List[Dict[str, float]] = []
    y: List[int] = []
    names: List[str] = []

    def add_specs(specs, label: int):
        for col_names, generator, _ in specs:
            for _ in range(samples_per_spec):
                col_name = random.choice(col_names)
                # sometimes mangle name to simulate messy schemas
                if random.random() < 0.2:
                    col_name = col_name.upper()
                if random.random() < 0.1:
                    col_name = col_name.replace("_", " ")
                n_vals = random.randint(max(20, values_per_column // 2), values_per_column)
                values = generator(n_vals)
                # add a bit of noise/missingness
                if random.random() < 0.3:
                    for i in range(random.randint(1, max(1, n_vals // 10))):
                        values[random.randrange(len(values))] = ""
                feats = extract_features(col_name, values)
                X.append(feats)
                y.append(label)
                names.append(col_name)

    add_specs(PII_SPECS, 1)
    add_specs(SAFE_SPECS, 0)

    # Add some hard negatives: numeric-looking IDs/numbers that are not PII
    for _ in range(120):
        col_name = random.choice(["transaction_id", "invoice_no", "amount_cents", "zip_code", "year", "code", "serial"])
        if col_name in ("zip_code", "year", "amount_cents", "serial"):
            vals = [str(random.randint(10000, 99999)) for _ in range(60)]
        else:
            vals = [str(random.randint(100000, 9999999)) for _ in range(60)]
        X.append(extract_features(col_name, vals))
        y.append(0)
        names.append(col_name)

    return X, y, names


def train_and_save(model_path: str) -> Dict[str, Any]:
    X_dicts, y, _ = make_dataset(samples_per_spec=70, values_per_column=80)
    X = features_to_frame(X_dicts)
    y_arr = np.array(y)

    X_train, X_test, y_train, y_test = train_test_split(X, y_arr, test_size=0.2, random_state=RANDOM_SEED, stratify=y_arr)

    pipe = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=2000, class_weight="balanced", C=2.0, random_state=RANDOM_SEED)),
    ])
    pipe.fit(X_train, y_train)

    preds = pipe.predict(X_test)
    report = classification_report(y_test, preds, target_names=["safe", "pii"], output_dict=True)
    print(classification_report(y_test, preds, target_names=["safe", "pii"]))

    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    bundle = {
        "pipeline": pipe,
        "feature_columns": list(X.columns),
        "version": "1.0",
        "model_type": "LogisticRegression+StandardScaler",
    }
    joblib.dump(bundle, model_path)
    print(f"Saved model to: {model_path}")
    return report


if __name__ == "__main__":
    out_path = os.path.join(os.path.dirname(__file__), "models", "pii_column_model.joblib")
    train_and_save(out_path)
