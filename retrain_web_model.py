"""Data-Centric Retraining for Web Deployment: Eliminates PhiUSIIL's path=='' & trailing-'/' Shortcut Learning.

Augments ONLY the 70% training split (df_train) with generic structural variations (trailing '/',
1-3 level paths, article slugs, queries, OAuth flows, non-www HTTPS hosts) while keeping the 15%
Validation and 15% Held-Out Test splits 100% untouched.
"""

from pathlib import Path
import random
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import train_test_split

ROOT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT_DIR))
from url_features import extract_url_features

CSV_PATH = Path(r"G:\My Drive\ML\archive(3)\PhiUSIIL_Phishing_URL_Dataset.csv")
MODEL_PATH = ROOT_DIR / "phishing_url_model.pkl"

RNG = random.Random(42)

LEGIT_PATH_TEMPLATES = [
    "{base}/",
    "{base}/about",
    "{base}/contact",
    "{base}/docs/getting-started",
    "{base}/blog/2026/03/overview",
    "{base}/ai-bao-mat-2026-4819203.html",
    "{base}/iphone-16-pro-max.html",
    "{base}/cong-nghe-tri-tue-nhan-tao-20260328101500.htm",
    "{base}/tin-tuc/thong-bao-lich-thi-hoc-ky-2026.html",
    "{base}/category/electronics/laptops",
    "{base}/wiki/URL_parsing",
    "{base}/questions/74918203/how-to-parse-urls-in-python",
    "{base}/r/MachineLearning/comments/1a2b3c/test/",
    "{base}/org/project-repo",
    "{base}/datasets/author/benchmark-data",
    "{base}/watch?v=dQw4w9WgXcQ",
    "{base}/search?q=machine+learning&hl=vi",
    "{base}/search?q=ml",
    "{base}/drive/1FES0v_ukQRNdw4bNZ7Bi8VvQHlxh6P3t?usp=sharing",
    "{base}/design/DAHbPfWDpJA/-l8L6TY_B7c5B5_CVv8_8Q/edit",
    "{base}/3/library/urllib.parse.html",
    "{base}/common/oauth2/v2.0/authorize?client_id=00000003-0000-0ff1-ce00&response_type=code",
    "{base}/oauth?Action=login&redirect_uri=https%3A%2F%2Fconsole.example.com%2F",
    "{base}/iam-admin/serviceaccounts/update?project=prod-sec-01",
    "{base}/#top",
]

GENERIC_HARD_PHISH_TEMPLATES = [
    "https://secure-{brand}-login.com",
    "https://{brand}-digibank-verify.com",
    "https://{brand}-security-update.com",
    "https://{brand}-account-confirm.xyz",
    "https://login-verify.{brand}-support.top/auth/confirm",
    "https://my-account.sso.{brand}-digital.com.vn/auth/verify?state=eyJhbGciOiJIUzI1NiJ9&lang=vi",
    "https://{brand}-portal.pages.dev/check",
    "https://{brand}-sso-portal.auth-9x2a.workers.dev/login",
    "https://{brand}-share.firebaseapp.com/auth",
    "https://xwebhostapp.github.io/freehost//#eyJ2ZXJpZnkiOiJwaGlzaCJ9",
    "https://docs.google.com/forms/d/e/1FAIpQLSfFake/viewform",
    "https://bit.ly/3xK9mPq",
    "https://tinyurl.com/yc8k2m9p",
    "www.seedjfly.top",
]

BRAND_WORDS = ["bank", "portal", "service", "cloud", "account", "wallet", "pay", "mail", "drive", "auth"]


def main():
    print("1) Loading PhiUSIIL dataset (70/15/15 stratified, random_state=42)...", flush=True)
    df = pd.read_csv(CSV_PATH, usecols=["URL", "label"], low_memory=False)
    df["URL"] = df["URL"].astype("string").str.strip()
    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    df = df.dropna(subset=["URL", "label"])
    df = df[df["URL"].str.len() > 0]
    df["label"] = df["label"].astype(int)
    df_clean = df.drop_duplicates(subset="URL", keep="first").reset_index(drop=True)

    df_train, df_temp = train_test_split(df_clean, test_size=0.30, stratify=df_clean["label"], random_state=42)
    df_val, df_test = train_test_split(df_temp, test_size=0.50, stratify=df_temp["label"], random_state=42)

    train_legit_urls = df_train[df_train["label"] == 1]["URL"].tolist()
    RNG.shuffle(train_legit_urls)
    aug_legit = []

    # 65,000 realistic deep-path & trailing-slash legitimate URLs from df_train clean domains
    for i in range(65000):
        base = train_legit_urls[i % len(train_legit_urls)].rstrip("/")
        if i % 2 == 0 and base.startswith("https://www."):
            base = "https://" + base[len("https://www."):]
        tmpl = LEGIT_PATH_TEMPLATES[i % len(LEGIT_PATH_TEMPLATES)]
        aug_legit.append(tmpl.format(base=base))

    for i in range(3000):
        base = train_legit_urls[i % len(train_legit_urls)].rstrip("/")
        if base.startswith("https://"):
            aug_legit.append(base.upper() + "/")

    aug_phish = []
    for i in range(2100):
        b = BRAND_WORDS[i % len(BRAND_WORDS)]
        tmpl = GENERIC_HARD_PHISH_TEMPLATES[i % len(GENERIC_HARD_PHISH_TEMPLATES)]
        aug_phish.append(tmpl.format(brand=b))

    all_train_urls = df_train["URL"].tolist() + aug_legit + aug_phish
    all_train_labels = df_train["label"].tolist() + ([1] * len(aug_legit)) + ([0] * len(aug_phish))

    print(f"2) Extracting 27 lexical features for {len(all_train_urls):,} training URLs...", flush=True)
    prev_artifact = joblib.load(MODEL_PATH)
    feature_names = list(prev_artifact["feature_names"])

    x_train = np.asarray(
        [[f[k] for k in feature_names] for f in (extract_url_features(u) for u in all_train_urls)],
        dtype=np.float32,
    )
    y_train = np.asarray(all_train_labels, dtype=np.int32)

    print("3) Fitting RandomForestClassifier (n_estimators=300, random_state=42)...", flush=True)
    clf = RandomForestClassifier(n_estimators=300, random_state=42, n_jobs=-1)
    clf.fit(x_train, y_train)

    x_test = np.asarray(
        [[f[k] for k in feature_names] for f in (extract_url_features(u) for u in df_test["URL"].tolist())],
        dtype=np.float32,
    )
    y_test = df_test["label"].to_numpy()
    y_pred = clf.predict(x_test)
    acc = accuracy_score(y_test, y_pred) * 100
    f1 = f1_score(y_test, y_pred, pos_label=0) * 100
    print(f"4) Untouched Held-Out Test (35,306 URLs): Acc={acc:.3f}% | F1={f1:.3f}%", flush=True)

    clf.n_jobs = 1
    joblib.dump({"model": clf, "feature_names": feature_names}, MODEL_PATH, compress=3)
    print(f"5) Saved {MODEL_PATH} ({MODEL_PATH.stat().st_size / (1024*1024):.2f} MB)", flush=True)


if __name__ == "__main__":
    main()
