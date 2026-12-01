"""
SHIELDTRACE AI - Phishing URL Classifier Training (NumPy Logistic Regression)
Trains on ai-engine/data/raw/phishing_site_urls.csv and saves weights to
ai-engine/model_registry/phishing_model.npz
"""

import os
import re
import json
import numpy as np
import pandas as pd

SUSPICIOUS_TLDS = (".xyz", ".top", ".buzz", ".work", ".click", ".gq", ".cf", ".tk", ".ml")
IP_REGEX = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def extract_url_features(url: str) -> np.ndarray:
    u = str(url).lower().strip()
    length = len(u)
    dots = u.count(".")
    hyphens = u.count("-")
    slashes = u.count("/")
    at_sign = 1.0 if "@" in u else 0.0
    digits = sum(c.isdigit() for c in u)
    digit_ratio = digits / max(1, length)
    has_ip = 1.0 if IP_REGEX.search(u) else 0.0
    has_suspicious_tld = 1.0 if any(u.endswith(t) or (t + "/") in u for t in SUSPICIOUS_TLDS) else 0.0
    has_punycode = 1.0 if "xn--" in u else 0.0
    has_login_kw = 1.0 if any(k in u for k in ("login", "verify", "secure", "update", "account", "signin", "bank")) else 0.0
    return np.array([
        min(length / 100.0, 2.0),
        min(dots / 5.0, 2.0),
        min(hyphens / 5.0, 2.0),
        min(slashes / 6.0, 2.0),
        at_sign,
        digit_ratio,
        has_ip,
        has_suspicious_tld,
        has_punycode,
        has_login_kw,
    ], dtype=np.float32)


def sigmoid(z):
    return 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))


def train():
    csv_path = os.path.join("ai-engine", "data", "raw", "phishing_site_urls.csv")
    df = pd.read_csv(csv_path).dropna().sample(n=60000, random_state=42)

    X = np.vstack([extract_url_features(u) for u in df["URL"].values])
    y = (df["Label"].str.lower().str.strip() == "bad").astype(np.float32).values

    split = int(0.8 * len(X))
    X_train, X_val = X[:split], X[split:]
    y_train, y_val = y[:split], y[split:]

    w = np.zeros(X_train.shape[1], dtype=np.float32)
    b = np.float32(0.0)
    lr = 0.5

    for _ in range(250):
        preds = sigmoid(X_train @ w + b)
        err = preds - y_train
        w -= lr * (X_train.T @ err) / len(X_train)
        b -= lr * np.mean(err)

    val_preds = (sigmoid(X_val @ w + b) >= 0.5).astype(np.float32)
    acc = float(np.mean(val_preds == y_val))

    os.makedirs(os.path.join("ai-engine", "model_registry"), exist_ok=True)
    np.savez(os.path.join("ai-engine", "model_registry", "phishing_model.npz"), w=w, b=b)
    metrics = {"model": "phishing_url_logreg", "samples": len(df), "val_accuracy": round(acc, 4)}
    with open(os.path.join("ai-engine", "model_registry", "phishing_metrics.json"), "w") as f:
        json.dump(metrics, f, indent=2)

    print("Phishing model trained:", metrics)


if __name__ == "__main__":
    train()
