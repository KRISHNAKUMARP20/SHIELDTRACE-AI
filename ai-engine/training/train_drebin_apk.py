"""
SHIELDTRACE AI - Android APK Malware Classifier Training
Trains on ai-engine/data/raw/drebin-215-dataset-5560malware-9476-benign.csv
and saves weights to ai-engine/model_registry/drebin_apk_model.npz
"""

import os
import json
import numpy as np
import pandas as pd


def sigmoid(z):
    return 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))


def train():
    csv_path = os.path.join("ai-engine", "data", "raw", "drebin-215-dataset-5560malware-9476-benign.csv")
    df = pd.read_csv(csv_path, low_memory=False)
    feature_cols = [c for c in df.columns if c != "class"]

    for c in feature_cols:
        df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0.0)

    X = df[feature_cols].values.astype(np.float32)
    y = (df["class"].astype(str).str.strip().str.upper() == "S").astype(np.float32).values

    rng = np.random.default_rng(42)
    idx = rng.permutation(len(X))
    X, y = X[idx], y[idx]

    split = int(0.8 * len(X))
    X_train, X_val = X[:split], X[split:]
    y_train, y_val = y[:split], y[split:]

    w = np.zeros(X_train.shape[1], dtype=np.float32)
    b = np.float32(0.0)
    lr = 0.4

    for _ in range(300):
        preds = sigmoid(X_train @ w + b)
        err = preds - y_train
        w -= lr * (X_train.T @ err) / len(X_train)
        b -= lr * np.mean(err)

    val_preds = (sigmoid(X_val @ w + b) >= 0.5).astype(np.float32)
    acc = float(np.mean(val_preds == y_val))

    os.makedirs(os.path.join("ai-engine", "model_registry"), exist_ok=True)
    np.savez(
        os.path.join("ai-engine", "model_registry", "drebin_apk_model.npz"),
        w=w,
        b=b,
        features=np.array(feature_cols)
    )
    metrics = {"model": "drebin_apk_logreg", "samples": len(df), "features": len(feature_cols), "val_accuracy": round(acc, 4)}
    with open(os.path.join("ai-engine", "model_registry", "drebin_metrics.json"), "w") as f:
        json.dump(metrics, f, indent=2)

    print("Drebin APK model trained:", metrics)


if __name__ == "__main__":
    train()
