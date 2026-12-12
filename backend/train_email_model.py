"""
Trains the phishing EMAIL model (TF-IDF + Logistic Regression).
Run with:  python backend\train_email_model.py dataset\\emails\\phishing_email.csv
"""

import json
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parent.parent
MODELS_FOLDER = ROOT / "models"

MAX_ROWS = 60000       # keeps training fast on a laptop
MAX_TEXT_CHARS = 5000  # long emails are cut after this many characters


def main():
    if len(sys.argv) < 2:
        print("Usage: python backend\\train_email_model.py dataset\\emails\\phishing_email.csv")
        sys.exit(1)

    csv_file = Path(sys.argv[1])
    if not csv_file.exists():
        print("File not found:", csv_file)
        sys.exit(1)

    print("Reading:", csv_file)
    data = pd.read_csv(csv_file, on_bad_lines="skip", encoding_errors="replace")

    if "text_combined" not in data.columns or "label" not in data.columns:
        print("Expected the columns text_combined and label.")
        print("Columns in your file:", list(data.columns))
        sys.exit(1)

    frame = pd.DataFrame({
        "text": data["text_combined"].fillna("").astype(str).str.slice(0, MAX_TEXT_CHARS),
        "label": pd.to_numeric(data["label"], errors="coerce"),
    }).dropna()
    frame["label"] = frame["label"].astype(int)
    frame = frame[frame["label"].isin([0, 1]) & (frame["text"].str.strip() != "")]

    # Remove duplicate emails, and emails that appear with two different labels.
    # The same email in both the training and test set would be data leakage.
    frame = frame.drop_duplicates(subset=["text", "label"])
    frame = frame.drop_duplicates(subset="text", keep=False)

    if len(frame) > MAX_ROWS:
        frame = frame.groupby("label", group_keys=False).sample(
            frac=MAX_ROWS / len(frame), random_state=42)

    print("\nRows used:", len(frame))
    print("Safe (0):", int((frame["label"] == 0).sum()),
          "| Phishing (1):", int((frame["label"] == 1).sum()))

    print("\nSample emails (label 1 should look like spam or phishing):")
    for label_value in (1, 0):
        for sample in frame[frame["label"] == label_value]["text"].head(2):
            print("  label", label_value, ":", sample[:140].replace("\n", " "))

    # Split BEFORE learning anything. The test set is never used for training.
    x_train, x_test, y_train, y_test = train_test_split(
        frame["text"], frame["label"], test_size=0.2,
        random_state=42, stratify=frame["label"])

    print("\nTraining the model (this can take a minute)...")
    model = Pipeline([
        ("tfidf", TfidfVectorizer(max_features=30000, ngram_range=(1, 2), min_df=3,
                                  sublinear_tf=True, strip_accents="unicode",
                                  stop_words="english")),
        ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced")),
    ])
    model.fit(x_train, y_train)

    predicted = model.predict(x_test)
    matrix = confusion_matrix(y_test, predicted)
    metrics = {
        "accuracy": round(accuracy_score(y_test, predicted), 4),
        "precision": round(precision_score(y_test, predicted, zero_division=0), 4),
        "recall": round(recall_score(y_test, predicted, zero_division=0), 4),
        "f1": round(f1_score(y_test, predicted, zero_division=0), 4),
        "confusion_matrix": matrix.tolist(),
        "train_rows": len(x_train),
        "test_rows": len(x_test),
        "dataset_file": csv_file.name,
    }

    print("\n===== RESULTS ON UNSEEN TEST DATA =====")
    print("Accuracy :", metrics["accuracy"])
    print("Precision:", metrics["precision"])
    print("Recall   :", metrics["recall"])
    print("F1-score :", metrics["f1"])
    print("\nConfusion matrix (rows = real, columns = predicted):")
    print("                 predicted safe   predicted phishing")
    print("real safe       ", matrix[0][0], "          ", matrix[0][1])
    print("real phishing   ", matrix[1][0], "          ", matrix[1][1])

    names = model.named_steps["tfidf"].get_feature_names_out()
    weights = model.named_steps["classifier"].coef_[0]
    order = weights.argsort()
    print("\nWords that push towards PHISHING:", [names[i] for i in order[-12:][::-1]])
    print("Words that push towards SAFE    :", [names[i] for i in order[:12]])

    MODELS_FOLDER.mkdir(exist_ok=True)
    joblib.dump({"model": model}, MODELS_FOLDER / "email_model.joblib")
    (MODELS_FOLDER / "email_metrics.json").write_text(json.dumps(metrics, indent=2))
    print("\nSaved: models\\email_model.joblib and models\\email_metrics.json")


if __name__ == "__main__":
    main()
