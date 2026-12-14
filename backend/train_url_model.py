"""
Trains the phishing URL model and saves it to the models folder.
Run with:  python backend\train_url_model.py
"""

import json
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from url_features import FEATURE_NAMES, features_as_list

# ===== SETTINGS =====
ROOT = Path(__file__).resolve().parent.parent
DATASET_FOLDER = ROOT / "dataset"
MODELS_FOLDER = ROOT / "models"

# Use at most this many rows so training stays fast on a normal laptop
MAX_ROWS = 100000

# Only needed if your labels are numbers (0 and 1). Some datasets use
# 1 = phishing, others use 1 = legitimate. The script tells you if you must set it.
PHISHING_LABEL_VALUE = None

URL_COLUMN_NAMES = ["url", "urls", "link"]
LABEL_COLUMN_NAMES = ["label", "status", "result", "type", "class", "target"]

BAD_WORDS = {"bad", "phishing", "malicious", "malware", "defacement"}
GOOD_WORDS = {"good", "legitimate", "benign", "safe"}


def find_csv_file():
    """Use the file given on the command line, or the only CSV in dataset/."""
    if len(sys.argv) > 1:
        return Path(sys.argv[1])
    files = sorted(DATASET_FOLDER.glob("*.csv"))
    if len(files) == 1:
        return files[0]
    print("Put exactly ONE .csv file in the dataset folder, or run:")
    print("   python backend\\train_url_model.py dataset\\YOUR_FILE.csv")
    print("CSV files found:", [file.name for file in files])
    sys.exit(1)


def find_column(columns, wanted_names):
    """Find a column by name, ignoring upper and lower case."""
    lookup = {column.strip().lower(): column for column in columns}
    for name in wanted_names:
        if name in lookup:
            return lookup[name]
    return None


def convert_labels(series):
    """Turn the dataset labels into 1 (phishing) and 0 (safe)."""
    numeric = pd.to_numeric(series, errors="coerce")

    # Case 1: the labels are numbers
    if numeric.notna().all():
        if PHISHING_LABEL_VALUE is None:
            print("\nYour labels are numbers. I cannot know which number means phishing.")
            print("Label counts in your file:")
            print(series.value_counts())
            print("\nCheck the dataset description on Kaggle, then set")
            print("PHISHING_LABEL_VALUE at the top of this file to 0 or 1, and run again.")
            sys.exit(1)
        return (numeric == PHISHING_LABEL_VALUE).astype(int)

    # Case 2: the labels are words
    words = series.astype(str).str.strip().str.lower()
    result = pd.Series(-1, index=series.index)
    result[words.isin(BAD_WORDS)] = 1
    result[words.isin(GOOD_WORDS)] = 0

    unknown = (result == -1).sum()
    if unknown:
        print("Skipping", unknown, "rows with unknown labels:",
              sorted(set(words[result == -1]))[:10])
    return result


def main():
    csv_file = find_csv_file()
    print("Reading:", csv_file)
    data = pd.read_csv(csv_file, on_bad_lines="skip")

    url_column = find_column(data.columns, URL_COLUMN_NAMES)
    label_column = find_column(data.columns, LABEL_COLUMN_NAMES)
    if url_column is None or label_column is None:
        print("Could not find the URL and label columns.")
        print("Columns in your file:", list(data.columns))
        print("Send me this line and I will fix the script.")
        sys.exit(1)
    print("URL column:", url_column, "| Label column:", label_column)

    data = data[[url_column, label_column]].dropna()
    data.columns = ["url", "label"]
    data["url"] = data["url"].astype(str).str.strip()
    data["label"] = convert_labels(data["label"])
    data = data[data["label"] != -1]

    # Remove duplicates, and URLs that appear with two different labels.
    # Duplicates in both train and test sets would be data leakage.
    data = data.drop_duplicates(subset=["url", "label"])
    data = data.drop_duplicates(subset="url", keep=False)

    if len(data) > MAX_ROWS:
        fraction = MAX_ROWS / len(data)
        data = data.groupby("label", group_keys=False).sample(frac=fraction, random_state=42)

    print("\nRows used:", len(data))
    print("Safe (0):", int((data["label"] == 0).sum()),
          "| Phishing (1):", int((data["label"] == 1).sum()))

    if data["label"].nunique() < 2:
        print("The data has only one class. Check the label settings.")
        sys.exit(1)

    print("\nExtracting features (this can take a minute)...")
    features = pd.DataFrame(
        [features_as_list(url) for url in data["url"]],
        columns=FEATURE_NAMES,
    )
    labels = data["label"].to_numpy()

    # Split BEFORE training. The test set is never used for learning.
    x_train, x_test, y_train, y_test = train_test_split(
        features, labels, test_size=0.2, random_state=42, stratify=labels
    )

    print("Training the Random Forest model...")
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_leaf=3,
        class_weight="balanced",
        n_jobs=-1,
        random_state=42,
    )
    model.fit(x_train, y_train)

    # Evaluate on data the model has never seen
    predicted = model.predict(x_test)
    matrix = confusion_matrix(y_test, predicted)
    metrics = {
        "accuracy": round(accuracy_score(y_test, predicted), 4),
        "precision": round(precision_score(y_test, predicted, zero_division=0), 4),
        "recall": round(recall_score(y_test, predicted, zero_division=0), 4),
        "f1": round(f1_score(y_test, predicted, zero_division=0), 4),
        "confusion_matrix": matrix.tolist(),
        "train_rows": len(x_train),
        "test_rows": (len(x_test)),
        "dataset_file": csv_file.name,
    }

    print("\n===== RESULTS ON UNSEEN TEST DATA =====")
    print("Accuracy :", metrics["accuracy"])
    print("Precision:", metrics["precision"], "(of URLs flagged phishing, how many really were)")
    print("Recall   :", metrics["recall"], "(of real phishing URLs, how many we caught)")
    print("F1-score :", metrics["f1"])
    print("\nConfusion matrix (rows = real, columns = predicted):")
    print("                 predicted safe   predicted phishing")
    print("real safe       ", matrix[0][0], "          ", matrix[0][1])
    print("real phishing   ", matrix[1][0], "          ", matrix[1][1])
    print("\n", classification_report(
        y_test, predicted, target_names=["safe", "phishing"], zero_division=0))

    print("Most important features:")
    importance = sorted(
        zip(FEATURE_NAMES, model.feature_importances_), key=lambda pair: -pair[1]
    )
    for name, value in importance[:10]:
        print("  ", name, round(float(value), 3))

    # Save the model and the results
    MODELS_FOLDER.mkdir(exist_ok=True)
    joblib.dump(
        {"model": model, "feature_names": FEATURE_NAMES},
        MODELS_FOLDER / "url_model.joblib",
        compress=3,
        compress=3,
    )
    (MODELS_FOLDER / "url_metrics.json").write_text(json.dumps(metrics, indent=2))
    print("\nSaved: models\\url_model.joblib and models\\url_metrics.json")


if __name__ == "__main__":
    main()