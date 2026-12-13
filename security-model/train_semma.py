import os, re, json, joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, classification_report, confusion_matrix

class SyntacticSecurityFeatures(BaseEstimator, TransformerMixin):
    PATTERNS = [
        r"(SELECT|INSERT|UPDATE|DELETE).*(\+|%s|\$\{|\{)",
        r"(shell\s*=\s*True|os\.system|subprocess\.Popen|exec\(|eval\()",
        r"(SECRET|PASSWORD|API_KEY|TOKEN)\s*=\s*['\"][^'\"]+['\"]",
        r"(md5|sha1|verify\s*=\s*False|ssl\.enabled\s*=\s*false)",
        r"(verify_signature['\"]?\s*:\s*False|jwt\.decode\()",
        r"(allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\])",
        r"(pickle\.loads|yaml\.load\(|unserialize\(|XMLParser)",
        r"(requests\.(get|post)|axios\.get|urllib\.request|curl_exec)",
        r"(USER\s+root|DEBUG\s*=\s*True|0\.0\.0\.0|include:\s*'\*')"
    ]
    def fit(self, X, y=None): return self
    def transform(self, X):
        rows = []
        for code in X:
            t = str(code)
            r = [len(t), t.count("\n") + 1, t.count("{") + t.count("}"), t.count("$") + t.count("%")]
            r.extend(1.0 if re.search(p, t, re.IGNORECASE) else 0.0 for p in self.PATTERNS)
            rows.append(r)
        return np.array(rows, dtype=float)

def main():
    os.makedirs("security-model/reports", exist_ok=True)
    os.makedirs("security-model/model", exist_ok=True)

    # 1. SAMPLE (70% Train / 15% Val / 15% Test)
    df = pd.read_csv("security-model/data/vulnerabilities_dataset.csv")
    X_train, X_tmp, y_train, y_tmp = train_test_split(df["code_snippet"], df["target_label"], test_size=0.30, random_state=42, stratify=df["target_label"])
    X_val, X_test, y_val, y_test = train_test_split(X_tmp, y_tmp, test_size=0.50, random_state=42, stratify=y_tmp)
    print(f"=== FASE 1 (SAMPLE) === Train: {len(X_train)} | Val: {len(X_val)} | Test: {len(X_test)}")

    # 2. EXPLORE (Gráficos exploratorios)
    plt.figure(figsize=(9, 4))
    df["owasp_top10_2025"].value_counts().plot(kind="bar", color="#1f77b4")
    plt.title("Distribucion OWASP Top 10:2025")
    plt.xticks(rotation=30, ha="right")
    plt.tight_layout()
    plt.savefig("security-model/reports/explore_owasp2025.png", dpi=150)
    plt.close()

    fig, ax = plt.subplots(1, 2, figsize=(10, 4))
    df["is_vulnerable"].map({0: "SAFE", 1: "VULNERABLE"}).value_counts().plot(kind="bar", ax=ax[0], color=["#2ca02c", "#d62728"])
    ax[0].set_title("SAFE vs VULNERABLE")
    df["language"].value_counts().plot(kind="bar", ax=ax[1], color="#9467bd")
    ax[1].set_title("Distribucion por Lenguaje")
    plt.tight_layout()
    plt.savefig("security-model/reports/explore_summary.png", dpi=150)
    plt.close()
    print("=== FASE 2 (EXPLORE) === Graficos guardados en security-model/reports/")

    # 3. MODIFY + 4. MODEL (Comparación de 3 algoritmos supervisados)
    print("=== FASE 3 & 4 (MODIFY & MODEL) ===")
    models = {
        "RandomForest": RandomForestClassifier(n_estimators=250, random_state=42),
        "CalibratedSVM": CalibratedClassifierCV(LinearSVC(C=1.0, random_state=42), cv=3),
        "LogisticRegression": LogisticRegression(max_iter=1000, C=2.0, random_state=42)
    }
    trained, comp = {}, []
    for name, clf in models.items():
        feats = FeatureUnion([
            ("tfidf_char", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4), max_features=3500)),
            ("tfidf_word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), max_features=2000)),
            ("syntactic", Pipeline([("ext", SyntacticSecurityFeatures()), ("sc", StandardScaler())]))
        ])
        pipe = Pipeline([("features", feats), ("clf", clf)])
        pipe.fit(X_train, y_train)
        pred = pipe.predict(X_val)
        acc = accuracy_score(y_val, pred)
        f1m = f1_score(y_val, pred, average="macro", zero_division=0)
        trained[name] = pipe
        comp.append({"algorithm": name, "val_accuracy": round(acc, 4), "val_f1_macro": round(f1m, 4)})
        print(f"  {name:20s} -> Val Accuracy: {acc:.4f} | Val F1-Macro: {f1m:.4f}")

    best_name = max(comp, key=lambda x: x["val_f1_macro"])["algorithm"]
    best_pipe = trained[best_name]
    print(f"\nModelo ganador seleccionado: {best_name}")

    # 5. ASSESS (Evaluación final en Test y serialización)
    print("\n=== FASE 5 (ASSESS) ===")
    y_pred = best_pipe.predict(X_test)
    metrics = {
        "best_model": best_name,
        "test_accuracy": round(accuracy_score(y_test, y_pred), 4),
        "test_precision_macro": round(precision_score(y_test, y_pred, average="macro", zero_division=0), 4),
        "test_recall_macro": round(recall_score(y_test, y_pred, average="macro", zero_division=0), 4),
        "test_f1_macro": round(f1_score(y_test, y_pred, average="macro", zero_division=0), 4),
        "comparison": comp
    }
    print(f"Test Accuracy: {metrics['test_accuracy']} | Precision: {metrics['test_precision_macro']} | Recall: {metrics['test_recall_macro']} | F1-Macro: {metrics['test_f1_macro']}")
    print("\nReporte por categoria:\n", classification_report(y_test, y_pred, zero_division=0))

    labels = sorted(df["target_label"].unique())
    cm = confusion_matrix(y_test, y_pred, labels=labels)
    plt.figure(figsize=(9, 7))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", xticklabels=labels, yticklabels=labels)
    plt.title(f"Matriz de Confusion - {best_name}")
    plt.xticks(rotation=40, ha="right")
    plt.tight_layout()
    plt.savefig("security-model/reports/assess_confusion_matrix.png", dpi=150)
    plt.close()

    catalog = df[["target_label", "owasp_top10_2025", "owasp_api_2023", "cwe_id", "severity", "description", "mitigation"]].drop_duplicates("target_label").set_index("target_label").to_dict("index")
    joblib.dump({"model_name": best_name, "pipeline": best_pipe, "catalog": catalog, "metrics": metrics}, "security-model/model/vuln_semma_model.joblib")
    with open("security-model/reports/semma_metrics.json", "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)
    print("Modelo serializado en: security-model/model/vuln_semma_model.joblib")

if __name__ == "__main__":
    main()
