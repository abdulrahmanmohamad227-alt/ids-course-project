# %% [markdown]
# # Network IDS - Training & Model Comparison (CIC-IDS2017)
# Dataset: CIC-IDS2017 "MachineLearningCVE" CSVs
# Download: https://www.unb.ca/cic/datasets/ids-2017.html
# Put all the CSV files in a folder called ./data/

# %%
# pip install pandas numpy scikit-learn xgboost lightgbm imbalanced-learn matplotlib seaborn joblib
import glob, time, joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import (accuracy_score, precision_recall_fscore_support,
                             confusion_matrix, classification_report)
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.neighbors import KNeighborsClassifier
from sklearn.neural_network import MLPClassifier
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier
from features import FEATURES   # same features the live IDS computes

RANDOM_STATE = 42

# %% [markdown]
# ## 1. Load & clean

# %%
files = glob.glob("data/*.csv")
df = pd.concat([pd.read_csv(f, low_memory=False) for f in files], ignore_index=True)
df.columns = df.columns.str.strip()          # column names have leading spaces
df.replace([np.inf, -np.inf], np.nan, inplace=True)
df.dropna(inplace=True)
df.drop_duplicates(inplace=True)
df = df[FEATURES + ["Label"]]

# Optional: flows you captured yourself in the lab (02_live_ids.py --collect ...).
# Label them with the dataset's names (BENIGN, PortScan, SSH-Patator, ...) or new ones.
own_files = glob.glob("own_data/*.csv")
if own_files:
    own = pd.concat([pd.read_csv(f) for f in own_files], ignore_index=True)
    own = own[FEATURES + ["Label"]].replace([np.inf, -np.inf], np.nan).dropna()
    print("own lab flows:\n", own["Label"].value_counts())
    df = pd.concat([df, own], ignore_index=True)
print(df.shape)
print(df["Label"].value_counts())

# %%
# Merge very rare classes so stratified split works
MIN_SAMPLES = 1000
counts = df["Label"].value_counts()
rare = counts[counts < MIN_SAMPLES].index
df["Label"] = df["Label"].replace({r: "Other_Attack" for r in rare})

# Sample BENIGN down so training is fast (keep all attacks)
benign = df[df["Label"] == "BENIGN"].sample(n=300_000, random_state=RANDOM_STATE)
attacks = df[df["Label"] != "BENIGN"]
df = pd.concat([benign, attacks]).sample(frac=1, random_state=RANDOM_STATE)
print(df["Label"].value_counts())

# %% [markdown]
# ## 2. Features / split / scale

# %%
le = LabelEncoder()
y = le.fit_transform(df["Label"])
X = df.drop(columns=["Label"]).astype("float32")
feature_names = list(X.columns)

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.25, stratify=y, random_state=RANDOM_STATE)

scaler = StandardScaler()
X_train_s = scaler.fit_transform(X_train)
X_test_s = scaler.transform(X_test)

# %% [markdown]
# ## 3. Models (class_weight handles the imbalance)

# %%
n_classes = len(le.classes_)
models = {
    "Decision Tree": DecisionTreeClassifier(class_weight="balanced", random_state=RANDOM_STATE),
    "Random Forest": RandomForestClassifier(n_estimators=150, class_weight="balanced",
                                            n_jobs=-1, random_state=RANDOM_STATE),
    "XGBoost": XGBClassifier(n_estimators=200, max_depth=8, learning_rate=0.1,
                             tree_method="hist", n_jobs=-1, random_state=RANDOM_STATE),
    "LightGBM": LGBMClassifier(n_estimators=200, class_weight="balanced",
                               n_jobs=-1, random_state=RANDOM_STATE, verbose=-1),
    "Logistic Regression": LogisticRegression(max_iter=300, class_weight="balanced"),
    "KNN": KNeighborsClassifier(n_neighbors=5, n_jobs=-1),
    "MLP": MLPClassifier(hidden_layer_sizes=(128, 64), max_iter=40, random_state=RANDOM_STATE),
}
# These need scaled features; trees don't care
needs_scaling = {"Logistic Regression", "KNN", "MLP"}

# %%
results, fitted, preds = [], {}, {}
for name, model in models.items():
    Xtr = X_train_s if name in needs_scaling else X_train.values
    Xte = X_test_s if name in needs_scaling else X_test.values

    t0 = time.time()
    model.fit(Xtr, y_train)
    train_time = time.time() - t0

    t0 = time.time()
    y_pred = model.predict(Xte)
    infer_ms = (time.time() - t0) / len(Xte) * 1000   # ms per flow

    p, r, f1, _ = precision_recall_fscore_support(y_test, y_pred, average="macro", zero_division=0)
    results.append({
        "Model": name,
        "Accuracy": accuracy_score(y_test, y_pred),
        "Precision (macro)": p,
        "Recall (macro)": r,
        "F1 (macro)": f1,
        "Train time (s)": round(train_time, 1),
        "Inference (ms/flow)": round(infer_ms, 4),
    })
    fitted[name], preds[name] = model, y_pred
    print(f"done: {name}  F1={f1:.4f}")

res_df = pd.DataFrame(results).sort_values("F1 (macro)", ascending=False).reset_index(drop=True)
res_df.to_csv("model_comparison.csv", index=False)
res_df

# %% [markdown]
# ## 4. Compare

# %%
res_df.set_index("Model")[["Accuracy", "Precision (macro)", "Recall (macro)", "F1 (macro)"]] \
      .plot(kind="bar", figsize=(11, 5), ylim=(0.5, 1.0))
plt.title("Model comparison"); plt.xticks(rotation=30); plt.tight_layout()
plt.savefig("model_comparison.png", dpi=150); plt.show()

# %%
best_name = res_df.loc[0, "Model"]
print("Best model:", best_name)
print(classification_report(y_test, preds[best_name], target_names=le.classes_, zero_division=0))

cm = confusion_matrix(y_test, preds[best_name], normalize="true")
plt.figure(figsize=(9, 7))
sns.heatmap(cm, annot=True, fmt=".2f", cmap="Blues",
            xticklabels=le.classes_, yticklabels=le.classes_)
plt.title(f"Confusion matrix - {best_name}")
plt.tight_layout(); plt.savefig("confusion_matrix.png", dpi=150); plt.show()

# %% [markdown]
# ## 5. Feature importance (if the best model supports it)

# %%
best_model = fitted[best_name]
if hasattr(best_model, "feature_importances_"):
    imp = pd.Series(best_model.feature_importances_, index=feature_names).nlargest(15)
    imp.sort_values().plot(kind="barh", figsize=(8, 6), title="Top 15 features")
    plt.tight_layout(); plt.savefig("feature_importance.png", dpi=150); plt.show()

# %% [markdown]
# ## 6. Save everything the live IDS needs

# %%
joblib.dump({
    "model": best_model,
    "model_name": best_name,
    "scaler": scaler,
    "needs_scaling": best_name in needs_scaling,
    "label_encoder": le,
    "feature_names": feature_names,
}, "ids_model.joblib")
print("Saved ids_model.joblib")
