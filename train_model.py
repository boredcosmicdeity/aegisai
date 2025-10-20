# train_model.py
import pandas as pd
from datasets import load_dataset
from sklearn.model_selection import train_test_split
from sklearn.linear_model import SGDClassifier
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import accuracy_score
import joblib

print("Loading UNSW-NB15 dataset...")
ds = load_dataset("Mouwiya/UNSW-NB15")
df = ds['train'].to_pandas()
print("Dataset loaded.")

desired_cols = ["proto", "state", "sbytes", "dbytes", "sttl", "dttl", "label"]
keep_cols = [col for col in desired_cols if col in df.columns]
df = df[keep_cols]

print("Encoding categorical features...")
for col in ["proto", "state"]:
    if df[col].dtype == "object":
        encoder = LabelEncoder()
        df[col] = encoder.fit_transform(df[col].astype(str))
        joblib.dump(encoder, f'encoder_{col}.joblib')

X = df.drop(columns=["label"])
y = df["label"].astype(int)

feature_columns = X.columns.tolist()
joblib.dump(feature_columns, 'feature_columns.joblib')

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

print("Scaling data...")
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

print("Training initial SGDClassifier model...")
model = SGDClassifier(loss='log_loss', random_state=42)
model.fit(X_train_scaled, y_train)

print("\n--- Model Performance Evaluation ---")
y_pred = model.predict(X_test_scaled)
baseline_accuracy = accuracy_score(y_test, y_pred)
print(f"✅ Baseline Model Accuracy: {baseline_accuracy * 100:.2f}%")
print("------------------------------------\n")

joblib.dump(model, 'model.joblib')
joblib.dump(scaler, 'scaler.joblib')
print("✅ Model, encoders, and scaler saved successfully!")