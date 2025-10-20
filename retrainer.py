# retrainer.py
import pandas as pd
import joblib
import os
import time

def retrain_model():
    log_file = 'feedback_log.csv'
    if not os.path.exists(log_file): return

    print("[Retrainer] Checking for new feedback...")
    try:
        feedback_df = pd.read_csv(log_file)
        if feedback_df.empty: return

        print(f"[Retrainer] Found {len(feedback_df)} new samples. Retraining...")
        model = joblib.load('model.joblib')
        scaler = joblib.load('scaler.joblib')
        feature_columns = joblib.load('feature_columns.joblib')

        X_new = feedback_df[feature_columns]
        y_new = feedback_df['label'].astype(int)
        X_new_scaled = scaler.transform(X_new)

        model.partial_fit(X_new_scaled, y_new, classes=[0, 1])

        joblib.dump(model, 'model.joblib')
        print("[Retrainer] ✅ Model updated and saved!")
        os.remove(log_file)
    except Exception as e:
        print(f"[Retrainer] Error during retraining: {e}")

def run_periodic_retraining():
    while True:
        retrain_model()
        time.sleep(600) # Check for feedback every 10 minutes