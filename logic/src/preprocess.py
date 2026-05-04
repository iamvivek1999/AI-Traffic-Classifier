import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
import joblib
import json
import os
from src.utils import setup_logger

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
logger = setup_logger('preprocess', os.path.join(BASE_DIR, 'logs/preprocess.log'))

def load_and_preprocess_data(filepath, test_size=0.2, random_state=42, sample_size=None):
    """
    Loads the NF-CSE-CIC-IDS2018-V2.csv dataset, cleans it, encoding labels and scaling features.
    """
    logger.info(f"Loading dataset from {filepath}")
    
    if not os.path.exists(filepath):
        logger.error(f"Dataset not found at {filepath}")
        raise FileNotFoundError(f"Dataset not found at {filepath}")
        
    # Read dataset
    # For massive datasets (like CIC-IDS), we load a subset natively to avoid memory crashes during concatenation
    if sample_size:
        logger.info(f"Using nrows={sample_size} to prevent loading the entire multi-GB file into RAM...")
        df = pd.read_csv(filepath, low_memory=False, nrows=sample_size)
    else:
        df = pd.read_csv(filepath, low_memory=False) 


    logger.info(f"Dataset shape before cleaning: {df.shape}")

    # Remove infinite values and NaNs
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)
    
    logger.info(f"Dataset shape after missing value treatment: {df.shape}")

    # Find the target Label column
    target_cols = [col for col in df.columns if 'Label' in col or 'class' in col.lower()]
    if not target_cols:
        target_col = 'Label'
    else:
        target_col = target_cols[0]
        
    logger.info(f"Using target column: {target_col}")

    X = df.drop(columns=[target_col])
    y = df[target_col]

    # Drop 'Attack' — it is a target-derived binary indicator, not a real flow feature.
    # Including it would cause label leakage and make the model useless on live traffic.
    if 'Attack' in X.columns:
        X = X.drop(columns=['Attack'])
        logger.info("Dropped 'Attack' column from features (label-leakage prevention).")

    # Encoding categorical features (e.g. IPs, specific flags if kept as strings)
    cat_cols = X.select_dtypes(include=['object']).columns
    for col in cat_cols:
        logger.info(f"Encoding categorical feature: {col}")
        le = LabelEncoder()
        X[col] = le.fit_transform(X[col].astype(str))

    # Generate Correlation Matrix Feature visualization
    try:
        from src.visualize import plot_correlation_matrix
        plot_correlation_matrix(X, save_path=os.path.join(BASE_DIR, 'results/graphs/correlation_matrix.png'))
    except Exception as e:
        logger.warning(f"Could not generate correlation matrix: {e}")

    # Basic Feature Selection: Remove constant features (variance = 0)
    logger.info("Performing feature selection: removing zero-variance features.")
    from sklearn.feature_selection import VarianceThreshold
    selector = VarianceThreshold(threshold=0.0)
    X_selected = selector.fit_transform(X)
    kept_features = X.columns[selector.get_support()]
    X = pd.DataFrame(X_selected, columns=kept_features)
    logger.info(f"Features remaining after selection: {X.shape[1]}")

    # ── Save the feature contract ──────────────────────────────────────────────
    # Authoritative ordered list of columns the scaler/model expects at inference.
    # live_predict.py loads this file to validate and reorder live features.
    os.makedirs(os.path.join(BASE_DIR, 'models'), exist_ok=True)
    feature_contract_path = os.path.join(BASE_DIR, 'models/feature_names.json')
    with open(feature_contract_path, 'w') as f:
        json.dump(list(kept_features), f, indent=2)
    logger.info(f"Saved feature contract ({len(kept_features)} features) -> models/feature_names.json")
    # ──────────────────────────────────────────────────────────────────────────

    # Encoding the target label
    label_encoder = LabelEncoder()
    y_encoded = label_encoder.fit_transform(y)
    
    # Save the label encoder to interpret predictions later
    joblib.dump(label_encoder, os.path.join(BASE_DIR, 'models/label_encoder.pkl'))
    logger.info("Saved LabelEncoder to models/label_encoder.pkl")
    
    # Train-test split
    # stratify=y_encoded ensures classes are balanced in train and test sets proportionally
    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded, test_size=test_size, random_state=random_state, stratify=y_encoded
    )
    
    # Standard Scaling
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # Clip extreme values that would overflow float32 (e.g. from outliers in flow-based datasets)
    # This fixes sklearn tree-based models which internally cast to float32
    float32_max = np.finfo(np.float32).max
    X_train_scaled = np.clip(X_train_scaled, -float32_max, float32_max)
    X_test_scaled = np.clip(X_test_scaled, -float32_max, float32_max)
    
    # Save the scaler for inference script
    joblib.dump(scaler, os.path.join(BASE_DIR, 'models/scaler.pkl'))
    logger.info("Saved StandardScaler to models/scaler.pkl")
    
    logger.info(f"Preprocessing completed. Training set shape: {X_train_scaled.shape}")
    
    return X_train_scaled, X_test_scaled, y_train, y_test, label_encoder.classes_

if __name__ == "__main__":
    # For standalone testing
    sample_path = os.path.join(BASE_DIR, 'dataset/NF-CSE-CIC-IDS2018-V2.csv')
    if os.path.exists(sample_path):
        load_and_preprocess_data(sample_path, sample_size=50000)
    else:
        print(f"Dataset not found at {sample_path}. Please place it there to test preprocessing.")
