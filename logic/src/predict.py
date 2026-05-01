import os
import joblib
import pandas as pd
from src.utils import setup_logger
from src.feature_extraction import extract_features_from_pcap

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
logger = setup_logger('predict', os.path.join(BASE_DIR, 'logs/predict.log'))

def load_models():
    """Loads the trained model, scaler, and encoder from disk."""
    try:
        model = joblib.load(os.path.join(BASE_DIR, 'models/traffic_model.pkl'))
        scaler = joblib.load(os.path.join(BASE_DIR, 'models/scaler.pkl'))
        encoder = joblib.load(os.path.join(BASE_DIR, 'models/label_encoder.pkl'))
        return model, scaler, encoder
    except FileNotFoundError as e:
        logger.error(f"Missing model files. Please train the model first. Details: {e}")
        return None, None, None

def predict_traffic(input_path):
    """
    Takes a new PCAP or CSV file, extracts features if necessary,
    loads the trained model, infers traffic classes, and outputs the result.
    """
    logger.info(f"Starting inference pipeline on {input_path}")
    if not os.path.exists(input_path):
        logger.error(f"File not found: {input_path}")
        return None

    # 1. Native PCAP/PCAPNG handling
    csv_path = input_path
    if input_path.lower().endswith('.pcap') or input_path.lower().endswith('.pcapng'):
        logger.info("Detected raw PCAP/PCAPNG file. Extracting mathematical network features...")
        os.makedirs(os.path.join(BASE_DIR, 'dataset'), exist_ok=True)
        csv_path = os.path.join(BASE_DIR, 'dataset/live_extracted_features.csv')
        result = extract_features_from_pcap(input_path, csv_path)
        if not result or not os.path.exists(csv_path):
            logger.error("PCAP feature extraction failed. Cannot proceed with prediction.")
            return None

    # 2. Load trained intelligence
    model, scaler, encoder = load_models()
    if model is None:
        return None
        
    df = pd.read_csv(csv_path, low_memory=False)
    
    target_cols = [col for col in df.columns if 'Label' in col or 'class' in col.lower()]
    if target_cols:
        features = df.drop(columns=[target_cols[0]])
    else:
        features = df.copy()

    # 3. Dynamic Feature Dimensionality Alignment
    # Real-world PCAPs lack pre-computed CIC-IDS enriched fields (e.g., DNS queries, specific flags).
    # We must pad/align the feature space mathematically to match exactly what the model was trained on.
    if hasattr(scaler, 'feature_names_in_'):
        expected_cols = list(scaler.feature_names_in_)
        aligned_df = pd.DataFrame(0.0, index=features.index, columns=expected_cols)
        
        # Map overlapping mathematical names precisely
        for col in expected_cols:
            if col in features.columns:
                aligned_df[col] = features[col]
                
        features = aligned_df

    # 4. Preprocessing generic mappings
    cat_cols = features.select_dtypes(include=['object']).columns
    for col in cat_cols:
        from sklearn.preprocessing import LabelEncoder
        le = LabelEncoder()
        features[col] = le.fit_transform(features[col].astype(str))
        
    try:
        X_scaled = scaler.transform(features)
    except ValueError as e:
        logger.error(f"Feature mismatch between training and test data: {e}")
        return None

    # 4. Predict
    predictions = model.predict(X_scaled)
    predicted_labels = encoder.inverse_transform(predictions)
    
    df['Predicted_Label'] = predicted_labels
    
    output_path = os.path.join(BASE_DIR, 'results/predictions.csv')
    os.makedirs(os.path.join(BASE_DIR, 'results'), exist_ok=True)
    df.to_csv(output_path, index=False)
    
    # 5. Output exact formatted prediction strings
    print("\n" + "="*40)
    print("      TRAFFIC PREDICTION RESULTS")
    print("="*40)
    for i, label in enumerate(predicted_labels):
        if i >= 50 and len(predicted_labels) > 55:
            print(f"... and {len(predicted_labels) - 50} more flows predicted.")
            break
        print(f"Flow {i + 1} -> {label}")
    print("========================================\n")
    
    return df

def predict_traffic_single(flow_features):
    """
    Predict for a single flow's features dict.
    """
    model, scaler, encoder = load_models()
    if model is None:
        return "UNKNOWN"

    # Convert dict to DataFrame
    df = pd.DataFrame([flow_features])
    
    # Align features
    if hasattr(scaler, 'feature_names_in_'):
        expected_cols = list(scaler.feature_names_in_)
        aligned_df = pd.DataFrame(0.0, index=df.index, columns=expected_cols)
        for col in expected_cols:
            if col in df.columns:
                aligned_df[col] = df[col]
        df = aligned_df

    # Encode categoricals
    cat_cols = df.select_dtypes(include=['object']).columns
    for col in cat_cols:
        from sklearn.preprocessing import LabelEncoder
        le = LabelEncoder()
        df[col] = le.fit_transform(df[col].astype(str))
    
    try:
        X_scaled = scaler.transform(df)
        prediction = model.predict(X_scaled)[0]
        label = encoder.inverse_transform([prediction])[0]
        return label
    except Exception as e:
        logger.error(f"Single prediction error: {e}")
        return "UNKNOWN"

if __name__ == "__main__":
    predict_traffic(os.path.join(BASE_DIR, 'pcap/sample.pcap'))
