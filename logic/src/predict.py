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
        
        # Load feature names
        import json
        with open(os.path.join(BASE_DIR, 'models/feature_names.json')) as f:
            feature_names = json.load(f)
            
        return model, scaler, encoder, feature_names
    except FileNotFoundError as e:
        logger.error(f"Missing model files. Please train the model first. Details: {e}")
        return None, None, None, None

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
    model, scaler, encoder, expected_cols = load_models()
    if model is None:
        return None
        
    df = pd.read_csv(csv_path, low_memory=False)
    
    # 3. Dynamic Feature Dimensionality Alignment
    aligned_df = pd.DataFrame(0.0, index=df.index, columns=expected_cols)
    for col in expected_cols:
        if col in df.columns:
            # Force numeric conversion, any strings (e.g., 'Unknown') become NaN then 0.0
            aligned_df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0.0)

    features = aligned_df

    # 4. Predict
    import numpy as np
    try:
        X_scaled = scaler.transform(features)
        float32_max = np.finfo(np.float32).max
        X_scaled = np.clip(X_scaled, -float32_max, float32_max)
    except ValueError as e:
        logger.error(f"Feature mismatch between training and test data: {e}")
        return None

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
    from src.live_predict import predict_flow
    label, _ = predict_flow(flow_features)
    return label

if __name__ == "__main__":
    predict_traffic(os.path.join(BASE_DIR, 'pcap/sample.pcap'))
