import argparse
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

from src.train_model import train_and_evaluate
from src.feature_extraction import extract_features_from_pcap
from src.predict import predict_traffic

def main():
    parser = argparse.ArgumentParser(description="AI-Powered Traffic Classifier CLI Pipeline")
    parser.add_argument('--train', type=str, metavar='DATASET_CSV', help="Train the model using the provided CSV dataset (e.g. CIC-IDS2018)")
    parser.add_argument('--extract', type=str, metavar='PCAP_FILE', help="Extract features from a PCAP file -> saves to dataset/extracted_features.csv")
    parser.add_argument('--predict', type=str, metavar='FILE', help="Run inference directly on an extracted CSV or raw PCAP file using the best model")
    parser.add_argument('--dashboard', action='store_true', help="Launch the Next.js API server (FastAPI + uvicorn on port 8000)")
    parser.add_argument('--port', type=int, default=8000, metavar='PORT', help="Port for the API server (default: 8000)")

    args = parser.parse_args()

    if len(sys.argv) == 1:
        parser.print_help(sys.stderr)
        sys.exit(1)

    if args.train:
        print(f"[*] Starting model training on {args.train}...")
        train_and_evaluate(args.train)

    if args.extract:
        print(f"[*] Extracting flow features from {args.extract}...")
        extract_features_from_pcap(args.extract, os.path.join(BASE_DIR, 'dataset/extracted_features.csv'))

    if args.predict:
        print(f"[*] Inferring predictions on {args.predict}...")
        predict_traffic(args.predict)

    if args.dashboard:
        print(f"[*] Launching AI Traffic Classifier API server on http://localhost:{args.port}")
        print(f"[*] Open the Next.js frontend at http://localhost:3000")
        print(f"[*] Run 'cd frontend && npm run dev' in a separate terminal if not already started.")
        os.system(
            f'python -m uvicorn api_server:app --reload --port {args.port} --app-dir "{BASE_DIR}"'
        )

if __name__ == "__main__":
    main()
