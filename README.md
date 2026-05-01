# AI-Powered Traffic Classifier

An end-to-end Machine Learning pipeline and Streamlit dashboard for classifying network traffic, using the **CIC-IDS-2018** dataset format.

## Project Structure
- `dataset/`: Place your `NF-CSE-CIC-IDS2018-V2.csv` here.
- `pcap/`: Place raw `.pcap` files here for extraction tests.
- `models/`: Trained models (`.pkl`), label encoders, and scalers are saved here.
- `src/`: Core Python modules for extraction, preprocessing, training, prediction, and visualization.
- `app/`: Streamlit dashboard component.
- `results/`: Output predictions and static evaluation graphs (`confusion_matrix.png`, etc).

## Features
- **Data Preprocessing**: Handles NaNs, Infinite values, automatic label encoding, and feature scaling (`src/preprocess.py`).
- **Model Training**: Employs a robust Random Forest classifier for high-accuracy traffic classification (`src/train_model.py`).
- **Raw PCAP Feature Extraction**: Basic bidirectional 5-tuple flow parsing via Scapy for local tests (`src/feature_extraction.py`).
- **Prediction Pipeline**: Infers new CSV/PCAP flow data utilizing the exact matching scaler space (`src/predict.py`).
- **Data Visualization Dashboard**: Local web application via Streamlit to visualize prediction outputs and confusion matrices (`app/dashboard.py`).

## Setup Instructions

1. **Environment Setup**
    Ensure you are running Python 3.8+.
    ```bash
    pip install -r requirements.txt
    ```

2. **Prepare Dataset**
    Extract the **NF-CSE-CIC-IDS2018-V2.csv** dataset and place it properly inside:
    `dataset/NF-CSE-CIC-IDS2018-V2.csv`

## Usage (Command Line)

The `main.py` acts as the single entry-point orchestrator.

**1. Train the Model**
```bash
python main.py --train dataset/NF-CSE-CIC-IDS2018-V2.csv
```
This process preprocesses the data, trains the model, saves output `.pkl` variables to `models/`, and generates charts directly into `results/graphs/`.

**2. Extract Basic Features from PCAP**
```bash
python main.py --extract pcap/sample.pcap
```
Captures simplified 5-tuple metrics from network traffic and outputs them to `dataset/extracted_features.csv`.

**3. Run New Predictions**
```bash
python main.py --predict dataset/extracted_features.csv
```
Classifies the new network flow and deposits `predictions.csv` into the `results/` folder.

**4. Launch Dashboard**
```bash
python main.py --dashboard
```
This binds to Streamlit and hosts a local development web application UI accessible on `http://localhost:8501`.
