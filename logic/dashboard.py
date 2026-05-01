import streamlit as st
import os
import sys
from PIL import Image

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Add project root to path so we can import src modules
sys.path.append(BASE_DIR)

from src.predict import predict_traffic

st.set_page_config(page_title="AI Traffic Classifier", layout="wide")

st.sidebar.title("Navigation")
page = st.sidebar.radio("Go to", ["Overview", "Live Prediction", "Model Performance"])

if page == "Overview":
    st.title("AI-Powered Traffic Classifier")
    st.markdown("""
    Welcome to the AI-Powered Traffic Classifier.
    
    This application uses Machine Learning to classify network traffic and detect potential intrusions. 
    It is designed to be robust and currently supports datasets matching the CIC-IDS-2018 format.
    """)
    
elif page == "Live Prediction":
    st.title("Classify New Data")
    
    st.markdown("Upload a raw `.pcap`, `.pcapng`, or an extracted `.csv` flow dataset to run live inference.")
    uploaded_file = st.file_uploader("Choose a file", type=['csv', 'pcap', 'pcapng'])
    
    if uploaded_file is not None:
        file_ext = uploaded_file.name.split('.')[-1]
        
        os.makedirs(os.path.join(BASE_DIR, 'dataset'), exist_ok=True)
        temp_path = os.path.join(BASE_DIR, f"dataset/temp_upload.{file_ext}")
        with open(temp_path, "wb") as f:
            f.write(uploaded_file.getbuffer())
            
        st.success(f"File {uploaded_file.name} uploaded successfully.")
        
        if st.button("Run Prediction"):
            with st.spinner("Processing framework..."):
                
                st.info("Running Machine Learning Inference Pipeline...")
                results_df = predict_traffic(temp_path)
                
                if results_df is not None:
                    st.success("Prediction complete!")
                    st.dataframe(results_df.head(100))
                    
                    st.subheader("Distribution of Traffic Classes")
                    st.bar_chart(results_df['Predicted_Label'].value_counts())
                else:
                    st.error("Prediction failed. Please assert feature dimensional match and check logs.")

elif page == "Model Performance":
    st.title("Model Performance Metrics")
    st.markdown("Inspect visually the performance logic of the active model.")
    
    col1, col2 = st.columns(2)
    
    cm_path = os.path.join(BASE_DIR, "results/graphs/confusion_matrix.png")
    fi_path = os.path.join(BASE_DIR, "results/graphs/feature_importance.png")
    
    with col1:
        st.subheader("Confusion Matrix")
        if os.path.exists(cm_path):
            img = Image.open(cm_path)
            st.image(img)
        else:
            st.warning("Confusion matrix not found. Please train the model first.")
            
    with col2:
        st.subheader("Feature Importance")
        if os.path.exists(fi_path):
            img = Image.open(fi_path)
            st.image(img)
        else:
            st.warning("Feature importance plot not found.")
