# AI Traffic Classifier — Project Viva & Defense Questions

This document contains a comprehensive list of technical and conceptual questions (with answers) that professors, evaluators, or interviewers might ask during a demonstration or project defense.

---

## 🧠 Machine Learning & Data

### 1. What dataset did you use to train the model, and why?
**Answer:** We used a derivative of the **CIC-IDS2018** (Intrusion Detection Systems) dataset. It was chosen because it is widely recognized in academic literature, contains highly realistic modern network traffic, and includes a diverse array of labeled attack signatures (e.g., DoS, SSH-Bruteforce, Infiltration, Botnet) alongside benign traffic.

### 2. Which machine learning algorithm is used as the core classifier, and why was it chosen?
**Answer:** We use a **Random Forest Classifier**. Network traffic features (like packet lengths, durations, and flags) are tabular and highly non-linear. Random Forests excel at tabular data, are robust against overfitting, and do not require extensive deep learning computational resources, making them ideal for high-speed, real-time inference.

### 3. Network traffic datasets are usually heavily skewed towards "Benign" traffic. How did you handle class imbalance?
**Answer:** We implemented the `class_weight='balanced'` parameter during model training. This automatically adjusts the weights inversely proportional to class frequencies. Without this, the model would achieve "high accuracy" by simply defaulting to predicting "Benign" for everything, missing the rare malicious attacks.

### 4. What preprocessing steps are applied to the data before training and inference?
**Answer:** 
1. **Feature Alignment:** We enforce a strict 40-feature contract.
2. **Scaling:** We use `StandardScaler` to normalize numerical features (like byte counts and durations) so that features with large numbers don't overwhelm features with small numbers.
3. **Encoding:** `LabelEncoder` maps string labels (e.g., "Benign", "FTP-BruteForce") to numeric IDs for training, and decodes them back for human-readable output.

---

## 🌐 Network Capture & Engineering

### 5. How does the system capture and process network traffic in real-time?
**Answer:** We use the Python **Scapy** library combined with Npcap. The system sniffs packets asynchronously and groups them into "flows" based on a 5-tuple identifier: `(Source IP, Destination IP, Source Port, Destination Port, Protocol)`. When a flow ends (or times out), statistical features (packet counts, bytes, flags) are calculated and sent to the ML model.

### 6. The training dataset contains features that a simple packet sniffer might miss (like exact server-side TCP flags). How did you solve this schema mismatch?
**Answer:** We built a feature conversion pipeline (`convert_flow_to_features`) that perfectly aligns the live captured statistics to the 40-feature schema expected by the dataset. For features that cannot be dynamically sniffed, we simulate or zero them out consistently so that the Random Forest model can still make accurate predictions based on the features that *are* present (like packet size distribution and inter-arrival times).

---

## 🛡️ Intrusion Prevention System (IPS)

### 7. How does the system actually prevent attacks once malicious traffic is detected?
**Answer:** The moment the ML model flags a flow as "Malicious", the system extracts the Source IP address and passes it to the `firewall_blocker`. It executes Windows terminal commands (`netsh advfirewall firewall add rule...`) to instantly create an inbound block rule for that specific IP, stopping the attack at the OS level.

### 8. What happens if the model falsely predicts the local router or a critical DNS server as Malicious? Will it block the whole internet?
**Answer:** No. We implemented a **Safety Whitelist**. Before any block is executed, the IP is checked against loopback addresses (`127.0.0.1`), multicast addresses, and the local default gateway. If a critical infrastructure IP is flagged, the system logs an alert but explicitly skips the blocking action to prevent self-denial-of-service.

---

## 💻 Software Architecture & Dashboard

### 9. How does the frontend dashboard update in real-time without the user constantly refreshing the page?
**Answer:** We utilized **Server-Sent Events (SSE)**. Traditional HTTP requires the client to request data. With SSE, our FastAPI backend holds a persistent connection open to the Next.js frontend. Whenever the ML model writes a new prediction to the CSV log file, the backend instantly pushes that new row to the frontend, resulting in seamless, live UI updates.

### 10. Why did you choose Next.js (React) and FastAPI instead of a monolithic framework like Django?
**Answer:** 
- **FastAPI** is heavily optimized for asynchronous operations and handles ML inference and SSE streaming much faster than traditional synchronous frameworks.
- **Next.js/React** allows us to build a highly responsive, component-driven UI with stateful charts and data tables that update smoothly without flickering or redrawing the entire page.

### 11. Can this system be deployed on a Linux server in a production environment?
**Answer:** Yes, the core architecture is cross-platform. However, the automated blocking mechanism currently relies on Windows `netsh`. To deploy on Linux, the `firewall_blocker.py` script would simply be updated to execute `iptables` or `ufw` commands instead.

### 12. What is the difference between "Live Mode", "Test Mode", and "Batch Prediction"?
**Answer:**
- **Live Mode:** Actively sniffs real network interfaces using Scapy (requires Admin rights).
- **Test Mode:** A safe demonstration mode that bypasses the network card and pushes mathematically accurate, pre-recorded malicious and benign flows through the pipeline to prove the model and firewall work correctly.
- **Batch Prediction:** An endpoint where users can upload historical `.pcap` or `.csv` files. The system processes the entire file in bulk and provides an aggregated security report.
