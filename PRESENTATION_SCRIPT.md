# AI-Powered Network Traffic Classifier & IPS
## Final Project Presentation Script

**Team Members & Roles:**
- **Darshan:** Introduction & Problem Statement
- **Prasad:** Dataset & Machine Learning Model
- **Abhishek:** Feature Extraction & Architecture
- **Vivek:** System Working, Flow, & Live Demonstration
- **Pratik:** Conclusion & Future Scope

---

### 1. Introduction (Darshan)
"Good morning everyone, respected professors, and judges. We are here to present our final year project: an **AI-Powered Network Traffic Classifier and Intrusion Prevention System (IPS)**. 

Our team consists of myself, Darshan, along with Prasad, Abhishek, Vivek, and Pratik.

In today's highly connected world, network security is more critical than ever. Traditional firewalls rely on static rules and predefined signatures. If a hacker uses a brand new attack—a zero-day vulnerability—the traditional firewall won't recognize it. It simply looks at ports and IP addresses, missing the behavioral context of the traffic.

Our goal was to build a smarter, more dynamic defense mechanism. We developed an AI agent that doesn't just look at IP addresses, but analyzes the *behavior* and *statistical properties* of network flows in real-time. By applying Machine Learning, our system can actively detect and instantly block malicious activities like DoS attacks, SSH brute-forcing, and network infiltration. 

I would now like to invite Prasad to discuss the dataset and machine learning backbone of our system."

---

### 2. Dataset & Machine Learning (Prasad)

"Thank you, Darshan. 

To train an AI to recognize an attack, it needs to learn from realistic, modern network data. We utilized the **CIC-IDS2018 dataset** (Canadian Institute for Cybersecurity). We chose this specific dataset because it contains highly realistic traffic traces and includes modern labeled attacks alongside normal, benign internet traffic.


Our model relies on a 40-feature schema—looking at data points like packet lengths, inter-arrival times, flow duration, and TCP flags. 

For the core algorithm, we selected the **Random Forest Classifier**. We tested several models, but Random Forest was the best fit because network traffic is highly non-linear and tabular. It provides incredible accuracy while remaining lightweight enough to perform high-speed, real-time inference.

One major challenge we faced was **class imbalance**—there is always significantly more benign traffic than malicious traffic in the real world. To prevent the AI from becoming biased and just guessing 'Benign' every time, we implemented automated class-weight balancing during training, forcing the AI to pay equal attention to the rare, dangerous attacks.

Next, Abhishek will explain how we extract these features from live internet cables."

---

### 3. Feature Extraction & Architecture (Abhishek)

"Thank you, Prasad. 

Having a trained model is great, but the hardest part of a real-time IPS is feeding it data. We can't just hand the AI raw bytes; we have to translate live network packets into the exact 40 statistical features the model expects.

We achieved this using a Python library called **Scapy** running asynchronously. As packets travel through the network card, our system groups them into what we call a 'Flow'—identified by the Source IP, Destination IP, Ports, and Protocol. 


When a flow ends, our feature extraction pipeline calculates the math: the maximum packet size, the average throughput, the variance in packet arrival times, and the accumulated TCP flags. 

We also built a dynamic translation layer. Because our live sniffer might miss specific bidirectional features that the original academic dataset had, our pipeline intelligently maps and scales the available live data to perfectly match the model's 40-feature contract. Once the features are standardized, they are handed off to the backend for prediction.

Vivek will now walk you through exactly how that flow operates and show you the system in action."

---

### 4. System Working, Flow, & Demonstration (Vivek)

"Thank you, Abhishek. Now that you understand the Machine Learning model and the feature extraction pipeline, let me tie it all together by walking you through the exact lifecycle of a network packet in our system, followed by a live demonstration.

Our system operates in a highly optimized, asynchronous loop:
1. **Capture:** The moment a packet enters the network interface card, our Python `live_capture` engine intercepts it using Scapy.
2. **Extract:** The packet is grouped into an active 'Flow'. Once that flow completes—either through a timeout or a TCP FIN flag—Abhishek's pipeline kicks in, instantly calculating the 40 statistical features like packet length variance and protocol byte counts.
3. **Predict:** These features are securely handed off to our FastAPI backend. The backend feeds the data into Prasad's Random Forest model. This prediction happens in a fraction of a millisecond.
4. **Action:** If the model predicts the traffic is 'Benign', the flow is simply logged. However, if it predicts 'Malicious' with high confidence, our `firewall_blocker` script instantly intercepts the Source IP address. It dynamically injects a `netsh advfirewall` rule into the host operating system, dropping the connection and physically stopping the attack.
5. **Safety Mechanism:** To ensure the AI doesn't accidentally block our own router or localhost, we integrated a strict Safety Whitelist. If a critical IP is flagged, the system logs the threat but safely overrides the block command.

Let’s look at the demonstration. 

*(Vivek splits the screen showing the command line terminal on one half, and the Next.js Dashboard on the other)*

Right now, I am running our traffic engine using the command `python live_capture.py --test`. This is a dedicated demonstration mode that safely pushes mathematically exact signatures of real-world attacks—like DoS HOIC and FTP Brute-force—directly through our pipeline without requiring an actual live network attack to occur.

Notice what is happening on the right side of the screen. Our Next.js dashboard is updating instantly. I am not refreshing the page. This seamless real-time data flow is powered by Server-Sent Events (SSE) connecting our React frontend to our FastAPI backend. 

If you direct your attention to the **Malicious & Blocked Flows** table on the dashboard, you can see the AI actively classifying traffic. 
- It just detected a flow labeled as 'Malicious'. 
- It flagged the row in red and assigned a high confidence score of over 85%.
- Look at the 'Action' column—you can see the badge automatically changed to 'Blocked' as the automated firewall rule was deployed in the background.

Below the alert table, our dynamic charts are also updating instantly. The **Traffic Label Distribution** chart visually breaks down the ratio of Benign vs Malicious flows, and the **Top Malicious Source IPs** chart immediately identifies which IP addresses are launching the heaviest attacks.

Finally, while this live monitoring is running, we also built a **Batch Prediction** tab. Network administrators can seamlessly upload massive, historical `.csv` or `.pcap` files here. The system will process hundreds of thousands of flows in bulk, generating an offline forensic security report.

This proves that our AI agent successfully acts as an automated security analyst—detecting, reporting, and mitigating threats in real-time.

I will now hand it over to Pratik to conclude."

---

### 5. Conclusion & Future Scope (Pratik)
"Thank you, Vivek.

In conclusion, we have successfully built and demonstrated a complete, end-to-end AI Intrusion Prevention System. We bridged the gap between theoretical machine learning and practical software engineering. 

Our system does not just classify traffic in an offline Jupyter Notebook; it actively sniffs real packets, extracts complex statistical features in milliseconds, runs them through an optimized Random Forest model, updates a modern React dashboard in real-time, and takes physical action to secure the host machine.

Looking forward, there are several exciting ways this project can be expanded:
1. **Deep Learning Integration:** Implementing LSTMs (Long Short-Term Memory networks) to analyze the sequence of packets over time, rather than just aggregate statistics.
2. **Distributed Deployment:** Moving the core engine to a central router (like pfSense) to protect an entire organization's network, rather than a single host.
3. **Encrypted Traffic Analysis:** Expanding the feature set to specifically profile and detect malware hiding inside HTTPS/TLS encrypted tunnels.

Thank you very much for your time and attention. We would now be happy to take any questions."
