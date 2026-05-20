import os
import csv
import random
from datetime import datetime, timedelta

# Paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "logs")
LOG_PATH = os.path.join(LOG_DIR, "live_predictions.csv")

COLUMNS = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "packet_count",
    "total_bytes",
    "flow_duration_ms",
    "prediction",
    "confidence",
    "action_taken",
]

MALICIOUS_IPS = [
    "45.33.32.156",
    "10.0.0.1",
    "192.168.1.5",
    "172.16.0.100"
]

BENIGN_IPS = [
    "192.168.1.50",
    "192.168.1.100",
    "10.0.0.42",
    "172.16.5.22",
    "203.0.113.10"
]

def generate_static_logs(num_rows=100):
    os.makedirs(LOG_DIR, exist_ok=True)
    
    # End time is now, start time is 10 minutes ago
    end_time = datetime.now()
    
    rows = []
    
    for i in range(num_rows):
        is_malicious = random.random() < 0.2  # 20% malicious
        
        # Spread timestamps linearly over the last 10 minutes
        offset_seconds = int((num_rows - i) * (600 / num_rows))
        row_time = end_time - timedelta(seconds=offset_seconds)
        
        if is_malicious:
            src_ip = random.choice(MALICIOUS_IPS)
            dst_ip = "192.168.1.10" # Internal server
            prediction = "Malicious"
            confidence = round(random.uniform(0.80, 0.99), 3)
            action_taken = random.choice(["blocked", "skipped:likely_gateway", "dry_run_block"])
            pkt_count = random.randint(100, 5000)
            total_bytes = pkt_count * random.randint(40, 1500)
            flow_dur = random.uniform(10.0, 5000.0)
        else:
            src_ip = random.choice(BENIGN_IPS)
            dst_ip = "8.8.8.8" if random.random() < 0.5 else "93.184.216.34"
            prediction = "Benign"
            confidence = round(random.uniform(0.70, 0.99), 3)
            action_taken = "allowed"
            pkt_count = random.randint(2, 50)
            total_bytes = pkt_count * random.randint(40, 1000)
            flow_dur = random.uniform(50.0, 10000.0)
            
        rows.append({
            "timestamp": row_time.strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": random.randint(10000, 65000),
            "dst_port": 80 if is_malicious else random.choice([80, 443, 53]),
            "protocol": 6 if random.random() < 0.8 else 17,
            "packet_count": pkt_count,
            "total_bytes": total_bytes,
            "flow_duration_ms": round(flow_dur, 1),
            "prediction": prediction,
            "confidence": confidence,
            "action_taken": action_taken,
        })
        
    print(f"Generating {num_rows} static log entries to {LOG_PATH}...")
    
    with open(LOG_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
        
    print("Static logs generated successfully!")
    print("Refresh your dashboard to see the populated data.")

if __name__ == "__main__":
    generate_static_logs(150)
