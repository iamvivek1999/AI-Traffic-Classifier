import os
import pandas as pd
from scapy.all import IP, TCP, UDP
from src.utils import setup_logger

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
logger = setup_logger('feature_extraction', os.path.join(BASE_DIR, 'logs/feature_extraction.log'))

def extract_features_from_pcap(pcap_path, output_csv):
    """
    Reads a PCAP file iteratively and extracts fundamental bidirectional flow features.
    """
    logger.info(f"Reading packets from {pcap_path}")
    if not os.path.exists(pcap_path):
        logger.error(f"PCAP file not found: {pcap_path}")
        return None

    try:
        from scapy.utils import PcapReader
    except ImportError:
        logger.error("Scapy is not completely installed.")
        return None

    logger.info("Streaming packets iteratively to natively prevent Denial of Service (Memory Exhaustion)...")

    flows = {}
    try:
        with PcapReader(pcap_path) as pcap_reader:
            for pkt in pcap_reader:
                if IP in pkt:
                    src_ip = pkt[IP].src
                    dst_ip = pkt[IP].dst
                    proto = pkt[IP].proto
                    length = len(pkt)
                    timestamp = float(pkt.time)
                    
                    src_port, dst_port, tcp_flags = 0, 0, 0
                    if TCP in pkt:
                        src_port = pkt[TCP].sport
                        dst_port = pkt[TCP].dport
                        tcp_flags = int(pkt[TCP].flags)
                    elif UDP in pkt:
                        src_port = pkt[UDP].sport
                        dst_port = pkt[UDP].dport
                    
                    # Flow signature
                    flow_key = tuple(sorted([f"{src_ip}:{src_port}", f"{dst_ip}:{dst_port}"]) + [proto])
                    
                    if flow_key not in flows:
                        flows[flow_key] = {
                            'Src IP': src_ip,
                            'Dst IP': dst_ip,
                            'Src Port': src_port,
                            'Dst Port': dst_port,
                            'Protocol': proto,
                            'Packets per Flow': 0,
                            'Bytes per Flow': 0,
                            'TCP Flags': 0,
                            'First Time': timestamp,
                            'Last Time': timestamp,
                            'Packet Length (Max)': length,
                            'Packet Length (Min)': length
                        }
                    
                    f = flows[flow_key]
                    f['Packets per Flow'] += 1
                    f['Bytes per Flow'] += length
                    f['TCP Flags'] |= tcp_flags
                    f['Last Time'] = max(f['Last Time'], timestamp)
                    f['First Time'] = min(f['First Time'], timestamp)
                    f['Packet Length (Max)'] = max(f['Packet Length (Max)'], length)
                    f['Packet Length (Min)'] = min(f['Packet Length (Min)'], length)
    except Exception as e:
        logger.error(f"Error reading PCAP streaming loop: {e}")
        return None

    for f in flows.values():
        duration = f['Last Time'] - f['First Time']
        f['Flow Duration'] = duration
        
        f['Average Packet Size'] = f['Bytes per Flow'] / f['Packets per Flow'] if f['Packets per Flow'] > 0 else 0
        
        if f['Packets per Flow'] > 1:
            f['Inter-arrival Time'] = duration / (f['Packets per Flow'] - 1)
        else:
            f['Inter-arrival Time'] = 0.0

        del f['First Time']
        del f['Last Time']

    df = pd.DataFrame.from_dict(flows, orient='index')
    
    os.makedirs(os.path.dirname(output_csv) if os.path.dirname(output_csv) else '.', exist_ok=True)
    df.to_csv(output_csv, index=False)
    logger.info(f"Extracted {len(df)} discrete flows with full mathematical features and saved to {output_csv}")
    
    return output_csv

if __name__ == "__main__":
    sample_pcap = os.path.join(BASE_DIR, 'pcap/sample.pcap')
    output_target = os.path.join(BASE_DIR, 'dataset/extracted_features.csv')
    
    if not os.path.exists(sample_pcap):
        logger.warning(f"No sample.pcap found. Please place a packet capture in {sample_pcap} to test extraction.")
    else:
        extract_features_from_pcap(sample_pcap, output_target)
