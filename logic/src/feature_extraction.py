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
        # Try to use fast pcap reader if available (wireshark/tshark not required, but scapy has optimizations)
        # We will keep using PcapReader but process it efficiently.
    except ImportError:
        logger.error("Scapy is not completely installed.")
        return None

    logger.info("Streaming packets iteratively to natively prevent Denial of Service (Memory Exhaustion)...")

    # Import the exact feature mapping logic used in live monitoring
    import sys
    sys.path.insert(0, BASE_DIR)
    from live_capture import convert_flow_to_features

    flows = {}
    packet_count = 0
    try:
        with PcapReader(pcap_path) as pcap_reader:
            for pkt in pcap_reader:
                packet_count += 1
                if packet_count % 10000 == 0:
                    logger.info(f"Processed {packet_count} packets...")
                
                if IP not in pkt:
                    continue

                src       = pkt[IP].src
                dst       = pkt[IP].dst
                proto     = pkt[IP].proto
                length    = len(pkt)
                timestamp = float(pkt.time)

                sport, dport, tcp_flags = 0, 0, 0

                if TCP in pkt:
                    sport     = pkt[TCP].sport
                    dport     = pkt[TCP].dport
                    tcp_flags = int(pkt[TCP].flags)
                elif UDP in pkt:
                    sport = pkt[UDP].sport
                    dport = pkt[UDP].dport

                # To match live_capture exactly, we need ICMP layer
                icmp_type = 0
                if proto == 1 and pkt.haslayer('ICMP'):
                    icmp_type = int(pkt['ICMP'].type)

                flow_key = (src, dst, sport, dport, proto)

                if flow_key not in flows:
                    flows[flow_key] = {
                        "src_ip":         src,
                        "dst_ip":         dst,
                        "src_port":       sport,
                        "dst_port":       dport,
                        "protocol":       proto,
                        "packet_count":   0,
                        "total_bytes":    0,
                        "max_pkt_len":    0,
                        "min_pkt_len":    float("inf"),
                        "tcp_flags_or":   0,
                        "icmp_type":      0,
                        "hist_0_128":     0,
                        "hist_128_256":   0,
                        "hist_256_512":   0,
                        "hist_512_1024":  0,
                        "hist_1024_1514": 0,
                        "start_time":     timestamp,
                        "last_time":      timestamp,
                    }

                flow = flows[flow_key]
                flow["packet_count"]  += 1
                flow["total_bytes"]   += length
                flow["last_time"]      = timestamp
                flow["tcp_flags_or"]  |= tcp_flags
                if icmp_type:
                    flow["icmp_type"]  = icmp_type

                if length > flow["max_pkt_len"]:
                    flow["max_pkt_len"] = length
                if length < flow["min_pkt_len"]:
                    flow["min_pkt_len"] = length

                if length <= 128:
                    flow["hist_0_128"]     += 1
                elif length <= 256:
                    flow["hist_128_256"]   += 1
                elif length <= 512:
                    flow["hist_256_512"]   += 1
                elif length <= 1024:
                    flow["hist_512_1024"]  += 1
                else:
                    flow["hist_1024_1514"] += 1

    except Exception as e:
        logger.error(f"Error reading PCAP streaming loop: {e}")
        return None

    # Convert all raw flows to the exact 40-feature model schema
    final_features_list = []
    for raw_flow in flows.values():
        feat_dict = convert_flow_to_features(raw_flow)
        final_features_list.append(feat_dict)

    if not final_features_list:
        logger.warning("No IP flows found in PCAP.")
        return None

    df = pd.DataFrame(final_features_list)
    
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
