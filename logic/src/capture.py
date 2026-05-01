"""
capture.py
----------
Real-time packet capture using PyShark for AI Traffic Classifier.
"""

import threading
import sys
import os
import socket

# Add path for imports
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from predict import predict_traffic_single
from block_ip import get_blocker

class RealTimeCapture:
    def __init__(self, interface="Wi-Fi", on_prediction=None, bpf_filter="", target="all"):
        self.interface = interface
        self.on_prediction = on_prediction
        self.bpf_filter = bpf_filter
        self.target = target
        self._stop_event = threading.Event()
        self._thread = None
        self.blocker = get_blocker(dry_run=False)
        try:
            self.local_ip = socket.gethostbyname(socket.gethostname())
        except:
            self.local_ip = "127.0.0.1"

    def _pyshark_to_meta(self, pkt):
        """Convert PyShark packet to meta dict."""
        try:
            if not hasattr(pkt, 'ip'):
                return None
            meta = {
                'src_ip': pkt.ip.src,
                'dst_ip': pkt.ip.dst,
                'src_port': int(getattr(pkt[pkt.transport_layer], 'srcport', 0)) if pkt.transport_layer else 0,
                'dst_port': int(getattr(pkt[pkt.transport_layer], 'dstport', 0)) if pkt.transport_layer else 0,
                'protocol': pkt.transport_layer or 'IP',
                'length': int(pkt.length),
                'timestamp': float(pkt.sniff_timestamp),
            }
            return meta
        except:
            return None

    def _capture_loop(self):
        try:
            import pyshark
        except ImportError:
            print("PyShark not installed. Install with: pip install pyshark")
            return

        cap_kwargs = {'interface': self.interface}
        if self.bpf_filter:
            cap_kwargs['display_filter'] = self.bpf_filter

        try:
            capture = pyshark.LiveCapture(**cap_kwargs)
            for pkt in capture.sniff_continuously():
                if self._stop_event.is_set():
                    break

                meta = self._pyshark_to_meta(pkt)
                if meta is None:
                    continue

                # For simplicity, treat each packet as a flow (not aggregating)
                prediction = predict_traffic_single(meta)
                if self.on_prediction:
                    self.on_prediction(prediction, meta)
        except Exception as e:
            print(f"Capture error: {e}")

    def start(self):
        if self._thread is None:
            self._thread = threading.Thread(target=self._capture_loop)
            self._thread.daemon = True
            self._thread.start()

    def stop(self):
        self._stop_event.set()
        if self._thread:
            self._thread.join()