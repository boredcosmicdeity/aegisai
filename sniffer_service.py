# sniffer_service.py (With Side-by-Side Prediction)

import threading
import time
from scapy.all import sniff, IP, TCP, UDP, get_if_list
import joblib
import pandas as pd
from plyer import notification

# --- 1. Load the AI Model and Utilities ---
model = joblib.load('model.joblib')
scaler = joblib.load('scaler.joblib')
feature_columns = joblib.load('feature_columns.joblib')
encoder_proto = joblib.load('encoder_proto.joblib')
encoder_state = joblib.load('encoder_state.joblib')
print("[Sniffer Service] AI model and utilities loaded.")

# --- 2. Rule-Based Detector State ---
connection_attempts = {}
TIME_WINDOW = 10
ATTEMPT_THRESHOLD = 5 

class PacketSniffer(threading.Thread):
    def __init__(self, all_packets_queue, alert_queue):
        super().__init__()
        self.daemon = True
        self.all_packets_queue = all_packets_queue
        self.alert_queue = alert_queue
        self.already_alerted = set()
        self.interface = self.find_interface()

    def find_interface(self):
        print("--- Available Network Interfaces ---")
        print(get_if_list())
        for iface in get_if_list():
            if "ethernet" in iface.lower() or "wi-fi" in iface.lower():
                print(f"[+] Using interface: {iface}")
                return iface
        print("[!] Could not auto-detect primary interface. Using default.")
        return None

    def process_packet(self, packet):
        summary = packet.summary()
        self.all_packets_queue.put(summary)

        if IP not in packet:
            return

        src_ip = packet[IP].src
        
        # --- 3. Rule-Based Port Scan Detection Logic ---
        if TCP in packet and packet[TCP].flags == 'S':
            current_time = time.time()
            if src_ip not in connection_attempts:
                connection_attempts[src_ip] = []
            
            connection_attempts[src_ip].append(current_time)
            connection_attempts[src_ip] = [t for t in connection_attempts[src_ip] if current_time - t < TIME_WINDOW]
            
            if len(connection_attempts[src_ip]) > ATTEMPT_THRESHOLD and src_ip not in self.already_alerted:
                alert_reason = f"Port scan detected ({len(connection_attempts[src_ip])} attempts)"
                self.trigger_alert(summary, src_ip, alert_reason)
                self.already_alerted.add(src_ip)
                return

        # --- 4. If not caught by a rule, proceed to AI Prediction ---
        features = {col: 0 for col in feature_columns}
        features['sbytes'], features['sttl'] = len(packet), packet[IP].ttl
        proto_str, state_str = "other", "other"
        if TCP in packet: proto_str, state_str = "tcp", "EST"
        elif UDP in packet: proto_str, state_str = "udp", "CON"
        try:
            features['proto'] = encoder_proto.transform([str(proto_str)])[0]
            features['state'] = encoder_state.transform([str(state_str)])[0]
        except ValueError:
            features['proto'], features['state'] = -1, -1

        packet_df = pd.DataFrame([features], columns=feature_columns).fillna(0)
        packet_scaled = scaler.transform(packet_df)
        prediction = model.predict(packet_scaled)[0]

        # --- THIS IS THE PROOF YOU ARE LOOKING FOR ---
        print(f"[*] Packet: {summary:<70} | Prediction: {'MALICIOUS' if prediction == 1 else 'Safe'}")
        
        if prediction == 1 and src_ip not in self.already_alerted:
            alert_reason = "AI model flagged as suspicious"
            self.trigger_alert(summary, src_ip, alert_reason, features)
            self.already_alerted.add(src_ip)

    def trigger_alert(self, summary, src_ip, reason, features=None):
        print(f"🚨 ALERT from {src_ip}: {reason}")
        alert_data = {"summary": summary, "ip": src_ip, "features": features}
        self.alert_queue.put(alert_data)
        notification.notify(title=f"🚨 AI Firewall Alert!", message=f"Source IP: {src_ip}\nReason: {reason}", app_name="AI Firewall", timeout=10)

    def run(self):
        print("[Sniffer Service] Starting Hybrid Detection Engine...")
        sniff(prn=self.process_packet, store=False, iface=self.interface)