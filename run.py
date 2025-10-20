# run.py

from scapy.all import get_if_list # <-- Add this import

import queue
import threading
import joblib  # Pre-load for dashboard
from sniffer_service import PacketSniffer
from dashboard_app import run_server
from retrainer import run_periodic_retraining

if __name__ == "__main__":
    all_packets_queue = queue.Queue()
    alert_queue = queue.Queue()

    sniffer = PacketSniffer(all_packets_queue, alert_queue)
    sniffer.start()

    retrainer_thread = threading.Thread(target=run_periodic_retraining, daemon=True)
    retrainer_thread.start()
    
    run_server(all_packets_queue, alert_queue)
    print("--- Available Network Interfaces ---")
    print(get_if_list())
    print("------------------------------------")
    # ---------------------------------------------

    all_packets_queue = queue.Queue()