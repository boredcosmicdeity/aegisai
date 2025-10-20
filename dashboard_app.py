# dashboard_app.py
from flask import Flask, render_template
from flask_socketio import SocketIO
import threading
import subprocess
import webbrowser
import pandas as pd
import os
import joblib 
app = Flask(__name__)
socketio = SocketIO(app, async_mode='threading')
feature_columns = joblib.load('feature_columns.joblib') # Load feature order

def run_server(all_packets_queue, alert_queue):
    def push_all_packets():
        while True: socketio.emit('new_packet', {'data': all_packets_queue.get()})

    def push_alerts():
        while True: socketio.emit('new_alert', alert_queue.get())

    @app.route('/')
    def index(): return render_template('index.html')
    
    @socketio.on('block_ip')
    def handle_block_ip(data):
        ip = data['ip']
        try:
            cmd = f'netsh advfirewall firewall add rule name="Block_AI_{ip}" dir=in action=block remoteip={ip}'
            subprocess.run(cmd, shell=True, check=True)
            socketio.emit('block_status', {'status': f'Successfully blocked {ip}'})
        except Exception as e:
            socketio.emit('block_status', {'status': f'Error blocking {ip}: {e}'})

    @socketio.on('user_feedback')
    def handle_feedback(data):
        log_file = 'feedback_log.csv'
        df = pd.DataFrame([data['features']])
        df['label'] = data['decision']
        df = df[feature_columns + ['label']]
        df.to_csv(log_file, mode='a', header=not os.path.isfile(log_file), index=False)
        socketio.emit('block_status', {'status': f'Feedback logged. Model will retrain.'})

    threading.Thread(target=push_all_packets, daemon=True).start()
    threading.Thread(target=push_alerts, daemon=True).start()
    
    webbrowser.open('http://127.0.0.1:5000')
    socketio.run(app, host='127.0.0.1', port=5000, allow_unsafe_werkzeug=True)