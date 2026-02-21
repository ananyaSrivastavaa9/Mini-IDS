import time
import logging
from collections import defaultdict

# Logging setup
logging.basicConfig(filename="alerts.log",
                    level=logging.INFO,
                    format='%(asctime)s - %(message)s')

# Sample packet data (IP, port, timestamp)
captured_packets = [
    ("10.21.117.115", 22, time.time()),
    ("10.21.117.115", 22, time.time()+1),
    ("10.21.117.115", 22, time.time()+2),
    ("10.21.117.111", 22, time.time()+1),
]

# Track requests by IP
ip_requests = defaultdict(list)
BRUTE_FORCE_THRESHOLD = 3  # simple example
TIME_WINDOW = 5  # seconds

current_time = time.time()

for ip, port, t in captured_packets:
    ip_requests[ip].append(t)
    # Remove old timestamps beyond time window
    ip_requests[ip] = [ts for ts in ip_requests[ip] if current_time - ts <= TIME_WINDOW]
    # Check threshold
    if len(ip_requests[ip]) >= BRUTE_FORCE_THRESHOLD:
        alert_msg = f"[ALERT] Brute Force detected from {ip} | {len(ip_requests[ip])} requests in {TIME_WINDOW}s"
        print(alert_msg)
        logging.info(alert_msg)