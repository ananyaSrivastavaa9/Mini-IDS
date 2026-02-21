import socket
import os
import time
import logging
from collections import defaultdict

logging.basicConfig(filename="alerts.log",
                    level=logging.INFO,
                    format='%(asctime)s - %(message)s')

host = socket.gethostbyname(socket.gethostname())
sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
sniffer.bind((host, 0))
sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

if os.name == "nt":
    sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)

print(f"[INFO] Mini IDS started on {host}. Press Ctrl+C to stop.")

ip_ports = defaultdict(set)
ip_requests = defaultdict(list)
PORT_SCAN_THRESHOLD = 3
BRUTE_FORCE_THRESHOLD = 5
TIME_WINDOW = 10 

try:
    while True:
        raw_packet, addr = sniffer.recvfrom(65565)
        ip = addr[0]
        port = 0 
        timestamp = time.time()

        ip_ports[ip].add(port)
        if len(ip_ports[ip]) >= PORT_SCAN_THRESHOLD:
            alert_msg = f"[ALERT] Port Scan detected from {ip} | Ports accessed: {ip_ports[ip]}"
            print(alert_msg)
            logging.info(alert_msg)
            
        ip_requests[ip].append(timestamp)
        # Remove old timestamps beyond TIME_WINDOW
        ip_requests[ip] = [ts for ts in ip_requests[ip] if timestamp - ts <= TIME_WINDOW]
        if len(ip_requests[ip]) >= BRUTE_FORCE_THRESHOLD:
            alert_msg = f"[ALERT] Brute Force detected from {ip} | {len(ip_requests[ip])} requests in {TIME_WINDOW}s"
            print(alert_msg)
            logging.info(alert_msg)

except KeyboardInterrupt:
    print("\n[INFO] Mini IDS stopped.")
    if os.name == "nt":
        sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)