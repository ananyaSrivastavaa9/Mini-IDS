import socket
import os
host = socket.gethostbyname(socket.gethostname())

sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
sniffer.bind((host, 0))

sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

if os.name == "nt":
    sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)

print(f"[INFO] Packet Sniffer started on {host}. Press Ctrl+C to stop.")

try:
    while True:
        raw_packet, addr = sniffer.recvfrom(65565)
        print(f"[PACKET] From: {addr} | Size: {len(raw_packet)} bytes")
except KeyboardInterrupt:
    print("\n[INFO] Sniffer stopped.")
    if os.name == "nt":
        sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)