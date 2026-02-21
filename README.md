# Mini Intrusion Detection System (Mini IDS)

## About the Project
This is a beginner-level Mini Intrusion Detection System built using Python.

The project monitors network activity and detects:
- Brute Force attacks
- Suspicious repeated requests from the same IP

## How the Project Works
1. Packet Sniffer captures network packets
2. Analyzer checks IP behavior
3. Alerts are generated for suspicious activity
4. Alerts are saved in alerts.log file

## Files in this Project
- mini_ids.py → Main IDS controller
- step1_sniffer.py → Packet sniffing module
- step2_analyzer.py → Attack detection logic
- alerts.log → Stores detected alerts

## How to Run
Run the project using:
python mini_ids.py

(Administrator mode required on Windows)

## Status
Project is working and detects attacks in real time.