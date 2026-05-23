from scapy.all import *
import time
from collections import defaultdict

packet_count = defaultdict(int)
start_time = time.time()

THRESHOLD = 50  # packets per second (you can adjust)

def detect(pkt):
    global start_time

    current_time = time.time()
    packet_count[int(current_time)] += 1

    # Calculate packets in last second
    current_second = int(current_time)

    if packet_count[current_second] > THRESHOLD:
        print("\n!!! ALERT: Possible DoS Attack Detected !!!")
        print(f"High traffic: {packet_count[current_second]} packets/sec\n")

print("Starting DoS detection... Press CTRL+C to stop")

sniff(prn=detect, store=0)
