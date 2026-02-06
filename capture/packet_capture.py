from scapy.all import sniff, IP, TCP, UDP, ARP
import pandas as pd

def capture_packets(count=100):
    packets = []

    def process(packet):
        if IP in packet:
            proto = "OTHER"
            dst_port = None

            if TCP in packet:
                proto = "TCP"
                dst_port = packet[TCP].dport
            elif UDP in packet:
                proto = "UDP"
                dst_port = packet[UDP].dport

            packets.append({
                "src_ip": packet[IP].src,
                "dst_ip": packet[IP].dst,
                "protocol": proto,
                "dst_port": dst_port,
                "length": len(packet)
            })

        elif ARP in packet:
            packets.append({
                "src_ip": packet[ARP].psrc,
                "dst_ip": packet[ARP].pdst,
                "protocol": "ARP",
                "dst_port": None,
                "length": len(packet)
            })

    sniff(prn=process, count=count)
    return pd.DataFrame(packets)
