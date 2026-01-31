from scapy.all import sniff, IP, TCP, UDP, ICMP

def packet_callback(packet):
    # Check if the packet has an IP layer
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto = packet[IP].proto
        
        # Determine the protocol name
        protocol_name = "Other"
        if packet.haslayer(TCP):
            protocol_name = "TCP"
        elif packet.haslayer(UDP):
            protocol_name = "UDP"
        elif packet.haslayer(ICMP):
            protocol_name = "ICMP"

        # Format output similar to tcpdump
        print(f"[+] {protocol_name} | {src_ip} -> {dst_ip}")
        
        # If it's a TCP packet, show the ports
        if packet.haslayer(TCP):
            print(f"    Port: {packet[TCP].sport} -> {packet[TCP].dport}")

print("--- Starting Sniffer (Press Ctrl+C to stop) ---")

sniff(prn=packet_callback, store=False)
