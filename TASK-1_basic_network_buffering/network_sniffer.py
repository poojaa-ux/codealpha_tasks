from scapy.all import sniff, wrpcap, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw


def printable(data):
    """Turn raw bytes into readable text (unreadable bytes become dots)."""
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def show_packet(packet):
    """Runs once for every captured packet."""
    if IP not in packet:
        return

    ip = packet[IP]
    protocol, ports = "OTHER", ""

    if TCP in packet:
        protocol = "TCP"
        ports = f"{packet[TCP].sport} -> {packet[TCP].dport}"
    elif UDP in packet:
        protocol = "UDP"
        ports = f"{packet[UDP].sport} -> {packet[UDP].dport}"
    elif ICMP in packet:
        protocol = "ICMP"

    print("-" * 60)
    print(f"Source IP      : {ip.src}")
    print(f"Destination IP : {ip.dst}")
    print(f"Protocol       : {protocol}")
    if ports:
        print(f"Ports          : {ports}")
    print(f"Length         : {len(packet)} bytes")

    if DNS in packet and DNSQR in packet:
        name = packet[DNSQR].qname.decode(errors="replace")
        print(f"DNS name       : {name}")
    elif Raw in packet:
        print(f"Payload        : {printable(packet[Raw].load[:80])}")


print("Capturing 150 packets... (press Ctrl+C to stop early)")
packets = sniff(filter="ip", prn=show_packet, count=150)

wrpcap("capture.pcap", packets)
print(f"\nDone. Saved {len(packets)} packets to capture.pcap")