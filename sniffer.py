import pyshark

# Protocol mapping for well-known IP protocols
protocol_mapping = {
    "1": "ICMP",
    "6": "TCP",
    "17": "UDP",
}

# Mapping of well-known port numbers to protocol names
well_known_ports = {
    "20": "FTP Data",
    "21": "FTP Control",
    "22": "SSH",
    "23": "Telnet",
    "25": "SMTP",
    "53": "DNS",
    "67": "DHCP Server",
    "68": "DHCP Client",
    "69": "TFTP",
    "80": "HTTP",
    "110": "POP3",
    "123": "NTP",
    "143": "IMAP",
    "161": "SNMP",
    "443": "HTTPS",
    "587": "SMTP (Submission)",
    "993": "IMAPS",
    "995": "POP3S",
    # Add more port numbers and protocol names as needed
}

def get_protocol_name(proto_num):
    return protocol_mapping.get(proto_num, "Unknown")

def get_higher_layer_protocol(tcp_src_port, tcp_dst_port):
    src_port_str = str(tcp_src_port)
    dst_port_str = str(tcp_dst_port)

    if src_port_str in well_known_ports:
        return well_known_ports[src_port_str]
    elif dst_port_str in well_known_ports:
        return well_known_ports[dst_port_str]
    else:
        return "Unknown"

# Specify the IP address you want to filter for
desired_ip = "192.168.1.1"  # Replace with the actual IP address

def packet_handler(pkt):
    if "IP" in pkt:
        src_ip = pkt.ip.src
        dst_ip = pkt.ip.dst
        proto_num = pkt.ip.proto
        proto_name = get_protocol_name(proto_num)

        if "TCP" in pkt:
            src_port = pkt.tcp.srcport
            dst_port = pkt.tcp.dstport
            higher_layer_protocol = get_higher_layer_protocol(src_port, dst_port)
        elif "UDP" in pkt:
            src_port = pkt.udp.srcport
            dst_port = pkt.udp.dstport
            higher_layer_protocol = get_higher_layer_protocol(src_port, dst_port)
        else:
            higher_layer_protocol = "Unknown"

        if src_ip == desired_ip or dst_ip == desired_ip:
            # Only print packets that match the desired IP address
            print(f"Source IP: {src_ip}, Source Port: {src_port}")
            print(f"Destination IP: {dst_ip}, Destination Port: {dst_port}")
            print(f"IP Protocol: {proto_name}")
            print(f"Higher Layer Protocol: {higher_layer_protocol}\n")

if __name__ == "__main__":
    # Replace "Wi-Fi" with the name of your LAN-connected interface.
    interface_name = "Wi-Fi"
    capture = pyshark.LiveCapture(interface=interface_name, display_filter="ip")  # Filter for IP packets
    capture.apply_on_packets(packet_handler)
