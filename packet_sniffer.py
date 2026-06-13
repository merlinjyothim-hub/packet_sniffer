import socket
import struct
import datetime

filter_type = input("Enter protocol (TCP/UDP/ALL): ").upper()

s = socket.socket(
    socket.AF_PACKET,
    socket.SOCK_RAW,
    socket.ntohs(3)
)

log_file = open("packet_log.csv", "a")
log_file.write("Time,Source IP,Destination IP,Protocol,Length\n")

print("Listening for packets...")

while True:

    packet, addr = s.recvfrom(65565)

    ip_header = packet[14:34]

    iph = struct.unpack(
        '!BBHHHBBH4s4s',
        ip_header
    )

    source_ip = socket.inet_ntoa(iph[8])
    destination_ip = socket.inet_ntoa(iph[9])

    protocol = iph[6]

    if protocol == 1:
        protocol_name = "ICMP"

    elif protocol == 6:
        protocol_name = "TCP"

    elif protocol == 17:
        protocol_name = "UDP"

    else:
        protocol_name = "OTHER"

    if filter_type != "ALL":

        if protocol_name != filter_type:
            continue

    print("----------------------")
    print("Source:", source_ip)
    print("Destination:", destination_ip)
    print("Protocol:", protocol_name)
    print("Length:", len(packet))


    time_now = datetime.datetime.now()

    log_file.write(
    f"{time_now},{source_ip},{destination_ip},{protocol_name},{len(packet)}\n"
    
    )

    log_file.flush()
