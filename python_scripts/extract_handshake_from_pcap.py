"""
Basic Script made to extract all necessary information from a .pcapng file

Prerequisites:

a) A .pcapng file. You can get one by mirroring the port of the RTi Controller or using rvictl with an iPhone and then sorting by
   your RTi Controller's ip (ip.addr == <Insert your Controller's IP>). I would recommend recording the interaction between RTiPanl and the
   Controller for at least ~10 seconds. MAKE SURE you only export the displayed packets; not ALL the captured packets.

How to use:

Once the script is run, it will ask for the absolute path to your .pcapng file, your RTi Controller's IP and its PORT. Once provided, it will output 
all the necessary device and handshake information needed for Home Assistant and the test file (tests/test_establishing_connection.py) if you want to debug stuff.

"""

# TODO: Add .pcap support

import ipaddress
import os

# pyrefly: ignore[missing-module-attribute]
from scapy.all import IP, TCP, rdpcap


## Check to make sure ip address is valid
def is_valid(ipadr):
    try:
        return isinstance(ipaddress.ip_address(ipadr), ipaddress.IPv4Address)
    except ValueError:
        return False


## Input >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>

# TODO: Add same coloured terminal system extract_codes_from_pcap uses
PCAPNG_FILE = input("Enter the absolute path of your .pcapng file: ")
while (PCAPNG_FILE == "") or (os.path.exists(PCAPNG_FILE) == False) or (PCAPNG_FILE[-7:] != ".pcapng"):
    PCAPNG_FILE = input("Not Valid. Enter the absolute path of your .pcapng file: ")

RTI_IP = input("Enter the IP of your RTi Controller: ")
while (RTI_IP == "") or (is_valid(RTI_IP) == False):
    RTI_IP = input("Not Valid. Enter the IP of your RTi Controller: ")

try:
    RTI_PORT = int(input("Enter the Port of your RTi Controller [Default = 4110]: "))
    if (RTI_PORT > 65535) or (RTI_PORT == 0):
        raise Exception()
except ValueError:
    print("Using default of :4110")
    RTI_PORT = 4110
except:
    print("Not Valid. Using default of :4110")
    RTI_PORT = 4110

# PANEL_IP = input("Enter the IP of the device with RTi Panel installed: ")
# while (PANEL_IP == "") or (is_valid(PANEL_IP) == False):
#     PANEL_IP = input("Not Valid. Enter the IP of your RTi Controller: ")

# <<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<


def find_panel(path: str):
    file = rdpcap(PCAPNG_FILE)
    panel_ip = "0.0.0.0"    # Default value

    for pkt in file:
        if IP in pkt and TCP in pkt and pkt[TCP].dport == RTI_PORT and pkt[IP].dst == RTI_IP:
            panel_ip = str(pkt[IP].src)
            print(panel_ip)
            break

    if panel_ip != "0.0.0.0":
        return(panel_ip)



def extract_handshake_from_pcap():
    file = rdpcap(PCAPNG_FILE)

    def matches_criteria(pkt, target_len, target_source = False):   # target_source is by default, false. When it is true, the code filters by target_ip
        if target_source:                                           # instead of destination_ip
            return (
                pkt.haslayer(IP) and 
                pkt[IP].src == find_panel(PCAPNG_FILE) and 
                pkt[TCP].dport == RTI_PORT and  # Stays the same though since the RTi Controller uses the same port when sending and receiving packets
                len(bytes(pkt[TCP].payload)) == target_len
            )
        else:
            return (
                pkt.haslayer(IP) and 
                pkt[IP].dst == RTI_IP and 
                pkt[TCP].dport == RTI_PORT and
                len(bytes(pkt[TCP].payload)) == target_len
                )


    file_numbered = list(enumerate(file, start=1))
    greetings = []
    greetings_last_id = 0
    for num, pkt in file_numbered:
        if matches_criteria(pkt, 128):
            data = bytes(pkt[TCP].payload)
            greetings.append(data)
            if greetings_last_id == 0:
                greetings_last_id = num
            else:
                if num - greetings_last_id == 1:    # Only runs if the packets are consecutive; this stops some weird bugs from occuring
                    greetings_last_id = num
                    break
                else:
                    greetings = []

    if len(greetings) != 2:
        if len(greetings) > 2:
            raise ValueError("Error. This error shouldn't be possible but it just happened so idk. Try fully recapturing the packets")
        elif len(greetings) < 2:
            raise ValueError("Error. Could not find CLIENT_HELLO or RTI_RESPONSE. Make sure you selected the right .pcapng file or recapture the packets")
    
    repeating_file = file_numbered[(greetings_last_id-1):]
    found_block_a = False
    found_block_b = False
    found_keepalive = False
    block_a = bytes(0)
    block_b = bytes(0)
    keepalive = bytes(0)
    for num, pkt in repeating_file:
        if (matches_criteria(pkt, 10)) and (found_block_a == False):
            data = bytes(pkt[TCP].payload)
            if data[0] == 0x81:
                block_a = data
                found_block_a = True

        if (matches_criteria(pkt, 11)) and (found_block_b == False):
            data = bytes(pkt[TCP].payload)
            if data[0] == 0x81:
                block_b = data
                found_block_b = True

        if (matches_criteria(pkt, 7)) and (found_keepalive == False):
            data = bytes(pkt[TCP].payload)
            if data[0] == 0x81:
                keepalive = data
                found_keepalive = True

        if found_block_a and found_block_b and found_keepalive:
            break


    # No checksums, can give just like that
    print(f'CLIENT_HELLO: "{greetings[0].hex()}"')
    print(f'RTI_RESPONSE: "{greetings[1].hex()}"')

    # Although it has a checksum, there is no need for actually caring about it because 
    # it doesn't change
    print(f'SETUP_BLOCK_A: "{block_a.hex()}"')
    print(f'SETUP_BLOCK_B: "{block_b.hex()}"')
    print(f'KEEPALIVE_BLOCK: "{keepalive.hex()}"')


extract_handshake_from_pcap()

