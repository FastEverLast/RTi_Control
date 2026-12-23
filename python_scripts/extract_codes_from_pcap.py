"""
Basic Script made to extract all commands from a .pcapng file

Prerequisites:

a) A .pcapng file. You can get one by mirroring the port of the RTi Controller or using rvictl with an iPhone and then sorting by your RTi Controller's
   ip (ip.addr == <Insert your Controller's IP>) as well as sorting out any TCP retransmissions (!(tcp.analysis.retransmission || tcp.analysis.fast_retransmission)); 
   or just use !(tcp.analysis.retransmission || tcp.analysis.fast_retransmission) || ip.addr == <Insert your Controller's IP> as a all-in-one filter. 
   I would recommend recording each command twice but the script is written in such a way that it isn't neccessary to do so.

How to use:

Once the script is run, it will ask for the absolute path to your .pcapng file, your RTi Controller's IP and its PORT. Once provided, it will
output all the necessary command information needed for Home Assistant and the test file (tests/test_conenction_and_response.py) if you want to debug stuff.

"""

# TODO: Add .pcap support

import ipaddress
import os
import re
import sys
from collections import Counter

# pyrefly: ignore[missing-module-attribute]
from scapy.all import IP, TCP, rdpcap

# Custom Error Styling >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>

def throw(error_type, error):
    sys.exit(f"\033[91;1m{error_type}:\033[0m \033[91m{error}\033[0m")


def warn(warn_type, warning):
    print(f"\033[93;1m{warn_type}:\033[0m \033[90m{warning}\033[0m")

def invalid(validity_type, error):
    return f"\033[1;38;5;208m{validity_type}.\033[0m {error}\033[0m"

def inform(information):
    return f"\033[90;1m{information}\033[0m"

# <<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<


## Check to make sure ip address is valid
def is_valid(ipadr):
    try:
        return isinstance(ipaddress.ip_address(ipadr), ipaddress.IPv4Address)
    except ValueError:
        return False


## Input >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>

PCAPNG_FILE = input("Enter the path of your .pcapng file: ")
while (PCAPNG_FILE == "") or (os.path.exists(PCAPNG_FILE) == False) or (PCAPNG_FILE[-7:] != ".pcapng"):
    PCAPNG_FILE = input(invalid("Invalid File Path",  "Enter the absolute path of your .pcapng file: "))

RTI_IP = input("Enter the IP of your RTi Controller: ")
while (RTI_IP == "") or (is_valid(RTI_IP) == False):
    RTI_IP = input(invalid("Invalid IP address",  "Enter the IP of your RTi Controller: "))

try:
    RTI_PORT = int(input("Enter the Port of your RTi Controller [Default = 4110]: "))
    if (RTI_PORT > 65535) or (RTI_PORT == 0):
        raise Exception()
except ValueError:
    print(inform("Using default of :4110\n"))
    RTI_PORT = 4110
except:
    print(invalid("Invalid Range", "Using default of :4110\n"))
    RTI_PORT = 4110


# <<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<


def find_panel(path: str):
    file = rdpcap(PCAPNG_FILE)
    panel_ip = "0.0.0.0"    # Default value

    for pkt in file:
        if IP in pkt and TCP in pkt and pkt[TCP].dport == RTI_PORT and pkt[IP].dst == RTI_IP:
            panel_ip = str(pkt[IP].src)
            break

    if panel_ip != "0.0.0.0":
        return(panel_ip)


def find_ocur_in_cmd(cmd, occurance):
    counts = Counter(cmd)

    matches = []
    for num, count in counts.items():
        if count == occurance:
            matches.append(num)

    if len(matches) != 1:
        throw("FileFormatError", "Could not identify TXN or SEQ counter. This could be due to corrupted data or a really perfect coincidence; try recapturing your commands, but in a non-linear fashion")

    return matches[0]



def extract_code_from_pcap():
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
    codes_19 = []
    codes_15 = []
    for num, pkt in file_numbered:
        if matches_criteria(pkt, 19):
            data = (bytes(pkt[TCP].payload)).hex()
            codes_19.append(data)
            for num_15, pkt_15 in file_numbered[(num-1):]:
                if matches_criteria(pkt_15, 15):
                    data_15 = (bytes(pkt_15[TCP].payload)).hex()
                    codes_15.append(data_15)
                    break

    if len(codes_15) != len(codes_19):
        throw("FileFormatError", "Please make sure you filtered out all TCP retransmissions in WireShark --> !(tcp.analysis.retransmission || tcp.analysis.fast_retransmission) and try again")

    was = ""
    seq_poss = []
    txn_poss = []
    if len(codes_19) != 0:
        for chars in range(0, 38, 2):
            if len(codes_19) <= 2:
                throw("InputError", "The .pcapng file should have, at least 3 different commands. Unable to identify dump structure")
            for entry in range(2):  # First finds all possible examples, then later checks them against the entire code_19 list
                if was == "":
                    was = (codes_19[entry])[chars:chars+2]
                
                if int(was, 16) + 2 == int((codes_19[entry])[chars:chars+2], 16):
                    seq_poss.append(chars)

                if int(was, 16) + 1 == int((codes_19[entry])[chars:chars+2], 16):
                    txn_poss.append(chars)

            was = ""

    check_txn = []
    winner_txn = 0
    for txn in txn_poss:
        check_txn = []
        for entry in codes_19:
            check_txn.append(entry[txn:txn+2])

        for entry in range(1, len(check_txn)):
            if int(check_txn[entry], 16) != (int(check_txn[entry-1], 16) + 1) & 0xFF:
                break
        else:
            winner_txn = txn
            break


    # Since the txn is the exact same for both the 19-length chunk and the 15-length chunk, all one has to do is find it
    txn_count = -1
    txn_15_poss = []
    for find_txn in check_txn:
        txn_count += 1
        for match in re.finditer(find_txn, re.escape(codes_15[txn_count])):
            txn_15_poss.append(match.start())

    winner_txn_15 = find_ocur_in_cmd(txn_15_poss, len(codes_15))
    

    check_seq = []
    winner_seq = 0
    for seq in seq_poss:
        check_seq = []
        for entry in codes_19:
            check_seq.append(entry[seq:seq+2])

        for entry in range(1, len(check_seq)):
            if int(check_seq[entry], 16) != (int(check_seq[entry-1], 16) + 2) & 0xFF:
                break
        else:
            winner_seq = seq
            break
                    
    # Since the seq differs by only 1 for both the 19-length chunk and the 15-length chunk, all one has to do is find it
    seq_count = -1
    seq_15_poss = []
    for find_seq in check_seq:
        seq_count += 1
        for match in re.finditer(f"{(int(find_seq, 16) + 1):x}", re.escape(codes_15[seq_count])):
            seq_15_poss.append(match.start())

    winner_seq_15 = find_ocur_in_cmd(seq_15_poss, len(codes_15))
    
    if winner_seq != winner_seq_15:     # In all my testing, it was always the same, so if it isn't, just give a warning
        warn("FileFormatWarning", "SEQUENCE bit's position differs between the two commands. You can ignore this if you know what you're doing")


    for f in range(len(codes_19)):  # len(codes_19) == len(codes_15)
        # First, codes_19:
        t_codes_19 = list(codes_19[f])
        t_codes_19[winner_txn:winner_txn+2] = "--"
        t_codes_19[winner_seq:winner_seq+2] = "__"
        t_codes_19[-4:-2] = "**"    # Also removes the checksum because a new one needs to be created

        f_codes_19 = "".join(t_codes_19)


        # Then, codes_15:
        t_codes_15 = list(codes_15[f])
        t_codes_15[winner_txn_15:winner_txn_15+2] = "--"
        t_codes_15[winner_seq_15:winner_seq_15+2] = "__"
        t_codes_15[-4:-2] = "**"    # Same

        f_codes_15 = "".join(t_codes_15)

        print(f"Command {f+1}: ['{f_codes_19}', '{f_codes_15}']")
            



extract_code_from_pcap()

