"""
Small script that can rearrange certain packets; used for testing purposes to better understand how the program handles clearly 
incorrect data. Stop unknowing GIGO.

"""

from scapy.all import PcapNgWriter, rdpcap

TARGET_PACKET = 5       # This is the packet No. as seen in Wireshark
SHIFT_SECONDS = 0.0001  # The amount of seconds a certain packet should be shifted, negatives are also allowed
FILE_PATH = ""
OUTPUT_FILE_PATH = ""

## The Actual code

packets = rdpcap(FILE_PATH)
target_index = (TARGET_PACKET-1)    # Indexes in python start at 0

packets[target_index].time += SHIFT_SECONDS
packets = sorted(packets, key=lambda p: p.time) # Sorts the packets chronological again

PcapNgWriter(OUTPUT_FILE_PATH).write(packets)