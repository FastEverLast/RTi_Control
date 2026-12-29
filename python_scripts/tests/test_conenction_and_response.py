"""
Basic Script made to test how the RTi Controller responds to commands and what can be left out

This script tests:

a) Opening a connection with the RTi Controller 
b) More importantly, actually sending commands to the Controller to see if it actually responds and runs the macro
c) If closing the connection and creating a new one moments later has any unwanted side effects

This script is companion script to tests/test_establishing_connection and should preferably be used AFTER you already
confirmed tests/test_establishing_connection can open and keep a connection alive.

P.S. When referring to the 'handshake', I am referring to what is labelled in code as RTI_RESPONSE

"""

import ast
import socket
import threading
import time

RTI_CNTRL_IP = "192.168.1.26"
RTI_CNTRL_PORT = 4110  # This port should stay standard but just in case

# Add your Controller's info here; dummy info is just added by default
CLIENT_HELLO = "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
RTI_RESPONSE = "60d8f499d048cf2700ec234dc241ed3de845238ff61bc7469f4a9249677a7430048105ea8204b1ea938cfccf28645ab637b3c8c0786889b0e7d0e5b678bb77a2c48aace5543c26c194c89751b239798a0bd5af3976ff68eaaa7f9a0f147edda600babf4e850151a130ecf2130efc0b00389a9b48eafe260f541f59d5011c4fe9"
SETUP_BLOCK_A = "810d142000020002ba82"
SETUP_BLOCK_B = "810d14210003000000ba82"
KEEPALIVE_BLOCK = "810e142000bd82"


CONNECT_TIMEOUT = 5
READ_TIMEOUT = 4

cmd_cntr = 1
COMMANDS = []
while True:
    COMMANDS_STR = input(f"Enter Command {cmd_cntr}; use x to finalise your selection: ")       # TODO: Add same coloured terminal system extract_codes_from_pcap uses
    if COMMANDS_STR == "x" or COMMANDS_STR == "X":
        break
    COMMANDS.append(ast.literal_eval(COMMANDS_STR))
    cmd_cntr += 1


## Helpers >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>

    # Just what it says
def i_work_in_bytes(length: int):
        return 2*length


    # Identifies frames from a TCP stream of data to know what to respond to
def identify_frames(buf: bytes):    
    # Find what structure the VAR and SME frames use, mine is 0x0d and 0x0e, may be different
    if int(SETUP_BLOCK_A[2:4], 16) != int(SETUP_BLOCK_B[2:4], 16):
        raise ValueError()
        
    var_byte = int(SETUP_BLOCK_A[2:4], 16)
    sme_byte = int(KEEPALIVE_BLOCK[2:4], 16)


    frames = []
    pos = 0
    length = len(buf)
    while pos < length:
        if buf[pos] != 0x81:    # Use the fact that all of these instructions start with 81 to identify them
            pos += 1
            continue

        if pos + 1 >= length: 
            break             

        ftype = buf[pos + 1]
        if ftype == sme_byte:
            frame_len = 7           # All frames with a SME byte are the same size (Keepalive)
        elif ftype == var_byte:     # If a frame has a VAR byte, its size can differ
            if pos + 6 > length:
                break
            payload_len = (buf[pos + 4] << 8) | buf[pos + 5]    # MATH
            frame_len = 1 + 3 + 2 + payload_len + 1 + 1 
        else:
            pos += 1
            continue

        if pos + frame_len > length:
            break                   # Incomplete frame, wait for more data
        cand = buf[pos:pos + frame_len]

        if cand[-1] == 0x82:       # Use the fact that all of these instructions end with 82 to know if the ending candidate is correct
            frames.append(cand)
            pos += frame_len
        else:
            pos += 1                # False positive, keep on scanning for the 82; it must be here somewhere, right?

    return frames, buf[pos:]


## <<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<


class TrackKeeper:      # Keeps track of the SEQ and TXN counters and return the command with TXN, SEQ and even the CHECKSUM added
    def __init__(self, start_seq: str = "01", start_txn: str = "01"):
        self.curr_seq = int(start_seq, 16)
        self.curr_txn = int(start_txn, 16)

    

    def fill_in(self, cmd: list):   # TODO: Add check for 81 and 82 because... yeah not good if it it is the same byte as the starting and ending bytes...
        new_cmd = list(cmd)     # Doesn't make a new name for the same list but an actual copy
        for entry in range(2):
            new_cmd[entry] = new_cmd[entry].replace("__", f"{self.curr_seq:02x}")
            self.curr_seq = (self.curr_seq + 1) & 0xFF  # The SEQ counter goes up for EVERY PACKET of a command

            new_cmd[entry] = new_cmd[entry].replace("--", f"{self.curr_txn:02x}")

            barebones_cmd = (new_cmd[entry])[2:-4]      # Strip away the starting and ending bits and also the placeholder checksum
            chk = (~sum(bytes.fromhex(barebones_cmd))) & 0xFF
            new_cmd[entry] = new_cmd[entry].replace("**", f"{chk:02x}")

        self.curr_txn = (self.curr_txn + 1) & 0xFF # The TXN counter goes up for EVERY INSTANCE of a command

        return new_cmd


class SendCommands:     # Does the actual work by sending the commands 

    def __init__(self):
        self.sock = None
        self.end = False
        self.thread = None
        self.track = TrackKeeper("58", "58")    # Set to 58 because weirdly enough it seems like the RTi Panel always starts its counter in the 50's and it almost seems more unstable if you start it as 01

    def connect(self):

        self.sock = socket.create_connection(
            (RTI_CNTRL_IP, RTI_CNTRL_PORT), timeout=CONNECT_TIMEOUT
        )
        self.sock.settimeout(READ_TIMEOUT)
        self.sock.sendall(bytes.fromhex(CLIENT_HELLO))
        self.sock.sendall(bytes.fromhex(RTI_RESPONSE))
        self.sock.sendall(bytes.fromhex(SETUP_BLOCK_A))
        self.sock.sendall(bytes.fromhex(SETUP_BLOCK_B))

        self.thread = threading.Thread(target=self.keepalive_loop, daemon=True)
        self.thread.start()
        time.sleep(1)  #    Let the RTi Controller authenticate you first before sending commands

    def keepalive_loop(self):   # Responds to the Controller's KEEPALIVE packet with its own
        buf = b""
        while not self.end:
            try:
                # pyrefly: ignore[missing-attribute]
                chunk = self.sock.recv(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            if not chunk:
                print("<Connection closed by RTi Controller>")
                break
            buf += chunk
            frames, buf = identify_frames(buf)
            for f in frames:
                if f[1:-2] == bytes.fromhex(KEEPALIVE_BLOCK[2:10]):
                    try:
                        # pyrefly: ignore[missing-attribute]
                        self.sock.sendall(bytes.fromhex(KEEPALIVE_BLOCK))
                    except OSError:
                        return


    def run_command(self, packets: list, selection: int):  
        comp = self.track.fill_in(packets[selection])
        print(comp)
        # pyrefly: ignore[missing-attribute]
        self.sock.sendall(bytes.fromhex(comp[0]))
        # pyrefly: ignore[missing-attribute]
        self.sock.sendall(bytes.fromhex(comp[1]))


    def close(self):
        self.end = True
        if self.sock:
            self.sock.close()


if __name__ == "__main__":
    session = SendCommands()
    session.connect()

    try:
        while True:
            select = int(input(f"Enter which command to run (1 - {cmd_cntr-1}) or (q)uit: "))
            session.run_command(COMMANDS, (select-1))
            time.sleep(5)
            print(f"Sent Command {select}")
    except:     # TODO: Make exceptions better, this is here for if the user (q)uits but it can be better
        session.close() 
    finally:
        session.close()