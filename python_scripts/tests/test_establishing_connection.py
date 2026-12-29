"""
Basic Script made to test how the RTi Controller responds to commands and what can be left out

This script tests if:

a) If the RTi Controller would allow old, outdated handshakes, if not: how long it takes before closing the connection and what the response is
b) How the RTi Controller behaves when a fake, randomly generated handsake that the controller has never seen before is sent.
c) If the RTi Controller even needs the handshake at all and if sending SETUP_BLOCKS and KEEPALIVE would be enough.

Turns out the RTi Controller's handshake with the RTiPanel app only checks the structure of the block, not actually if the block is newly generated.
This means fake, randomly generated handshakes will be rejected but old, verified handshakes that can be easily obtained using port mirroring or rvictl
combined with wireshark; will be perfectly valid.

This means that, even though the RTi Controller and Panel create a new handshake on evey cold start, it doesn't matter since the RTi Controller will happily
accept any handshake, even those that are months old.

Another script then tests if the RTi Controller will respond to a command from a python script; e.g. Switching on The Kitchen on Source 1 (tests/test_conenction_and_response.py).

P.S. When referring to the 'handshake', I am referring to what is labelled in code as RTI_RESPONSE

"""

import secrets
import socket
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

# TODO: Add same coloured terminal system extract_codes_from_pcap uses

## Helpers >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>

    # Debugging purposes only, describes frames
def describe(frame: bytes) -> str:
    if len(frame) < 4:
        return f"short/garbage: {frame.hex()}"
    body = frame[1:-2]
    chk = frame[-2]
    ok = ((~sum(body)) & 0xFF == chk)   # Check if the checksum matches
    return f"body={body.hex()} chk={chk:02x} ({'OK' if ok else 'BAD'})"


    # Reads and reports on incoming frames, mostly for test purposes although it is also responsible for sending the keepalive packets
def _read_and_report(sock: socket.socket, duration: float, echo_keepalives = True):
    sock.settimeout(READ_TIMEOUT)
    end = time.monotonic() + duration
    buf = b""
    all_frames = []
    closed = False

    while time.monotonic() < end:
        try:
            chunk = sock.recv(4096)
        except TimeoutError:
            continue            # Just try again, don't bring everything down as well
        if not chunk:
            closed = True
            break
        buf += chunk
        frames, new_buf = identify_frames(buf)
        buf = new_buf    # Set the buffer to the new one

        for frm in frames:
            curr_time = time.monotonic()
            all_frames.append((curr_time, frm))
            print(f"  [{curr_time % 1000:7.2f}] recv: {describe(frm)}")
            if echo_keepalives and frm[1:-2] == bytes.fromhex(KEEPALIVE_BLOCK[2:10]):
                print(f"  [{curr_time % 1000:7.2f}] echoing keepalive back")
                sock.sendall(bytes.fromhex(KEEPALIVE_BLOCK))

    if closed:
        print("<Connection closed by RTi Controller>")

    print(
        f"\nTotal: {len(all_frames)} frame(s) over {duration}s"
        f"{', ' + str(len(buf)) + ' leftover unparsed bytes' if buf else ''}."
    )
    if not all_frames and not buf:
        print("<No response received before timeout>")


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


## Actual EXPERIMENTS

def experiment_A_replay_handshake():
    """Experiment A: Replay an old handshake verbatim during a new connection. Tests if the Controller 
    actually validates if the handshake matches certain cryptographic criteria or if it only checks its
    structure or if it is one of a few hardcoded options. 
    
    This test was a success"""

    print("\nExperiment A: Replay old handshake to test validation -----------------------------")

    with socket.create_connection(
        (RTI_CNTRL_IP, RTI_CNTRL_PORT), timeout=CONNECT_TIMEOUT
    ) as s:
        s.settimeout(READ_TIMEOUT)
        s.sendall(bytes.fromhex(CLIENT_HELLO))
        s.sendall(bytes.fromhex(RTI_RESPONSE))
        s.sendall(bytes.fromhex(SETUP_BLOCK_A))
        s.sendall(bytes.fromhex(SETUP_BLOCK_B))
        _read_and_report(s, 25)
        # _read_and_report(s, 100)
        # s.sendall(bytes.fromhex("810d1420000b01000202d202000200bac55982"))  # Test if commands still work after around two minutes of idling and keeping the connection alive, without the second 
        # s.sendall(bytes.fromhex("810d1420000701000202d304c51682"))          # ~10 second keepalive (not KEEPALIVE_BLOCK, but a repetition of SETUP_BLOCK_A)


    print("\n-----------------------------------------------------------------------------------\n")



def experiment_B_random_handshake():
    """Experiment B: Create a fake handshake with the same bit-length as a real handshake to see if the
    Controller actually verifies the handshake or if it is willing to just ignore it if it is the right
    length. 
    
    This test was a failure"""

    print("\nExperiment B: Generate a new, fresh, random handshake to test response ------------")
    
    FAKE_RTI_RESPONSE = secrets.token_hex(128)
    with socket.create_connection(
        (RTI_CNTRL_IP, RTI_CNTRL_PORT), timeout=CONNECT_TIMEOUT
    ) as s:
        s.settimeout(READ_TIMEOUT)
        s.sendall(bytes.fromhex(CLIENT_HELLO))
        s.sendall(bytes.fromhex(FAKE_RTI_RESPONSE))
        s.sendall(bytes.fromhex(SETUP_BLOCK_A))
        s.sendall(bytes.fromhex(SETUP_BLOCK_B))
        _read_and_report(s, 25)

    print("\n-----------------------------------------------------------------------------------\n")



def experiment_C_skip_handshake():
    """Experiment C: Sends everything else the Controller needs except the handshake. This tests if the
    controller even acknowledges the handshake or if it is just a weird standard in the RTi Panel app
    without actual protocol significance.
    
    This test was a failure"""

    print("\nExperiment C: Skip sending the handshake block to test validation -----------------")

    with socket.create_connection(
        (RTI_CNTRL_IP, RTI_CNTRL_PORT), timeout=CONNECT_TIMEOUT
    ) as s:
        s.settimeout(READ_TIMEOUT)
        s.sendall(bytes.fromhex(CLIENT_HELLO))
        s.sendall(bytes.fromhex(SETUP_BLOCK_A))
        s.sendall(bytes.fromhex(SETUP_BLOCK_B))
        _read_and_report(s, 6)     # Lower because if the Controller rejects you, why even try to communicate further?

    print("\n-----------------------------------------------------------------------------------\n")

    

if __name__ == "__main__":
    experiment_A_replay_handshake()
    # experiment_B_random_handshake()
    # experiment_C_skip_handshake()