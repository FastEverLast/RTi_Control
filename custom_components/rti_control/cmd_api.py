import asyncio
import time

from .consts import CONNECT_TIMEOUT, END_TIMEOUT, PORT, READ_TIMEOUT


def i_work_in_bytes(length: int):
    return 2*length


    # Identifies frames from a TCP stream of data to know what to respond to
def identify_frames(buf: bytes):    
    # Find what structure the VAR and SME frames use, mine is 0x0d and 0x0e, may be different
    if int(SETUP_BLOCK_A[2:4], 16) != int(SETUP_BLOCK_B[2:4], 16):
        raise ValueError()
        
    var_byte = int(SETUP_BLOCK_A[2:4], 16)
    sme_byte = int(KEEPALIVE_BLOCK[2:4], 16)
    max_len = 1024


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
            if frame_len > max_len:
                pos += 1
                continue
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
        self.end = False
        self.task = self.sender = self.receiver = None
        self.track = TrackKeeper("58", "58")    # Set to 58 because weirdly enough it seems like the RTi Panel always starts its counter in the 50's and it almost seems more unstable if you start it as 01
        self.end_kplive_time = 0.0
        self.lock = asyncio.Lock()

    async def connect(self, test = False):
        if not self.is_connected():
            await self.close()
            self.end = False
            self.receiver, self.sender = await asyncio.wait_for(asyncio.open_connection(RTI_CNTRL_IP, RTI_CNTRL_PORT), CONNECT_TIMEOUT)

            self.sender.write(bytes.fromhex(CLIENT_HELLO))
            self.sender.write(bytes.fromhex(RTI_RESPONSE))
            await self.sender.drain()

            self.sender.write(bytes.fromhex(SETUP_BLOCK_A))
            await self.sender.drain()

            self.sender.write(bytes.fromhex(SETUP_BLOCK_B))
            await self.sender.drain()

        self.end_kplive_time = time.monotonic() + END_TIMEOUT

        if (test == False) and (not self.is_connected()):
            self.task = asyncio.create_task(self.keepalive_loop())
            await asyncio.sleep(0.6)  #    Let the RTi Controller authenticate you first before sending commands
            

    def is_connected(self):     # Pretty self-explanatory; just checks if a connection is open
        return ((self.task is not None) and (not self.task.done()))


    async def test_connection(self, limit : float = 7.0):    # Tests if the connection succeeds, used by connect for config_flow
        await self.close()  # In case of an existing keepalive loop
        try:
            await self.connect(True)
        except (OSError, TimeoutError):
            await self.close()
            return False
        
        limit_time = time.monotonic() + limit
        buf = b""
        while (not self.end) and (time.monotonic() < limit_time):
            try:
                chunk = await asyncio.wait_for(self.receiver.read(4096), READ_TIMEOUT)
            except TimeoutError:
                continue
            except OSError:
                await self.close()
                return False
            if not chunk:
                await self.close()
                return False
            buf += chunk
            frames, buf = identify_frames(buf)
            for f in frames:
                if f[1:-2] == bytes.fromhex(KEEPALIVE_BLOCK[2:10]):
                    await self.close()
                    return True

        await self.close()
        return False
        
        
    async def keepalive_loop(self):   # Responds to the Controller's KEEPALIVE packet with its own
        buf = b""
        while (not self.end) and (time.monotonic() < self.end_kplive_time):
            try:
                chunk = await asyncio.wait_for(self.receiver.read(4096), READ_TIMEOUT)
            except TimeoutError:
                continue
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            frames, buf = identify_frames(buf)
            for f in frames:
                if f[1:-2] == bytes.fromhex(KEEPALIVE_BLOCK[2:10]):
                    try:
                        self.sender.write(bytes.fromhex(KEEPALIVE_BLOCK))
                        await self.sender.drain()
                    except OSError:
                        return

        await self.close()


    async def run_command(self, packets: list, selection: int):  
        async with self.lock:
            await self.connect()
            comp = self.track.fill_in(packets[selection])

            self.sender.write(bytes.fromhex(comp[0]))
            await self.sender.drain()

            self.sender.write(bytes.fromhex(comp[1]))
            await self.sender.drain()


    async def close(self):
        task, self.task = self.task, None
        if task and task is not asyncio.current_task():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        if self.sender:
            self.sender.close()
            self.sender = None
            