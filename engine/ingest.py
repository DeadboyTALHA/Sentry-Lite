import time

def tail_file(filepath):
    with open(filepath, "r") as f:
        f.seek(0, 2)  # jump to the end of the file - only read NEW lines
        while True:
            line = f.readline()
            if not line:
                time.sleep(1)
                yield None  # heartbeat: lets the caller re-check its timeout
                continue
            yield line
