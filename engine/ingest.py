import time

def tail_file(filepath):
    """
    Geenrator the yields new lines appended to a file,
    like `tail -f` in the terminal.
    """
    with open(filepath, "r") as f:
        f.seek(0, 2)  # jump to the end of the file - only read NEW lines
        while True:
            line = f.readline()
            if not line:
                time.sleep(1)  # nothing new yet, wait a bit
                continue
            yield line