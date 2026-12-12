import time

def tail_file(filepath):
    """
    Generator that yields new lines appended to a file, like `tail -f`.

    FIXED: the old version slept silently forever when no new line
    arrived, so a caller's timeout check (in a `for line in tail_file(...)`
    loop) could never run during quiet periods — the loop simply never
    came back around. This version yields None on each quiet tick so the
    caller gets control back every second to check its own timeout,
    even when nothing new has been written to the file.
    """
    with open(filepath, "r") as f:
        f.seek(0, 2)  # jump to the end of the file - only read NEW lines
        while True:
            line = f.readline()
            if not line:
                time.sleep(1)
                yield None  # heartbeat: lets the caller re-check its timeout
                continue
            yield line
