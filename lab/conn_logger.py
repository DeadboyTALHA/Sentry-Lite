import socket
import threading
import time

LOG_FILE = "lab/connections.log"
PORTS_TO_WATCH = [21, 22, 23, 25, 443, 3306, 8080, 8443, 9000]


def log_connection(ip, port):
    with open(LOG_FILE, "a") as f:
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        f.write(f"{timestamp} connection attempt from {ip} to port {port}\n")


def listen_on_port(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("0.0.0.0", port))
        sock.listen(5)
    except OSError as e:
        print(f"Could not bind port {port}: {e} (already in use? skipping)")
        return

    while True:
        try:
            conn, addr = sock.accept()
            ip, remote_port = addr
            log_connection(ip, port)
            conn.close()
        except OSError:
            break


if __name__ == "__main__":
    print(f"Listening for connection attempts on ports: {PORTS_TO_WATCH}")
    print(f"Logging to {LOG_FILE}")
    threads = []
    for port in PORTS_TO_WATCH:
        t = threading.Thread(target=listen_on_port, args=(port,), daemon=True)
        t.start()
        threads.append(t)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping connection logger.")
