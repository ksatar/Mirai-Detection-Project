#!/usr/bin/env python3
"""A deliberately vulnerable-looking but harmless Telnet lab simulator.

It accepts only a tiny demo interaction. It never executes shell commands and
never downloads files. All activity is written as JSON Lines to /logs/auth.log.
"""

import json
import os
import socket
import threading
from datetime import datetime, timezone

HOST = "0.0.0.0"
PORT = 2323
DEMO_USERNAME = "admin"
DEMO_PASSWORD = "admin"
LOG_PATH = "/logs/auth.log"
LOCK = threading.Lock()


def log_event(event: str, source: str, **extra: object) -> None:
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": source,
        "service": "telnet-simulator",
        "event": event,
        **extra,
    }
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    with LOCK:
        with open(LOG_PATH, "a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, ensure_ascii=False) + "\n")


def send_line(conn: socket.socket, value: str) -> None:
    conn.sendall(value.encode("utf-8", errors="replace"))


def read_line(conn: socket.socket, limit: int = 256) -> str | None:
    """Read a line and politely refuse basic Telnet option negotiations."""
    data = bytearray()
    while len(data) < limit:
        chunk = conn.recv(1)
        if not chunk:
            return None
        if chunk == b"\xff":  # IAC: Telnet command follows
            command = conn.recv(1)
            option = conn.recv(1)
            if not command or not option:
                return None
            # Refuse WILL/DO options. This keeps the demo protocol simple.
            if command == b"\xfb":  # WILL
                conn.sendall(b"\xff\xfe" + option)  # IAC DONT
            elif command == b"\xfd":  # DO
                conn.sendall(b"\xff\xfc" + option)  # IAC WONT
            continue
        if chunk in (b"\n", b"\r"):
            if data:
                return data.decode("utf-8", errors="replace").strip()
            continue
        data.extend(chunk)
    return data.decode("utf-8", errors="replace").strip()


def handle_client(conn: socket.socket, address: tuple[str, int]) -> None:
    source = address[0]
    conn.settimeout(15)
    try:
        send_line(conn, "\r\nSIMULATED IoT DEVICE - TELNET LAB ONLY\r\nlogin: ")
        username = read_line(conn)
        if username is None:
            return
        send_line(conn, "Password: ")
        password = read_line(conn)
        if password is None:
            return

        if username == DEMO_USERNAME and password == DEMO_PASSWORD:
            log_event("auth_success", source, username=username)
            send_line(conn, "\r\nLogin successful. This is a simulated device.\r\n$ ")
            command = read_line(conn)
            if command:
                normalized = command.strip()
                lower = normalized.lower()
                if lower.startswith(("wget ", "tftp ", "busybox wget ")):
                    log_event("simulated_download_command", source,
                              username=username, command=normalized,
                              executed=False, network_request_made=False)
                    send_line(conn, "\r\n[SIMULATION] Download command logged; nothing was downloaded.\r\n$ ")
                else:
                    log_event("post_login_command", source,
                              username=username, command=normalized,
                              executed=False)
                    send_line(conn, "\r\n[SIMULATION] Command recorded; nothing was executed.\r\n$ ")
        else:
            log_event("auth_failed", source, username=username)
            send_line(conn, "\r\nLogin incorrect.\r\n")
    except (OSError, TimeoutError):
        log_event("connection_interrupted", source)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main() -> None:
    print(f"Telnet simulator listening on {HOST}:{PORT}", flush=True)
    print(f"Demo credentials: {DEMO_USERNAME}/{DEMO_PASSWORD}", flush=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen(20)
        while True:
            client, address = server.accept()
            thread = threading.Thread(target=handle_client,
                                      args=(client, address), daemon=True)
            thread.start()


if __name__ == "__main__":
    main()
