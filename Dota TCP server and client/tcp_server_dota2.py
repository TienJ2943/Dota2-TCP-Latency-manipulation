from __future__ import annotations
import os
from datetime import datetime
import argparse
import socket
import threading
import time
from typing import Optional
from latency_change_divert import DivertConfig, DivertLatencyController, require_admin

DATA_ROOT = "/srv/dota_data/sessions"

def create_sessions_folder() -> str:
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    session_name = f"session_{timestamp}_match"
    session_path = os.path.join(DATA_ROOT, session_name)
    structure = [
        "metadata",
        "server",
        "win1/obs",
        "win1/demos",
        "win1/logs",
        "win1/inputs",
        "win1/system",
    ]
    for folder in structure:
        os.makedirs(os.path.join(session_path, folder), exist_ok=True)
    return session_path

def _send_line(sock_file, text: str) -> None:
    sock_file.write((text + "\n").encode("utf-8"))
    sock_file.flush()


def _recv_line(sock_file) -> Optional[str]:
    raw = sock_file.readline()
    if not raw:
        return None
    return raw.decode("utf-8", errors="replace").strip()


def _parse_set_latency(cmd: str) -> Optional[int]:
    """
    Accepts:
      SET_LATENCY 100
      SET 100
    """
    parts = cmd.strip().split()
    if len(parts) != 2:
        return None
    if parts[0].upper() not in ("SET_LATENCY", "SET"):
        return None
    try:
        return int(parts[1])
    except ValueError:
        return None


def run_server(
    bind_ip: str,
    port: int,
    filter_expr: str,
    stop_on_zero: bool,
) -> int:
    # WinDivert requires admin privileges.
    require_admin(auto_elevate=True)

    controller = DivertLatencyController(
        DivertConfig(
            filter_expr=filter_expr,
            windivert_dll="",   # expects WinDivert.dll next to this script unless a path is provided
            stop_on_zero=stop_on_zero,
        )
    )

    latency_ms = 0
    latency_lock = threading.Lock()

    print(f"[tcp_server] Listening on {bind_ip}:{port}")
    print(f"[tcp_server] Filter: {filter_expr}")
    print("[tcp_server] Waiting for TCP client connection...")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((bind_ip, port))
        srv.listen(1)

        conn, addr = srv.accept()
        with conn:
            print(f"[tcp_server] Client connected from {addr}")
            sock_file = conn.makefile("rwb")

            # Expect a HELLO from client (controller)
            hello = _recv_line(sock_file)
            if hello is None:
                print("[tcp_server] Client disconnected before HELLO.")
                return 1
            print(f"[tcp_client] {hello}")

            print("[tcp_server] Ready. Waiting for commands...")

            while True:
                line = _recv_line(sock_file)
                if line is None:
                    print("[tcp_server] Client disconnected.")
                    controller.stop()
                    return 0

                cmd = line.strip()
                if not cmd:
                    continue

                cmd_upper = cmd.upper()

                lat = _parse_set_latency(cmd)
                if lat is not None:
                    try:
                        controller.set_latency(lat) 
                        with latency_lock:
                            latency_ms = lat
                        _send_line(sock_file, f"OK latency set to {lat} ms")
                        print(f"[tcp_server] Applied latency={lat} ms")
                    except Exception as e:
                        _send_line(sock_file, f"ERR failed to set latency: {e}")
                        print(f"[tcp_server] Failed to apply latency: {e}")
                    continue

                if cmd_upper == "STOP":
                    controller.stop()
                    _send_line(sock_file, "OK latency injector stopped")
                    print("[tcp_server] Stopped latency injector")
                    continue

                if cmd_upper == "PING":
                    with latency_lock:
                        delay = latency_ms / 1000.0
                    # Simulate processing delay
                    if delay > 0:
                        time.sleep(delay)
                    _send_line(sock_file, "OK PONG")
                    print("[tcp_server] Received Ping, replied Pong")
                    continue

                if cmd_upper == "QUIT":
                    _send_line(sock_file, "OK bye")
                    print("[tcp_server] Quit requested. Stopping injector and closing.")
                    controller.stop()
                    return 0

                _send_line(sock_file, f"ERR unknown command: {cmd}")

                if cmd_upper == "START_MATCH":
                    try:
                        session_path = create_sessions_folder()
                        _send_line(sock_file, f"OK match session created at {session_path}")
                        print(f"[tcp_server] Created new match session folder: {session_path}")
                    except Exception as e:
                        _send_line(sock_file, f"ERR failed to create session folder: {e}")
                        print(f"[tcp_server] Failed to create session folder: {e}")
                    continue


def _cli() -> int:
    p = argparse.ArgumentParser(description="DOTA2 TCP server (controlled node): listens, receives commands, applies WinDivert latency.")
    p.add_argument("--bind", default="0.0.0.0", help="Bind IP for listening")
    p.add_argument("--port", type=int, default=5000, help="Listen port")

    p.add_argument("--filter", default="udp", help="WinDivert filter expression")
    p.add_argument("--stop-on-zero", action="store_true", help="Stop injector when latency=0")

    args = p.parse_args()
    return run_server(
        bind_ip=args.bind,
        port=args.port,
        filter_expr=args.filter,
        stop_on_zero=args.stop_on_zero,
    )


if __name__ == "__main__":
    raise SystemExit(_cli())
