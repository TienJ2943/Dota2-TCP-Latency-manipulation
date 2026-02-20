import argparse
import socket
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional
from typing import Tuple, List

def parse_schedule(schedule: str) -> List[Tuple[int, float]]:
    """
    Parse schedule string like:
        "0:5,50:5,100:5,200:5"
    into:
        [(0, 5.0), (50, 5.0), (100, 5.0), (200, 5.0)]
    """
    items: List[Tuple[int, float]] = []
    if not schedule.strip():
        return items

    for chunk in schedule.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if ":" not in chunk:
            raise ValueError(f"Invalid schedule item '{chunk}'. Expected 'latency:seconds'.")
        lat_s, sec_s = chunk.split(":", 1)
        lat = int(lat_s.strip())
        sec = float(sec_s.strip())
        if lat < 0 or sec <= 0:
            raise ValueError(f"Invalid schedule values in '{chunk}'.")
        items.append((lat, sec))
    return items


DEFAULT_START_SCHEDULE = "0:5,50:5,100:5,200:5"


class CommandChannel:
    """
    Prevents schedule thread and user thread from interleaving send/recv
    over the same TCP connection.
    """
    def __init__(self, send_line_fn, recv_line_fn):
        self._send_line = send_line_fn
        self._recv_line = recv_line_fn
        self._lock = threading.Lock()

    def send_cmd(self, cmd: str) -> str:
        with self._lock:
            self._send_line(cmd)
            resp = self._recv_line()
            if resp is None:
                raise ConnectionError("Server disconnected.")
            return resp


class ScheduleRunner:
    """
    Runs SET_LATENCY schedule in a background thread.
    """
    def __init__(self, chan: CommandChannel):
        self.chan = chan
        self._thread: Optional[threading.Thread] = None
        self._stop_evt = threading.Event()

    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self, schedule_items: List[Tuple[int, float]], loop: bool = True) -> None:
        if not schedule_items:
            raise ValueError("Schedule is empty.")
        if self.running():
            print("[tcp_client] Schedule already running. Type 'sched_stop' first.")
            return

        self._stop_evt.clear()

        def _worker():
            print("[tcp_client] Schedule mode started.")
            print("[tcp_client] Schedule items:", schedule_items)
            try:
                while not self._stop_evt.is_set():
                    for lat_ms, duration_sec in schedule_items:
                        if self._stop_evt.is_set():
                            break
                        resp = self.chan.send_cmd(f"SET_LATENCY {lat_ms}")
                        print(f"[tcp_client] SET_LATENCY {lat_ms} -> {resp}")
                        if self._stop_evt.wait(duration_sec):
                            break
                    if not loop:
                        break
            except Exception as e:
                print(f"[tcp_client] Schedule thread error: {e}")
            print("[tcp_client] Schedule stopped.")

        self._thread = threading.Thread(target=_worker, name="schedule-runner", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if not self.running():
            print("[tcp_client] Schedule is not running.")
            return
        self._stop_evt.set()
        self._thread.join(timeout=2.0)



@dataclass
class TCPClientConfig:
    host: str
    port: int
    connect_timeout_sec: float = 5.0
    recv_timeout_sec: float = 0.5     # small so loop can notice "off"
    reconnect: bool = True
    reconnect_delay_sec: float = 1.5

    # protocol details (match tcp_server_dota2.py)
    hello_line: str = "HELLO from TCP_client"
    auto_hello: bool = True


class TCPClient:

    def recv_line(self, timeout: float = 3.0) -> Optional[str]:
        """
        Wait for the next full line from the server.
        Returns None if disconnected or timeout.
        """
        end = time.time() + timeout
        with self._lock:
            while True:
                # If we already have a line queued, return it
                if self._line_q:
                    return self._line_q.popleft()
            # Disconnected?
                if self._sock is None:
                    return None

                remaining = end - time.time()
                if remaining <= 0:
                    return None

                self._line_cv.wait(timeout=remaining)

    def __init__(
        self,
        config: TCPClientConfig,
        on_connected: Optional[Callable[[], None]] = None,
        on_disconnected: Optional[Callable[[Optional[Exception]], None]] = None,
        on_line: Optional[Callable[[str], None]] = None,
    ):
        self.cfg = config
        self._lock = threading.RLock()

        self._sock: Optional[socket.socket] = None
        self._rx_buf = b""

        from collections import deque
        self._line_q = deque()
        self._line_cv = threading.Condition(self._lock)

        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._want_on = False

        self._on_connected = on_connected
        self._on_disconnected = on_disconnected
        self._on_line = on_line

    # ---------- public API ----------
    def set_on(self, on: bool) -> None:
        with self._lock:
            self._want_on = on

        if on:
            self._ensure_thread()
        else:
            self._disconnect()

    def is_connected(self) -> bool:
        with self._lock:
            return self._sock is not None

    def close(self) -> None:
        with self._lock:
            self._want_on = False
        self._stop_event.set()
        self._disconnect()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def send_line(self, text: str) -> None:
        data = (text + "\n").encode("utf-8")
        with self._lock:
            sock = self._sock
        if not sock:
            raise RuntimeError("Not connected")
        sock.sendall(data)

    # ---------- internals ----------
    def _ensure_thread(self) -> None:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._run_loop, daemon=True)
            self._thread.start()

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            with self._lock:
                want_on = self._want_on
                connected = self._sock is not None

            if not want_on:
                if connected:
                    self._disconnect()
                time.sleep(0.1)
                continue

            if not connected:
                err = self._connect()
                if err is not None:
                    if self.cfg.reconnect:
                        time.sleep(self.cfg.reconnect_delay_sec)
                        continue
                    with self._lock:
                        self._want_on = False
                    continue

            # connected: pump incoming lines
            try:
                self._pump()
            except Exception as e:
                self._disconnect(e)
                if self.cfg.reconnect:
                    time.sleep(self.cfg.reconnect_delay_sec)

        self._disconnect()

    def _connect(self) -> Optional[Exception]:
        try:
            sock = socket.create_connection(
                (self.cfg.host, self.cfg.port),
                timeout=self.cfg.connect_timeout_sec,
            )
            sock.settimeout(self.cfg.recv_timeout_sec)

            with self._lock:
                self._sock = sock
                self._rx_buf = b""

            if self._on_connected:
                self._on_connected()

            # send HELLO (server expects this first)
            if self.cfg.auto_hello:
                self.send_line(self.cfg.hello_line)

            return None
        except Exception as e:
            try:
                sock.close()
            except Exception:
                pass
            if self._on_disconnected:
                self._on_disconnected(e)
            return e

    def _disconnect(self, reason: Optional[Exception] = None) -> None:
        with self._lock:
            sock = self._sock
            self._sock = None
            self._rx_buf = b""

        if sock:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass

        if self._on_disconnected:
            self._on_disconnected(reason)

    def _pump(self) -> None:
        """Read bytes, split into \\n lines, callback each line."""
        with self._lock:
            sock = self._sock
        if not sock:
            return

        try:
            chunk = sock.recv(4096)
            if chunk == b"":
                raise ConnectionResetError("Server closed connection")

            self._rx_buf += chunk

            while b"\n" in self._rx_buf:
                line, self._rx_buf = self._rx_buf.split(b"\n", 1)
                text = line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue

                with self._lock:
                    self._line_q.append(text)
                    self._line_cv.notify_all()

                if self._on_line:
                    self._on_line(text)

        except socket.timeout:
            # normal, no data yet
            return


def main():
    p = argparse.ArgumentParser(description="TCP client for tcp_server_dota2.py")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5000)
    args = p.parse_args()

    cfg = TCPClientConfig(host=args.host, port=args.port)

    def on_conn():
        print("[client] Connected (HELLO sent).")

    def on_disc(err: Optional[Exception]):
        if err:
            print(f"[client] Disconnected/Error: {err}")
        else:
            print("[client] Disconnected.")

    def on_line(line: str):
        print("[server]", line)

    c = TCPClient(cfg, on_connected=on_conn, on_disconnected=on_disc, on_line=on_line)
    chan = CommandChannel(c.send_line, c.recv_line)
    scheduler = ScheduleRunner(chan)


    print("Commands: on | off | set <ms> | stop | ping | start | sched_start [schedule] | sched_stop | quit")

    while True:
        cmd = input("> ").strip()
        if cmd == "on":
            c.set_on(True)
        elif cmd == "off":
            c.set_on(False)
        elif cmd.startswith("set "):
            ms = cmd.split(maxsplit=1)[1].strip()
            if not c.is_connected():
                print("Not connected. Type 'on' first.")
                continue
            print(chan.send_cmd(f"SET {ms}"))

        elif cmd == "stop":
            if not c.is_connected():
                print("Not connected. Type 'on' first.")
                continue
            print(chan.send_cmd("STOP"))
        elif cmd == "ping":
            if not c.is_connected():
                print("Not connected. Type 'on' first.")
                continue
            print(chan.send_cmd("PING"))

        elif cmd == "sched_start":
            if not c.is_connected():
                print("Not connected. Type 'on' first.")
                continue
            items = parse_schedule(DEFAULT_START_SCHEDULE)
            scheduler.start(items, loop=True)

        elif cmd.startswith("sched_start "):
            if not c.is_connected():
                print("Not connected. Type 'on' first.")
                continue
            sched_str = cmd.split(maxsplit=1)[1].strip()
            items = parse_schedule(sched_str)
            scheduler.start(items, loop=True)

        elif cmd == "sched_stop":
            scheduler.stop()    

            
        elif cmd == "quit":
            try:
                if c.is_connected():
                    print(chan.send_cmd("QUIT"))
            except Exception:
                pass
            c.close()
            break

        elif cmd == "start":
            if not c.is_connected():
                print("Not connected. Type 'on' first.")
                continue
            c.send_line("START_MATCH")    

        else:
            print("Unknown command.")
        



if __name__ == "__main__":
    main()
