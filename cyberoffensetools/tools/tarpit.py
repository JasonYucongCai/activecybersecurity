"""
Tarpit Tool — Slow Down / Deceive Attackers
===========================================
A local deception listener that accepts connections from a blacklisted
attacker and "tar-pits" them: the socket accepts, then stalls, wasting
the attacker's time and resources. Based on the classic laBrea /
endlessh technique — a well-established MIT-licensed pattern.

Only interacts with connections that arrive at OUR OWN machine.
"""

from __future__ import annotations

import socket
import threading
import time
from typing import Optional, Set

from ..config import DEFAULT_TARPIT_PORT

_MAX_PENDING = 32


class Tarpit:
    """Accepts TCP connections and stalls them (never completes handshake logic)."""

    def __init__(self, bind_ip: str = "0.0.0.0", port: int = DEFAULT_TARPIT_PORT):
        self.bind_ip = bind_ip
        self.port = port
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._running = threading.Event()
        self._peers: Set[str] = set()
        self.accepted = 0
        self._lock = threading.Lock()

    def start(self) -> dict:
        if self._running.is_set():
            return {"ok": True, "action": "tarpit", "port": self.port,
                    "message": "Already running."}
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((self.bind_ip, self.port))
            self._sock.listen(_MAX_PENDING)
            self._sock.settimeout(1.0)
        except OSError as e:
            return {"ok": False, "action": "tarpit", "port": self.port,
                    "message": f"Bind failed: {e}"}

        self._running.set()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return {"ok": True, "action": "tarpit", "port": self.port,
                "message": f"Tarpit listening on {self.bind_ip}:{self.port}"}

    def _accept_loop(self):
        while self._running.is_set():
            try:
                conn, addr = self._sock.accept()  # type: ignore
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self.accepted += 1
                self._peers.add(addr[0])
            threading.Thread(target=self._stall, args=(conn,), daemon=True).start()

    @staticmethod
    def _stall(conn: socket.socket, hold: float = 45.0):
        """Hold the connection open, dribble data slowly, then close."""
        try:
            conn.settimeout(5)
            end = time.time() + hold
            blob = b" \b" * 512
            while time.time() < end:
                try:
                    conn.send(blob[:256])
                except OSError:
                    break
                time.sleep(1.5)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> dict:
        self._running.clear()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        return {"ok": True, "action": "tarpit", "port": self.port,
                "message": "Tarpit stopped."}

    def status(self) -> dict:
        with self._lock:
            return {"running": self._running.is_set(), "port": self.port,
                    "accepted": self.accepted,
                    "unique_peers": len(self._peers)}


_tarpit: Optional[Tarpit] = None
_lock = threading.Lock()


def start_tarpit(port: int = DEFAULT_TARPIT_PORT) -> dict:
    global _tarpit
    with _lock:
        if _tarpit is None:
            _tarpit = Tarpit(port=port)
        return _tarpit.start()


def stop_tarpit() -> dict:
    global _tarpit
    with _lock:
        if _tarpit is not None:
            return _tarpit.stop()
        return {"ok": True, "message": "Tarpit not running."}


if __name__ == "__main__":
    print(start_tarpit())
    try:
        while True:
            time.sleep(5)
            if _tarpit is not None:
                print(_tarpit.status())
    except KeyboardInterrupt:
        print(stop_tarpit())
