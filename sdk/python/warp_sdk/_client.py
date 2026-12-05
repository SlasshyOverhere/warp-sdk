from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional

PROTOCOL = 1
STARTUP_TIMEOUT = 120.0
STOP_TIMEOUT = 5.0
REQUEST_TIMEOUT = 30.0
STDERR_TAIL = 16 * 1024

LogFn = Callable[[str, str], None]

_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


class WarpError(RuntimeError):
    """Raised when the daemon cannot start, cannot be reached or rejects a command."""


def default_data_dir(env: Optional[Mapping[str, str]] = None) -> Path:
    env = os.environ if env is None else env
    home = Path(env.get("HOME") or Path.home())
    if os.name == "nt":
        return Path(env.get("APPDATA") or home / "AppData" / "Roaming") / "warpsdk"
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "warpsdk"
    return Path(env.get("XDG_CONFIG_HOME") or home / ".config") / "warpsdk"


def _split_host_port(address: str) -> tuple[str, int]:
    host, sep, port = address.rpartition(":")
    if not sep:
        raise WarpError(f"warp-sdk: control address {address!r} has no port")
    host = host.strip("[]")
    try:
        number = int(port)
    except ValueError as exc:
        raise WarpError(f"warp-sdk: control address {address!r} has a bad port") from exc
    if not 0 < number < 65536:
        raise WarpError(f"warp-sdk: control address {address!r} has a bad port")
    return host, number


def _parse_json(line: str) -> Optional[dict]:
    try:
        value = json.loads(line)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _normalize_info(raw: Dict[str, Any]) -> Dict[str, Any]:
    if raw.get("event") != "ready":
        raise WarpError("warp-sdk: daemon did not send a ready line")
    protocol = raw.get("protocol")
    if protocol is not None and protocol != PROTOCOL:
        raise WarpError(f"warp-sdk: daemon speaks protocol {protocol}, this SDK speaks {PROTOCOL}")
    for key in ("socks", "control", "token"):
        value = raw.get(key)
        if not isinstance(value, str) or not value:
            raise WarpError(f'warp-sdk: ready line is missing "{key}"')
    return {
        "pid": int(raw.get("pid") or 0),
        "protocol": PROTOCOL,
        "version": str(raw.get("version") or ""),
        "socks": raw["socks"],
        "http": raw.get("http") or None,
        "control": raw["control"],
        "token": raw["token"],
        "data_dir": raw.get("dataDir") or None,
        "started_at": raw.get("startedAt") or None,
    }


def _normalize_stats(raw: Dict[str, Any]) -> Dict[str, Any]:
    def number(key: str) -> int:
        try:
            return int(raw.get(key) or 0)
        except (TypeError, ValueError):
            return 0

    return {
        "pid": number("pid"),
        "version": str(raw.get("version") or ""),
        "socks": str(raw.get("socks") or ""),
        "http": raw.get("http") or None,
        "control": str(raw.get("control") or ""),
        "uptime": str(raw.get("uptime") or ""),
        "endpoint": str(raw.get("endpoint") or ""),
        "active_conns": number("activeConns"),
        "tx_bytes": number("txBytes"),
        "rx_bytes": number("rxBytes"),
        "rotations": number("rotations"),
        "failed_rotations": number("failedRotations"),
        "recent_egress": list(raw.get("recentEgress") or []),
        "used_egress": list(raw.get("usedEgress") or []),
    }


def _proxy_env(socks: str, http: Optional[str]) -> Dict[str, str]:
    pairs = [("ALL_PROXY", f"socks5h://{socks}")]
    if http:
        pairs += [("HTTP_PROXY", f"http://{http}"), ("HTTPS_PROXY", f"http://{http}")]
    pairs.append(("NO_PROXY", "localhost,127.0.0.1,::1"))
    env: Dict[str, str] = {}
    for key, value in pairs:
        env[key] = value
        env[key.lower()] = value
    return env


def _log(callback: Optional[LogFn], line: str, stream: str) -> None:
    if callback is None:
        return
    try:
        callback(line, stream)
    except Exception:
        pass


class Warp:
    """Starts and controls a warpd daemon.

    Use launch() for the one-line case, or attach() to control a daemon that is
    already running.
    """

    def __init__(
        self,
        *,
        command: Optional[Iterable[str]] = None,
        data_dir: Optional[os.PathLike | str] = None,
        http: bool = True,
        allow_remote: bool = False,
        license: Optional[str] = None,
        endpoints: Optional[Iterable[str]] = None,
        mtu: int = 0,
        debug: bool = False,
        args: Optional[Iterable[str]] = None,
        env: Optional[Mapping[str, str]] = None,
        startup_timeout: float = STARTUP_TIMEOUT,
        on_log: Optional[LogFn] = None,
    ) -> None:
        if command is None:
            binary = os.environ.get("WARPD_BIN") or "warpd"
            command = [binary]
        self._command = [str(part) for part in command]
        if not self._command:
            raise WarpError("warp-sdk: command must not be empty")
        self._data_dir = str(data_dir) if data_dir is not None else None
        self._http = bool(http)
        self._allow_remote = bool(allow_remote)
        self._license = license
        self._endpoints = [str(ep) for ep in (endpoints or [])]
        self._mtu = int(mtu)
        self._debug = bool(debug)
        self._args = [str(arg) for arg in (args or [])]
        self._env = dict(env or {})
        self._startup_timeout = float(startup_timeout)
        self._on_log = on_log

        self._proc: Optional[subprocess.Popen] = None
        self._info: Optional[Dict[str, Any]] = None
        self._attached = False
        self._ready = threading.Event()
        self._ready_error: Optional[BaseException] = None
        self._tail = ""
        self._tail_lock = threading.Lock()
        self._threads: List[threading.Thread] = []

    @classmethod
    def launch(cls, **options: Any) -> "Warp":
        warp = cls(**options)
        warp.start()
        return warp

    @classmethod
    def attach(cls, control: str, token: str) -> "Warp":
        if not control or not token:
            raise WarpError("warp-sdk: attach needs a control address and token")
        warp = cls()
        warp._attached = True
        warp._info = {
            "pid": 0,
            "protocol": PROTOCOL,
            "version": "",
            "socks": "",
            "http": None,
            "control": control,
            "token": token,
            "data_dir": None,
            "started_at": None,
        }
        stats = warp.stats()
        if not stats["socks"]:
            warp._info = None
            raise WarpError("warp-sdk: daemon did not report a SOCKS address")
        warp._info.update(
            pid=stats["pid"],
            version=stats["version"],
            socks=stats["socks"],
            http=stats["http"],
        )
        return warp

    @classmethod
    def from_state(cls, data_dir: Optional[os.PathLike | str] = None) -> "Warp":
        directory = Path(data_dir) if data_dir is not None else default_data_dir()
        path = directory / "warpd.json"
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise WarpError(f"warp-sdk: no daemon state at {path}") from exc
        except ValueError as exc:
            raise WarpError(f"warp-sdk: malformed daemon state at {path}") from exc
        if not isinstance(raw, dict):
            raise WarpError(f"warp-sdk: malformed daemon state at {path}")
        return cls.attach(str(raw.get("control") or ""), str(raw.get("token") or ""))

    @property
    def info(self) -> Optional[Dict[str, Any]]:
        return dict(self._info) if self._info else None

    @property
    def socks_url(self) -> str:
        return f"socks5h://{self._require_info()['socks']}"

    @property
    def http_url(self) -> Optional[str]:
        info = self._require_info()
        return f"http://{info['http']}" if info.get("http") else None

    def env(self) -> Dict[str, str]:
        info = self._require_info()
        return _proxy_env(info["socks"], info.get("http"))

    def start(self) -> Dict[str, Any]:
        if self._info is not None:
            raise WarpError("warp-sdk: already started")
        argv = list(self._command) + ["run"] + self._run_args()
        child_env = dict(os.environ)
        child_env.update(self._env)
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=child_env,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=_CREATE_NO_WINDOW,
            )
        except FileNotFoundError as exc:
            raise WarpError(
                f'warp-sdk: failed to start "{self._command[0]}": {exc}. '
                "Install warpd or set WARPD_BIN."
            ) from exc
        self._proc = proc
        self._ready.clear()
        self._ready_error = None
        self._attached = False
        self._tail = ""

        self._spawn(self._read_stdout, proc)
        self._spawn(self._read_stderr, proc)

        deadline = time.monotonic() + self._startup_timeout
        became_ready = False
        while time.monotonic() < deadline:
            became_ready = self._ready.wait(0.05)
            if became_ready:
                break
            if proc.poll() is not None:
                time.sleep(0.05)
                break
        if self._ready_error is not None:
            self._terminate(grace=0)
            raise self._ready_error
        if self._info is None:
            if became_ready:
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
            code = proc.poll()
            self._terminate(grace=0)
            detail = self._tail_text().strip()
            reason = (
                f"daemon exited before it was ready (code {code})"
                if code is not None
                else f"daemon was not ready after {self._startup_timeout:g}s"
            )
            raise WarpError(f"warp-sdk: {reason}" + (f": {detail}" if detail else ""))
        return self.info or {}

    def stop(self) -> None:
        if self._attached:
            self.detach()
            return
        self.shutdown()

    def shutdown(self) -> None:
        info = self._info
        self._info = None
        if info is not None:
            try:
                self._request(info, "stop", STOP_TIMEOUT)
            except Exception:
                pass
        self._terminate()

    def detach(self) -> None:
        self._info = None
        self._attached = False

    def stats(self) -> Dict[str, Any]:
        return _normalize_stats(self._request(self._require_info(), "status", REQUEST_TIMEOUT))

    def rotate(self) -> Dict[str, str]:
        response = self._request(self._require_info(), "rotate", REQUEST_TIMEOUT)
        return {"old": str(response.get("old") or ""), "next": str(response.get("next") or "")}

    def egress(self) -> str:
        return str(self._request(self._require_info(), "egress", REQUEST_TIMEOUT).get("egress") or "")

    def __enter__(self) -> "Warp":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def _run_args(self) -> List[str]:
        args = ["-socks", "127.0.0.1:0", "-http", "127.0.0.1:0"]
        if not self._http:
            args.append("-no-http")
        if self._data_dir:
            args += ["-data-dir", self._data_dir]
        if self._allow_remote:
            args.append("-allow-remote")
        if self._license:
            args += ["-license", self._license]
        if self._endpoints:
            args += ["-endpoints", ",".join(self._endpoints)]
        if self._mtu:
            args += ["-mtu", str(self._mtu)]
        if self._debug:
            args.append("-debug")
        args += self._args
        return args

    def _spawn(self, target: Callable[..., None], proc: subprocess.Popen) -> None:
        thread = threading.Thread(target=target, args=(proc,), daemon=True)
        thread.start()
        self._threads.append(thread)

    def _read_stdout(self, proc: subprocess.Popen) -> None:
        assert proc.stdout is not None
        try:
            for raw in proc.stdout:
                line = raw.rstrip("\r\n")
                if self._info is not None:
                    _log(self._on_log, line, "stdout")
                    continue
                parsed = _parse_json(line)
                if parsed is None or parsed.get("event") != "ready":
                    self._append_tail(line)
                    continue
                try:
                    self._info = _normalize_info(parsed)
                except WarpError as exc:
                    self._ready_error = exc
                self._ready.set()
        finally:
            self._ready.set()

    def _read_stderr(self, proc: subprocess.Popen) -> None:
        assert proc.stderr is not None
        for raw in proc.stderr:
            line = raw.rstrip("\r\n")
            self._append_tail(line)
            _log(self._on_log, line, "stderr")

    def _append_tail(self, line: str) -> None:
        with self._tail_lock:
            self._tail = (self._tail + line + "\n")[-STDERR_TAIL:]

    def _tail_text(self) -> str:
        with self._tail_lock:
            return self._tail

    def _terminate(self, grace: float = STOP_TIMEOUT) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        if proc.poll() is None and grace > 0:
            try:
                proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                pass
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    def _require_info(self) -> Dict[str, Any]:
        if self._info is None:
            raise WarpError("warp-sdk: daemon is not running")
        return self._info

    def _request(self, info: Dict[str, Any], cmd: str, timeout: float) -> Dict[str, Any]:
        host, port = _split_host_port(info["control"])
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                payload = json.dumps({"token": info["token"], "cmd": cmd}).encode("utf-8") + b"\n"
                sock.sendall(payload)
                reader = sock.makefile("rb")
                line = reader.readline()
        except OSError as exc:
            raise WarpError(f"warp-sdk: control {cmd} failed: {exc}") from exc
        if not line:
            raise WarpError(f"warp-sdk: control {cmd} closed without a response")
        try:
            response = json.loads(line.decode("utf-8"))
        except ValueError as exc:
            raise WarpError("warp-sdk: malformed control response") from exc
        if not isinstance(response, dict) or response.get("ok") is not True:
            message = response.get("error") if isinstance(response, dict) else None
            raise WarpError(f"warp-sdk: {message or 'control request rejected'}")
        return response
