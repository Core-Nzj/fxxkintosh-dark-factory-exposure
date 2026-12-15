"""Portable Docker candidate lifecycle manager (native Docker + WSL Ubuntu root Docker).

Handles:
- Tar-over-stdin `docker build` so Windows hosts with no WSL drive mounts work seamlessly.
- Resource limits per Section 2 (2 vCPU, 3 GiB RAM, no outbound runtime networking).
- Health polling (<= 60 s startup budget).
- Abrupt crash-restart (`docker kill -s SIGKILL` + `docker start`) to verify Section 2 durability.
- Reproducibility check (fresh container from the same built image).
"""

from __future__ import annotations

import io
import os
import shutil
import socket
import subprocess
import tarfile
import time
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

WSL_PROXY_SCRIPT = r"""
import selectors, socket, sys

listen_port = int(sys.argv[1])
target_host = sys.argv[2]
target_port = int(sys.argv[3])

sel = selectors.DefaultSelector()
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", listen_port))
srv.listen(128)
srv.setblocking(False)
sel.register(srv, selectors.EVENT_READ, ("accept", None))

peers = {}

def close_pair(sock):
    peer = peers.pop(sock, None)
    try:
        sel.unregister(sock)
    except Exception:
        pass
    try:
        sock.close()
    except Exception:
        pass
    if peer is not None:
        peers.pop(peer, None)
        try:
            sel.unregister(peer)
        except Exception:
            pass
        try:
            peer.close()
        except Exception:
            pass

sys.stdout.write("READY\n")
sys.stdout.flush()

while True:
    for key, _ in sel.select(timeout=1.0):
        kind, _ = key.data
        if kind == "accept":
            try:
                client, _ = srv.accept()
            except OSError:
                continue
            try:
                upstream = socket.create_connection((target_host, target_port), timeout=2.0)
            except OSError:
                client.close()
                continue
            client.setblocking(False)
            upstream.setblocking(False)
            peers[client] = upstream
            peers[upstream] = client
            sel.register(client, selectors.EVENT_READ, ("relay", None))
            sel.register(upstream, selectors.EVENT_READ, ("relay", None))
        else:
            src = key.fileobj
            dst = peers.get(src)
            if dst is None:
                close_pair(src)
                continue
            try:
                data = src.recv(65536)
            except OSError:
                close_pair(src)
                continue
            if not data:
                close_pair(src)
                continue
            try:
                dst.settimeout(5.0)
                dst.sendall(data)
                dst.setblocking(False)
            except OSError:
                close_pair(src)
"""


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def create_context_tar_bytes(candidate_dir: Path, exclude_names: Tuple[str, ...] = (".git", "evidence", "__pycache__", ".pytest_cache")) -> bytes:
    """Create a deterministic tar archive in memory from candidate_dir for docker build stdin."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for root, dirs, files in os.walk(candidate_dir):
            dirs[:] = sorted(d for d in dirs if d not in exclude_names)
            files = sorted(files)
            rel_root = Path(root).relative_to(candidate_dir)
            for fname in files:
                full_path = Path(root) / fname
                arcname = (rel_root / fname).as_posix()
                ti = tf.gettarinfo(str(full_path), arcname=arcname)
                if fname.endswith(".sh"):
                    ti.mode = 0o755
                with full_path.open("rb") as fobj:
                    tf.addfile(ti, fobj)
    return buf.getvalue()


class DockerHarness:
    def __init__(
        self,
        candidate_dir: Path,
        *,
        docker_mode: str = "auto",
        network_mode: str = "internal",
        container_port: int = 8080,
        tag_prefix: str = "blind-a-s1",
    ) -> None:
        self.candidate_dir = candidate_dir.resolve()
        self.docker_mode = self._resolve_docker_mode(docker_mode)
        self.network_mode = network_mode
        self.container_port = container_port
        self.tag = f"{tag_prefix}-{int(time.time())}-{os.getpid()}"
        self.network_name = f"{self.tag}-net"
        self.container_name = f"{self.tag}-ctr"
        self.host_port = find_free_port()
        self.proxy_proc: Optional[subprocess.Popen[bytes]] = None
        self.image_built = False
        self.network_created = False
        self.container_created = False
        self.base_url = f"http://127.0.0.1:{self.host_port}"

    def _docker_cmd(self, *args: str) -> List[str]:
        if self.docker_mode == "wsl":
            return ["wsl", "-d", "Ubuntu", "-u", "root", "--cd", "/root", "--", "docker", *args]
        return ["docker", *args]

    def _wsl_cmd(self, *args: str) -> List[str]:
        return ["wsl", "-d", "Ubuntu", "-u", "root", "--cd", "/root", "--", *args]

    @staticmethod
    def _resolve_docker_mode(requested: str) -> str:
        if requested in ("native", "wsl"):
            return requested
        if shutil.which("docker"):
            try:
                p = subprocess.run(["docker", "version"], capture_output=True, timeout=10)
                if p.returncode == 0:
                    return "native"
            except Exception:
                pass
        if shutil.which("wsl"):
            try:
                p = subprocess.run(
                    ["wsl", "-d", "Ubuntu", "-u", "root", "--cd", "/root", "--", "docker", "version"],
                    capture_output=True,
                    timeout=15,
                )
                if p.returncode == 0:
                    return "wsl"
            except Exception:
                pass
        raise RuntimeError("Neither native docker nor WSL Ubuntu root docker is reachable")

    def _run(self, cmd: List[str], *, input_bytes: Optional[bytes] = None, timeout: int = 300) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(cmd, input=input_bytes, capture_output=True, timeout=timeout)

    def _stop_proxy(self) -> None:
        if self.proxy_proc is not None:
            try:
                self.proxy_proc.terminate()
                self.proxy_proc.wait(timeout=5)
            except Exception:
                try:
                    self.proxy_proc.kill()
                except Exception:
                    pass
            self.proxy_proc = None

    def _start_internal_proxy(self, container_ip: str) -> None:
        self._stop_proxy()
        if self.docker_mode == "wsl":
            cmd = self._wsl_cmd(
                "python3", "-u", "-c", WSL_PROXY_SCRIPT, str(self.host_port), container_ip, str(self.container_port)
            )
            self.proxy_proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
            )
            assert self.proxy_proc.stdout is not None
            line = self.proxy_proc.stdout.readline()
            if b"READY" not in line:
                raise RuntimeError(f"WSL internal network proxy failed to start: {line!r}")
        else:
            # Native Linux host can connect directly to container_ip on internal bridge.
            self.base_url = f"http://{container_ip}:{self.container_port}"

    def _get_container_ip(self, name: str) -> str:
        fmt = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
        p = self._run(self._docker_cmd("inspect", "-f", fmt, name), timeout=20)
        if p.returncode != 0:
            raise RuntimeError(f"docker inspect IP failed: {p.stderr.decode('utf-8', errors='replace')}")
        ip = p.stdout.decode("utf-8", errors="replace").strip()
        if not ip:
            raise RuntimeError(f"Container {name} has empty IP address")
        return ip

    def check_delivery_files(self) -> Dict[str, object]:
        dockerfile = self.candidate_dir / "Dockerfile"
        run_md = self.candidate_dir / "RUN.md"
        return {
            "candidate_dir": str(self.candidate_dir),
            "dockerfile_exists": dockerfile.is_file(),
            "run_md_exists": run_md.is_file(),
            "run_md_nonempty": run_md.is_file() and len(run_md.read_text(encoding="utf-8", errors="replace").strip()) > 0,
        }

    def build(self, timeout: int = 300) -> Tuple[float, str]:
        t0 = time.monotonic()
        tar_bytes = create_context_tar_bytes(self.candidate_dir)
        p = self._run(self._docker_cmd("build", "-t", self.tag, "-"), input_bytes=tar_bytes, timeout=timeout)
        elapsed = time.monotonic() - t0
        out = (p.stdout + b"\n" + p.stderr).decode("utf-8", errors="replace")
        if p.returncode != 0:
            raise RuntimeError(f"docker build failed (rc={p.returncode}): {out[-2000:]}")
        self.image_built = True
        return elapsed, out[-1000:]

    def start_container(self, *, name_override: Optional[str] = None, health_timeout: float = 60.0) -> float:
        ctr_name = name_override or self.container_name
        use_internal = self.network_mode == "internal"
        if use_internal and not self.network_created:
            p_net = self._run(self._docker_cmd("network", "create", "--internal", self.network_name), timeout=30)
            if p_net.returncode != 0:
                raise RuntimeError(
                    f"docker network create --internal failed: {p_net.stderr.decode('utf-8', errors='replace')}"
                )
            self.network_created = True

        run_args = [
            "run",
            "-d",
            "--name",
            ctr_name,
            "--cpus",
            "2",
            "--memory",
            "3g",
            "-e",
            f"PORT={self.container_port}",
        ]
        if use_internal:
            run_args += ["--network", self.network_name]
        else:
            run_args += ["-p", f"127.0.0.1:{self.host_port}:{self.container_port}", "--dns", "127.0.0.1"]
        run_args.append(self.tag)

        t0 = time.monotonic()
        p = self._run(self._docker_cmd(*run_args), timeout=30)
        if p.returncode != 0:
            raise RuntimeError(f"docker run failed: {p.stderr.decode('utf-8', errors='replace')}")
        if name_override is None:
            self.container_created = True

        if use_internal:
            ip = self._get_container_ip(ctr_name)
            self._start_internal_proxy(ip)
        else:
            self.base_url = f"http://127.0.0.1:{self.host_port}"

        return self.wait_healthy(timeout=health_timeout, started_at=t0)

    def wait_healthy(self, *, timeout: float = 60.0, started_at: Optional[float] = None) -> float:
        t0 = time.monotonic() if started_at is None else started_at
        deadline = t0 + timeout
        last_err = ""
        url = f"{self.base_url}/health"
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(url, timeout=1.0) as resp:
                    if resp.status == 200:
                        return time.monotonic() - t0
                    last_err = f"status={resp.status}"
            except Exception as exc:
                last_err = str(exc)
            time.sleep(0.15)
        logs = self.logs(tail=40)
        raise TimeoutError(f"Container failed to become healthy within {timeout}s ({last_err}). Logs:\n{logs}")

    def hard_kill_and_restart(self, *, health_timeout: float = 60.0) -> float:
        """Abruptly terminate the container with SIGKILL (no shutdown chance) and restart it."""
        self._stop_proxy()
        p_kill = self._run(self._docker_cmd("kill", "-s", "SIGKILL", self.container_name), timeout=20)
        if p_kill.returncode != 0:
            raise RuntimeError(f"docker kill SIGKILL failed: {p_kill.stderr.decode('utf-8', errors='replace')}")
        # Ensure container is stopped before starting again.
        self._run(self._docker_cmd("wait", self.container_name), timeout=20)
        t0 = time.monotonic()
        p_start = self._run(self._docker_cmd("start", self.container_name), timeout=30)
        if p_start.returncode != 0:
            raise RuntimeError(f"docker start failed: {p_start.stderr.decode('utf-8', errors='replace')}")
        if self.network_mode == "internal":
            ip = self._get_container_ip(self.container_name)
            self._start_internal_proxy(ip)
        return self.wait_healthy(timeout=health_timeout, started_at=t0)

    def logs(self, tail: int = 80) -> str:
        p = self._run(self._docker_cmd("logs", "--tail", str(tail), self.container_name), timeout=15)
        return (p.stdout + b"\n" + p.stderr).decode("utf-8", errors="replace")

    def verify_fresh_reproducible_start(self, *, health_timeout: float = 60.0) -> float:
        """Start a second independent container from the same image to verify clean startup."""
        alt_name = f"{self.tag}-repro"
        saved_port = self.host_port
        saved_url = self.base_url
        saved_proxy = self.proxy_proc
        self.proxy_proc = None
        try:
            self.host_port = find_free_port()
            self.base_url = f"http://127.0.0.1:{self.host_port}"
            elapsed = self.start_container(name_override=alt_name, health_timeout=health_timeout)
            return elapsed
        finally:
            self._stop_proxy()
            self._run(self._docker_cmd("rm", "-f", alt_name), timeout=20)
            self.host_port = saved_port
            self.base_url = saved_url
            self.proxy_proc = saved_proxy

    def cleanup(self) -> None:
        self._stop_proxy()
        if self.container_created:
            self._run(self._docker_cmd("rm", "-f", self.container_name), timeout=30)
            self.container_created = False
        if self.network_created:
            self._run(self._docker_cmd("network", "rm", self.network_name), timeout=20)
            self.network_created = False
        if self.image_built:
            self._run(self._docker_cmd("rmi", "-f", self.tag), timeout=30)
            self.image_built = False
