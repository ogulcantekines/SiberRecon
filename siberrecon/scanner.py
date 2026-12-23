"""Concurrent TCP connect scanner."""

from __future__ import annotations

import errno
import itertools
import socket
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait

from siberrecon.fingerprint import fingerprint
from siberrecon.models import HostResult, PortResult, PortState, Target
from siberrecon.ports import lookup, service_name
from siberrecon.winsock import fail_fast_on_refusal

DEFAULT_TIMEOUT = 1.0
DEFAULT_WORKERS = 100
MAX_WORKERS = 500  # each worker holds a socket; stay well below the usual 1024 fd limit

_UNREACHABLE_REASONS = {errno.EHOSTUNREACH: "host-unreach", errno.ENETUNREACH: "net-unreach"}

ResultCallback = Callable[[Target, PortResult], None]


class Scanner:
    """TCP connect scanner backed by a bounded thread pool.

    A connect scan uses the operating system's ordinary ``connect()`` call, so it
    needs neither root privileges nor raw sockets, only the portable socket API.
    Jobs are handed to the pool lazily, which keeps memory flat even when a scan
    covers millions of host/port pairs.
    """

    def __init__(
        self,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        workers: int = DEFAULT_WORKERS,
        grab_banners: bool = True,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if not 1 <= workers <= MAX_WORKERS:
            raise ValueError(f"workers must be between 1 and {MAX_WORKERS}")
        self.timeout = timeout
        self.workers = workers
        self.grab_banners = grab_banners

    def scan(
        self,
        targets: Sequence[Target],
        ports: Sequence[int],
        on_result: ResultCallback | None = None,
    ) -> list[HostResult]:
        """Probe every port on every target; *on_result* fires as each probe completes."""
        hosts = {target: HostResult(target) for target in targets}
        jobs = ((target, port) for target in targets for port in ports)
        for target, result in self._run(jobs):
            hosts[target].ports.append(result)
            if on_result is not None:
                on_result(target, result)
        for host in hosts.values():
            host.ports.sort(key=lambda result: result.port)
        return list(hosts.values())

    def probe(self, target: Target, port: int) -> PortResult:
        """Probe one TCP port and, if it is open, fingerprint the service behind it."""
        family = socket.AF_INET6 if ":" in target.address else socket.AF_INET
        known = lookup(port)
        name = known.name if known else "unknown"
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            fail_fast_on_refusal(sock)  # Windows would retry a refused SYN for about 2 s
            sock.settimeout(self.timeout)
            started = time.perf_counter()
            try:
                sock.connect((target.address, port))
            except TimeoutError:
                return PortResult(port, PortState.FILTERED, "no-response", name)
            except ConnectionRefusedError:
                return PortResult(port, PortState.CLOSED, "conn-refused", name)
            except OSError as exc:  # ICMP unreachable, no route...
                return PortResult(port, PortState.FILTERED, _reason(exc), name)
            latency = round((time.perf_counter() - started) * 1000, 2)

            if self.grab_banners:
                try:
                    found = fingerprint(sock, target, port, self.timeout)
                except (OSError, ValueError):
                    pass  # fingerprinting is best effort; never lose an open port over it
                else:
                    return PortResult(
                        port,
                        PortState.OPEN,
                        "syn-ack",
                        found.service,
                        found.banner,
                        latency,
                        found.http,
                        found.tls,
                        found.ssh,
                    )
        return PortResult(port, PortState.OPEN, "syn-ack", service_name(port), latency_ms=latency)

    def _run(self, jobs: Iterator[tuple[Target, int]]) -> Iterator[tuple[Target, PortResult]]:
        """Run probes with at most ``2 * workers`` futures in flight at any time."""
        with ThreadPoolExecutor(self.workers, thread_name_prefix="siberrecon") as pool:
            in_flight: dict[Future[PortResult], Target] = {}

            def submit(batch: Iterable[tuple[Target, int]]) -> None:
                for target, port in batch:
                    in_flight[pool.submit(self.probe, target, port)] = target

            submit(itertools.islice(jobs, self.workers * 2))
            try:
                while in_flight:
                    done, _ = wait(in_flight, return_when=FIRST_COMPLETED)
                    for future in done:
                        yield in_flight.pop(future), future.result()
                    submit(itertools.islice(jobs, len(done)))
            finally:  # Ctrl+C or an error: drop work that has not started yet
                for future in in_flight:
                    future.cancel()


def _reason(exc: OSError) -> str:
    if exc.errno in _UNREACHABLE_REASONS:
        return _UNREACHABLE_REASONS[exc.errno]
    return errno.errorcode.get(exc.errno or 0, "error").lower()
