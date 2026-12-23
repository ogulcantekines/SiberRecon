"""Make Windows report a refused TCP connection as soon as the refusal arrives.

When nothing listens on a port, the host answers the SYN with an RST. Linux and macOS
then fail ``connect()`` at once with ECONNREFUSED. Windows treats the RST like a lost
packet and sends the SYN again a few times, so the refusal surfaces only after about two
seconds. With the default one-second timeout, every closed port would look filtered and
a host whose ports are all closed would look down.

The ``SIO_TCP_INITIAL_RTO`` control code turns those SYN retransmissions off for one
socket (Windows 10 1709 and later). ``socket.ioctl()`` does not support it, so it is
called through ctypes, with the constants from Windows' mstcpip.h. Go, libuv and the JDK
do the same, though only for loopback addresses: outside a scanner, a resent SYN can
still rescue a connection. For a scanner the refusal is the answer, so every probe gets
it. A lost SYN is then not resent before the timeout; at the default timeout that
matches Linux, whose first SYN retransmission comes after one second.
"""

from __future__ import annotations

import socket
import sys

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _SIO_TCP_INITIAL_RTO = 0x98000011  # _WSAIOW(IOC_VENDOR, 17)
    _UNSPECIFIED_RTT = 0xFFFF  # keep the system's initial retransmission timeout
    _NO_SYN_RETRANSMISSIONS = 0xFE

    class _InitialRtoParameters(ctypes.Structure):  # TCP_INITIAL_RTO_PARAMETERS
        _fields_ = (("rtt", ctypes.c_ushort), ("max_syn_retransmissions", ctypes.c_ubyte))

    _ws2_32 = ctypes.WinDLL("ws2_32")
    _ws2_32.WSAIoctl.argtypes = (
        ctypes.c_size_t,  # SOCKET
        wintypes.DWORD,  # control code
        ctypes.c_void_p,  # input buffer
        wintypes.DWORD,  # input size
        ctypes.c_void_p,  # output buffer
        wintypes.DWORD,  # output size
        ctypes.POINTER(wintypes.DWORD),  # bytes returned
        ctypes.c_void_p,  # overlapped
        ctypes.c_void_p,  # completion routine
    )
    _ws2_32.WSAIoctl.restype = ctypes.c_int

    def fail_fast_on_refusal(sock: socket.socket) -> bool:
        """Turn off SYN retransmissions on *sock*; False if Windows does not allow it."""
        parameters = _InitialRtoParameters(_UNSPECIFIED_RTT, _NO_SYN_RETRANSMISSIONS)
        returned = wintypes.DWORD()
        result: int = _ws2_32.WSAIoctl(
            sock.fileno(),
            _SIO_TCP_INITIAL_RTO,
            ctypes.byref(parameters),
            ctypes.sizeof(parameters),
            None,
            0,
            ctypes.byref(returned),
            None,
            None,
        )
        return result == 0

else:

    def fail_fast_on_refusal(sock: socket.socket) -> bool:
        """Nothing to change: Linux and macOS report a refusal at once."""
        return False
