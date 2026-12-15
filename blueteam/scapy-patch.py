# BLUETEAM: the sandbox seccomp policy denies every socket(), so scapy's netlink interface/route scan fails and
# `from scapy.all import *` raises PermissionError. Make the scan return nothing and offer a synthetic loopback,
# so offline work (build packets, read/write pcaps, dissect) runs. Usage: scapy-patch.py .../scapy/arch/linux/rtnetlink.py
import sys
p = sys.argv[1]; s = open(p).read()
a = "    # Create socket\n    sock = socket.socket("
b = "    return interfaces\n\n\ndef in6_getifaddr"
if s.count(a) != 1 or s.count(b) != 1: sys.exit("ERROR: scapy rtnetlink layout changed, recheck scapy-patch.py")
s = s.replace(a, "    try:  # BLUETEAM: no sockets in the sandbox\n"
    "        socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_CLOEXEC, socket.NETLINK_ROUTE).close()\n"
    "    except OSError:\n        return []\n" + a)
s = s.replace(b, "    if not interfaces:  # BLUETEAM: synthetic loopback (UP|LOOPBACK|RUNNING, ARPHRD_LOOPBACK)\n"
    "        interfaces[1] = {\"name\": \"lo\", \"index\": 1, \"flags\": ifinfomsg(ifi_flags=0x49).ifi_flags, \"mac\": \"00:00:00:00:00:00\", \"type\": 772,\n"
    "                         \"ips\": [{\"af_family\": 2, \"index\": 1, \"address\": \"127.0.0.1\"}]}\n" + b)
open(p, "w").write(s)
