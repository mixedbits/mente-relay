"""Bridge a single paired wired iPhone to the ephemeral loopback TLS endpoint."""
import os
import plistlib
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

APP = "io.mixedbits.openmente.mobile"


def exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError()
        data.extend(part)
    return data


def mux(sock, command, **options):
    sock.settimeout(5)
    sock.connect("/var/run/usbmuxd")
    payload = plistlib.dumps(dict(MessageType=command, ClientVersionString="OpenMente",
                                   ProgName="OpenMente", kLibUSBMuxVersion=3, **options))
    sock.sendall(struct.pack("<IIII", 16 + len(payload), 1, 8, 1) + payload)
    size, version, kind, tag = struct.unpack("<IIII", exact(sock, 16))
    if (version, kind, tag) != (1, 8, 1) or not 16 < size <= 1048576:
        raise ValueError()
    return plistlib.loads(bytes(exact(sock, size - 16)))


def wired(serial):
    with socket.socket(socket.AF_UNIX) as sock:
        devices = mux(sock, "ListDevices")["DeviceList"]
        matches = [d["DeviceID"] for d in devices if d["Properties"]["ConnectionType"] == "USB"
                   and d["Properties"]["SerialNumber"] == serial]
        if len(matches) != 1:
            raise ValueError()
        return matches[0]


def device(*args):
    subprocess.run(["xcrun", "devicectl", "device", *args], check=True, timeout=10,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def bridge(serial):
    port = int(os.environ["OM_USB_PORT"])
    scan = sys.stdin.buffer.read(437)
    if len(scan) != 436:
        raise ValueError()
    identifier = wired(serial)
    nonce = os.urandom(16).hex()
    device("process", "launch", "--terminate-existing", "--device", serial, APP,
           "--", "-wiredPreview", nonce, os.environ["OM_USB_CERT"])
    time.sleep(1)
    with tempfile.TemporaryDirectory() as directory:
        key = Path(directory) / "public"
        device("copy", "from", "--device", serial, "--domain-type", "appDataContainer",
               "--domain-identifier", APP, "--source", "Library/Caches/" + nonce, "--destination", str(key))
        public = key.read_bytes()
    if len(public) != 32:
        raise ValueError()
    sys.stdout.buffer.write(public)
    sys.stdout.buffer.flush()
    sys.stdout.close()
    while True:
        with connect_phone(identifier) as phone:
            if scan:
                phone.sendall(scan)
                scan = None
            forward(phone, port)


def connect_phone(identifier):
    deadline = time.monotonic() + 8
    while True:
        phone = socket.socket(socket.AF_UNIX)
        try:
            reply = mux(phone, "Connect", DeviceID=identifier, PortNumber=socket.htons(28787))
            if reply["Number"] == 0:
                return phone
        except Exception:
            phone.close()
            raise
        phone.close()
        if time.monotonic() > deadline:
            raise TimeoutError()
        time.sleep(.15)


def forward(phone, port):
    # iOS may suspend the reader. Do not start the Mac's TLS handshake
    # deadline until a foreground client actually sends its ClientHello.
    if not select.select([phone], [], [], 65)[0]:
        raise TimeoutError()
    hello = phone.recv(65536)
    if not hello:
        raise EOFError()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as server:
        server.sendall(hello)
        while True:
            ready = select.select([phone, server], [], [], 10)[0]
            if not ready:
                raise TimeoutError()
            source = ready[0]
            data = source.recv(65536)
            if not data:
                return
            (server if source is phone else phone).sendall(data)


if __name__ == "__main__":
    try:
        bridge(sys.argv[1])
    except Exception:
        sys.exit(1)
