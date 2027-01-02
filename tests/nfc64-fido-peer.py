# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""One synthetic confirmation in a disposable Actions job. No database or network."""
import os
import signal
import socket
import sys

signal.alarm(720)
path = "/run/secpal-nfc64/fido.sock"
header = f"{'aa' * 32}\taccepted\t{int(sys.argv[1])}\t1\t{'00' * 32}\t{sys.argv[2]}"
with socket.socket(socket.AF_UNIX) as server:
    server.bind(path)
    os.chmod(path, 0o600)
    server.listen()
    while True:
        client, _ = server.accept()
        with client:
            client.settimeout(3)
            query = client.recv(1)
            if not query:  # client rejected the peer before requesting anything
                continue
            if query == b"X":
                break
            assert query in (b"S", b"B") and not client.recv(1)
            print(query.decode("ascii"), flush=True)
            suffix = "\tinvalid.signature.fixture" if query == b"B" else ""
            client.sendall((header + suffix + "\n").encode("ascii"))
os.unlink(path)
