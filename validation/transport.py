"""Independent TLS/HTTP peer. The only transport is a pair of anonymous pipes."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
import json
import os
import ssl
import subprocess
import sys
import tempfile
from threading import Timer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as serial
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def authority():
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DEMO offline")])
    cert = (x509.CertificateBuilder().issuer_name(name).subject_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=3)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256()))
    return cert, key


def context(root, signer, fault, version, out):
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    host = "other.invalid" if fault == "name" else "test.invalid"
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    expires = now - timedelta(days=1) if fault == "expired" else now + timedelta(hours=2)
    cert = (x509.CertificateBuilder().issuer_name(root.subject).subject_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=2)).not_valid_after(expires)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(signer, hashes.SHA256()))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = server.maximum_version = version
    server.set_alpn_protocols(["http/1.1"])
    # Python's ssl API takes file paths. Only encrypted, one-use test key
    # material can reach disk, and the directory is removed before handshake.
    with tempfile.TemporaryDirectory(dir=out) as folder:
        file = Path(folder) / "fixture.pem"
        password = os.urandom(48).hex().encode("ascii")
        file.write_bytes(cert.public_bytes(serial.Encoding.PEM) + key.private_bytes(
            serial.Encoding.PEM, serial.PrivateFormat.PKCS8, serial.BestAvailableEncryption(password)))
        server.load_cert_chain(str(file), password=password)
    return server


def exchange(proc, server, response):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = server.wrap_bio(incoming, outgoing, server_side=True)

    def send():
        if outgoing.pending:
            proc.stdin.write(outgoing.read())
            proc.stdin.flush()

    def drive(fn):
        while True:
            try:
                result = fn()
                send()
                return result
            except ssl.SSLWantReadError:
                send()
                data = os.read(proc.stdout.fileno(), 16384)
                if not data:
                    raise EOFError
                incoming.write(data)

    try:
        drive(tls.do_handshake)
    except (ssl.SSLError, BrokenPipeError, EOFError):
        return None, None
    assert tls.selected_alpn_protocol() == "http/1.1"
    request = b""
    while b"\r\n\r\n" not in request:
        chunk = drive(lambda: tls.read(4096))
        assert chunk and len(request) < 4096
        request += chunk
    assert request == (b"GET / HTTP/1.1\r\nHost: test.invalid\r\nConnection: close\r\n"
                       b"Accept: */*\r\nAccept-Encoding: identity\r\n\r\n")
    if response:
        tls.write(response[:11])
        tls.write(response[11:])
        send()
    return tls.version(), sha256(request).hexdigest()


CASES = {
    "empty": (0, b"204 No Content\r\n\r\n", "Matched"),
    "digest": (1, b"200 OK\r\nContent-Length: 8\r\n\r\naccepted", "Matched"),
    "chunked": (1, b"200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nacce\r\n4\r\npted\r\n0\r\n\r\n", "Matched"),
    "redirect": (0, b"302 Found\r\nLocation: https://other.invalid/\r\n\r\n", "Redirect"),
    "refresh": (0, b"204 No Content\r\nRefresh: 0\r\n\r\n", "Redirect"),
    "portal": (1, b"200 OK\r\nContent-Length: 6\r\n\r\n<html>", "ContentMismatch"),
    "ambiguous": (1, b"200 OK\r\nContent-Length: 8\r\nContent-Length: 8\r\n\r\naccepted", "Rejected"),
    "cut": (0, b"", "Rejected"),
    **{fault: (0, b"204 No Content\r\n\r\n", "Rejected") for fault in ["name", "expired", "unknown"]}
}


def test(exe, out, case, version):
    fault = case in {"name", "expired", "unknown"}
    profile, message, expected = CASES[case]
    root, key = authority()
    server = context(root, key, case, version, out)
    anchor = (authority()[0] if case == "unknown" else root).public_bytes(serial.Encoding.DER)
    dest = out / (version.name + "_" + case)
    with subprocess.Popen([exe, "--verify-tls", "--out", dest], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW) as child:
        timer = Timer(15, child.kill)
        timer.start()
        try:
            child.stdin.write(len(anchor).to_bytes(2, "big") + bytes([profile]) + anchor)
            child.stdin.flush()
            proto, sent = exchange(child, server, b"HTTP/1.1 " + message if message else b"")
            child.stdin.close()
            assert child.wait(timeout=12) == 0
        finally:
            timer.cancel()
            if child.poll() is None:
                child.kill()
                child.wait()
    result = json.loads((dest / "result.json").read_bytes())
    assert result["state"] == expected, (case, result)
    assert result["tls"] != fault and (sent is None) == fault, (case, result, proto)
    if not fault:
        assert proto == version.name.replace("_", ".")
    return dict(case=case, negotiated=proto, request_sha256=sent, **result)


if __name__ == "__main__":
    exe, out = [Path(f).resolve() for f in sys.argv[1:]]
    out.mkdir(parents=True)
    records = []
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        for case in CASES:
            records.append(test(exe, out, case, version))
            print("PASS", version.name, case, records[-1]["state"], flush=True)
    summary = dict(exe=sha256(exe.read_bytes()).hexdigest(), peer=ssl.OPENSSL_VERSION, rows=records)
    (out / "transport.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
