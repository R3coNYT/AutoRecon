"""Protocol and certificate of an HTTPS service."""
import os
import socket
import ssl
import tempfile
import time

import certifi


def tls_audit(host: str, port: int = 443):
    """`trusted` tells whether a browser would accept the certificate. If not, `trust_error` tells why."""
    info = {"port": port}
    try:
        # Windows only holds the authorities it already met, so those of certifi are added
        context = ssl.create_default_context()
        context.load_verify_locations(certifi.where())
        info.update(_connect(host, port, context), trusted=True)
    except ssl.SSLCertVerificationError as e:
        info.update(trusted=False, trust_error=e.verify_message or str(e))
        # Only to read what is presented: nothing is sent on this connection
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            info.update(_connect(host, port, context))
        except Exception as error:
            info["error"] = str(error)
    except Exception as e:
        info["error"] = str(e)
    return info


def _connect(host, port, context) -> dict:
    with socket.create_connection((host, port), timeout=7) as sock:
        with context.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert() or _decode(ssock.getpeercert(binary_form=True))
            info = {"protocol": ssock.version(), "cipher": ssock.cipher()}
    info["cert_subject"] = cert.get("subject")
    info["cert_issuer"] = cert.get("issuer")
    info["not_before"] = cert.get("notBefore")
    info["not_after"] = cert.get("notAfter")
    info["san"] = [value for kind, value in cert.get("subjectAltName", ())][:100]
    if info["not_after"]:
        try:
            info["cert_expired"] = ssl.cert_time_to_seconds(info["not_after"]) < time.time()
        except ValueError:
            info["cert_expired"] = None
    return info


def _decode(der: bytes) -> dict:
    """Python only details a certificate that it trusts, except through this internal function."""
    handle, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(handle, "w", encoding="ascii") as file:
            file.write(ssl.DER_cert_to_PEM_cert(der))
        return ssl._ssl._test_decode_cert(path)
    except Exception:
        return {}
    finally:
        os.unlink(path)
