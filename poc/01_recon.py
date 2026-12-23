"""01: TCP-разведка известных портов прошивки + быстрые проверки UDP 69/161."""
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent))
from poc_common import log, preview, run_dir, save, target

TCP_PORTS = [
    (21, "ftpd"), (79, "fingerd"), (80, "thttpd/EWS"), (443, "thttpd TLS"),
    (515, "lpd"), (631, "ippd"), (10000, "lexdebug"), (10001, "?"),
    (5898, "vncserver /jbin"), (5899, "vncserver /bin"), (5900, "vncserver RFB"),
    (8080, "prtappauth?"), (8443, "TLS alt"), (9400, "flash?"),
    (12345, "flashSrv DEBUG"), (65499, "flashSrv"),
]


def probe_tcp(ip, port, label):
    try:
        with socket.create_connection((ip, port), timeout=2.0) as s:
            s.settimeout(1.5)
            try:
                banner = s.recv(256)
            except socket.timeout:
                banner = b""
        return (port, label, True, banner)
    except OSError:
        return (port, label, False, b"")


def main():
    ip = target()
    out = run_dir("recon")
    log(f"[i] TCP scan {ip}, {len(TCP_PORTS)} портов")
    with ThreadPoolExecutor(16) as pool:
        results = list(pool.map(lambda p: probe_tcp(ip, *p), TCP_PORTS))
    open_ports = []
    for port, label, is_open, banner in sorted(r for r in results if r[2]):
        note = f" banner={preview(banner, 120)!r}" if banner else ""
        log(f"  OPEN tcp/{port} ({label}){note}")
        open_ports.append((port, label, banner.hex()))
        save(out, f"banner_{port}.txt", banner)
    log(f"[=] открыто TCP: {', '.join(str(p) for p, _, _ in open_ports) or 'ничего'}")

    # SNMP: один GET sysDescr.0 на community public
    try:
        import snmp_lib
        _, err, vbs = snmp_lib.get(ip, "public", ["1.3.6.1.2.1.1.1.0"], retries=1)
        if vbs and not err:
            log(f"  OPEN udp/161 (SNMP v2c community public): {snmp_lib.s(vbs[0][2])[:120]}")
        else:
            log("  udp/161: ответ без sysDescr (err=%s)" % err)
    except Exception as e:
        log(f"  udp/161: нет ответа на public ({e})")

    # TFTP: RRQ для имени вне allow-list — ожидаем ERROR с текстом
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2.0)
        rrq = b"\x00\x01audit-probe.bin\x00octet\x00"
        sock.sendto(rrq, (ip, 69))
        data, addr = sock.recvfrom(512)
        code = data[1] if data[0] == 5 else -1
        msg = data[2:].split(b"\x00")[0].decode("latin-1") if data[0] == 5 else "DATA?"
        log(f"  OPEN udp/69 (tftp): ERROR({code}) {msg!r}" if data[0] == 5
            else f"  OPEN udp/69 (tftp): неожиданный opcode {data[0]}")
        sock.close()
    except OSError as e:
        log(f"  udp/69: нет ответа ({e})")

    save(out, "summary.txt",
         "\n".join(f"tcp/{p}\t{l}\t{h}" for p, l, h in open_ports) or "no open ports")
    log(f"[✓] артефакты: {out}")


if __name__ == "__main__":
    main()
