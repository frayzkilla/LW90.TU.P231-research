"""06: VNC (RFB-рукопожатие), flashSrv banner, опционально TFTP WRQ-проба.

- VNC 5900/5899/5898: читаем RFB-version + security-type; type 1 = None (без пароля).
- flashSrv 65499 (и 12345): только banner.
- TFTP WRQ (--write-probe): серверу отправляется WRQ без DATA — передача
  не завершается, устройство само сбросит по таймауту. По умолчанию выключено.
"""
import socket
import sys

sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent))
from poc_common import log, preview, run_dir, save, target

SECURITY_TYPES = {0: "Invalid", 1: "None (!)", 2: "VNC-auth (DES)"}


def rfb_probe(ip, port, out):
    try:
        with socket.create_connection((ip, port), timeout=3.0) as s:
            s.settimeout(3.0)
            ver = s.recv(12)
            if not ver.startswith(b"RFB"):
                log(f"[?] tcp/{port}: не RFB ({preview(ver, 40)!r})")
                return
            if b"003.003" in ver:
                sec = s.recv(4)
                stype = int.from_bytes(sec, "big") if sec else -1
                log(f"[!] tcp/{port}: {ver.decode().strip()} security={stype} "
                    f"({SECURITY_TYPES.get(stype, '?')})")
            else:
                # 3.7+ : список типов
                rest = s.recv(64)
                log(f"[i] tcp/{port}: {ver.decode().strip()} types={rest.hex()}")
            save(out, f"rfb_{port}.bin", ver)
    except OSError as e:
        log(f"[x] tcp/{port}: {e}")


def banner_probe(ip, port, out, wait=4.0):
    try:
        with socket.create_connection((ip, port), timeout=3.0) as s:
            s.settimeout(wait)
            data = b""
            try:
                while len(data) < 512:
                    part = s.recv(512)
                    if not part:
                        break
                    data += part
            except socket.timeout:
                pass
        if data:
            log(f"[i] tcp/{port}: banner {preview(data, 200)!r}")
            save(out, f"banner_{port}.txt", data)
        else:
            log(f"[i] tcp/{port}: открыт, баннера нет (ждёт команд)")
    except OSError as e:
        log(f"[x] tcp/{port}: {e}")


def tftp_wrq_probe(ip):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3.0)
    sock.sendto(b"\x00\x02audit-wrq-probe.bin\x00octet\x00", (ip, 69))
    try:
        data, _ = sock.recvfrom(128)
        if data[0] == 5:
            log(f"[i] WRQ отклонён: ERROR({data[1]}) {data[2:].split(chr(0).encode())[0].decode('latin-1')!r}")
        elif data[0] == 4:
            log("[!] WRQ принят (ACK) и ждёт DATA — приём прошивки анонимно подтверждён")
        else:
            log(f"[?] ответ opcode={data[0]}")
    except OSError:
        log("[?] WRQ без ответа (сервер может ждать DATA до таймаута)")
    finally:
        sock.close()


def main():
    ip = target()
    out = run_dir("services")
    for port in (5900, 5899, 5898):
        rfb_probe(ip, port, out)
    for port in (65499, 12345):
        banner_probe(ip, port, out)
    if "--write-probe" in sys.argv:
        tftp_wrq_probe(ip)
    log(f"[✓] артефакты: {out}")


if __name__ == "__main__":
    main()
