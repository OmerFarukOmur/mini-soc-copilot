"""
Syslog dinleyicisini test etmek icin sahte syslog paketleri (UDP) gonderir.
Gercek bir router/Linux sunucunuz olmasa bile dinleyicinin calistigini
gormenizi saglar.

Kullanim:
    python send_test_syslog.py                     # localhost:1514'e 5 ornek mesaj gonderir
    python send_test_syslog.py --host 127.0.0.1 --port 1514 --count 10
"""

import argparse
import random
import socket
import time

SAMPLE_MESSAGES = [
    "<34>sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 51422 ssh2",
    "<38>sshd[1234]: Accepted password for root from 198.51.100.9 port 22 ssh2",
    "<86>sudo: pam_unix(sudo:auth): authentication failure; user=deploy COMMAND=/bin/su",
    "<165>kernel: UFW BLOCK IN=eth0 SRC=192.0.2.44 DST=10.0.0.5 PROTO=TCP DPT=445",
    "<13>appserver: SQL injection pattern detected in request: ' OR '1'='1",
    "<13>mailgw: Phishing email flagged, suspicious link to credential harvesting page",
    "<9>edr-agent: Mass file encryption behavior detected, possible ransomware activity",
    "<13>dns-proxy: Suspicious DNS TXT query volume detected from host 10.0.0.12",
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1", help="Dinleyicinin calistigi adres")
    parser.add_argument("--port", type=int, default=1514, help="Dinleyicinin calistigi port")
    parser.add_argument("--count", type=int, default=5, help="Gonderilecek mesaj sayisi")
    parser.add_argument("--interval", type=float, default=0.5, help="Mesajlar arasi bekleme (sn)")
    args = parser.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sent = 0
    for _ in range(args.count):
        msg = random.choice(SAMPLE_MESSAGES)
        sock.sendto(msg.encode("utf-8"), (args.host, args.port))
        sent += 1
        print(f"Gönderildi -> {msg[:80]}...")
        time.sleep(args.interval)

    sock.close()
    print(f"\nToplam {sent} test syslog mesajı {args.host}:{args.port} adresine gönderildi.")


if __name__ == "__main__":
    main()
