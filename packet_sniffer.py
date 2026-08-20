#!/usr/bin/env python3
"""
PROJETO 09 - Sniffer de Pacotes Simples
========================================
Captura e analisa pacotes de rede em tempo real.
Suporta filtros por protocolo, porta, IP e mostra
informacoes legiveis de TCP/UDP/ICMP/HTTP/DNS.

REQUER ROOT/ADMIN para capturar pacotes.
"""

import socket
import struct
import argparse
import sys
import time
from datetime import datetime
import platform


class PacketSniffer:
    def __init__(self, interface=None, filter_str=None, count=0, verbose=False):
        self.interface = interface
        self.filter_str = filter_str
        self.count = count
        self.verbose = verbose
        self.packet_count = 0
        self.start_time = time.time()

        self.protocols = {
            1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE",
            50: "ESP", 51: "AH", 58: "ICMPv6",
        }

        self.tcp_flags = {
            0x01: "FIN", 0x02: "SYN", 0x04: "RST", 0x08: "PSH",
            0x10: "ACK", 0x20: "URG", 0x40: "ECE", 0x80: "CWR",
        }

    def _create_socket(self):
        if platform.system() == "Windows":
            sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            sniffer.bind((self.interface or "0.0.0.0", 0))
            sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        else:
            sniffer = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            if self.interface:
                sniffer.bind((self.interface, 0))
        return sniffer

    def _parse_ethernet(self, data):
        if len(data) < 14:
            return None, data
        dest, src, eth_type = struct.unpack("!6s6sH", data[:14])
        return {
            "dest_mac": ":".join(f"{b:02x}" for b in dest),
            "src_mac": ":".join(f"{b:02x}" for b in src),
            "eth_type": eth_type,
        }, data[14:]

    def _parse_ipv4(self, data):
        if len(data) < 20:
            return None, data
        version_ihl = data[0]
        ihl = version_ihl & 0x0F
        header_len = ihl * 4
        if len(data) < header_len:
            return None, data

        ttl, proto, src, dst = struct.unpack("!BBH4s4s", data[8:20])
        return {
            "version": 4,
            "header_len": header_len,
            "ttl": ttl,
            "protocol": proto,
            "proto_name": self.protocols.get(proto, f"UNK({proto})"),
            "src_ip": socket.inet_ntoa(src),
            "dst_ip": socket.inet_ntoa(dst),
        }, data[header_len:]

    def _parse_ipv6(self, data):
        if len(data) < 40:
            return None, data
        _, _, length, proto, hop_limit = struct.unpack("!IBB", data[:4])
        src = data[8:24]
        dst = data[24:40]
        return {
            "version": 6,
            "header_len": 40,
            "payload_len": length,
            "protocol": proto,
            "proto_name": self.protocols.get(proto, f"UNK({proto})"),
            "src_ip": socket.inet_ntop(socket.AF_INET6, src),
            "dst_ip": socket.inet_ntop(socket.AF_INET6, dst),
            "hop_limit": hop_limit,
        }, data[40:]

    def _parse_tcp(self, data):
        if len(data) < 20:
            return None
        src_port, dst_port, seq, ack, offset_flags = struct.unpack("!HHLLH", data[:14])
        offset = (offset_flags >> 12) * 4
        flags = offset_flags & 0x1FF
        flag_str = " ".join([self.tcp_flags[f] for f in self.tcp_flags if flags & f])
        return {
            "src_port": src_port,
            "dst_port": dst_port,
            "seq": seq,
            "ack": ack,
            "header_len": offset,
            "flags": flag_str,
            "flag_raw": flags,
        }

    def _parse_udp(self, data):
        if len(data) < 8:
            return None
        src_port, dst_port, length, checksum = struct.unpack("!HHHH", data[:8])
        return {
            "src_port": src_port,
            "dst_port": dst_port,
            "length": length,
            "checksum": checksum,
        }

    def _parse_icmp(self, data):
        if len(data) < 4:
            return None
        icmp_type, code, checksum = struct.unpack("!BBH", data[:4])
        types = {0: "Echo Reply", 3: "Dest Unreachable", 8: "Echo Request", 11: "Time Exceeded"}
        return {
            "type": icmp_type,
            "type_name": types.get(icmp_type, f"Type {icmp_type}"),
            "code": code,
            "checksum": checksum,
        }

    def _parse_dns(self, data, port):
        if port != 53 or len(data) < 12:
            return None
        try:
            tid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
            qr = "Response" if flags & 0x8000 else "Query"
            return {"transaction_id": tid, "type": qr, "questions": qdcount, "answers": ancount}
        except Exception:
            return None

    def _parse_http(self, data, port):
        if port not in (80, 8080, 8000, 3000):
            return None
        try:
            text = data.decode("utf-8", errors="replace")
            if text.startswith(("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "HTTP/")):
                lines = text.split("\n")
                return {"method_line": lines[0][:100], "headers_count": len(lines) - 1}
        except Exception:
            pass
        return None

    def _apply_filter(self, packet_info):
        if not self.filter_str:
            return True

        f = self.filter_str.lower()
        if "tcp" in f and packet_info.get("proto_name") != "TCP":
            return False
        if "udp" in f and packet_info.get("proto_name") != "UDP":
            return False
        if "icmp" in f and packet_info.get("proto_name") != "ICMP":
            return False

        if "port" in f:
            for part in f.split():
                if part.startswith("port"):
                    port_num = int(part.split("=")[1])
                    sport = packet_info.get("src_port")
                    dport = packet_info.get("dst_port")
                    if sport != port_num and dport != port_num:
                        return False

        if "host" in f or "ip" in f:
            for part in f.split():
                if part.startswith("host=") or part.startswith("ip="):
                    ip = part.split("=")[1]
                    if packet_info.get("src_ip") != ip and packet_info.get("dst_ip") != ip:
                        return False

        return True

    def _format_packet(self, packet_info):
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        proto = packet_info.get("proto_name", "UNK")
        src_ip = packet_info.get("src_ip", "?")
        dst_ip = packet_info.get("dst_ip", "?")
        src_port = packet_info.get("src_port")
        dst_port = packet_info.get("dst_port")

        parts = [f"[{ts}] {proto} {src_ip}"]
        if src_port:
            parts.append(f":{src_port}")
        parts.append(f" -> {dst_ip}")
        if dst_port:
            parts.append(f":{dst_port}")

        if proto == "TCP":
            flags = packet_info.get("tcp_flags", "")
            if flags:
                parts.append(f" [{flags}]")
        elif proto == "ICMP":
            icmp = packet_info.get("icmp", {})
            if icmp:
                parts.append(f" [{icmp.get('type_name', '')}]")
        elif proto == "UDP":
            dns = packet_info.get("dns")
            if dns:
                parts.append(f" [DNS {dns['type']} Q:{dns['questions']} A:{dns['answers']}]")
            http = packet_info.get("http")
            if http:
                parts.append(f" [HTTP {http['method_line']}]")

        return "".join(parts)

    def run(self):
        print(f"\n[*] Iniciando sniffer...")
        if self.interface:
            print(f"[*] Interface: {self.interface}")
        if self.filter_str:
            print(f"[*] Filtro: {self.filter_str}")
        if self.count:
            print(f"[*] Limite: {self.count} pacotes")
        print(f"[*] Pressione Ctrl+C para parar.\n")

        try:
            sniffer = self._create_socket()
        except PermissionError:
            print("[!] ERRO: Requer privilegios de root/admin.")
            sys.exit(1)

        try:
            while True:
                if self.count and self.packet_count >= self.count:
                    break

                raw_data, addr = sniffer.recvfrom(65535)
                self.packet_count += 1

                eth, payload = self._parse_ethernet(raw_data)
                if not eth:
                    continue

                if eth["eth_type"] == 0x0800:
                    ip, payload = self._parse_ipv4(payload)
                elif eth["eth_type"] == 0x86DD:
                    ip, payload = self._parse_ipv6(payload)
                else:
                    continue

                if not ip:
                    continue

                packet_info = {
                    "src_ip": ip.get("src_ip"),
                    "dst_ip": ip.get("dst_ip"),
                    "proto_name": ip.get("proto_name"),
                    "protocol": ip.get("protocol"),
                    "ttl": ip.get("ttl"),
                }

                if ip.get("protocol") == 6 and len(payload) >= 20:
                    tcp = self._parse_tcp(payload)
                    if tcp:
                        packet_info.update({
                            "src_port": tcp["src_port"],
                            "dst_port": tcp["dst_port"],
                            "tcp_flags": tcp["flags"],
                            "tcp_seq": tcp["seq"],
                            "tcp_ack": tcp["ack"],
                        })
                        http = self._parse_http(payload[tcp["header_len"]:], tcp["dst_port"])
                        if http:
                            packet_info["http"] = http

                elif ip.get("protocol") == 17 and len(payload) >= 8:
                    udp = self._parse_udp(payload)
                    if udp:
                        packet_info.update({
                            "src_port": udp["src_port"],
                            "dst_port": udp["dst_port"],
                        })
                        dns = self._parse_dns(payload[8:], udp["dst_port"])
                        if dns:
                            packet_info["dns"] = dns

                elif ip.get("protocol") == 1:
                    icmp = self._parse_icmp(payload)
                    if icmp:
                        packet_info["icmp"] = icmp

                if not self._apply_filter(packet_info):
                    continue

                if self.verbose:
                    print(f"\n{'='*60}")
                    for k, v in packet_info.items():
                        print(f"  {k}: {v}")
                    print(f"{'='*60}")
                else:
                    print(self._format_packet(packet_info))

        except KeyboardInterrupt:
            print("\n\n[*] Parado pelo usuario.")
        finally:
            elapsed = time.time() - self.start_time
            print(f"\n[*] Estatisticas:")
            print(f"    Pacotes capturados: {self.packet_count}")
            print(f"    Tempo: {elapsed:.1f}s")
            print(f"    Taxa: {self.packet_count/elapsed:.1f} pkts/s")


def main():
    parser = argparse.ArgumentParser(description="Sniffer de Pacotes Simples")
    parser.add_argument("-i", "--interface", help="Interface de rede")
    parser.add_argument("-f", "--filter", help="Filtro (ex: tcp port=80 host=192.168.1.1)")
    parser.add_argument("-c", "--count", type=int, default=0, help="Numero de pacotes a capturar")
    parser.add_argument("-v", "--verbose", action="store_true", help="Saida detalhada")
    args = parser.parse_args()

    sniffer = PacketSniffer(
        interface=args.interface,
        filter_str=args.filter,
        count=args.count,
        verbose=args.verbose,
    )
    sniffer.run()


if __name__ == "__main__":
    main()