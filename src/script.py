#!/usr/bin/env python3
"""
Pemindai dasar untuk jaringan milik sendiri atau yang pengguna berwenang uji.

Fitur:
- Ping satu host menggunakan ICMP.
- Menemukan host aktif pada jaringan lokal menggunakan ARP.
- Opsional mengambil data CVE berbasis IP dari API eksternal.

Catatan:
- ARP hanya berfungsi pada segmen jaringan lokal.
- ICMP bisa diblokir firewall, sehingga host aktif dapat terlihat "tidak merespons".
- Data CVE berbasis IP tidak membuktikan bahwa suatu host rentan.
"""

from __future__ import annotations

import ipaddress
import sys
from typing import Any

import requests
from requests.exceptions import RequestException
from scapy.all import ARP, ICMP, IP, Ether, sr, sr1


API_BASE_URL = "https://cve-details.com/api/v1/cve/ip"
REQUEST_TIMEOUT = 10
SCAN_TIMEOUT = 2


def validate_ip(value: str) -> str:
    """Validasi alamat IPv4/IPv6 dan mengembalikan format kanonis."""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValueError(f"Alamat IP tidak valid: {value}") from exc


def validate_network(value: str) -> str:
    """Validasi jaringan CIDR dan membatasi pemindaian ke IPv4."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise ValueError(
            f"Jaringan tidak valid. Contoh format yang benar: 192.168.1.0/24"
        ) from exc

    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError("Pemindaian ARP pada skrip ini hanya mendukung IPv4.")

    # Cegah pemindaian tidak sengaja pada jaringan yang terlalu besar.
    if network.num_addresses > 4096:
        raise ValueError(
            f"Jaringan terlalu besar ({network.num_addresses} alamat). "
            "Gunakan jaringan yang lebih kecil, misalnya /24."
        )

    return str(network)


def scan_host(ip: str, timeout: int = SCAN_TIMEOUT) -> bool:
    """Mengirim satu permintaan ICMP Echo dan melaporkan apakah ada balasan."""
    ip = validate_ip(ip)

    try:
        reply = sr1(
            IP(dst=ip) / ICMP(),
            timeout=timeout,
            retry=0,
            verbose=0,
        )
        return reply is not None
    except PermissionError as exc:
        raise RuntimeError(
            "Izin administrator/root diperlukan untuk mengirim paket ICMP."
        ) from exc
    except OSError as exc:
        raise RuntimeError(f"Gagal melakukan pemindaian ICMP: {exc}") from exc


def scan_network(network: str, timeout: int = SCAN_TIMEOUT) -> list[dict[str, str]]:
    """Menemukan perangkat yang membalas ARP pada jaringan lokal."""
    network = validate_network(network)

    try:
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
        answered, _ = sr(
            packet,
            timeout=timeout,
            retry=0,
            verbose=0,
        )
    except PermissionError as exc:
        raise RuntimeError(
            "Izin administrator/root diperlukan untuk pemindaian ARP."
        ) from exc
    except OSError as exc:
        raise RuntimeError(f"Gagal melakukan pemindaian ARP: {exc}") from exc

    devices: dict[str, dict[str, str]] = {}
    for _, received in answered:
        ip = getattr(received, "psrc", None)
        mac = getattr(received, "hwsrc", None)
        if ip and mac:
            devices[ip] = {"ip": ip, "mac": mac}

    return sorted(devices.values(), key=lambda device: ipaddress.ip_address(device["ip"]))


def get_vulnerabilities(ip: str) -> Any | None:
    """
    Mengambil respons API CVE untuk sebuah IP.

    Hasil API harus diverifikasi. Pemetaan CVE berdasarkan IP dapat tidak akurat
    atau tidak tersedia, dan bukan pengganti pemindaian keamanan yang terotorisasi.
    """
    ip = validate_ip(ip)
    url = f"{API_BASE_URL}/{ip}"

    try:
        response = requests.get(url, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        return response.json()
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "tidak diketahui"
        print(f"API mengembalikan HTTP {status}.")
    except requests.Timeout:
        print("Permintaan ke API melewati batas waktu.")
    except RequestException as exc:
        print(f"Gagal menghubungi API: {exc}")
    except ValueError:
        print("API mengembalikan respons yang bukan JSON valid.")

    return None


def print_vulnerabilities(ip: str) -> None:
    """Cetak hasil API dengan aman, tanpa mengasumsikan format respons tertentu."""
    result = get_vulnerabilities(ip)

    if result is None:
        print("  Data kerentanan tidak tersedia.")
        return

    if isinstance(result, dict):
        data = result.get("data")

        if not data:
            print("  API tidak mengembalikan data kerentanan.")
            return

        if isinstance(data, list):
            for item in data:
                print(f"  - {item}")
        else:
            print(f"  {data}")
    else:
        print(f"  Respons API: {result}")


def run_host_scan() -> None:
    ip = validate_ip(input("Masukkan IP host: "))
    print(f"Memeriksa {ip} dengan ICMP...")

    if scan_host(ip):
        print(f"{ip} merespons ICMP (kemungkinan aktif).")
        answer = input("Ambil data CVE dari API eksternal? (y/N): ").strip().lower()
        if answer == "y":
            print_vulnerabilities(ip)
    else:
        print(
            f"{ip} tidak membalas ICMP. "
            "Host mungkin mati atau ICMP diblokir firewall."
        )


def run_network_scan() -> None:
    network = validate_network(
        input("Masukkan jaringan CIDR (contoh 192.168.1.0/24): ")
    )
    print(f"Memindai {network} dengan ARP...")
    devices = scan_network(network)

    if not devices:
        print("Tidak ada perangkat yang membalas ARP.")
        return

    print(f"Ditemukan {len(devices)} perangkat:")
    for device in devices:
        print(f"IP: {device['ip']:<15} MAC: {device['mac']}")

    answer = input(
        "Ambil data CVE untuk setiap IP dari API eksternal? (y/N): "
    ).strip().lower()

    if answer == "y":
        for device in devices:
            print(f"\nData API untuk {device['ip']}:")
            print_vulnerabilities(device["ip"])


def main() -> int:
    print("Pemindai jaringan dasar")
    print("Gunakan hanya pada perangkat/jaringan milik sendiri atau yang Anda berwenang uji.")
    print()
    print("1. Periksa satu host dengan ICMP")
    print("2. Temukan perangkat pada jaringan lokal dengan ARP")

    choice = input("Pilih 1 atau 2: ").strip()

    try:
        if choice == "1":
            run_host_scan()
        elif choice == "2":
            run_network_scan()
        else:
            print("Pilihan tidak valid.")
            return 1
    except ValueError as exc:
        print(f"Input salah: {exc}")
        return 1
    except RuntimeError as exc:
        print(f"Kesalahan: {exc}")
        return 1
    except KeyboardInterrupt:
        print("\nPemindaian dibatalkan.")
        return 130

    return 0


if __name__ == "__main__":
    sys.exit(main())

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Test-Path ".venv")) {
    py -m venv .venv
}

& ".\.venv\Scripts\python.exe" -m pip install --upgrade pip
& ".\.venv\Scripts\python.exe" -m pip install -r requirements.txt

Write-Host "Pastikan PowerShell dibuka sebagai Administrator."
& ".\.venv\Scripts\python.exe" ".\network_scanner.py"