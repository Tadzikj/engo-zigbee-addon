#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ENGO / Tuya ZigBee -> Home Assistant bridge (pasywny podsłuch)
===============================================================

Czyta ruch ZigBee ze sniffera CC2531 (przez whsniff), odszyfrowuje go
kluczem sieci i pokazuje wszystkie urzadzenia z kompletem punktow danych
(DP) na zywo w przegladarce. Opcjonalnie wypycha dane do Home Assistant
przez MQTT (z auto-wykrywaniem encji).

Nie laczy sie z bramka, nie zmienia niczego w sieci - tylko slucha.
System ENGO dziala dalej bez zmian.

Wymagania:
    - Python 3.9+
    - pycryptodome          (pip install pycryptodome)
    - paho-mqtt  (opcjonalnie, tylko gdy wlaczysz MQTT)
    - whsniff    (binarka do czytania z CC2531 - patrz install.sh)

Uruchomienie:
    python3 engo_bridge.py                 # uzywa config.json obok pliku
    python3 engo_bridge.py --config /sciezka/config.json
    python3 engo_bridge.py --pcap plik.pcap   # analiza z pliku (test)
    python3 engo_bridge.py --psd  plik.psd    # analiza z pliku TI (.psd)

Autor: przygotowane dla Tadeusza. Licencja: do wlasnego uzytku.
"""

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import threading
import time
import unicodedata
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Szyfrowanie AES - obsluga dwoch bibliotek (pycryptodome LUB cryptography).
# Wystarczy jedna z nich; obie sa dostepne jako gotowe pakiety na Raspberry Pi.
_aes_ecb_encrypt = None
try:
    from Crypto.Cipher import AES as _PyCryptoAES  # pycryptodome

    def _aes_ecb_encrypt(key, block):
        return _PyCryptoAES.new(key, _PyCryptoAES.MODE_ECB).encrypt(block)
except Exception:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        def _aes_ecb_encrypt(key, block):
            enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
            return enc.update(block) + enc.finalize()
    except Exception:
        print("BLAD: brak biblioteki AES. Zainstaluj jedna z: "
              "pip install pycryptodome   albo   pip install cryptography",
              file=sys.stderr)
        raise

HERE = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------------------
# Konfiguracja
# ---------------------------------------------------------------------------
DEFAULT_CONFIG = {
    "channel": 15,                       # <-- kanal ZigBee do podsluchu
    "network_key": "",                   # wpisz w konfiguracji (nie trzymac w repozytorium)
    "pan_id": "0x55da",                  # filtr PAN (null = bez filtra)
    "whsniff_path": "whsniff",           # sciezka do binarki whsniff
    "web_host": "0.0.0.0",
    "web_port": 8777,
    "mqtt": {
        "enabled": False,
        "host": "127.0.0.1",
        "port": 1883,
        "username": "",
        "password": "",
        "base_topic": "engo",
        "discovery_prefix": "homeassistant"
    },
    # Mapa: adres IEEE urzadzenia -> przyjazna nazwa (pokoj).
    # PUSTE celowo: aplikacja sama wykrywa urzadzenia z ruchu w sieci.
    # Dopisz wpis tylko gdy chcesz nadac nazwe, np. "a4:9e:69:ff:fe:49:0d:6c": "Salon".
    "devices": {},
    # v1.0.11: po ilu minutach bez ramki urzadzenie jest "offline" (engo/<nazwa>/availability);
    # 0 = bez dostepnosci (encje zawsze dostepne)
    "availability_timeout": 60,
    # v1.2.0 (beta): ramki z bledna suma CRC przyjmowane, gdy przejda sprawdzenie MIC
    "crc_recover": True,
    # v1.2.0 (beta): proba odszyfrowania APS znanym kluczem ZigBeeAlliance09 (przekazanie
    # klucza sieci przy parowaniu / zmianie klucza)
    "aps_known_keys": True
}
APP_VERSION = "1.2.0-beta1"


def load_config(path):
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))  # gleboka kopia domyslnych
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            txt = f.read().strip()
        user = json.loads(txt) if txt else {}
        if not isinstance(user, dict):
            user = {}
        # plytkie scalenie, z zagniezdzonym mqtt
        for k, v in user.items():
            if k == "mqtt" and isinstance(v, dict):
                cfg["mqtt"].update(v)
            else:
                cfg[k] = v
    return cfg


# ---------------------------------------------------------------------------
# Kryptografia ZigBee (CCM* -> odszyfrowanie strumieniowe AES-CTR)
# ---------------------------------------------------------------------------
def aes_ctr_decrypt(key, nonce13, ct):
    """Odszyfrowanie ladunku ZigBee: bloki licznika A_i = 01 || nonce(13) || i(2 BE)."""
    out = bytearray()
    i = 1
    for off in range(0, len(ct), 16):
        a = bytes([0x01]) + nonce13 + i.to_bytes(2, "big")
        ks = _aes_ecb_encrypt(key, a)
        blk = ct[off:off + 16]
        out += bytes(b ^ k for b, k in zip(blk, ks))
        i += 1
    return bytes(out)


def ccm_mic_ok(key, nonce13, adata, plain, mic_enc):
    """v1.0.8: sprawdzenie 4-bajtowego MIC (CCM*, M=4, L=2) - odrzuca ramki odszyfrowane
    zlym kluczem / uszkodzone (dawniej pojawialy sie jako 'urzadzenia' o losowych adresach)."""
    def xor(a, b):
        return bytes(x ^ y for x, y in zip(a, b))
    b0 = bytes([0x49]) + nonce13 + len(plain).to_bytes(2, "big")
    x = _aes_ecb_encrypt(key, b0)
    blob = len(adata).to_bytes(2, "big") + adata
    blob += b"\x00" * (-len(blob) % 16)
    blob += plain + b"\x00" * (-len(plain) % 16)
    for off in range(0, len(blob), 16):
        x = _aes_ecb_encrypt(key, xor(x, blob[off:off + 16]))
    s0 = _aes_ecb_encrypt(key, bytes([0x01]) + nonce13 + b"\x00\x00")
    return xor(x[:4], s0[:4]) == mic_enc


# ---------------------------------------------------------------------------
# Parsery warstw: 802.15.4 -> NWK -> APS -> ZCL/Tuya
# ---------------------------------------------------------------------------
def parse_802154_hdr(m):
    """Zwraca (frame_type, offset_po_naglowku) lub (None, None)."""
    if len(m) < 3:
        return None, None
    fcf = m[0] | (m[1] << 8)
    i = 3
    ft = fcf & 0x7
    dam = (fcf >> 10) & 0x3
    sam = (fcf >> 14) & 0x3
    panc = (fcf >> 6) & 0x1
    try:
        if dam:
            i += 2
            i += 2 if dam == 2 else 8 if dam == 3 else 0
        if sam:
            if not panc:
                i += 2
            i += 2 if sam == 2 else 8 if sam == 3 else 0
    except Exception:
        return None, None
    return ft, i


def mac_src_short(m):
    """v1.0.8: krotki adres MAC nadawcy (ostatni skok radiowy) albo None."""
    if len(m) < 3:
        return None
    fcf = m[0] | (m[1] << 8)
    dam, sam, panc = (fcf >> 10) & 3, (fcf >> 14) & 3, (fcf >> 6) & 1
    if sam != 2:
        return None
    i = 3
    if dam:
        i += 2 + (2 if dam == 2 else 8)
    if not panc:
        i += 2
    return (m[i] | (m[i + 1] << 8)) if len(m) >= i + 2 else None


def decrypt_nwk(m, key, info=None):
    """Dla ramki 802.15.4 Data z zaszyfrowana warstwa NWK zwraca
    (dst_short, src_short, src_ieee_hex, plaintext_APS) lub None.
    src_ieee_hex = urzadzenie, ktore zaszyfrowalo ramke (OSTATNI skok - przy przekazywaniu
    przez router to adres routera!). v1.0.8: w `info` (dict) dodatkowo: 'nwk_ieee' (adres IEEE
    nadawcy z naglowka NWK, gdy jest), 'mac_src' (krotki adres ostatniego skoku), 'nwk_cmd'
    (True = ramka polecenia NWK, nie dane APS)."""
    try:
        ft, i = parse_802154_hdr(m)
        if ft != 1:
            return None
        p = m[i:]
        if len(p) < 8:
            return None
        nfc = p[0] | (p[1] << 8)
        if not (nfc >> 9) & 1:   # bit 'security' w NWK
            return None
        dstn = p[2] | (p[3] << 8)
        srcn = p[4] | (p[5] << 8)
        j = 8
        if (nfc >> 11) & 1:      # dst IEEE
            if info is not None:
                info["nwk_dst_ieee"] = p[j:j + 8][::-1].hex()   # v1.1.0
            j += 8
        if (nfc >> 12) & 1:      # src IEEE
            if info is not None:
                info["nwk_ieee"] = p[j:j + 8][::-1].hex()
            j += 8
        if info is not None:
            info["mac_src"] = mac_src_short(m)
            info["nwk_cmd"] = (nfc & 0x3) == 1
            info["nwk_seq"] = p[7]           # v1.2.0: numer kolejny nadawcy NWK
        if (nfc >> 10) & 1:      # source route
            rc = p[j]
            if info is not None:  # v1.1.0: routery na trasie (lista przekaznikow)
                info["relays"] = [p[j + 2 + 2 * k] | (p[j + 3 + 2 * k] << 8)
                                  for k in range(rc) if j + 3 + 2 * k < len(p)]
            j += 1 + 2 * rc + 1
        aux = p[j:]
        if len(aux) < 14:
            return None
        sc = aux[0]
        if not (sc >> 5) & 1:    # wymagamy rozszerzonego nonce (jest adres zrodla)
            return None
        src_ieee = aux[5:13]
        q = 13
        if (sc >> 3) & 3 == 1:   # klucz sieciowy -> jest numer sekwencji
            q += 1
        enc = aux[q:]
        if len(enc) < 6:
            return None
        # strip 2 koncowe bajty (RSSI/FCS od sniffera); reszta = ct(+MIC)
        ct = enc[:-2]
        scn = (sc & ~0x07) | 0x05   # poziom bezpieczenstwa 5 (ENC-MIC-32)
        nonce = src_ieee + aux[1:5] + bytes([scn])
        pt = aes_ctr_decrypt(key, nonce, ct)
        if len(ct) < 5:
            return None
        # v1.0.8: weryfikacja MIC; dane uwierzytelniane = naglowek NWK + naglowek
        # bezpieczenstwa z poziomem 5 (w eterze pole poziomu jest wyzerowane)
        adata = bytes(p[:j]) + bytes([scn]) + bytes(aux[1:q])
        if not ccm_mic_ok(key, nonce, adata, pt[:-4], bytes(ct[-4:])):
            if info is not None:
                info["mic_bad"] = True
            return None
        return dstn, srcn, src_ieee[::-1].hex(), pt
    except Exception:
        return None


def parse_aps(pt):
    """Z odszyfrowanego APS zwraca (cluster, src_ep, zcl_payload, profile) lub None (tylko ramki danych).
    v1.0.8: naglowek wg trybu doreczenia (unicast/broadcast/grupa), naglowek rozszerzony,
    bez 4 bajtow MIC na koncu; ramki z szyfrowaniem APS (klucz laczy) pomijane."""
    if len(pt) < 8:
        return None
    afc = pt[0]
    if (afc & 0x3) != 0:   # tylko APS data
        return None
    if afc & 0x20:         # bezpieczenstwo APS - ladunek szyfrowany kluczem laczy, nie odczytamy
        return None
    dm = (afc >> 2) & 0x3
    i = 1
    if dm in (0, 2):       # unicast / broadcast -> endpoint docelowy
        i += 1
    elif dm == 3:          # grupa -> adres grupy
        i += 2
    if len(pt) < i + 6:
        return None
    cluster = pt[i] | (pt[i + 1] << 8)
    profile = pt[i + 2] | (pt[i + 3] << 8)
    src_ep = pt[i + 4]
    i += 6                 # klaster, profil, ep zrodlowy, licznik APS
    if afc & 0x80 and i < len(pt):   # naglowek rozszerzony (fragmentacja)
        efc = pt[i]
        i += 1
        if efc & 0x3:
            i += 1
    zcl = pt[i:-4] if len(pt) - i > 4 else b""   # bez MIC (4 B)
    return cluster, src_ep, zcl, profile


def aps_secured(pt):
    """v1.1.0: ramka danych APS zaszyfrowana kluczem laczy (APS security) - nie do odczytu."""
    return len(pt) >= 1 and (pt[0] & 0x3) == 0 and bool(pt[0] & 0x20)


# ---------------------------------------------------------------------------
# v1.2.0 (beta): odszyfrowanie warstwy APS znanym kluczem laczy (ZigBee spec. 4.5 / B.1)
# ---------------------------------------------------------------------------
ZB_ALLIANCE09 = b"ZigBeeAlliance09"          # domyslny klucz laczy Trust Center (publiczny)


def mmo_hash(msg):
    """Skrot Matyas-Meyer-Oseas na AES-128 (ZigBee B.6): h0 = 0, h = E(h, M) ^ M."""
    n = len(msg) * 8
    m = msg + b"\x80"
    m += b"\x00" * ((14 - len(m)) % 16) + n.to_bytes(2, "big")
    h = bytes(16)
    for off in range(0, len(m), 16):
        blk = m[off:off + 16]
        h = bytes(a ^ b for a, b in zip(_aes_ecb_encrypt(h, blk), blk))
    return h


def zb_hmac(key, msg):
    """HMAC z MMO (ZigBee B.1.4)."""
    ik = bytes(k ^ 0x36 for k in key)
    ok = bytes(k ^ 0x5c for k in key)
    return mmo_hash(ok + mmo_hash(ik + msg))


def aps_link_keys(link):
    """Klucze APS wg pola key id: 0 = klucz danych (sam klucz laczy), 2 = key-transport,
    3 = key-load (skroty klucza laczy)."""
    return {0: link, 2: zb_hmac(link, b"\x00"), 3: zb_hmac(link, b"\x02")}


APS_CMD_PL = {0x05: "przekazanie klucza (Transport Key)", 0x06: "aktualizacja urzadzenia",
              0x07: "usuniecie urzadzenia", 0x08: "prosba o klucz", 0x09: "zmiana klucza (Switch Key)",
              0x0e: "tunel", 0x0f: "weryfikacja klucza", 0x10: "potwierdzenie klucza"}


def aps_decrypt(aps, src_ieee_air, keys, nwk_key=None):
    """v1.2.0: ramka APS z bitem bezpieczenstwa. aps = bajty APS bez MIC warstwy NWK.
    src_ieee_air = IEEE nadawcy w kolejnosci z eteru (8 B, LE) - nonce, gdy brak w naglowku.
    keys = {key_id: klucz}. Zwraca (typ ramki, key_id, ladunek) albo None (MIC zly / brak klucza)."""
    try:
        afc = aps[0]
        if not afc & 0x20:
            return None
        ft, dm = afc & 3, (afc >> 2) & 3
        i = 1
        if ft == 0:                       # dane: endpoint/grupa, klaster, profil, ep zrodlowy
            i += 1 if dm in (0, 2) else 2 if dm == 3 else 0
            i += 5
        elif ft == 1 and dm == 3:         # polecenie do grupy
            i += 2
        i += 1                            # licznik APS
        if afc & 0x80:                    # naglowek rozszerzony
            efc = aps[i]
            i += 2 if efc & 3 else 1
        aux = aps[i:]
        sc = aux[0]
        q = 5
        src = src_ieee_air
        if (sc >> 5) & 1:
            src = bytes(aux[5:13])
            q = 13
        kid = (sc >> 3) & 3
        if kid == 1:
            q += 1
        key = nwk_key if kid == 1 else keys.get(kid)
        if key is None or src is None or len(aux) < q + 5:
            return None
        ct = bytes(aux[q:])
        scn = (sc & ~0x07) | 0x05
        nonce = bytes(src) + bytes(aux[1:5]) + bytes([scn])
        pt = aes_ctr_decrypt(key, nonce, ct)
        adata = bytes(aps[:i]) + bytes([scn]) + bytes(aux[1:q])
        if not ccm_mic_ok(key, nonce, adata, pt[:-4], ct[-4:]):
            return None
        return ft, kid, pt[:-4]
    except Exception:
        return None


def nwk_unsecured(m):
    """v1.2.0: ramka danych NWK BEZ szyfrowania sieci (np. przekazanie klucza urzadzeniu,
    ktore dopiero dolacza). Zwraca (dst, src, aps_bytes, nwk_src_ieee_air) albo None."""
    try:
        ft, i = parse_802154_hdr(m)
        if ft != 1:
            return None
        p = m[i:-2]                       # bez 2 bajtow RSSI/FCS sniffera
        if len(p) < 10:
            return None
        nfc = p[0] | (p[1] << 8)
        if (nfc & 3) != 0 or (nfc >> 9) & 1:
            return None
        j = 8
        sie = None
        if (nfc >> 11) & 1:
            j += 8
        if (nfc >> 12) & 1:
            sie = bytes(p[j:j + 8])
            j += 8
        if (nfc >> 10) & 1:
            j += 2 + 2 * p[j]
        return (p[2] | (p[3] << 8)), (p[4] | (p[5] << 8)), bytes(p[j:]), sie
    except Exception:
        return None


def parse_zdo(cluster, payload):
    """v1.1.0: ZDO z parami adres krotki <-> IEEE. Zwraca liste (short, ieee_hex, zrodlo).
    0x0013 Device Announce: seq, NWK(2), IEEE(8), capability
    0x8000/0x8001 NWK_addr_rsp / IEEE_addr_rsp: seq, status, IEEE(8), NWK(2), ...
    0x8031 Mgmt_Lqi_rsp: seq, status, total, start, count, wpisy po 22 B
      (ExtPAN 8, IEEE 8, NWK 2, typ/relacja 1, permit 1, glebokosc 1, LQI 1)."""
    b = payload or b""
    out = []
    try:
        if cluster == 0x0013 and len(b) >= 11:
            out.append((b[1] | (b[2] << 8), b[3:11][::-1].hex(), "announce"))
        elif cluster in (0x8000, 0x8001) and len(b) >= 12 and b[1] == 0:
            out.append((b[10] | (b[11] << 8), b[2:10][::-1].hex(), "addr_rsp"))
        elif cluster == 0x8031 and len(b) >= 5 and b[1] == 0:
            n = b[4]
            for k in range(n):
                o = 5 + 22 * k
                if o + 22 > len(b):
                    break
                ieee = b[o + 8:o + 16][::-1].hex()
                short = b[o + 16] | (b[o + 17] << 8)
                if ieee not in ("0000000000000000", "ffffffffffffffff"):
                    out.append((short, ieee, "lqi_rsp"))
    except IndexError:
        pass
    return out


def parse_nwk_cmd(pt):
    """v1.1.0: polecenia NWK (ladunek bez 4 B MIC). Zwraca (nazwa, dane) albo None.
    0x08 Link Status: opcje (bity 0-4 liczba wpisow), wpisy po 3 B: adres sasiada (2),
      koszt laczy (bity 0-2 przychodzace, 4-6 wychodzace) - router podaje swoich sasiadow;
    0x05 Route Record: liczba, lista przekaznikow (po 2 B) - trasa ramki do koncentratora."""
    b = pt[:-4] if len(pt) > 4 else b""
    if not b:
        return None
    cmd = b[0]
    if cmd == 0x08 and len(b) >= 2:
        n = b[1] & 0x1f
        nb = {}
        for k in range(n):
            o = 2 + 3 * k
            if o + 3 > len(b):
                break
            nb[b[o] | (b[o + 1] << 8)] = {"in": b[o + 2] & 0x7, "out": (b[o + 2] >> 4) & 0x7}
        return "link_status", nb
    if cmd == 0x05 and len(b) >= 2:
        n = b[1]
        return "route_record", [b[2 + 2 * k] | (b[3 + 2 * k] << 8)
                                for k in range(n) if 3 + 2 * k < len(b)]
    return None


# ---------------------------------------------------------------------------
# v1.0.8: standardowe klastry ZCL (termostat 0x0201, temperatura 0x0402 ...)
# ---------------------------------------------------------------------------
# rozmiar wartosci wg typu danych ZCL (w bajtach); typy ze znakiem osobno
ZCL_SIZE = {0x08: 1, 0x09: 2, 0x0a: 3, 0x0b: 4, 0x10: 1, 0x18: 1, 0x19: 2, 0x1a: 3, 0x1b: 4,
            0x20: 1, 0x21: 2, 0x22: 3, 0x23: 4, 0x28: 1, 0x29: 2, 0x2a: 3, 0x2b: 4,
            0x30: 1, 0x31: 2, 0xe2: 4, 0xf0: 8}
ZCL_SIGNED = (0x28, 0x29, 0x2a, 0x2b)
SYS_MODE = {0: "wylaczony", 1: "auto", 3: "chlodzenie", 4: "grzanie", 5: "grzanie awaryjne",
            7: "wentylator", 8: "osuszanie", 9: "uspienie"}
CLUSTER_NAMES = {0x0000: "Basic", 0x0001: "Zasilanie", 0x0003: "Identify", 0x0006: "On/Off",
                 0x000a: "Czas", 0x0019: "OTA", 0x0020: "Poll Control", 0x0201: "Termostat",
                 0x0204: "Interfejs termostatu", 0x0402: "Temperatura", 0x0405: "Wilgotnosc",
                 0x0b05: "Diagnostyka", 0xef00: "Tuya", 0x0021: "Green Power"}
# (klaster, atrybut) -> (klucz, etykieta, przelicznik, jednostka)
ZCL_MAP = {
    (0x0201, 0x0000): ("temperature", "Temp. biezaca", "c100", "°C"),
    (0x0201, 0x0008): ("heating_demand", "Zapotrzebowanie grzania", "int", "%"),
    (0x0201, 0x0010): ("calibration", "Kalibracja", "c10", "°C"),
    (0x0201, 0x0012): ("setpoint", "Temp. zadana", "c100", "°C"),
    (0x0201, 0x0014): ("setpoint_unocc", "Temp. zadana (nieobecnosc)", "c100", "°C"),
    (0x0201, 0x0015): ("min_temp", "Temp. min.", "c100", "°C"),
    (0x0201, 0x0016): ("max_temp", "Temp. maks.", "c100", "°C"),
    (0x0201, 0x001c): ("system_mode", "Tryb", "sysmode", ""),
    (0x0201, 0x0029): ("running_state", "Stan grzania", "heat", ""),
    (0x0204, 0x0001): ("child_lock", "Blokada klawiszy", "int", ""),
    (0x0402, 0x0000): ("temperature", "Temp. biezaca", "c100", "°C"),
    (0x0405, 0x0000): ("humidity", "Wilgotnosc", "c100", "%"),
    (0x0001, 0x0021): ("battery", "Bateria", "half", "%"),
    (0x0006, 0x0000): ("state", "Wlacznik", "bool", ""),
    (0x0000, 0x0004): ("_manufacturer", "Producent", "str", ""),
    (0x0000, 0x0005): ("_model", "Model", "str", ""),
}


def _zcl_value(typ, b, o):
    """Zwraca (wartosc, nowy_offset) albo (None, None), gdy typ nieobslugiwany."""
    if typ in (0x41, 0x42):                 # lancuch (oktety / znaki) z dlugoscia 1 B
        if o >= len(b):
            return None, None
        ln = b[o]
        raw = b[o + 1:o + 1 + ln]
        return (raw.decode("utf-8", "replace") if typ == 0x42 else raw.hex()), o + 1 + ln
    n = ZCL_SIZE.get(typ)
    if not n or o + n > len(b):
        return None, None
    return int.from_bytes(b[o:o + n], "little", signed=typ in ZCL_SIGNED), o + n


def parse_zcl_attrs(zcl):
    """Raport atrybutow (0x0A) albo odpowiedz na odczyt (0x01) -> lista (atrybut, wartosc)."""
    if len(zcl) < 3:
        return []
    fc = zcl[0]
    if fc & 0x3:                 # tylko polecenia globalne
        return []
    k = 1 + (2 if fc & 0x4 else 0)
    if k + 1 >= len(zcl):
        return []
    cmd = zcl[k + 1]
    b, o = zcl[k + 2:], 0
    out = []
    while o + 3 <= len(b):
        attr = b[o] | (b[o + 1] << 8)
        o += 2
        if cmd == 0x01:          # read attributes response: status
            st = b[o]
            o += 1
            if st != 0:
                continue
        elif cmd != 0x0a:
            return []
        if o >= len(b):
            break
        typ = b[o]
        o += 1
        val, o2 = _zcl_value(typ, b, o)
        if o2 is None:
            break
        out.append((attr, val))
        o = o2
    return out


def zcl_items(cluster, attrs):
    """(klaster, [(atrybut, wartosc)]) -> lista (klucz, etykieta, wartosc, jednostka)."""
    res = []
    for attr, val in attrs:
        meta = ZCL_MAP.get((cluster, attr))
        if not meta:
            res.append((f"zcl_{cluster:04x}_{attr:04x}", f"{CLUSTER_NAMES.get(cluster, hex(cluster))} "
                        f"0x{attr:04x}", val, ""))
            continue
        key, label, conv, unit = meta
        v = val
        if isinstance(val, int):
            if conv == "c100":
                if val in (-32768, 0x8000):      # wartosc nieprawidlowa wg ZCL
                    continue
                v = round(val / 100.0, 2)
            elif conv == "c10":
                v = round(val / 10.0, 1)
            elif conv == "half":
                v = round(val / 2.0, 1)
            elif conv == "bool":
                v = bool(val)
            elif conv == "sysmode":
                v = SYS_MODE.get(val, val)
            elif conv == "heat":
                v = "grzeje" if val & 0x1 else "nie grzeje"
        res.append((key, label, v, unit))
    return res


def parse_tuya_dps(zcl, cmds=(0x01, 0x02, 0x06)):
    """Dekoduje rekordy DP z ladunku Tuya (klaster 0xEF00). Zwraca liste (dp, typ, wartosc).
    v1.1.0: `cmds` - przyjmowane polecenia; domyslnie odpowiedz/raport urzadzenia,
    (0x00,) = polecenie ustawienia DP wyslane przez bramke (zmiana z aplikacji ENGO)."""
    if len(zcl) < 4:
        return None
    fc = zcl[0]
    k = 1
    if fc & 0x4:          # manufacturer specific -> 2 bajty kodu producenta
        k += 2
    if k + 1 >= len(zcl):
        return None
    cmd = zcl[k + 1]
    k += 2
    if cmd not in cmds:   # 0x01 odpowiedz / 0x02 raport / 0x06 raport aktywny; 0x00 ustawienie
        return None
    body = zcl[k:]
    o = 2  # pomijamy 2-bajtowy numer sekwencji Tuya
    res = []
    while o + 4 <= len(body):
        dp = body[o]
        typ = body[o + 1]
        ln = (body[o + 2] << 8) | body[o + 3]
        o += 4
        if ln > 64 or o + ln > len(body):
            break
        raw = body[o:o + ln]
        o += ln
        if typ == 0x02 and ln == 4:          # value (int32 BE)
            val = int.from_bytes(raw, "big")
        elif typ in (0x01, 0x04) and ln == 1:  # bool / enum
            val = raw[0]
        elif typ == 0x00:                     # raw
            val = raw.hex()
        else:
            val = raw.hex()
        res.append((dp, typ, val))
    return res


def decode_schedule(hexstr):
    """Rozkodowuje DP harmonogramu Tuya na czytelne 'HH:MM=TT.T'."""
    try:
        b = bytes.fromhex(hexstr)
    except Exception:
        return hexstr
    if len(b) < 5:
        return hexstr
    out = []
    o = 1  # pierwszy bajt = indeks dnia/liczba wpisow
    while o + 4 <= len(b):
        hh, mm = b[o], b[o + 1]
        temp = (b[o + 2] << 8 | b[o + 3]) / 10.0
        o += 4
        if hh <= 23 and mm <= 59:
            out.append(f"{hh:02d}:{mm:02d}={temp:.1f}")
    return " ".join(out) if out else hexstr


# ---------------------------------------------------------------------------
# Semantyka DP termostatow ENGO / Tuya TS0601
# ---------------------------------------------------------------------------
# dp -> (klucz, etykieta, przelicznik, jednostka)
#   przelicznik: "div10" dzieli przez 10, "bool", "enum", "raw", "sched"
DP_MAP = {
    1:   ("state",        "Wlacznik",               "bool", ""),
    2:   ("mode",         "Tryb",                   "enum", ""),
    3:   ("running_state","Stan grzania",           "enum", ""),
    4:   ("eco_mode",     "Tryb Eco",               "bool", ""),
    16:  ("setpoint",     "Temp. zadana",           "div10", "°C"),
    18:  ("temp_floor",   "Temp. podlogi/limit",    "div10", "°C"),
    19:  ("setpoint_alt", "Temp. zadana / maks.",   "div10", "°C"),
    24:  ("temperature",  "Temp. biezaca",          "div10", "°C"),
    26:  ("min_temp",     "Temp. min.",             "div10", "°C"),
    27:  ("calibration",  "Kalibracja",             "raw",  ""),
    40:  ("child_lock",   "Blokada klawiszy",       "bool", ""),
    101: ("dp101",        "Parametr 101",           "raw",  ""),
    102: ("dp102",        "Parametr 102",           "raw",  ""),
    103: ("dp103",        "Parametr 103",           "raw",  ""),
    104: ("dp104",        "Parametr 104",           "raw",  ""),
    106: ("dp106",        "Parametr 106",           "raw",  ""),
    108: ("dp108",        "Parametr 108",           "raw",  ""),
    110: ("schedule_a",   "Harmonogram A",          "sched", ""),
    114: ("schedule_b",   "Harmonogram B",          "sched", ""),
    121: ("dp121",        "Parametr 121",           "raw",  ""),
}
MODE_NAMES = {0: "reczny", 1: "auto/program", 2: "program", 3: "eco"}


# ---------------------------------------------------------------------------
# v1.1.2: listwa ENGO ECB62-ZB (CONTROL BOX) - mapa DP wg zigbee-herdsman-converters
# (src/devices/engo.ts, fingerprint TS0601 _TZE200_oahqgdig / _TZE200_zaabefnt)
# ---------------------------------------------------------------------------
ECB62_MFR = ("_TZE200_oahqgdig", "_TZE200_zaabefnt")
ECB62_MAP = {
    **{n: (f"zone_{n}", f"Strefa {n} – grzanie", "bool", "") for n in range(1, 7)},
    101: ("pump_state",   "Pompa",                      "bool", ""),
    102: ("boiler_state", "Kocioł",                     "bool", ""),
    103: ("zone_a",       "Strefa A (przewod.) – grzanie", "bool", ""),
    104: ("zone_b",       "Strefa B (przewod.) – grzanie", "bool", ""),
    **{104 + n: (f"zone_{n}_linked", f"Strefa {n} – regulator połączony", "bool", "") for n in range(1, 7)},
    111: ("zone_a_name",  "Nazwa strefy A",             "text", ""),
    112: ("zone_b_name",  "Nazwa strefy B",             "text", ""),
    **{112 + n: (f"zone_{n}_name", f"Nazwa strefy {n}", "text", "") for n in range(1, 7)},
    119: ("pump_delay",   "Opóźnienie wył. pompy",      "pdelay", ""),
    120: ("voltage",      "Napięcie zasilania",         "div10", "V"),
}
PUMP_DELAY = {0: "wył.", 1: "3 min", 2: "5 min", 3: "15 min"}


def ecb62_signature(dps):
    """v1.1.2: czy rekordy DP pochodza z listwy ECB62-ZB (bez znajomosci producenta).
    Listwa: strefy 5/6 i stan regulatorow 105-110 jako bool (typ 0x01), nazwy stref 111-118
    jako tekst (typ 0x03); termostaty ENGO wysylaja 105-110 jako wartosc/raw, a 5/6 nie maja."""
    for dp, typ, val in dps:
        if typ == 0x01 and (dp in (5, 6) or 105 <= dp <= 110):
            return True
        if typ == 0x03 and 111 <= dp <= 118:
            return True
    return False


def dp_sensor(dp, val, kind=None):
    """DP Tuya -> (klucz, {label, value, unit, dp}) wg DP_MAP (v1.1.0: wydzielone z update).
    v1.1.2: kind='ecb62' - mapa listwy ECB62-ZB."""
    if kind == "ecb62":
        meta = ECB62_MAP.get(dp)
        if not meta:
            return f"dp_{dp}", {"label": f"DP {dp}", "value": val, "unit": "", "dp": dp}
        key, label, conv, unit = meta
        if conv == "bool":
            v = bool(val) if isinstance(val, int) else val
        elif conv == "text":
            try:
                v = bytes.fromhex(val).decode("utf-8", "replace").rstrip("\x00") if isinstance(val, str) else val
            except ValueError:
                v = val
        elif conv == "pdelay":
            v = PUMP_DELAY.get(val, val)
        elif conv == "div10" and isinstance(val, int):
            v = round(val / 10.0, 1)
        else:
            v = val
        return key, {"label": label, "value": v, "unit": unit, "dp": dp}
    meta = DP_MAP.get(dp)
    if not meta:
        return f"dp_{dp}", {"label": f"DP {dp}", "value": val, "unit": "", "dp": dp}
    key, label, conv, unit = meta
    if conv == "div10" and isinstance(val, int):
        v = round(val / 10.0, 1)
    elif conv == "bool":
        v = bool(val)
    elif conv == "enum":
        v = MODE_NAMES.get(val, val) if dp == 2 else val
    elif conv == "sched":
        v = decode_schedule(val) if isinstance(val, str) else val
    else:
        v = val
    return key, {"label": label, "value": v, "unit": unit, "dp": dp}


def fmt_ieee(hexstr):
    return ":".join(hexstr[i:i + 2] for i in range(0, 16, 2))


# ---------------------------------------------------------------------------
# v1.0.10: jedna nazwa wszedzie (jak zigbee2mqtt): kafelek = temat MQTT = urzadzenie w HA
# ---------------------------------------------------------------------------
def is_tmp(ieee):
    """v1.1.1: urzadzenie tymczasowe - pelny adres IEEE jeszcze nieznany (0000000000ff + adres krotki)."""
    return (ieee or "").replace(":", "").lower().startswith("0000000000ff")


def default_name(ieee):
    """Nazwa domyslna = adres IEEE w zapisie zigbee2mqtt, np. 0xa49e69fffe490ffb."""
    return "0x" + ieee.replace(":", "").lower()


def topic_name(name):
    """Czesc tematu MQTT z nazwy: bez znakow wieloznacznych + # i bez / na brzegach."""
    t = (name or "").replace("+", "_").replace("#", "_").strip().strip("/")
    return t or "_"


_PL = str.maketrans("ąćęłńóśźżĄĆĘŁŃÓŚŹŻ", "acelnoszzACELNOSZZ")


def ascii_slug(s):
    """Nazwa -> czesc ID encji HA: male litery ASCII, cyfry i pojedyncze _ (ł -> l itd.)."""
    s = unicodedata.normalize("NFKD", (s or "").translate(_PL))
    s = "".join(c for c in s if not unicodedata.combining(c)).lower()
    out = "".join(c if (c.isascii() and c.isalnum()) else "_" for c in s)
    while "__" in out:
        out = out.replace("__", "_")
    return out.strip("_") or "engo"


# ---------------------------------------------------------------------------
# Magazyn stanu urzadzen
# ---------------------------------------------------------------------------
class Registry:
    def __init__(self, cfg):
        self.cfg = cfg
        self.lock = threading.Lock()
        self.devices = {}            # ieee -> dict
        self.last_decrypt_ok = 0.0
        self.frames_total = 0
        self.frames_crc_ok = 0          # v1.0.5: ramki z poprawna suma kontrolna
        # v1.0.6: co slychac na kanale - PAN ramek danych, numer klucza NWK, probki ramek
        self.pan_seen = defaultdict(int)
        self.kseq_seen = defaultdict(int)
        self.samples = []
        self.frames_decrypted = 0
        self.started = time.time()
        # v1.0.8: nazwy nadane na pulpicie (✎) - plik w /data dodatku, przetrwa restart
        self.names_file = os.environ.get("ENGO_NAMES_FILE") or (
            "/data/names.json" if os.path.isdir("/data") else os.path.join(HERE, "names.json"))
        self.names = {}
        self.short2ieee = {}            # v1.0.8: krotki adres NWK -> IEEE (hex)
        # v1.1.0: rozszerzone wykrywanie urzadzen za routerami
        self.ieee2short = {}            # IEEE (hex) -> krotki adres NWK
        self.via = {}                   # IEEE nadawcy -> IEEE routera, ktory ramke przekazal (ostatni skok)
        self.neighbors = {}             # IEEE routera -> {krotki adres sasiada: {"in","out","ts"}} (Link Status)
        self.addr_seen = {}             # krotki adres -> {"how": {zrodlo: liczba}, "ts": czas} - kazdy adres w ruchu
        self.unresolved_nwk = defaultdict(int)   # krotki adres nadawcy bez znanego IEEE -> liczba ramek
        self.aps_sec_frames = 0         # ramki APS szyfrowane kluczem laczy (nie do odczytu)
        self.router_forwarded = 0       # ramki uslyszane od routera przekazujacego (nie od nadawcy)
        self.app_cmds = 0               # polecenia Tuya z koordynatora (zmiany z aplikacji ENGO)
        # v1.1.1: urzadzenia tymczasowe polaczone z prawdziwymi -> do sprzatniecia w MQTT/HA
        self.merged = []                # (ieee tymczasowy, ieee prawdziwy, nazwa tymczasowego)
        try:
            with open(self.names_file, "r", encoding="utf-8") as f:
                self.names = json.load(f) or {}
        except Exception:
            pass
        # v1.0.10: dawna nazwa domyslna "Nieznane xx:yy:zz" zapisana przez ✎ -> nowa domyslna 0x...
        self.names = {k: v for k, v in self.names.items()
                      if v and not (v.startswith("Nieznane ") and k.endswith(v[9:]))}
        # v1.0.10: urzadzenia i ostatnie odczyty w /data - restart dodatku ich nie kasuje
        self.devices_file = os.path.join(os.path.dirname(self.names_file) or ".", "devices.json")
        self.load_devices()
        # v1.1.1: urzadzenia tymczasowe (zapisane albo nazwane na pulpicie), ktorych adres krotki
        # jest juz przypisany do pelnego IEEE -> polacz teraz (i posprzataj ich slady w HA)
        tmps = {k for k in self.devices if is_tmp(k)}
        tmps |= {k.replace(":", "") for k in self.names if is_tmp(k)}
        for t in tmps:
            real = self.short2ieee.get(int(t[-4:], 16))
            if real:
                self.learn(int(t[-4:], 16), real)

    def _save_names(self):
        try:
            with open(self.names_file, "w", encoding="utf-8") as f:
                json.dump(self.names, f, ensure_ascii=False, indent=1)
        except Exception as e:
            print(f"[nazwy] nie moge zapisac {self.names_file}: {e}", file=sys.stderr)

    def _name(self, ieee):
        return self.name_for(ieee) or default_name(ieee)

    def load_devices(self):
        try:
            with open(self.devices_file, "r", encoding="utf-8") as f:
                data = json.load(f) or {}
        except FileNotFoundError:
            return
        except Exception as e:
            print(f"[urzadzenia] nie moge odczytac {self.devices_file}: {e}", file=sys.stderr)
            return
        for ieee, d in (data.get("devices") or {}).items():
            if not isinstance(d, dict) or len(ieee) != 16:
                continue
            d["raw_dps"] = {int(k): v for k, v in (d.get("raw_dps") or {}).items()
                            if str(k).isdigit()}
            d.setdefault("sensors", {})
            d.setdefault("first_seen", time.time())
            d["ieee"] = fmt_ieee(ieee)
            d["name"] = self._name(ieee)
            self.devices[ieee] = d
        for s, ieee in (data.get("short2ieee") or {}).items():
            try:
                self.short2ieee[int(s)] = ieee
                self.ieee2short[ieee] = int(s)
            except ValueError:
                pass
        # v1.1.0: adresy widziane w ruchu i sasiedzi routerow
        for s, a in (data.get("addr_seen") or {}).items():
            try:
                self.addr_seen[int(s)] = {"how": dict(a.get("how") or {}), "ts": float(a.get("ts") or 0)}
            except (ValueError, AttributeError):
                pass
        for r, nb in (data.get("neighbors") or {}).items():
            try:
                self.neighbors[r] = {int(k): v for k, v in (nb or {}).items()}
            except (ValueError, AttributeError):
                pass
        self.via = {k: v for k, v in (data.get("via") or {}).items() if isinstance(v, str)}
        print(f"[urzadzenia] wczytano {len(self.devices)} urzadzen z {self.devices_file}",
              file=sys.stderr)

    def save_devices(self):
        with self.lock:
            data = {"saved": time.time(),
                    "devices": json.loads(json.dumps(self.devices)),
                    "short2ieee": {str(k): v for k, v in self.short2ieee.items()},
                    # v1.1.0
                    "addr_seen": {str(k): v for k, v in self.addr_seen.items()},
                    "neighbors": {r: {str(k): v for k, v in nb.items()}
                                  for r, nb in self.neighbors.items()},
                    "via": dict(self.via)}
        tmp = self.devices_file + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.replace(tmp, self.devices_file)
        except Exception as e:
            print(f"[urzadzenia] nie moge zapisac {self.devices_file}: {e}", file=sys.stderr)

    def learn(self, short, ieee, via=None):
        """v1.0.8: zapamietuje krotki adres -> IEEE; urzadzenie tymczasowe (IEEE nieznany)
        laczy z prawdziwym, gdy IEEE sie wyjasni.
        v1.1.0: takze IEEE -> krotki adres (stare przypisanie adresu usuwane - adres moze
        zmienic sie po ponownym dolaczeniu), router posredniczacy `via`; przy laczeniu
        nowsze dane (wg last_seen) maja pierwszenstwo, scalane tez zcl_raw, model, sygnal."""
        if short is None or not ieee or ieee.startswith("0000000000ff"):
            return
        with self.lock:
            old = self.ieee2short.get(ieee)
            if old is not None and old != short and self.short2ieee.get(old) == ieee:
                self.short2ieee.pop(old, None)
            prev = self.short2ieee.get(short)
            if prev and prev != ieee:
                self.ieee2short.pop(prev, None)
            self.short2ieee[short] = ieee
            self.ieee2short[ieee] = short
            if via and via != ieee and short != 0x0000:   # koordynator nie "przez router"
                self.via[ieee] = via
            self.unresolved_nwk.pop(short, None)
            tmp = "0000000000ff" + f"{short:04x}"
            t = self.devices.pop(tmp, None)
            # v1.1.1: nazwa nadana urzadzeniu tymczasowemu przechodzi na prawdziwe (gdy to nie ma
            # wlasnej); adres tymczasowy w nazwie zamieniany na prawdziwy. Slady tymczasowego
            # w MQTT/HA (temat stanu, dostepnosc, encje) - do usuniecia (kolejka `merged`).
            nm = self.names.pop(fmt_ieee(tmp), None)
            if t or nm:
                self.merged.append((tmp, ieee, nm or (t or {}).get("name") or default_name(tmp)))
            if nm:
                rf = fmt_ieee(ieee)
                if rf not in self.names and not self.cfg["devices"].get(rf):
                    self.names[rf] = nm.replace(default_name(tmp), default_name(ieee))
                self._save_names()
                if ieee in self.devices:
                    self.devices[ieee]["name"] = self._name(ieee)
            if t:
                d = self.devices.get(ieee)
                if d is None:
                    t["ieee"] = fmt_ieee(ieee)
                    t["name"] = self._name(ieee)
                    self.devices[ieee] = t
                else:
                    t_newer = t.get("last_seen", 0) >= d.get("last_seen", 0)
                    for k in ("sensors", "raw_dps", "clusters", "zcl_raw"):
                        a, b = (d, t) if t_newer else (t, d)
                        merged = dict(a.get(k, {}))
                        merged.update(b.get(k, {}))
                        if merged:
                            d[k] = merged
                    for k in ("manufacturer", "model", "lqi", "rssi", "short"):
                        if t.get(k) is not None and (d.get(k) is None or t_newer):
                            d[k] = t[k]
                    d["last_seen"] = max(d.get("last_seen", 0), t.get("last_seen", 0))
                    d["first_seen"] = min(d.get("first_seen", time.time()),
                                          t.get("first_seen", time.time()))
                    d["msgs"] = d.get("msgs", 0) + t.get("msgs", 0)

    def seen_addr(self, short, how):
        """v1.1.0: kazdy krotki adres urzadzenia widziany w ruchu (nadawca, adresat, router na
        trasie, sasiad z Link Status...) - pokazuje, ile urzadzen jest naprawde w sieci,
        takze tych, ktorych ramek sniffer nie slyszy."""
        if short is None or short >= 0xfff8:      # adresy rozgloszeniowe
            return
        with self.lock:
            a = self.addr_seen.setdefault(short, {"how": {}, "ts": 0})
            a["how"][how] = a["how"].get(how, 0) + 1
            a["ts"] = time.time()

    def net_summary(self):
        """v1.1.0: adresy w sieci: ile znanych z IEEE, lista adresow bez IEEE."""
        with self.lock:
            now = time.time()
            rows = []
            for s, a in self.addr_seen.items():
                ieee = self.short2ieee.get(s)
                dev = self.devices.get(ieee) if ieee else None
                rows.append({"short": f"0x{s:04x}", "ieee": fmt_ieee(ieee) if ieee else None,
                             "name": dev["name"] if dev else None,
                             "how": a["how"], "ago": round(now - a["ts"], 0)})
            rows.sort(key=lambda r: (r["ieee"] is not None, r["short"]))
            return {"addresses": len(rows),
                    "unresolved": sum(1 for r in rows if not r["ieee"]),
                    "list": rows,
                    "neighbors": {fmt_ieee(r): sorted(f"0x{k:04x}" for k in nb)
                                  for r, nb in self.neighbors.items()},
                    "router_forwarded": self.router_forwarded,
                    "aps_sec_frames": self.aps_sec_frames,
                    "app_cmds": self.app_cmds}

    def name_for(self, ieee):
        f = fmt_ieee(ieee)
        return self.names.get(f) or self.cfg["devices"].get(f)

    def rename(self, ieee_fmt, name):
        """v1.0.8: zmiana nazwy z pulpitu; pusta nazwa = powrot do nazwy z konfiguracji/domyslnej.
        v1.0.10: zwraca (kopia urzadzenia, dawna nazwa, blad); nazwa musi byc unikalna
        (jest tematem MQTT engo/<nazwa>)."""
        name = (name or "").strip()[:60]
        ieee = ieee_fmt.replace(":", "").lower()
        with self.lock:
            d = self.devices.get(ieee)
            if d is None:
                return None, None, "nie znam urzadzenia " + ieee_fmt
            new = name or self.cfg["devices"].get(ieee_fmt) or default_name(ieee)
            if topic_name(new).split("/")[0] == "bridge" or topic_name(new).endswith("/availability"):
                return None, None, "nazwa „bridge” i …/availability są zarezerwowane (tematy mostka)"
            for k, o in self.devices.items():
                if k != ieee and topic_name(o.get("name")) == topic_name(new):
                    return None, None, f"nazwa „{new}” jest juz uzywana przez {o['ieee']}"
            if name:
                self.names[ieee_fmt] = name
            else:
                self.names.pop(ieee_fmt, None)
            try:
                with open(self.names_file, "w", encoding="utf-8") as f:
                    json.dump(self.names, f, ensure_ascii=False, indent=1)
            except Exception as e:
                print(f"[nazwy] nie moge zapisac {self.names_file}: {e}", file=sys.stderr)
            old = d["name"]
            d["name"] = new
            dev = json.loads(json.dumps(d))
        self.save_devices()
        return dev, old, None

    def _classify(self, d):
        """Zwraca typ urzadzenia na podstawie adresu i DP: thermostat/coordinator/button/router."""
        if d["short"] == "0x0000":
            return "coordinator"
        if d.get("kind") == "ecb62":          # v1.1.2
            return "controlbox"
        s = d.get("sensors", {})
        if "temperature" in s or "setpoint" in s or "setpoint_alt" in s:
            return "thermostat"
        if 1 in d.get("raw_dps", {}) and ("schedule_a" in s or "schedule_b" in s):
            return "thermostat"
        if d.get("model") == "TS0041" or "button" in (d.get("name") or "").lower():
            return "button"
        return "router"

    def update(self, ieee, srcn, dps, lqi=None, rssi=None, cluster=None, zcl=None, items=None,
               app=False):
        """app=True (v1.1.0): DP z polecenia bramki (zmiana w aplikacji ENGO) - wartosc zadana,
        urzadzenie jej jeszcze nie potwierdzilo; nie liczy sie jako "uslyszane od urzadzenia"."""
        if app:
            return self._update_app(ieee, srcn, dps)
        with self.lock:
            d = self.devices.get(ieee)
            if d is None:
                d = {
                    "ieee": fmt_ieee(ieee),
                    "name": self._name(ieee),
                    "short": f"0x{srcn:04x}",
                    "first_seen": time.time(),
                    "sensors": {},
                    "raw_dps": {},
                    "lqi": None,
                    "rssi": None,
                    "msgs": 0,
                }
                self.devices[ieee] = d
            d["short"] = f"0x{srcn:04x}"
            d["last_seen"] = time.time()
            d["msgs"] = d.get("msgs", 0) + 1
            if lqi is not None:
                d["lqi"] = lqi
            if rssi is not None:
                d["rssi"] = rssi
            # v1.0.8: kazdy klaster, ktory urzadzenie wyslalo (licznik + ostatnie surowe dane)
            if cluster is not None:
                cl = d.setdefault("clusters", {})
                ck = f"0x{cluster:04x}"
                e = cl.setdefault(ck, {"name": CLUSTER_NAMES.get(cluster, ""), "n": 0})
                e["n"] += 1
                e["last"] = (zcl or b"")[:40].hex(" ")
                e["ts"] = time.time()
            for key, label, v, unit in (items or []):
                if key == "_manufacturer":
                    d["manufacturer"] = v
                    continue
                if key == "_model":
                    d["model"] = v
                    continue
                if key.startswith("zcl_"):
                    # atrybut spoza ZCL_MAP - tylko w surowych danych (nie jako encja w HA)
                    d.setdefault("zcl_raw", {})[label] = v
                    continue
                # czujnik temperatury 0x0402 obok termostatu 0x0201 -> osobny odczyt
                if key == "temperature" and cluster == 0x0402 and \
                        d["sensors"].get("temperature", {}).get("src") == "0x0201":
                    key, label = "temp_sensor", "Temp. czujnika"
                d["sensors"][key] = {"label": label, "value": v, "unit": unit,
                                     "dp": None, "src": f"0x{cluster:04x}" if cluster is not None else ""}
            # v1.1.2: rozpoznanie listwy ECB62-ZB (producent z klastra Basic albo uklad DP)
            if not d.get("kind") and (d.get("manufacturer") in ECB62_MFR or (
                    dps and ecb62_signature(dps)
                    and not ({16, 24} & {int(k) for k in d["raw_dps"]}))):
                d["kind"] = "ecb62"
                if not d.get("model") or d.get("model") == "TS0601":
                    d["model"] = "ECB62-ZB"
                # odczyty zapisane wczesniej wg mapy termostatu - przelicz wg mapy listwy
                d["sensors"] = {k: s for k, s in d["sensors"].items() if s.get("dp") is None}
                for k, val in d["raw_dps"].items():
                    key, entry = dp_sensor(int(k), val, "ecb62")
                    d["sensors"][key] = entry
            if dps or [x for x in (items or []) if not x[0].startswith(("_", "zcl_"))]:
                # v1.2.0: czas ostatniego odczytu (DP / atrybutu), osobno od "ostatnio slyszany"
                now = time.time()
                if d.get("last_data"):
                    gaps = d.setdefault("data_gaps", [])
                    gaps.append(round(now - d["last_data"]))
                    del gaps[:-20]
                d["last_data"] = now
            for dp, typ, val in dps:
                d["raw_dps"][dp] = val
                key, entry = dp_sensor(dp, val, d.get("kind"))
                d["sensors"][key] = entry

    def _update_app(self, ieee, dstn, dps):
        """v1.1.0: polecenie ustawienia DP z bramki do urzadzenia (adresat = dstn). Zapisuje
        wartosc z oznaczeniem "z aplikacji"; raport urzadzenia nadpisze ja zwykla wartoscia."""
        with self.lock:
            d = self.devices.get(ieee)
            if d is None:
                d = {"ieee": fmt_ieee(ieee), "name": self._name(ieee), "short": f"0x{dstn:04x}",
                     "first_seen": time.time(), "sensors": {}, "raw_dps": {},
                     "lqi": None, "rssi": None, "msgs": 0}
                self.devices[ieee] = d
            d.setdefault("app_cmds", 0)
            d["app_cmds"] += 1
            d["last_app_cmd"] = time.time()
            for dp, typ, val in dps:
                key, entry = dp_sensor(dp, val, d.get("kind"))
                entry["app"] = True
                d["sensors"][key] = entry
            self.app_cmds += 1

    def snapshot(self):
        with self.lock:
            devs = []
            for d in self.devices.values():
                # pokazuj urzadzenie dopiero gdy widziane >=2 razy albo ma czujniki
                # (odfiltrowuje pojedyncze przeklamania odbioru)
                if d.get("msgs", 0) < 2 and not d.get("sensors"):
                    continue
                dd = json.loads(json.dumps(d))
                dd["last_seen_ago"] = round(time.time() - d.get("last_seen", d["first_seen"]), 1)
                if d.get("last_data"):           # v1.2.0
                    dd["last_data_ago"] = round(time.time() - d["last_data"])
                dd["type"] = self._classify(d)
                dd["topic"] = f"{self.cfg['mqtt'].get('base_topic', 'engo')}/{topic_name(d['name'])}"
                # v1.1.0: przez ktory router sniffer slyszy urzadzenie (ostatni skok)
                k = d["ieee"].replace(":", "")
                v = self.via.get(k)
                if v:
                    vd = self.devices.get(v)
                    dd["via"] = vd["name"] if vd else default_name(v)
                devs.append(dd)
            order = {"coordinator": 0, "controlbox": 1, "thermostat": 2, "router": 3, "button": 4}
            devs.sort(key=lambda x: (order.get(x["type"], 9), x["name"]))
            health = {
                "frames_total": self.frames_total,
                "frames_decrypted": self.frames_decrypted,
                "last_decrypt_ago": round(time.time() - self.last_decrypt_ok, 1) if self.last_decrypt_ok else None,
                "uptime": round(time.time() - self.started, 0),
                "channel": self.cfg["channel"],
                "pan_id": self.cfg["pan_id"],
                "base_topic": self.cfg["mqtt"].get("base_topic", "engo"),
                "mqtt": bool(self.cfg["mqtt"].get("enabled")),
            }
            res = {"devices": devs, "health": health}
        res["net"] = self.net_summary()          # v1.1.0 (poza blokada - net_summary bierze ja sam)
        return res


# ---------------------------------------------------------------------------
# MQTT + Home Assistant discovery (opcjonalne)
# ---------------------------------------------------------------------------
class MqttBridge:
    def __init__(self, cfg):
        self.cfg = cfg["mqtt"]
        self.enabled = self.cfg.get("enabled")
        self.client = None
        # v1.0.11: dostepnosc jak w zigbee2mqtt (engo/bridge/state + engo/<nazwa>/availability)
        self.avail_on = int(cfg.get("availability_timeout") or 0) > 0
        self._avail = {}             # ieee -> (temat availability, "online"/"offline")
        self._bridge_last = {}       # temat bridge/* -> ostatnio wyslana tresc
        self.connected = False
        self.orphans_removed = 0     # v1.1.1: usuniete encje urzadzen tymczasowych
        self._announced = set()
        self._cfg_topics = set()     # v1.0.10: tematy discovery engo_* zastane na brokerze
        self._legacy_done = set()    # v1.0.10: wyczyszczone tematy stanu z wersji < 1.0.10
        self._lock = threading.Lock()
        if not self.enabled:
            return
        try:
            import paho.mqtt.client as mqtt
        except Exception:
            print("UWAGA: MQTT wlaczony, ale brak paho-mqtt (pip install paho-mqtt). Pomijam MQTT.",
                  file=sys.stderr)
            self.enabled = False
            return
        try:
            self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
        except (AttributeError, TypeError):
            self.client = mqtt.Client()

        # v1.0.5: wynik polaczenia w logu (dotad brak informacji, czy MQTT dziala)
        def _on_connect(client, userdata, flags, rc, *a):
            ok = (rc == 0) if isinstance(rc, int) else not getattr(rc, "is_failure", False)
            print(f"[mqtt] polaczenie z {self.cfg['host']}:{self.cfg.get('port', 1883)}: "
                  f"{'OK' if ok else 'BLAD ' + str(rc)}", file=sys.stderr)
            self.connected = ok
            if ok:
                self._announced.clear()   # po ponownym polaczeniu wyslij discovery jeszcze raz
                self._avail.clear()
                self._bridge_last.clear()
                # v1.0.11: most dziala (przy zerwaniu polaczenia broker wysle "offline" - LWT)
                client.publish(f"{base}/bridge/state", '{"state":"online"}', retain=True)
                # v1.0.10: poznaj wszystkie konfiguracje encji engo_* (takze stare/bledne),
                # zeby "Aktualizuj ID encji" mogl je usunac
                client.subscribe(f"{self.cfg['discovery_prefix']}/+/+/config")
                # v1.0.11: tematy pod engo/ - sprzatanie starych engo/<aa_bb_..>/state
                client.subscribe(f"{base}/+/state")

        def _on_disconnect(client, *a):
            self.connected = False

        base = self.cfg.get("base_topic", "engo")
        legacy = re.compile(r"^" + re.escape(base) + r"/([0-9a-f]{2}_){7}[0-9a-f]{2}/state$")

        def _on_message(client, userdata, msg):
            if msg.payload and legacy.match(msg.topic):
                client.publish(msg.topic, b"", retain=True)   # temat z wersji < 1.0.10
                return
            parts = msg.topic.split("/")
            if msg.payload and len(parts) >= 3 and parts[-2].startswith("engo_00_00_00_00_00_ff_"):
                # v1.1.1: encja urzadzenia tymczasowego (z wersji < 1.1.1) - sierota w HA, usun
                client.publish(msg.topic, b"", retain=True)
                self.orphans_removed += 1
                return
            if len(parts) >= 3 and parts[-2].startswith("engo_"):
                with self._lock:
                    if msg.payload:
                        self._cfg_topics.add(msg.topic)
                    else:
                        self._cfg_topics.discard(msg.topic)
        self.client.on_connect = _on_connect
        self.client.on_disconnect = _on_disconnect
        self.client.on_message = _on_message
        self.client.will_set(f"{base}/bridge/state", '{"state":"offline"}', retain=True)
        if self.cfg.get("username"):
            self.client.username_pw_set(self.cfg["username"], self.cfg.get("password", ""))
        self.client.connect_async(self.cfg["host"], int(self.cfg.get("port", 1883)), 60)
        self.client.loop_start()

    def _slug(self, s):
        return "".join(c if c.isalnum() else "_" for c in s).strip("_").lower()

    def forget(self, dev):
        """v1.0.8: po zmianie nazwy wyslij discovery jeszcze raz."""
        pre = f"engo_{self._slug(dev['ieee'])}_"
        self._announced = {u for u in self._announced if not u.startswith(pre)}

    def clear_topic(self, topic):
        """v1.0.10: usuwa zachowana (retained) wiadomosc z tematu."""
        if self.enabled and self.client and topic:
            self.client.publish(topic, b"", retain=True)

    def remove_entities(self, dev):
        """v1.0.10: usuwa z HA wszystkie encje urzadzenia (pusta konfiguracja discovery) -
        takze stare/bledne (dp_44 itd.), ktorych juz nie ma w biezacych odczytach."""
        if not self.enabled or not self.client:
            return 0
        node = self._slug(dev["ieee"])
        disc = self.cfg["discovery_prefix"]
        with self._lock:
            topics = {t for t in self._cfg_topics if t.split("/")[-2].startswith(f"engo_{node}_")}
        for key, s in dev.get("sensors", {}).items():
            comp = "binary_sensor" if isinstance(s["value"], bool) else "sensor"
            topics.add(f"{disc}/{comp}/engo_{node}_{key}/config")
        topics.add(f"{disc}/sensor/engo_{node}_linkquality/config")
        for t in sorted(topics):
            self.client.publish(t, b"", retain=True)
        self.forget(dev)
        return len(topics)

    def drop_device(self, tmp_ieee, name):
        """v1.1.1: sprzata po urzadzeniu tymczasowym polaczonym z prawdziwym: encje w HA
        (pusta konfiguracja), temat stanu engo/<nazwa> i dostepnosci."""
        if not self.enabled or not self.client:
            return 0
        dev = {"ieee": fmt_ieee(tmp_ieee), "sensors": {}}
        n = self.remove_entities(dev)
        base = self.cfg["base_topic"]
        self.clear_topic(f"{base}/{topic_name(name)}")
        self.clear_topic(f"{base}/{topic_name(name)}/availability")
        self._avail.pop(fmt_ieee(tmp_ieee), None)
        return n

    def publish_device(self, dev):
        if not self.enabled or not self.client:
            return
        if is_tmp(dev["ieee"]):
            # v1.1.1: urzadzenie bez pelnego adresu IEEE nie trafia do HA (jak w zigbee2mqtt) -
            # adres krotki moze sie zmienic; widac je tylko na pulpicie dodatku
            return
        base = self.cfg["base_topic"]
        disc = self.cfg["discovery_prefix"]
        node = self._slug(dev["ieee"])
        # v1.0.10: temat jak w zigbee2mqtt: engo/<nazwa urzadzenia> (domyslnie engo/0x<ieee>)
        state_topic = f"{base}/{topic_name(dev['name'])}"
        dev_slug = ascii_slug(dev["name"])
        if node not in self._legacy_done:
            self._legacy_done.add(node)
            self.clear_topic(f"{base}/{node}/state")   # temat z wersji < 1.0.10
        # v1.0.11: jak w zigbee2mqtt - sila sygnalu w stanie i encja diagnostyczna "linkquality"
        sensors = dict(dev["sensors"])
        if dev.get("lqi") is not None:
            sensors["linkquality"] = {"label": "Jakość łącza", "value": dev["lqi"], "unit": "lqi"}
        avail = [{"topic": f"{base}/bridge/state", "value_template": "{{ value_json.state }}"}]
        if self.avail_on:
            avail.append({"topic": f"{state_topic}/availability",
                          "value_template": "{{ value_json.state }}"})
        # discovery raz na sensor
        for key, s in sensors.items():
            uid = f"engo_{node}_{key}"
            if uid not in self._announced:
                comp = "binary_sensor" if isinstance(s["value"], bool) else "sensor"
                conf = {
                    # v1.0.8: sama etykieta - HA sam dokleja nazwe urzadzenia
                    "name": s["label"],
                    "unique_id": uid,
                    # v1.0.10: ID encji przy jej tworzeniu: <nazwa urzadzenia>_<parametr>;
                    # dla istniejacych encji HA to pomija (zmiana tylko przez usuniecie)
                    "default_entity_id": f"{comp}.{dev_slug}_{ascii_slug(key)}",
                    "state_topic": state_topic,
                    "value_template": "{{ value_json.%s }}" % key,
                    "device": {
                        "identifiers": [f"engo_{node}"],
                        "name": dev["name"],
                        "manufacturer": dev.get("manufacturer") or "ENGO/Tuya",
                        "model": dev.get("model") or "ZigBee TS0601",
                        "sw_version": f"ENGO ZigBee Bridge {APP_VERSION}",
                    },
                    "availability": avail,
                    "availability_mode": "all",
                }
                if key == "linkquality":
                    conf.update({"unit_of_measurement": "lqi", "state_class": "measurement",
                                 "entity_category": "diagnostic", "enabled_by_default": False,
                                 "icon": "mdi:signal"})
                if comp == "binary_sensor":
                    conf["payload_on"] = "True"
                    conf["payload_off"] = "False"
                    # v1.1.2: listwa ECB62-ZB - grzanie stref / pompa / kociol, polaczenie regulatora
                    if dev.get("kind") == "ecb62":
                        if key.endswith("_linked"):
                            conf["device_class"] = "connectivity"
                        elif key.startswith("zone_") or key in ("pump_state", "boiler_state"):
                            conf["device_class"] = "heat"
                if s.get("unit") == "V":
                    conf["device_class"] = "voltage"
                    conf["unit_of_measurement"] = "V"
                    conf["state_class"] = "measurement"
                if key == "temperature":
                    conf["device_class"] = "temperature"
                    conf["unit_of_measurement"] = "°C"
                elif s.get("unit") == "°C":
                    conf["device_class"] = "temperature"
                    conf["unit_of_measurement"] = "°C"
                self.client.publish(f"{disc}/{comp}/{uid}/config",
                                    json.dumps(conf), retain=True)
                self._announced.add(uid)
        payload = {k: s["value"] for k, s in sensors.items()}
        self.client.publish(state_topic, json.dumps(payload, ensure_ascii=False), retain=True)

    def publish_availability(self, dev, online):
        """v1.0.11: engo/<nazwa>/availability = {"state":"online"|"offline"} (retained),
        wysylane tylko przy zmianie; po zmianie nazwy stary temat czyszczony."""
        if not self.enabled or not self.client or not self.avail_on or not self.connected:
            return
        if is_tmp(dev["ieee"]):          # v1.1.1: tymczasowe nie trafiaja do HA
            return
        ieee = dev["ieee"]
        topic = f"{self.cfg['base_topic']}/{topic_name(dev['name'])}/availability"
        st = "online" if online else "offline"
        old = self._avail.get(ieee)
        if old == (topic, st):
            return
        if old and old[0] != topic:
            self.clear_topic(old[0])
        self.client.publish(topic, json.dumps({"state": st}), retain=True)
        self._avail[ieee] = (topic, st)

    def publish_bridge(self, snap, cfg):
        """v1.0.11: engo/bridge/info i engo/bridge/devices (jak w zigbee2mqtt), tylko przy zmianie."""
        if not self.enabled or not self.client or not self.connected:
            return
        base = self.cfg["base_topic"]
        h = snap["health"]
        info = {"version": APP_VERSION, "channel": h["channel"], "pan_id": h["pan_id"],
                "mode": "pasywny podsluch (sniffer CC2531)",
                "config": {"availability_timeout": int(cfg.get("availability_timeout") or 0),
                           "base_topic": base}}
        devs = [{"ieee_address": "0x" + d["ieee"].replace(":", ""), "friendly_name": d["name"],
                 "network_address": int(d["short"], 16), "type": d.get("type"),
                 "manufacturer": d.get("manufacturer"), "model": d.get("model"),
                 "last_seen": int(d.get("last_seen") or 0)}
                for d in snap["devices"] if not is_tmp(d["ieee"])]
        for sub, obj in (("info", info), ("devices", devs)):
            js = json.dumps(obj, ensure_ascii=False)
            # last_seen zmienia sie ciagle - porownuj tresc bez niego
            cmp = json.dumps([{k: v for k, v in x.items() if k != "last_seen"} for x in obj]) \
                if sub == "devices" else js
            if self._bridge_last.get(sub) != cmp:
                self.client.publish(f"{base}/bridge/{sub}", js, retain=True)
                self._bridge_last[sub] = cmp


# ---------------------------------------------------------------------------
# Serwer WWW (pulpit na zywo)
# ---------------------------------------------------------------------------
DASHBOARD_HTML = """<!doctype html><html lang="pl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ENGO ZigBee</title>
<style>
 :root{--bg:#0b1220;--panel:#121b2e;--panel2:#0f1829;--line:#243049;--txt:#e6edf6;--mut:#8aa0bf;--acc:#3b82f6;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444}
 *{box-sizing:border-box}
 body{font-family:system-ui,Segoe UI,Roboto,Arial,sans-serif;margin:0;background:var(--bg);color:var(--txt)}
 header{padding:12px 18px;background:var(--panel);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5;display:flex;gap:16px;align-items:center;flex-wrap:wrap}
 .brand{font-size:17px;font-weight:700;display:flex;align-items:center;gap:8px}
 .pill{font-size:12px;color:var(--mut);background:var(--panel2);border:1px solid var(--line);border-radius:999px;padding:4px 10px}
 .pill b{color:var(--txt)}
 .search{margin-left:auto;background:var(--panel2);border:1px solid var(--line);color:var(--txt);border-radius:8px;padding:7px 12px;font-size:13px;min-width:200px}
 .btn{background:var(--acc);color:#fff;border:none;border-radius:8px;padding:8px 14px;font-size:13px;font-weight:600;cursor:pointer}
 .btn:hover{filter:brightness(1.1)}
 .warn{background:#3b220b;color:#fcd9a6;border-bottom:1px solid #6b4312;padding:9px 18px;font-size:13px;display:none}
 .grid{padding:16px;display:grid;grid-template-columns:repeat(auto-fill,minmax(310px,1fr));gap:14px;align-items:start}
 .card{background:var(--panel);border:1px solid var(--line);border-radius:14px;overflow:hidden;transition:.15s}
 .card:hover{border-color:#34507e}
 .chead{display:flex;align-items:center;gap:11px;padding:13px 14px 9px}
 .ic{width:38px;height:38px;border-radius:10px;background:var(--panel2);display:flex;align-items:center;justify-content:center;font-size:20px;flex:0 0 auto}
 .nm{font-size:15px;font-weight:600;line-height:1.15}
 .mt{font-size:11px;color:var(--mut);margin-top:2px;font-family:ui-monospace,Menlo,Consolas,monospace}
 .sig{margin-left:auto;display:flex;flex-direction:column;align-items:flex-end;gap:3px}
 .bars{display:flex;gap:2px;align-items:flex-end;height:16px}
 .bars i{width:4px;background:var(--line);border-radius:1px}
 .bars i.on{background:var(--ok)}
 .sigtxt{font-size:10px;color:var(--mut)}
 .big{display:flex;gap:10px;padding:4px 14px 6px}
 .big .b{flex:1;background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:9px 11px}
 .big .v{font-size:23px;font-weight:700;font-variant-numeric:tabular-nums}
 .big .l{font-size:10px;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
 .exp{padding:2px 14px 10px}
 .row{display:flex;justify-content:space-between;font-size:12.5px;padding:4px 0;border-top:1px solid var(--line)}
 .row .k{color:var(--mut)}
 .row .v{font-variant-numeric:tabular-nums}
 details{padding:0 14px 10px}
 summary{font-size:11.5px;color:var(--mut);cursor:pointer;user-select:none;list-style:none;padding:4px 0}
 summary::-webkit-details-marker{display:none}
 summary::before{content:'▸ ';display:inline-block;width:12px;transition:transform .15s}
 details[open]>summary::before{transform:rotate(90deg)}
 summary:hover{color:var(--txt)}
 summary .cnt{background:var(--panel2);border:1px solid var(--line);border-radius:999px;padding:0 7px;margin-left:4px;font-size:10.5px}
 details pre{font-size:11px;background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:8px;overflow:auto;margin:6px 0 0;white-space:pre-wrap;word-break:break-all}
 /* v1.0.9: najwazniejsze stany jako etykiety, reszta w rozwijanej liscie */
 .chips{display:flex;flex-wrap:wrap;gap:6px;padding:2px 14px 8px}
 .chip{font-size:11.5px;background:var(--panel2);border:1px solid var(--line);border-radius:999px;padding:3px 9px;color:var(--mut)}
 .chip b{color:var(--txt);font-weight:600}
 .chip.on b{color:var(--ok)}
 details .exp{padding:2px 0 2px}
 .foot{display:flex;justify-content:space-between;font-size:11px;color:var(--mut);padding:8px 14px;border-top:1px solid var(--line);background:var(--panel2)}
 .st{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:6px;vertical-align:middle}
 .st.ok{background:var(--ok)} .st.old{background:var(--warn)} .st.dead{background:var(--bad)}
 .badge{font-size:10px;border:1px solid var(--line);border-radius:6px;padding:1px 6px;color:var(--mut)}
 /* v1.1.0: sekcja Sieć i oznaczenie wartosci z aplikacji */
 details.net{margin:12px 16px 0;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:6px 14px 8px}
 .nt{width:100%;border-collapse:collapse;font-size:12px;margin-top:6px}
 .nt td,.nt th{text-align:left;padding:3px 6px;border-top:1px solid var(--line);vertical-align:top}
 .nt th{color:var(--mut);font-weight:500}
 .nt .mono{font-family:ui-monospace,Menlo,Consolas,monospace}
 .app{font-size:10px;color:var(--warn);margin-left:3px;cursor:help}
 /* v1.0.10: okno zmiany nazwy */
 .modal{position:fixed;inset:0;background:rgba(0,0,0,.55);display:none;align-items:flex-start;justify-content:center;z-index:20;padding-top:12vh}
 .dlg{background:var(--panel);border:1px solid var(--line);border-radius:14px;width:min(460px,94vw);box-shadow:0 10px 40px rgba(0,0,0,.5)}
 .dlg h3{margin:0;padding:14px 16px;font-size:15px;border-bottom:1px solid var(--line)}
 .dlg .bd{padding:14px 16px;display:flex;flex-direction:column;gap:10px;font-size:13px}
 .dlg label{color:var(--mut);font-size:12px}
 .dlg input[type=text]{width:100%;background:var(--panel2);border:1px solid var(--line);color:var(--txt);border-radius:8px;padding:8px 11px;font-size:14px}
 .dlg .cb{display:flex;gap:8px;align-items:center;color:var(--txt);font-size:13px;cursor:pointer}
 .dlg .prev{font-size:12px;color:var(--mut);font-family:ui-monospace,Menlo,Consolas,monospace}
 .dlg .prev b{color:var(--txt);font-weight:600}
 .dlg .wn{display:none;font-size:12px;background:#3b220b;color:#fcd9a6;border:1px solid #6b4312;border-radius:8px;padding:7px 9px}
 .dlg .err{color:var(--bad);font-size:12.5px}
 .dlg .ft{display:flex;justify-content:flex-end;gap:8px;padding:12px 16px;border-top:1px solid var(--line)}
</style></head><body>
<header>
 <div class="brand">🐝 ENGO ZigBee</div>
 <span class="pill">kanał <b id="ch">–</b></span>
 <span class="pill">PAN <b id="pan">–</b></span>
 <span class="pill">urządzeń <b id="cnt">0</b></span>
 <span class="pill">ramki <b id="fr">0</b> / odszyfr. <b id="dec">0</b></span>
 <span class="pill" title="Adresy urządzeń widziane w ruchu sieci (nadawcy, adresaci, routery na trasie, sąsiedzi routerów) – także tych, których ramek sniffer nie słyszy">adresy w sieci <b id="adr">0</b> / bez IEEE <b id="adru">0</b></span>
 <input class="search" id="q" placeholder="szukaj urządzenia…" oninput="render()">
 <button class="btn" id="refresh" onclick="tick()">↻ Odśwież</button>
 <span class="pill" id="upd">—</span>
</header>
<div class="warn" id="warn"></div>
<details class="net" id="netd" data-k="net" ontoggle="tog(this)"><summary>Sieć: adresy urządzeń widziane w ruchu <span class="cnt" id="netc">0</span></summary><div id="net"></div></details>
<details class="net" id="diagd" data-k="diag" ontoggle="tog(this);if(this.open)diagTick()"><summary>🧪 Test odbioru (beta) <span class="cnt" id="diagc">–</span></summary><div id="diag"></div>
 <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:8px;font-size:12.5px">
  <input class="search" style="margin:0;min-width:220px" id="m_name" placeholder="nazwa pomiaru, np. przedłużacz 1 m">
  <select class="search" style="margin:0;min-width:0" id="m_min"><option>5</option><option selected>10</option><option>15</option><option>30</option><option>60</option></select> min
  <button class="btn" onclick="meas('start')">▶ Start pomiaru</button>
  <button class="btn" style="background:#475569" onclick="meas('stop')">■ Zakończ i zapisz</button>
  <button class="btn" style="background:#475569" onclick="meas('cancel')">✕ Anuluj</button>
  <a class="btn" style="background:#334155;text-decoration:none" href="api/capture.pcap" title="Ostatnie ok. 40 000 ramek z sniffera (także z błędnym CRC) – do Wiresharka (FCS format: TI CC24xx) i do analizy">⬇ Nagranie (pcap)</a>
 </div><div id="mres"></div></details>
<div class="grid" id="grid"></div>
<div class="modal" id="rn" onclick="if(event.target===this)closeRn()"><div class="dlg">
 <h3>Zmień nazwę urządzenia <span id="rn_t" style="font-family:ui-monospace,Menlo,Consolas,monospace;font-weight:500"></span></h3>
 <div class="bd">
  <label for="rn_in">Przyjazna nazwa</label>
  <input type="text" id="rn_in" maxlength="60" oninput="rnPrev()" onkeydown="nameKey(event)" placeholder="pusta = adres 0x… (nazwa domyślna)">
  <label class="cb"><input type="checkbox" id="rn_ha" onchange="rnPrev()"> Aktualizuj ID encji Home Assistant</label>
  <div class="prev" id="rn_p"></div>
  <div class="wn" id="rn_w">Encje urządzenia zostaną usunięte z HA i utworzone od nowa z ID z nowej nazwy
   (usuwa też stare, niepotrzebne encje). Historia zostaje pod starymi ID; obszar urządzenia i karty
   pulpitu z encjami trzeba ustawić / poprawić ponownie.</div>
  <div class="err" id="rn_err"></div>
 </div>
 <div class="ft"><button class="btn" style="background:#475569" onclick="closeRn()">Anuluj</button>
  <button class="btn" onclick="saveName()">Zapisz</button></div>
</div></div>
<script>
const ICON={coordinator:'🛜',controlbox:'🎛️',thermostat:'🌡️',router:'📶',button:'🔘'};
const TYPEPL={coordinator:'koordynator',controlbox:'listwa ECB62-ZB',thermostat:'termostat',router:'router/listwa',button:'przycisk'};
let DATA={devices:[],health:{}};
function bars(lqi){ // 0..255 -> 4 slupki
 const n = lqi==null?0 : Math.max(0,Math.min(4,Math.ceil(lqi/32)));
 let h='';for(let i=1;i<=4;i++){h+=`<i class="${i<=n?'on':''}" style="height:${3+i*3}px"></i>`;}
 return h;
}
function stCls(a){return a==null?'dead':a<120?'ok':a<600?'old':'dead';}
function val(s){return s? (s.value+(s.unit||'')) : '—';}
function esc(x){return String(x==null?'':x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
let EDIT=null; // ieee urzadzenia w oknie zmiany nazwy (wstrzymuje odswiezanie kafelkow)
// v1.0.10: okno zmiany nazwy jak w zigbee2mqtt (+ "Aktualizuj ID encji Home Assistant")
function editName(ieee){
 const d=DATA.devices.find(x=>x.ieee===ieee); if(!d)return; EDIT=ieee;
 document.getElementById('rn_t').textContent=d.ieee;
 const i=document.getElementById('rn_in'); i.value=d.name;
 document.getElementById('rn_ha').checked=false;
 document.getElementById('rn_err').textContent='';
 document.getElementById('rn_ha').disabled=!DATA.health.mqtt;
 rnPrev(); document.getElementById('rn').style.display='flex'; i.focus(); i.select();
}
function slugHA(s){const m={'ą':'a','ć':'c','ę':'e','ł':'l','ń':'n','ó':'o','ś':'s','ź':'z','ż':'z'};
 return (s.toLowerCase().replace(/[ąćęłńóśźż]/g,c=>m[c]).normalize('NFKD').replace(/[\\u0300-\\u036f]/g,'')
  .replace(/[^a-z0-9]+/g,'_').replace(/^_+|_+$/g,''))||'engo';}
function rnPrev(){
 const d=DATA.devices.find(x=>x.ieee===EDIT); const v=document.getElementById('rn_in').value.trim();
 const nm=v||('0x'+(EDIT||'').replace(/:/g,''));
 const t=(nm.replace(/[+#]/g,'_').replace(/^\\/+|\\/+$/g,''))||'_';
 const ha=document.getElementById('rn_ha').checked;
 const k=d&&d.sensors?Object.keys(d.sensors):[]; const ex=k.includes('temperature')?'temperature':(k[0]||'temperature');
 document.getElementById('rn_p').innerHTML='Temat MQTT: <b>'+esc((DATA.health.base_topic||'engo')+'/'+t)+'</b>'+
  (ha?'<br>ID encji, np.: <b>sensor.'+esc(slugHA(nm)+'_'+slugHA(ex))+'</b>':'');
 document.getElementById('rn_w').style.display=ha?'block':'none';
}
function closeRn(){EDIT=null;document.getElementById('rn').style.display='none';render();}
async function saveName(){
 const ieee=EDIT, v=document.getElementById('rn_in').value, ha=document.getElementById('rn_ha').checked;
 try{
  const r=await fetch('api/rename',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({ieee:ieee,name:v,update_ha:ha})});
  const j=await r.json();
  if(!j.ok){document.getElementById('rn_err').textContent='⚠ '+(j.error||'błąd zapisu');return;}
 }catch(e){document.getElementById('rn_err').textContent='⚠ '+e;return;}
 closeRn();tick();
}
function nameKey(ev){if(ev.key==='Enter')saveName();if(ev.key==='Escape')closeRn();}
// v1.0.9: rozwiniete sekcje kafelkow (przetrwaja odswiezanie co 3 s i przeladowanie strony)
let OPEN=new Set(); try{OPEN=new Set(JSON.parse(localStorage.getItem('engo_open')||'[]'));}catch(e){}
function tog(el){const k=el.dataset.k; if(el.open)OPEN.add(k); else OPEN.delete(k);
 try{localStorage.setItem('engo_open',JSON.stringify([...OPEN]));}catch(e){}}
function op(k){return OPEN.has(k)?' open':'';}
// v1.1.0: wartosc z polecenia aplikacji ENGO (urzadzenie jeszcze jej nie potwierdzilo)
const APPM='<span class="app" title="Ustawione w aplikacji ENGO (polecenie bramki usłyszane przez sniffer); termostat jeszcze nie potwierdził">📱</span>';
const HOWPL={'nadawca':'nadawca','adresat':'adresat','router (przekazuje)':'przekazuje ramki','router na trasie':'router na trasie','sasiad routera':'sąsiad routera','announce':'ogłoszenie urządzenia','addr_rsp':'odpowiedź adresowa','lqi_rsp':'tablica sąsiadów'};
function renderNet(n){
 if(!n)return; document.getElementById('adr').textContent=n.addresses; document.getElementById('adru').textContent=n.unresolved;
 document.getElementById('netc').textContent=n.addresses+' / bez IEEE '+n.unresolved;
 let h=`<div style="font-size:11.5px;color:var(--mut);margin-top:4px">Ramki usłyszane przez routery: <b>${n.router_forwarded}</b> · polecenia z aplikacji: <b>${n.app_cmds}</b> · ramki APS szyfrowane kluczem łącza (nie do odczytu): <b>${n.aps_sec_frames}</b></div>`;
 h+='<table class="nt"><tr><th>Adres</th><th>Urządzenie</th><th>Jak widziany</th><th>Ostatnio</th></tr>';
 for(const r of n.list){
  const how=Object.entries(r.how).map(([k,v])=>`${HOWPL[k]||k} ×${v}`).join(', ');
  h+=`<tr><td class="mono">${r.short}</td><td>${r.ieee?esc(r.name||'')+' <span class="mono" style="color:var(--mut)">'+r.ieee+'</span>':'<span style="color:var(--warn)">IEEE nieznany</span>'}</td><td>${esc(how)}</td><td>${r.ago}s temu</td></tr>`;
 }
 document.getElementById('net').innerHTML=h+'</table>';
}
const CHIPS=['state','running_state','mode','system_mode','eco_mode','child_lock','battery','humidity'];
function render(){
 const q=(document.getElementById('q').value||'').toLowerCase();
 const g=document.getElementById('grid'); g.innerHTML='';
 for(const d of DATA.devices){
  if(q && !(d.name.toLowerCase().includes(q)||d.ieee.includes(q)||(d.type||'').includes(q)))continue;
  const s=d.sensors||{};
  const temp=s.temperature, set=s.setpoint||s.setpoint_alt;
  let rows='', nrows=0, chips='';
  const fv=x=> (x.value===true?'wł.':x.value===false?'wył.':esc(x.value)+esc(x.unit||''))+(x.app?APPM:'');
  for(const k of CHIPS){ if(s[k]) chips+=`<span class="chip${s[k].value===true||s[k].value==='grzeje'?' on':''}">${esc(s[k].label)}: <b>${fv(s[k])}</b></span>`; }
  for(const k in s){
   if(['temperature','setpoint','setpoint_alt'].includes(k))continue;
   rows+=`<div class="row"><span class="k">${esc(s[k].label)}</span><span class="v">${fv(s[k])}</span></div>`;
   nrows++;
  }
  const cl=d.clusters||{}; let clh='';
  for(const c in cl){clh+=`${c} ${esc(cl[c].name||'')} ×${cl[c].n}: ${esc(cl[c].last||'')}\n`;}
  const nmHtml = `<div class="nm">${esc(d.name)} <span title="Zmień nazwę" style="cursor:pointer;color:var(--mut);font-size:13px" onclick="editName('${d.ieee}')">✎</span></div>`;
  const model = (d.model||d.manufacturer)? ` · ${esc([d.manufacturer,d.model].filter(Boolean).join(' '))}`:'';
  const big = (temp||set)? `<div class="big">
     <div class="b"><div class="v">${temp?temp.value+'°':'—'}</div><div class="l">temp. bieżąca</div></div>
     <div class="b"><div class="v">${set?set.value+'°':'—'}${set&&set.app?APPM:''}</div><div class="l">nastawa</div></div></div>`:'';
  const via = d.via? ` · przez ${esc(d.via)}`:'';
  g.innerHTML+=`<div class="card">
    <div class="chead">
      <div class="ic">${ICON[d.type]||'❓'}</div>
      <div style="flex:1;min-width:0">${nmHtml}<div class="mt">${d.ieee} · ${d.short}${model}${via}</div><div class="mt" title="temat MQTT">${esc(d.topic||'')}</div></div>
      <div class="sig"><div class="bars">${bars(d.lqi)}</div><div class="sigtxt">${d.lqi!=null?('LQI '+d.lqi):''}${d.rssi!=null?(' · '+d.rssi+'dBm'):''}</div></div>
    </div>
    ${big}
    ${chips?`<div class="chips">${chips}</div>`:''}
    ${nrows?`<details data-k="p:${d.ieee}" ontoggle="tog(this)"${op('p:'+d.ieee)}><summary>Parametry <span class="cnt">${nrows}</span></summary><div class="exp">${rows}</div></details>`
           :'<div style="font-size:11.5px;color:var(--mut);padding:4px 14px 10px">brak parametrów – czekam na odczyt</div>'}
    <details data-k="r:${d.ieee}" ontoggle="tog(this)"${op('r:'+d.ieee)}><summary>Surowe dane (DP Tuya, klastry ZigBee)</summary><pre>DP: ${esc(JSON.stringify(d.raw_dps))}\nZCL: ${esc(JSON.stringify(d.zcl_raw||{}))}\n${clh||'brak ramek z danymi aplikacji'}</pre></details>
    <div class="foot">
      <span><span class="st ${stCls(d.last_seen_ago)}"></span>${TYPEPL[d.type]||d.type}</span>
      <span>${d.msgs||0} wiad. · ${d.last_seen_ago}s temu${d.last_data_ago!=null?` · <span title="Ostatni odczyt parametrów (DP / atrybut). Odstępy między kolejnymi odczytami [s]: ${esc((d.data_gaps||[]).join(', '))}">odczyt ${fmtAgo(d.last_data_ago)} temu</span>`:''}</span>
    </div></div>`;
 }
}
async function tick(){
 try{
  const r=await fetch('api/devices'); DATA=await r.json(); const h=DATA.health;
  document.getElementById('ch').textContent=h.channel;
  document.getElementById('pan').textContent=h.pan_id;
  document.getElementById('cnt').textContent=DATA.devices.length;
  document.getElementById('fr').textContent=h.frames_total;
  document.getElementById('dec').textContent=h.frames_decrypted;
  document.getElementById('upd').textContent='akt. '+new Date().toLocaleTimeString('pl-PL')+' (auto co 3s)';
  const w=document.getElementById('warn');
  if(h.last_decrypt_ago!==null && h.last_decrypt_ago>180){
   w.style.display='block';
   w.textContent='⚠ Od '+h.last_decrypt_ago+' s nic się nie odszyfrowało — bramka mogła zmienić klucz sieci. Złap jedno parowanie i podmień network_key w config.json.';
  } else w.style.display='none';
  renderNet(DATA.net);
  if(EDIT===null) render();   // v1.0.8: nie przerywaj wpisywania nazwy
 }catch(e){console.error(e);}
}
// v1.2.0 (beta): diagnostyka odbioru i pomiary porownawcze
function fmtAgo(s){return s<120?s+' s':s<7200?Math.round(s/60)+' min':Math.round(s/3600)+' h';}
function pc(x){return x==null?'–':x+'%';}
function devNm(r){return r.name?esc(r.name):'<span style="color:var(--warn)">'+r.short+'</span>';}
function txTable(rows,full){
 let h='<table class="nt"><tr><th>Nadajnik (ostatni skok)</th><th>Ramek</th><th title="Ramki tego nadajnika, których sniffer nie usłyszał (luki w numerach MAC)">Utracone</th><th>Powtórz.</th><th>RSSI śr.</th>'+(full?'<th>min / maks</th>':'')+'</tr>';
 for(const r of rows)h+=`<tr><td>${devNm(r)}</td><td>${r.n}</td><td>${r.lost} (${pc(r.loss_pct)})</td><td>${r.dup}</td><td>${r.rssi==null?'–':r.rssi+' dBm'}</td>${full?`<td>${r.rmin??'–'} / ${r.rmax??'–'}</td>`:''}</tr>`;
 return h+'</table>';}
function orgTable(rows){
 let h='<table class="nt"><tr><th>Urządzenie (nadawca)</th><th>Ramek</th><th title="Luki w numerach NWK nadawcy, których sniffer nie usłyszał żadną drogą. ORIENTACYJNIE: bramka i część urządzeń zużywa numery także na ramki niewidoczne w eterze (np. bramka zwykle co 2), więc wartość jest zawyżona – porównuj między pomiarami, nie bezwzględnie">Luki NWK (orient.)</th></tr>';
 for(const r of rows)h+=`<tr><td>${devNm(r)}</td><td>${r.n}</td><td>${r.lost} (${pc(r.loss_pct)})</td></tr>`;
 return h+'</table>';}
function totLine(x){const t=x.tot;return `ramek/min <b>${x.fpm}</b> · odszyfr./min <b>${x.dpm}</b> · ACK bez ramki <b>${pc(x.orphan_pct)}</b> (${t.acks_orphan}/${t.acks}) · CRC zły <b>${t.crc_bad}</b> (${pc(x.crc_pct)}), odzyskane przez MIC <b>${t.crc_rec}</b> · MIC zły ${t.mic_bad} · inne PAN ${t.other_pan} · powtórzenia MAC ${t.mac_retry} · APS szyfr. ${t.aps_sec} (odszyfr. ${t.aps_ok})${t.alt_key?' · <b style="color:var(--warn)">nowy klucz: '+t.alt_key+'</b>':''}`;}
async function diagTick(){
 try{const D=await (await fetch('api/diag')).json();
  document.getElementById('diagc').textContent='ACK bez ramki '+pc(D.orphan_pct)+(D.meas?' · pomiar trwa':'');
  if(!document.getElementById('diagd').open)return;
  let h=`<div style="font-size:12px;color:var(--mut);margin-top:6px">Od startu (${D.min} min): ${totLine(D)}</div>`;
  h+=`<div style="font-size:11.5px;color:var(--mut);margin-top:4px">„ACK bez ramki” = bramka/router potwierdził ramkę, której sniffer nie usłyszał – miara tego, co ginie. Klucze sieci przechwycone przy parowaniu: ${D.keys_found.length?D.keys_found.map(k=>'nr '+k.seq+(k.match?' (zgodny)':' (NOWY)')).join(', '):'brak'}${Object.keys(D.aps_cmds).length?' · APS: '+esc(Object.entries(D.aps_cmds).map(([k,v])=>k+' ×'+v).join(', ')):''}</div>`;
  if(D.meas){const M=D.meas;h+=`<div style="margin-top:8px;padding:6px 8px;border:1px solid var(--acc);border-radius:8px;font-size:12.5px">⏱ Pomiar „${esc(M.name)}”: ${M.min} / ${M.minutes} min (zostało ${fmtAgo(Math.max(0,M.left))}) – ${totLine(M)}</div>`;}
  h+='<details data-k="dtx" ontoggle="tog(this)"'+op('dtx')+'><summary>Nadajniki – ile ich ramek ginie</summary>'+txTable(D.tx,true)+'</details>';
  h+='<details data-k="dorg" ontoggle="tog(this)"'+op('dorg')+'><summary>Urządzenia – ile ich ramek ginie</summary>'+orgTable(D.org)+'</details>';
  document.getElementById('diag').innerHTML=h;
  let s='';
  if(D.saved.length){s='<table class="nt"><tr><th>Pomiar</th><th>Kiedy</th><th>Min</th><th>Ramek/min</th><th>Odszyfr./min</th><th>ACK bez ramki</th><th>CRC zły / odzysk.</th><th></th></tr>';
   D.saved.forEach((x,i)=>{s+=`<tr><td><details data-k="ms${i}" ontoggle="tog(this)"${op('ms'+i)} style="padding:0"><summary>${esc(x.name)}</summary>${txTable(x.tx,false)}${orgTable(x.org)}</details></td><td>${new Date(x.start*1000).toLocaleString('pl-PL')}</td><td>${x.min}</td><td>${x.fpm}</td><td>${x.dpm}</td><td>${pc(x.orphan_pct)}</td><td>${x.tot.crc_bad} / ${x.tot.crc_rec}</td><td><span style="cursor:pointer" title="Usuń pomiar" onclick="meas('delete',${i})">🗑</span></td></tr>`;});
   s+='</table>';}
  document.getElementById('mres').innerHTML=s?'<div style="font-size:12px;color:var(--mut);margin-top:8px">Zapisane pomiary (porównanie):</div>'+s:'';
 }catch(e){console.error(e);}
}
async function meas(a,idx){
 const b={action:a};
 if(a==='start'){b.name=document.getElementById('m_name').value||('pomiar '+new Date().toLocaleTimeString('pl-PL'));b.minutes=+document.getElementById('m_min').value;}
 if(a==='delete'){if(!confirm('Usunąć zapisany pomiar?'))return;b.idx=idx;}
 try{await fetch('api/measure',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});}catch(e){}
 diagTick();
}
if(OPEN.has('net'))document.getElementById('netd').open=true;
if(OPEN.has('diag'))document.getElementById('diagd').open=true;
tick(); setInterval(tick,3000); diagTick(); setInterval(diagTick,5000);
</script></body></html>"""


def make_handler(registry, on_rename=None):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _json(self, code, obj):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            # v1.2.0: pomiar porownawczy {"action": "start"|"stop"|"cancel"|"delete", ...}
            if "api/measure" in self.path:
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                    req = json.loads(self.rfile.read(min(n, 4096)).decode("utf-8") or "{}")
                    a = req.get("action")
                    if a == "start":
                        DIAG.meas_start(str(req.get("name", "")), req.get("minutes", 10))
                        print(f"[diag] start pomiaru „{req.get('name', '')}” "
                              f"({req.get('minutes', 10)} min)", file=sys.stderr)
                    elif a in ("stop", "cancel"):
                        DIAG.meas_stop(registry, save=(a == "stop"))
                    elif a == "delete":
                        DIAG.meas_delete(int(req.get("idx", -1)))
                    self._json(200, {"ok": True})
                except Exception as e:
                    self._json(400, {"ok": False, "error": str(e)})
                return
            # v1.0.8: zmiana nazwy z pulpitu: {"ieee": "aa:bb:..", "name": "Salon"}
            if "api/rename" not in self.path:
                self.send_response(404)
                self.end_headers()
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
                req = json.loads(self.rfile.read(min(n, 4096)).decode("utf-8") or "{}")
                dev, old, err = registry.rename(str(req.get("ieee", "")), str(req.get("name", "")))
                if dev and on_rename:
                    on_rename(dev, old, bool(req.get("update_ha")))
                body = json.dumps({"ok": bool(dev), "error": err,
                                   "name": dev and dev["name"]}, ensure_ascii=False).encode("utf-8")
                self.send_response(200 if dev else 409)
            except Exception as e:
                body = json.dumps({"ok": False, "error": str(e)}).encode("utf-8")
                self.send_response(400)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if "api/diag" in self.path:      # v1.2.0: diagnostyka odbioru
                self._json(200, DIAG.snapshot(registry))
                return
            if "api/capture.pcap" in self.path:
                body = capture_pcap()
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
                self.send_header("Content-Disposition",
                                 f'attachment; filename="engo_{time.strftime("%Y%m%d_%H%M")}.pcap"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if "api/devices" in self.path:   # dziala tez za Ingress HA (prefix sciezki)
                body = json.dumps(registry.snapshot()).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
    return H


# ---------------------------------------------------------------------------
# Zrodla ramek: whsniff (na zywo), pcap, psd
# ---------------------------------------------------------------------------
def frames_from_whsniff(cfg):
    """Uruchamia whsniff i zwraca nieskonczony generator ramek 802.15.4 (MPDU).
    Jesli whsniff zakonczy sie (np. sniffer chwilowo niewidoczny), restartuje go."""
    import select
    fails = 0
    while True:
        # stdbuf -o0 wymusza niebuforowane wyjscie whsniff (inaczej pcap moze
        # zalegac w buforze libc i nic nie dociera, mimo ze dane leca).
        base = [cfg["whsniff_path"], "-k", "-c", str(cfg["channel"])]
        cmd = ["stdbuf", "-o0"] + base
        print(f"[capture] start: {' '.join(cmd)}", file=sys.stderr)
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)
        except FileNotFoundError:
            # brak stdbuf - uruchom bez niego
            proc = subprocess.Popen(base, stdout=subprocess.PIPE)
        f = proc.stdout
        fd = f.fileno()
        # Watchdog startu: jesli przez 20 s nie przyjdzie ANI JEDEN bajt,
        # to znaczy ze whsniff nie czyta z donglą (dostep USB / AppArmor / zajety port).
        r, _, _ = select.select([fd], [], [], 20)
        if not r:
            print("[capture] whsniff nie przysyla danych przez 20 s. "
                  "Dongiel jest widoczny w systemie (lsusb), ale kontener go nie czyta - "
                  "sprawdz uprawnienia USB (usb/full_access/apparmor) albo czy port nie jest zajety.",
                  file=sys.stderr)
            try:
                proc.terminate()
            except Exception:
                pass
            time.sleep(5)
            continue
        gh = f.read(24)  # globalny naglowek pcap (24 B)
        if len(gh) < 24:
            print("[capture] whsniff nie wystartowal: sniffer CC2531 niewidoczny "
                  "lub brak dostepu do USB.", file=sys.stderr)
        else:
            magic = struct.unpack("<I", gh[:4])[0]
            endi = "<" if magic in (0xa1b2c3d4, 0xa1b23c4d) else ">"
            got = 0
            while True:
                rh = f.read(16)
                if len(rh) < 16:
                    break
                _, _, incl, _ = struct.unpack(endi + "IIII", rh)
                data = f.read(incl)
                if len(data) < incl:
                    break
                got += 1
                yield data
            print(f"[capture] whsniff zakonczyl sie (odebrano {got} ramek).", file=sys.stderr)
        try:
            proc.terminate()
        except Exception:
            pass
        fails += 1
        hint = ""
        if fails >= 2:
            hint = (" Sprawdz: czy CC2531 jest wpiety do maszyny z HA, "
                    "ma firmware sniffera, a dodatek ma dostep do USB (usb/full_access).")
        print(f"[capture] restart snifera za 5 s...{hint}", file=sys.stderr)
        time.sleep(5)


def frames_from_pcap(path):
    with open(path, "rb") as f:
        gh = f.read(24)
        magic = struct.unpack("<I", gh[:4])[0]
        endi = "<" if magic in (0xa1b2c3d4, 0xa1b23c4d) else ">"
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            _, _, incl, _ = struct.unpack(endi + "IIII", rh)
            data = f.read(incl)
            if len(data) < incl:
                break
            yield data


def frames_from_psd(path):
    """Czyta plik TI SmartRF Packet Sniffer (.psd) - rekordy po 151 B."""
    data = open(path, "rb").read()
    REC = 151
    for k in range(len(data) // REC):
        r = data[k * REC:(k + 1) * REC]
        if r[0] != 0x03:
            continue
        length = struct.unpack("<H", r[13:15])[0]
        fr = r[15:15 + length]
        if fr:
            yield fr[1:1 + fr[0]]


# ---------------------------------------------------------------------------
# v1.0.5: diagnostyka - USB przy starcie i stan co 60 s w logu dodatku
# ---------------------------------------------------------------------------
def usb_check():
    """Wypisuje urzadzenia TI (VID 0451) widoczne w kontenerze. CC2531 z firmware
    sniffera = 0451:16ae; 0451:16a8 = CC2531 z firmware koordynatora (nie nadaje sie)."""
    base = "/sys/bus/usb/devices"
    found = []
    try:
        for d in os.listdir(base):
            p = os.path.join(base, d)
            try:
                vid = open(os.path.join(p, "idVendor")).read().strip()
                pid = open(os.path.join(p, "idProduct")).read().strip()
            except Exception:
                continue
            if vid == "0451":
                found.append(pid)
    except Exception as e:
        print(f"[usb] nie moge odczytac {base}: {e}", file=sys.stderr)
        return
    if "16ae" in found:
        print("[usb] CC2531 (firmware sniffera, 0451:16ae) - widoczny w kontenerze.", file=sys.stderr)
    elif "16a8" in found:
        print("[usb] BLAD: CC2531 ma firmware KOORDYNATORA (0451:16a8), nie sniffera. "
              "Wgraj firmware sniffera TI (sniffer_fw_cc2531).", file=sys.stderr)
    elif found:
        print(f"[usb] urzadzenia TI: {', '.join('0451:' + x for x in found)} - brak 0451:16ae (sniffer).",
              file=sys.stderr)
    else:
        print("[usb] BLAD: nie widze CC2531 w kontenerze. Sprawdz, czy dongiel jest wpiety do "
              "maszyny z HA (Ustawienia -> System -> Sprzet) i czy dodatek ma dostep do USB.",
              file=sys.stderr)


def sniff_stats(reg, m):
    """v1.0.6: liczy PAN ramek danych 802.15.4 i numer klucza NWK (key sequence);
    pierwsze 6 ramek zapisuje jako probki hex do logu (sprawdzenie ukladu ramek z whsniff)."""
    try:
        with reg.lock:
            if reg.frames_crc_ok <= 6:
                reg.samples.append(f"dl {len(m)} B: {m[:40].hex(' ')}")
        ft, i = parse_802154_hdr(m)
        if ft != 1 or len(m) < 5:
            return
        pan = m[3] | (m[4] << 8)
        p = m[i:]
        ks = None
        if len(p) >= 8:
            nfc = p[0] | (p[1] << 8)
            if (nfc >> 9) & 1:
                j = 8 + (8 if (nfc >> 11) & 1 else 0) + (8 if (nfc >> 12) & 1 else 0)
                if (nfc >> 10) & 1 and j < len(p):
                    j += 1 + 2 * p[j] + 1
                aux = p[j:]
                if len(aux) > 14 and (aux[0] >> 3) & 3 == 1:
                    ks = aux[13]
        with reg.lock:
            reg.pan_seen[pan] += 1
            if ks is not None:
                reg.kseq_seen[ks] += 1
    except Exception:
        pass


# ---------------------------------------------------------------------------
# v1.2.0 (beta): diagnostyka odbioru - ile ramek ginie, od kogo, pomiary porownawcze
# ---------------------------------------------------------------------------
MEAS_FILE = os.path.join(os.path.dirname(os.environ.get("ENGO_NAMES_FILE", "/data/names.json")),
                         "measurements.json")
KEYS_FILE = os.path.join(os.path.dirname(os.environ.get("ENGO_NAMES_FILE", "/data/names.json")),
                         "keys_found.json")


def _seq_step(st, seq):
    """Licznik numerow kolejnych: zwraca (utracone, powtorzenie). Roznica 1 = ciaglosc,
    0 = ta sama ramka jeszcze raz (retransmisja / przekazanie), 2..32 = przegapione ramki,
    wiecej = przerwa (nie liczymy jako strat)."""
    last = st.get("seq")
    st["seq"] = seq
    if last is None:
        return 0, False
    d = (seq - last) & 0xff
    if d == 0:
        return 0, True
    if d <= 32:
        return d - 1, False
    return 0, False


class Diag:
    """Liczniki odbioru. tx = nadajnik radiowy (ostatni skok, adres MAC) - straty z luk
    w numerach MAC: ile ramek TEGO nadajnika sniffer nie uslyszal. org = nadawca NWK
    (urzadzenie zrodlowe) - luki w numerach NWK: ile ramek urzadzenia nie dotarlo do sniffera
    zadna droga. ACK bez ramki: potwierdzenie uslyszane, ramki danych przed nim nie."""
    TOT = ("frames", "crc_bad", "crc_rec", "mic_bad", "other_pan", "acks", "acks_orphan",
           "mac_retry", "decrypted", "alt_key", "aps_sec", "aps_ok")

    def __init__(self):
        self.lock = threading.Lock()
        self.t = {k: 0 for k in self.TOT}
        self.tx = {}       # mac short -> {n, lost, dup, rs, rmin, rmax, seq}
        self.org = {}      # nwk short -> {n, lost, dup, max}
        self.org_seen = {}  # nwk short -> zbior ostatnio widzianych numerow NWK
        self.recent = {}   # seq MAC ramki z zadaniem ACK -> czas
        self.aps_cmds = defaultdict(int)
        self.keys_found = []           # [{"seq", "ts", "match"}] (bez samego klucza)
        self.meas = None               # trwajacy pomiar
        self.saved = []
        try:
            with open(MEAS_FILE, encoding="utf-8") as f:
                self.saved = json.load(f)
        except Exception:
            pass

    def mac(self, m, crc_ok, rssi, pan_ok):
        """Kazda ramka z sniffera (przed odszyfrowaniem)."""
        if len(m) < 5:
            return
        fcf = m[0] | (m[1] << 8)
        ft, seq = fcf & 7, m[2]
        now = time.time()
        with self.lock:
            self.t["frames"] += 1
            if not crc_ok:
                self.t["crc_bad"] += 1
                return
            if ft == 2:                                      # ACK (3 B + 2 B sniffera)
                self.t["acks"] += 1
                ts = self.recent.pop(seq, None)
                if ts is None or now - ts > 1.0:
                    self.t["acks_orphan"] += 1
                return
            if ft in (1, 3) and not pan_ok:
                self.t["other_pan"] += 1
            if (fcf >> 5) & 1:                               # nadawca czeka na ACK
                self.recent[seq] = now
                if len(self.recent) > 64:
                    for k in [k for k, v in self.recent.items() if now - v > 1.0]:
                        del self.recent[k]
            src = mac_src_short(m)
            if src is None or ft not in (1, 3):
                return
            st = self.tx.setdefault(src, {"n": 0, "lost": 0, "dup": 0, "rs": 0, "rn": 0,
                                          "rmin": None, "rmax": None})
            st["n"] += 1
            lost, dup = _seq_step(st, seq)
            st["lost"] += lost
            if dup:
                st["dup"] += 1
                self.t["mac_retry"] += 1
            if rssi is not None:
                st["rs"] += rssi
                st["rn"] += 1
                st["rmin"] = rssi if st["rmin"] is None else min(st["rmin"], rssi)
                st["rmax"] = rssi if st["rmax"] is None else max(st["rmax"], rssi)

    def nwk(self, srcn, seq):
        """Numer NWK nadawcy. Ta sama ramka moze dojsc kilka razy (bezposrednio i przez
        routery) i nie po kolei - luka jest strata dopiero, gdy brakujacy numer nie dojdzie
        zadna droga (okno 32 numerow)."""
        with self.lock:
            self.t["decrypted"] += 1
            st = self.org.setdefault(srcn, {"n": 0, "lost": 0, "dup": 0})
            seen = self.org_seen.setdefault(srcn, set())
            mx = st.get("max")
            if mx is None:
                st["max"] = seq
                seen.add(seq)
                st["n"] += 1
                return
            d = (seq - mx) & 0xff
            if d == 0 or seq in seen:
                st["dup"] += 1
                return
            st["n"] += 1
            seen.add(seq)
            if d <= 32:                       # nowszy - numery pomiedzy na razie brakujace
                st["lost"] += d - 1
                st["max"] = seq
            elif d >= 224:                    # starszy, dotad brakujacy - doszedl inna droga
                if st["lost"] > 0:
                    st["lost"] -= 1
            else:                             # przerwa / restart licznika
                st["max"] = seq
                seen.clear()
                seen.add(seq)
            if len(seen) > 80:
                m2 = st["max"]
                seen.intersection_update({s for s in seen if (m2 - s) & 0xff < 64})

    def inc(self, k, n=1):
        with self.lock:
            self.t[k] += n

    # --- pomiary porownawcze (np. sniffer na przedluzaczu / inny kanal Wi-Fi) ---
    def _state(self):
        return json.loads(json.dumps({"t": self.t, "tx": self.tx, "org": self.org}))

    def meas_start(self, name, minutes):
        with self.lock:
            self.meas = {"name": (name or "pomiar").strip()[:60], "start": time.time(),
                         "minutes": max(1, min(240, int(minutes or 10))), "base": self._state()}

    def meas_stop(self, reg, save=True):
        with self.lock:
            m, self.meas = self.meas, None
            if not m:
                return None
            cur = self._state()
        res = self._delta(m, cur, reg)
        if save:
            self.saved.append(res)
            self.saved = self.saved[-30:]
            try:
                with open(MEAS_FILE, "w", encoding="utf-8") as f:
                    json.dump(self.saved, f, ensure_ascii=False)
            except Exception as e:
                print(f"[diag] nie moge zapisac {MEAS_FILE}: {e}", file=sys.stderr)
            print(f"[diag] pomiar „{res['name']}” zakonczony: {res['min']} min, ramek/min "
                  f"{res['fpm']}, odszyfr./min {res['dpm']}, ACK bez ramki {res['orphan_pct']}%",
                  file=sys.stderr)
        return res

    def meas_delete(self, idx):
        with self.lock:
            if 0 <= idx < len(self.saved):
                del self.saved[idx]
                try:
                    with open(MEAS_FILE, "w", encoding="utf-8") as f:
                        json.dump(self.saved, f, ensure_ascii=False)
                except Exception:
                    pass

    @staticmethod
    def _pct(a, b):
        return round(100.0 * a / b, 1) if b else None

    def _rows(self, cur, base, reg, kind):
        out = []
        for k, v in cur.items():
            b = base.get(k, {})
            n = v["n"] - b.get("n", 0)
            lost = v["lost"] - b.get("lost", 0)
            if n <= 0 and lost <= 0:
                continue
            short = int(k)
            ieee = reg.short2ieee.get(short)
            dev = reg.devices.get(ieee) if ieee else None
            r = {"short": f"0x{short:04x}", "name": dev["name"] if dev else (default_name(ieee) if ieee else None),
                 "n": n, "lost": lost, "loss_pct": self._pct(lost, n + lost),
                 "dup": v["dup"] - b.get("dup", 0)}
            if kind == "tx":
                rn = v["rn"] - b.get("rn", 0)
                r["rssi"] = round((v["rs"] - b.get("rs", 0)) / rn, 1) if rn else None
                r["rmin"], r["rmax"] = v["rmin"], v["rmax"]
            out.append(r)
        out.sort(key=lambda r: -r["n"])
        return out

    def _delta(self, m, cur, reg):
        base = m["base"]
        mins = max((time.time() - m["start"]) / 60.0, 1e-6)
        t = {k: cur["t"][k] - base["t"].get(k, 0) for k in self.TOT}
        return {"name": m["name"], "start": m["start"], "min": round(mins, 1), "tot": t,
                "fpm": round(t["frames"] / mins, 1), "dpm": round(t["decrypted"] / mins, 1),
                "orphan_pct": self._pct(t["acks_orphan"], t["acks"]),
                "crc_pct": self._pct(t["crc_bad"], t["frames"]),
                "tx": self._rows(cur["tx"], base["tx"], reg, "tx"),
                "org": self._rows(cur["org"], base["org"], reg, "org")}

    def snapshot(self, reg):
        with self.lock:
            cur = self._state()
            m = self.meas
            info = {"keys_found": list(self.keys_found), "aps_cmds": dict(self.aps_cmds),
                    "saved": list(self.saved)}
        zero = {"t": {}, "tx": {}, "org": {}}
        res = self._delta({"name": "od startu", "start": reg.started, "base": zero}, cur, reg)
        res.update(info)
        if m:
            res["meas"] = self._delta(m, cur, reg)
            res["meas"]["left"] = round(m["minutes"] * 60 - (time.time() - m["start"]))
            res["meas"]["minutes"] = m["minutes"]
        return res


DIAG = Diag()
CAPTURE = deque(maxlen=40000)      # v1.2.0: ostatnie ramki z sniffera (czas, bajty) -> pcap


def capture_pcap():
    """v1.2.0: nagranie ostatnich ramek jako pcap (typ lacza 195 = 802.15.4 z FCS, jak whsniff;
    w Wiresharku: Preferencje IEEE 802.15.4 -> FCS format: TI CC24xx)."""
    out = [struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 195)]
    for ts, m in list(CAPTURE):
        sec = int(ts)
        out.append(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(m), len(m)) + bytes(m))
    return b"".join(out)


def status_loop(reg, every=60):
    """Co `every` s jedna linia stanu; podpowiedz, gdy ramki sa, a nic sie nie odszyfrowuje."""
    while True:
        time.sleep(every)
        with reg.lock:
            n_dev = len(reg.devices)
            n_th = sum(1 for d in reg.devices.values()
                       if "temperature" in d.get("sensors", {}))
        line = (f"[stan] ramki {reg.frames_total} | CRC OK {reg.frames_crc_ok} | "
                f"odszyfr. {reg.frames_decrypted} | urzadzen {n_dev} (z temp. {n_th})")
        with reg.lock:
            pans = sorted(reg.pan_seen.items(), key=lambda x: -x[1])[:4]
            ks = sorted(reg.kseq_seen.items(), key=lambda x: -x[1])[:4]
            smp = list(reg.samples)
            reg.samples.clear()
        # v1.1.0: ile adresow urzadzen widac w ruchu (takze tych, ktorych sniffer nie slyszy)
        net = reg.net_summary()
        line += (f" | adresy w sieci {net['addresses']} (bez IEEE {net['unresolved']})"
                 f" | przez routery {net['router_forwarded']}")
        if net["app_cmds"]:
            line += f" | polecenia z aplikacji {net['app_cmds']}"
        if net["aps_sec_frames"]:
            line += f" | APS szyfr. {net['aps_sec_frames']}"
        # v1.2.0 (beta): ile ramek ginie
        dt = DIAG.t
        if dt["acks"]:
            line += f" | ACK bez ramki {round(100.0 * dt['acks_orphan'] / dt['acks'])}%"
        if dt["crc_bad"]:
            line += f" | CRC zly {dt['crc_bad']} (odzysk. {dt['crc_rec']})"
        if dt["alt_key"]:
            line += f" | NOWY KLUCZ: {dt['alt_key']} ramek"
        if pans:
            line += " | PAN: " + ", ".join(f"0x{p:04x}={n}" for p, n in pans)
        if ks:
            line += " | nr klucza: " + ", ".join(f"{k}={n}" for k, n in ks)
        for s in smp:
            print(f"[probka] {s}", file=sys.stderr)
        if reg.frames_total == 0:
            line += " -> brak ramek z sniffera (USB / firmware / whsniff)"
        elif reg.frames_crc_ok > 20 and not pans:
            # v1.0.7: same krotkie ramki MAC (ACK / Data Request), zero ramek danych
            line += (" -> slychac tylko krotkie ramki MAC, brak ramek danych: slaby zasieg "
                     "sniffera (przedluzacz USB, blizej bramki/termostatow, z dala od USB 3.0)")
        elif reg.frames_crc_ok > 20 and reg.frames_decrypted == 0:
            line += (" -> ramki danych sa, ale nic sie nie odszyfrowuje: zly network_key "
                     "(bramka zmienila klucz?) albo inna siec na tym kanale")
        print(line, file=sys.stderr)


# ---------------------------------------------------------------------------
# Glowna petla
# ---------------------------------------------------------------------------
def run(cfg, source):
    if not cfg.get("network_key"):
        print("BLAD: brak network_key w konfiguracji.", file=sys.stderr)
        sys.exit(1)
    key = bytes.fromhex(cfg["network_key"].replace(" ", ""))
    pan_filter = None
    if cfg.get("pan_id"):
        pan_filter = int(str(cfg["pan_id"]), 16) if str(cfg["pan_id"]).startswith("0x") \
            else int(cfg["pan_id"])
    reg = Registry(cfg)
    mqtt = MqttBridge(cfg)

    # serwer WWW w tle
    def on_rename(dev, old_name, update_ha=False):
        # nowa nazwa -> nowy temat engo/<nazwa> i ponowne discovery MQTT (nazwa urzadzenia w HA).
        # v1.0.10: update_ha (jak "Aktualizuj ID encji Home Assistant" w zigbee2mqtt):
        # encje usuwane z HA i tworzone od nowa z ID z nowej nazwy.
        print(f"[nazwy] {dev['ieee']}: {old_name} -> {dev['name']}"
              f"{' (nowe ID encji HA)' if update_ha else ''}", file=sys.stderr)
        base = cfg["mqtt"].get("base_topic", "engo")

        def work():
            try:
                if old_name and topic_name(old_name) != topic_name(dev["name"]):
                    mqtt.clear_topic(f"{base}/{topic_name(old_name)}")
                    mqtt.clear_topic(f"{base}/{topic_name(old_name)}/availability")
                if update_ha:
                    n = mqtt.remove_entities(dev)
                    print(f"[mqtt] usunieto {n} encji urzadzenia {dev['ieee']} - tworze od nowa",
                          file=sys.stderr)
                    time.sleep(3)          # HA musi najpierw usunac stare encje
                else:
                    mqtt.forget(dev)
                mqtt_status()              # v1.0.11: availability pod nowym tematem od razu
                if dev.get("sensors"):
                    with reg.lock:
                        cur = json.loads(json.dumps(
                            reg.devices.get(dev["ieee"].replace(":", ""), dev)))
                    mqtt.publish_device(cur)
            except Exception as e:
                print("[mqtt] blad:", e, file=sys.stderr)
        threading.Thread(target=work, daemon=True).start()

    timeout_s = int(cfg.get("availability_timeout") or 0) * 60
    pub_seen, pub_at = {}, {}     # ieee -> last_seen przy ostatniej wysylce / czas wysylki

    def mqtt_status():
        """v1.0.11: dostepnosc urzadzen + engo/bridge/info|devices (co 30 s, wysylka tylko zmian)."""
        # v1.1.1: sprzatanie po urzadzeniach tymczasowych polaczonych z prawdziwymi
        if not mqtt.enabled:
            with reg.lock:
                reg.merged.clear()
        elif mqtt.connected:
            with reg.lock:
                q = list(reg.merged)
                reg.merged.clear()
            for tmp, real, name in q:
                mqtt.drop_device(tmp, name)
                print(f"[mqtt] urzadzenie tymczasowe {default_name(tmp)} ({name}) = "
                      f"{default_name(real)} - usuniete z HA i MQTT", file=sys.stderr)
        if mqtt.orphans_removed:
            print(f"[mqtt] usunieto {mqtt.orphans_removed} encji urzadzen tymczasowych "
                  f"(z wersji < 1.1.1)", file=sys.stderr)
            mqtt.orphans_removed = 0
        snap = reg.snapshot()
        now = time.time()
        for d in snap["devices"]:
            mqtt.publish_availability(d, d["last_seen_ago"] < timeout_s)
            # jak zigbee2mqtt: kazda ramka od urzadzenia odswieza stan (linkquality),
            # tu najwyzej co 60 s i tylko gdy urzadzenie ma juz odczyty
            k = d["ieee"]
            if d.get("sensors") and d.get("last_seen", 0) > pub_seen.get(k, 0) \
                    and now - pub_at.get(k, 0) >= 60:
                mqtt.publish_device(d)
                pub_seen[k], pub_at[k] = d.get("last_seen", 0), now
        mqtt.publish_bridge(snap, cfg)

    def saver():
        n = 0
        while True:
            try:
                mqtt_status()
            except Exception as e:
                print("[mqtt] blad:", e, file=sys.stderr)
            # v1.2.0: koniec pomiaru porownawczego po zadanym czasie
            m = DIAG.meas
            if m and time.time() - m["start"] >= m["minutes"] * 60:
                DIAG.meas_stop(reg)
            time.sleep(10 if DIAG.meas else 30)
            n += 1
            if n % 2 == 0:
                reg.save_devices()
    threading.Thread(target=saver, daemon=True).start()

    srv = ThreadingHTTPServer((cfg["web_host"], int(cfg["web_port"])), make_handler(reg, on_rename))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"[web] pulpit: http://{cfg['web_host']}:{cfg['web_port']}/", file=sys.stderr)
    threading.Thread(target=status_loop, args=(reg,), daemon=True).start()

    # v1.2.0 (beta): klucze sieci przechwycone z przekazania klucza (Transport Key)
    alt_keys = []
    try:
        with open(KEYS_FILE, encoding="utf-8") as f:
            for k in json.load(f):
                kb = bytes.fromhex(k["key"])
                DIAG.keys_found.append({"seq": k.get("seq"), "ts": k.get("ts"), "match": k.get("match")})
                if kb != key and kb[::-1] != key:
                    alt_keys += [kb, kb[::-1]]
    except Exception:
        pass
    link_keys = aps_link_keys(ZB_ALLIANCE09)
    alt_note = set()

    def handle_aps_sec(aps, src_air, from_short):
        """v1.2.0: ramka APS szyfrowana kluczem laczy - proba znanym kluczem ZigBeeAlliance09."""
        DIAG.inc("aps_sec")
        if not cfg.get("aps_known_keys", True):
            return
        res = aps_decrypt(aps, src_air, link_keys, key)
        if not res:
            return
        DIAG.inc("aps_ok")
        ft, kid, pl = res
        if ft != 1 or not pl:
            return
        cmd = pl[0]
        nm = APS_CMD_PL.get(cmd, f"polecenie 0x{cmd:02x}")
        with DIAG.lock:
            DIAG.aps_cmds[nm] += 1
        print(f"[aps] odszyfrowano kluczem ZigBeeAlliance09: {nm} od 0x{from_short:04x}", file=sys.stderr)
        if cmd == 0x05 and len(pl) >= 19 and pl[1] == 0x01:      # klucz sieci
            nk, kseq = bytes(pl[2:18]), pl[18]
            match = nk == key or nk[::-1] == key
            try:
                try:
                    with open(KEYS_FILE, encoding="utf-8") as f:
                        lst = json.load(f)
                except Exception:
                    lst = []
                if not any(x.get("key") == nk.hex() for x in lst):
                    lst.append({"key": nk.hex(), "seq": kseq, "ts": time.time(), "match": match})
                    with open(KEYS_FILE, "w", encoding="utf-8") as f:
                        json.dump(lst, f)
                    with DIAG.lock:
                        DIAG.keys_found.append({"seq": kseq, "ts": time.time(), "match": match})
                    if not match:
                        alt_keys.extend([nk, nk[::-1]])
                    print(f"[klucz] przechwycono klucz sieci nr {kseq}: " +
                          ("zgodny z wpisanym w Konfiguracji" if match else
                           "NOWY - zapisany w /data/keys_found.json; ramki nim zaszyfrowane beda "
                           "odczytywane. Przepisz go do Konfiguracji (network_key)."), file=sys.stderr)
            except Exception as e:
                print(f"[klucz] nie moge zapisac {KEYS_FILE}: {e}", file=sys.stderr)

    for m in source:
        reg.frames_total += 1
        CAPTURE.append((time.time(), m))          # v1.2.0: nagranie ostatnich ramek (pcap)
        # Sila sygnalu + CRC z 2 koncowych bajtow ramki (TI CC24xx FCS):
        #   przedostatni bajt = RSSI, ostatni = bit7 CRC_OK + bits0-6 LQI/korelacja.
        lqi = rssi = None
        crc_ok = True
        if len(m) >= 2:
            # v1.0.7: bajt RSSI z CC2531 ma przesuniecie -73 dB (TI SWRU187) -> dBm
            rssi = (m[-2] - 256 if m[-2] > 127 else m[-2]) - 73
            lqi = m[-1] & 0x7f
            crc_ok = bool((m[-1] >> 7) & 1)
        pan_ok = pan_filter is None or (len(m) >= 5 and (m[3] | (m[4] << 8)) == pan_filter)
        DIAG.mac(m, crc_ok, rssi, pan_ok)
        recovered = False
        if not crc_ok:
            # v1.2.0: ramka z bledna suma CRC - przyjeta tylko, gdy przejdzie sprawdzenie MIC
            if not cfg.get("crc_recover", True):
                continue
            recovered = True
            lqi = rssi = None
        else:
            reg.frames_crc_ok += 1
            sniff_stats(reg, m)
        info = {}
        r = decrypt_nwk(m, key, info)
        if not r and alt_keys:
            for k2 in alt_keys:
                info2 = {}
                r = decrypt_nwk(m, k2, info2)
                if r:
                    info = info2
                    DIAG.inc("alt_key")
                    if k2 not in alt_note:
                        alt_note.add(k2)
                        print("[klucz] ramki odszyfrowane PRZECHWYCONYM kluczem - bramka zmienila "
                              "klucz sieci; przepisz nowy klucz do Konfiguracji.", file=sys.stderr)
                    break
        if not r:
            if info.get("mic_bad") and not recovered:
                DIAG.inc("mic_bad")
            if crc_ok:
                u = nwk_unsecured(m)          # v1.2.0: APS bez szyfrowania sieci (parowanie)
                if u and u[2] and (u[2][0] & 0x20) and (u[2][0] & 3) in (0, 1):
                    handle_aps_sec(u[2], u[3], u[1])
            continue
        dstn, srcn, hop_ieee, pt = r
        reg.frames_decrypted += 1
        reg.last_decrypt_ok = time.time()
        DIAG.nwk(srcn, info.get("nwk_seq", 0))
        # v1.0.8: kto NADAL ramke? Szyfrowanie NWK jest skok-po-skoku: adres w naglowku
        # bezpieczenstwa to ostatni przekazujacy router. Nadawca = krotki adres NWK (srcn);
        # jego IEEE z naglowka NWK, z ramki bez przekazywania (MAC src == NWK src) albo z pamieci.
        mac_src = info.get("mac_src")
        if recovered:
            # v1.2.0: naglowek MAC nie jest chroniony MIC - przy blednym CRC moze byc
            # uszkodzony; ostatni skok ustalany z adresu IEEE z naglowka bezpieczenstwa (MIC OK)
            DIAG.inc("crc_rec")
            known = info.get("nwk_ieee") or reg.short2ieee.get(srcn)
            direct = known is not None and known == hop_ieee
            mac_src = srcn if direct else reg.ieee2short.get(hop_ieee)
        else:
            direct = (mac_src is None or mac_src == srcn)
        # v1.1.0: kazdy adres z naglowkow - nadawca, adresat, ostatni skok, routery na trasie
        reg.seen_addr(srcn, "nadawca")
        reg.seen_addr(dstn, "adresat")
        if not direct and mac_src is not None:
            reg.seen_addr(mac_src, "router (przekazuje)")
        for rl in info.get("relays") or []:
            reg.seen_addr(rl, "router na trasie")
        if info.get("nwk_dst_ieee") and dstn < 0xfff8:
            reg.learn(dstn, info["nwk_dst_ieee"])
        # v1.1.0: IEEE nadawcy. Kolejnosc: adres z naglowka NWK (pewny); przy ramce bez
        # przekazywania adres z naglowka bezpieczenstwa (pewny - nadawca sam szyfrowal);
        # dopiero potem zapamietane przypisanie (adres krotki moze sie zmienic po ponownym
        # dolaczeniu, wiec nie moze wygrywac z adresem z biezacej ramki).
        ieee = info.get("nwk_ieee") or (hop_ieee if direct else None) or reg.short2ieee.get(srcn)
        if ieee:
            reg.learn(srcn, ieee, via=None if direct else hop_ieee)
        else:
            reg.unresolved_nwk[srcn] += 1
            ieee = "0000000000ff" + f"{srcn:04x}"   # tymczasowo: IEEE jeszcze nieznany
        if not direct:
            # router, ktory przekazal ramke - obecnosc i sila JEGO sygnalu
            reg.router_forwarded += 1
            if mac_src is not None:
                reg.update(hop_ieee, mac_src, [], lqi=lqi, rssi=rssi)
                reg.learn(mac_src, hop_ieee)
            lqi = rssi = None                     # sygnal nadawcy nieznany (nie slyszymy go)
        if info.get("nwk_cmd"):
            reg.update(ieee, srcn, [], lqi=lqi, rssi=rssi)   # polecenie NWK (np. stan laczy)
            nc = parse_nwk_cmd(pt)
            if nc and nc[0] == "link_status":
                # router (zawsze nadaje sam, zasieg 1 skok) podaje swoich sasiadow
                with reg.lock:
                    reg.neighbors[ieee] = {a: dict(v, ts=time.time()) for a, v in nc[1].items()}
                for a in nc[1]:
                    reg.seen_addr(a, "sasiad routera")
            elif nc and nc[0] == "route_record":
                for a in nc[1]:
                    reg.seen_addr(a, "router na trasie")
            continue
        ap = parse_aps(pt)
        if not ap:
            if aps_secured(pt):
                reg.aps_sec_frames += 1
            if len(pt) > 5 and (pt[0] & 0x20) and (pt[0] & 3) in (0, 1):
                # v1.2.0: APS szyfrowane kluczem laczy (dane albo polecenie, np. Transport Key)
                src_air = bytes.fromhex(ieee)[::-1] if not is_tmp(ieee) else None
                handle_aps_sec(pt[:-4], src_air, srcn)
            reg.update(ieee, srcn, [], lqi=lqi, rssi=rssi)
            continue
        cluster, src_ep, zcl, profile = ap
        # Auto-wykrywanie: rejestrujemy KAZDE urzadzenie widziane w sieci bramki,
        # klaster Tuya (0xEF00) -> DP, standardowe klastry ZCL -> atrybuty.
        dps, items = [], []
        if profile == 0x0000:                     # ZDO (zarzadzanie siecia)
            # v1.1.0: Device Announce / odpowiedzi adresowe / tablica sasiadow -> adres <-> IEEE
            for zs, zi, how in parse_zdo(cluster, zcl):
                reg.learn(zs, zi)
                reg.seen_addr(zs, how)
            reg.update(ieee, srcn, [], lqi=lqi, rssi=rssi)
            continue
        if cluster == 0xEF00 and srcn == 0x0000 and dstn < 0xfff8:
            # v1.1.0: polecenie bramki do urzadzenia (np. nastawa zmieniona w aplikacji ENGO).
            # Koordynatora sniffer slyszy dobrze - wartosc trafia na kafelek ADRESATA,
            # nawet gdy odpowiedz urzadzenia przepadnie.
            sets = parse_tuya_dps(zcl, cmds=(0x00,)) or []
            reg.update(ieee, srcn, [], lqi=lqi, rssi=rssi, cluster=cluster, zcl=zcl)
            if sets:
                tgt = reg.short2ieee.get(dstn) or ("0000000000ff" + f"{dstn:04x}")
                reg.update(tgt, dstn, sets, app=True)
                print(f"[aplikacja] polecenie do 0x{dstn:04x}: "
                      + ", ".join(f"DP{dp}={v}" for dp, _, v in sets), file=sys.stderr)
                if not tgt.startswith("0000000000ff"):
                    with reg.lock:
                        dev = json.loads(json.dumps(reg.devices[tgt]))
                    try:
                        mqtt.publish_device(dev)
                    except Exception as e:
                        print("[mqtt] blad:", e, file=sys.stderr)
            continue
        if cluster == 0xEF00:
            dps = parse_tuya_dps(zcl) or []
        else:
            items = zcl_items(cluster, parse_zcl_attrs(zcl))
        reg.update(ieee, srcn, dps, lqi=lqi, rssi=rssi, cluster=cluster, zcl=zcl, items=items)
        if dps or [x for x in items if not x[0].startswith(("_", "zcl_"))]:   # tylko realne odczyty
            with reg.lock:
                dev = json.loads(json.dumps(reg.devices[ieee]))
            try:
                mqtt.publish_device(dev)
            except Exception as e:
                print("[mqtt] blad:", e, file=sys.stderr)

    # Zrodlo skonczone (plik pcap/psd): nie zamykaj - zostaw pulpit aktywny.
    print("[capture] koniec danych ze zrodla; pulpit pozostaje aktywny (Ctrl+C aby zakonczyc).",
          file=sys.stderr)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


def main():
    ap = argparse.ArgumentParser(description="ENGO/Tuya ZigBee -> HA bridge (pasywny)")
    ap.add_argument("--config", default=os.path.join(HERE, "config.json"))
    ap.add_argument("--channel", type=int, help="nadpisuje kanal z config.json")
    ap.add_argument("--pcap", help="analiza z pliku pcap zamiast snifowania na zywo")
    ap.add_argument("--psd", help="analiza z pliku TI .psd zamiast snifowania na zywo")
    args = ap.parse_args()

    cfg = load_config(args.config)
    if args.channel:
        cfg["channel"] = args.channel

    if args.pcap:
        run(cfg, frames_from_pcap(args.pcap))
    elif args.psd:
        run(cfg, frames_from_psd(args.psd))
    else:
        print(f"[start] ENGO ZigBee Bridge {APP_VERSION}", file=sys.stderr)
        usb_check()
        run(cfg, frames_from_whsniff(cfg))


if __name__ == "__main__":
    main()
