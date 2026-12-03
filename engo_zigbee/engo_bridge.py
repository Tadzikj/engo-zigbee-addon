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
import struct
import subprocess
import sys
import threading
import time
from collections import defaultdict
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
    "devices": {}
}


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
            j += 8
        if (nfc >> 12) & 1:      # src IEEE
            if info is not None:
                info["nwk_ieee"] = p[j:j + 8][::-1].hex()
            j += 8
        if info is not None:
            info["mac_src"] = mac_src_short(m)
            info["nwk_cmd"] = (nfc & 0x3) == 1
        if (nfc >> 10) & 1:      # source route
            rc = p[j]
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


def parse_tuya_dps(zcl):
    """Dekoduje rekordy DP z ladunku Tuya (klaster 0xEF00). Zwraca liste (dp, typ, wartosc)."""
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
    if cmd not in (0x01, 0x02, 0x06):   # set / report / report(active)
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


def fmt_ieee(hexstr):
    return ":".join(hexstr[i:i + 2] for i in range(0, 16, 2))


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
        try:
            with open(self.names_file, "r", encoding="utf-8") as f:
                self.names = json.load(f) or {}
        except Exception:
            pass

    def learn(self, short, ieee):
        """v1.0.8: zapamietuje krotki adres -> IEEE; urzadzenie tymczasowe (IEEE nieznany)
        laczy z prawdziwym, gdy IEEE sie wyjasni."""
        if short is None or not ieee:
            return
        with self.lock:
            self.short2ieee[short] = ieee
            tmp = "0000000000ff" + f"{short:04x}"
            t = self.devices.pop(tmp, None)
            if t:
                d = self.devices.get(ieee)
                if d is None:
                    t["ieee"] = fmt_ieee(ieee)
                    t["name"] = self.name_for(ieee) or f"Nieznane {fmt_ieee(ieee)[-8:]}"
                    self.devices[ieee] = t
                else:
                    for k in ("sensors", "raw_dps", "clusters"):
                        merged = dict(t.get(k, {}))
                        merged.update(d.get(k, {}))
                        d[k] = merged
                    d["msgs"] = d.get("msgs", 0) + t.get("msgs", 0)

    def name_for(self, ieee):
        f = fmt_ieee(ieee)
        return self.names.get(f) or self.cfg["devices"].get(f)

    def rename(self, ieee_fmt, name):
        """v1.0.8: zmiana nazwy z pulpitu; pusta nazwa = powrot do nazwy z konfiguracji/domyslnej."""
        name = (name or "").strip()[:60]
        with self.lock:
            if name:
                self.names[ieee_fmt] = name
            else:
                self.names.pop(ieee_fmt, None)
            try:
                with open(self.names_file, "w", encoding="utf-8") as f:
                    json.dump(self.names, f, ensure_ascii=False, indent=1)
            except Exception as e:
                print(f"[nazwy] nie moge zapisac {self.names_file}: {e}", file=sys.stderr)
            for d in self.devices.values():
                if d["ieee"] == ieee_fmt:
                    d["name"] = (self.names.get(ieee_fmt) or self.cfg["devices"].get(ieee_fmt)
                                 or f"Nieznane {ieee_fmt[-8:]}")
                    return json.loads(json.dumps(d))
        return None

    def _classify(self, d):
        """Zwraca typ urzadzenia na podstawie adresu i DP: thermostat/coordinator/button/router."""
        if d["short"] == "0x0000":
            return "coordinator"
        s = d.get("sensors", {})
        if "temperature" in s or "setpoint" in s or "setpoint_alt" in s:
            return "thermostat"
        if 1 in d.get("raw_dps", {}) and ("schedule_a" in s or "schedule_b" in s):
            return "thermostat"
        if d.get("model") == "TS0041" or "button" in (d.get("name") or "").lower():
            return "button"
        return "router"

    def update(self, ieee, srcn, dps, lqi=None, rssi=None, cluster=None, zcl=None, items=None):
        with self.lock:
            d = self.devices.get(ieee)
            if d is None:
                d = {
                    "ieee": fmt_ieee(ieee),
                    "name": self.name_for(ieee) or f"Nieznane {fmt_ieee(ieee)[-8:]}",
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
            for dp, typ, val in dps:
                d["raw_dps"][dp] = val
                meta = DP_MAP.get(dp)
                if meta:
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
                    d["sensors"][key] = {"label": label, "value": v, "unit": unit, "dp": dp}
                else:
                    d["sensors"][f"dp_{dp}"] = {"label": f"DP {dp}", "value": val, "unit": "", "dp": dp}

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
                dd["type"] = self._classify(d)
                devs.append(dd)
            order = {"coordinator": 0, "thermostat": 1, "router": 2, "button": 3}
            devs.sort(key=lambda x: (order.get(x["type"], 9), x["name"]))
            health = {
                "frames_total": self.frames_total,
                "frames_decrypted": self.frames_decrypted,
                "last_decrypt_ago": round(time.time() - self.last_decrypt_ok, 1) if self.last_decrypt_ok else None,
                "uptime": round(time.time() - self.started, 0),
                "channel": self.cfg["channel"],
                "pan_id": self.cfg["pan_id"],
            }
            return {"devices": devs, "health": health}


# ---------------------------------------------------------------------------
# MQTT + Home Assistant discovery (opcjonalne)
# ---------------------------------------------------------------------------
class MqttBridge:
    def __init__(self, cfg):
        self.cfg = cfg["mqtt"]
        self.enabled = self.cfg.get("enabled")
        self.client = None
        self._announced = set()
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
            if ok:
                self._announced.clear()   # po ponownym polaczeniu wyslij discovery jeszcze raz
        self.client.on_connect = _on_connect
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

    def publish_device(self, dev):
        if not self.enabled or not self.client:
            return
        base = self.cfg["base_topic"]
        disc = self.cfg["discovery_prefix"]
        node = self._slug(dev["ieee"])
        state_topic = f"{base}/{node}/state"
        # discovery raz na sensor
        for key, s in dev["sensors"].items():
            uid = f"engo_{node}_{key}"
            if uid not in self._announced:
                comp = "binary_sensor" if isinstance(s["value"], bool) else "sensor"
                conf = {
                    # v1.0.8: sama etykieta - HA sam dokleja nazwe urzadzenia
                    "name": s["label"],
                    "unique_id": uid,
                    "state_topic": state_topic,
                    "value_template": "{{ value_json.%s }}" % key,
                    "device": {
                        "identifiers": [f"engo_{node}"],
                        "name": dev["name"],
                        "manufacturer": dev.get("manufacturer") or "ENGO/Tuya",
                        "model": dev.get("model") or "ZigBee TS0601",
                    },
                }
                if comp == "binary_sensor":
                    conf["payload_on"] = "True"
                    conf["payload_off"] = "False"
                if key == "temperature":
                    conf["device_class"] = "temperature"
                    conf["unit_of_measurement"] = "°C"
                elif s.get("unit") == "°C":
                    conf["device_class"] = "temperature"
                    conf["unit_of_measurement"] = "°C"
                self.client.publish(f"{disc}/{comp}/{uid}/config",
                                    json.dumps(conf), retain=True)
                self._announced.add(uid)
        payload = {k: s["value"] for k, s in dev["sensors"].items()}
        self.client.publish(state_topic, json.dumps(payload), retain=True)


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
</style></head><body>
<header>
 <div class="brand">🐝 ENGO ZigBee</div>
 <span class="pill">kanał <b id="ch">–</b></span>
 <span class="pill">PAN <b id="pan">–</b></span>
 <span class="pill">urządzeń <b id="cnt">0</b></span>
 <span class="pill">ramki <b id="fr">0</b> / odszyfr. <b id="dec">0</b></span>
 <input class="search" id="q" placeholder="szukaj urządzenia…" oninput="render()">
 <button class="btn" id="refresh" onclick="tick()">↻ Odśwież</button>
 <span class="pill" id="upd">—</span>
</header>
<div class="warn" id="warn"></div>
<div class="grid" id="grid"></div>
<script>
const ICON={coordinator:'🛜',thermostat:'🌡️',router:'📶',button:'🔘'};
const TYPEPL={coordinator:'koordynator',thermostat:'termostat',router:'router/listwa',button:'przycisk'};
let DATA={devices:[],health:{}};
function bars(lqi){ // 0..255 -> 4 slupki
 const n = lqi==null?0 : Math.max(0,Math.min(4,Math.ceil(lqi/32)));
 let h='';for(let i=1;i<=4;i++){h+=`<i class="${i<=n?'on':''}" style="height:${3+i*3}px"></i>`;}
 return h;
}
function stCls(a){return a==null?'dead':a<120?'ok':a<600?'old':'dead';}
function val(s){return s? (s.value+(s.unit||'')) : '—';}
function esc(x){return String(x==null?'':x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
let EDIT=null; // v1.0.8: ieee edytowanego urzadzenia (wstrzymuje odswiezanie kafelkow)
function editName(ieee){EDIT=ieee;render();const i=document.getElementById('nm_in');if(i){i.focus();i.select();}}
async function saveName(ieee){
 const v=(document.getElementById('nm_in')||{}).value||'';
 try{await fetch('api/rename',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ieee:ieee,name:v})});}catch(e){console.error(e);}
 EDIT=null;tick();
}
function nameKey(ev,ieee){if(ev.key==='Enter')saveName(ieee);if(ev.key==='Escape'){EDIT=null;render();}}
// v1.0.9: rozwiniete sekcje kafelkow (przetrwaja odswiezanie co 3 s i przeladowanie strony)
let OPEN=new Set(); try{OPEN=new Set(JSON.parse(localStorage.getItem('engo_open')||'[]'));}catch(e){}
function tog(el){const k=el.dataset.k; if(el.open)OPEN.add(k); else OPEN.delete(k);
 try{localStorage.setItem('engo_open',JSON.stringify([...OPEN]));}catch(e){}}
function op(k){return OPEN.has(k)?' open':'';}
const CHIPS=['state','running_state','mode','system_mode','eco_mode','child_lock','battery','humidity'];
function render(){
 const q=(document.getElementById('q').value||'').toLowerCase();
 const g=document.getElementById('grid'); g.innerHTML='';
 for(const d of DATA.devices){
  if(q && !(d.name.toLowerCase().includes(q)||d.ieee.includes(q)||(d.type||'').includes(q)))continue;
  const s=d.sensors||{};
  const temp=s.temperature, set=s.setpoint||s.setpoint_alt;
  let rows='', nrows=0, chips='';
  const fv=x=> x.value===true?'wł.':x.value===false?'wył.':esc(x.value)+esc(x.unit||'');
  for(const k of CHIPS){ if(s[k]) chips+=`<span class="chip${s[k].value===true||s[k].value==='grzeje'?' on':''}">${esc(s[k].label)}: <b>${fv(s[k])}</b></span>`; }
  for(const k in s){
   if(['temperature','setpoint','setpoint_alt'].includes(k))continue;
   rows+=`<div class="row"><span class="k">${esc(s[k].label)}</span><span class="v">${fv(s[k])}</span></div>`;
   nrows++;
  }
  const cl=d.clusters||{}; let clh='';
  for(const c in cl){clh+=`${c} ${esc(cl[c].name||'')} ×${cl[c].n}: ${esc(cl[c].last||'')}\n`;}
  const nmHtml = EDIT===d.ieee
    ? `<input id="nm_in" class="search" style="min-width:0;width:100%;margin:0" value="${esc(d.name)}" onkeydown="nameKey(event,'${d.ieee}')">
       <div style="margin-top:5px;display:flex;gap:6px"><button class="btn" onclick="saveName('${d.ieee}')">Zapisz</button>
       <button class="btn" style="background:#475569" onclick="EDIT=null;render()">Anuluj</button></div>`
    : `<div class="nm">${esc(d.name)} <span title="Zmień nazwę" style="cursor:pointer;color:var(--mut);font-size:13px" onclick="editName('${d.ieee}')">✎</span></div>`;
  const model = (d.model||d.manufacturer)? ` · ${esc([d.manufacturer,d.model].filter(Boolean).join(' '))}`:'';
  const big = (temp||set)? `<div class="big">
     <div class="b"><div class="v">${temp?temp.value+'°':'—'}</div><div class="l">temp. bieżąca</div></div>
     <div class="b"><div class="v">${set?set.value+'°':'—'}</div><div class="l">nastawa</div></div></div>`:'';
  g.innerHTML+=`<div class="card">
    <div class="chead">
      <div class="ic">${ICON[d.type]||'❓'}</div>
      <div style="flex:1;min-width:0">${nmHtml}<div class="mt">${d.ieee} · ${d.short}${model}</div></div>
      <div class="sig"><div class="bars">${bars(d.lqi)}</div><div class="sigtxt">${d.lqi!=null?('LQI '+d.lqi):''}${d.rssi!=null?(' · '+d.rssi+'dBm'):''}</div></div>
    </div>
    ${big}
    ${chips?`<div class="chips">${chips}</div>`:''}
    ${nrows?`<details data-k="p:${d.ieee}" ontoggle="tog(this)"${op('p:'+d.ieee)}><summary>Parametry <span class="cnt">${nrows}</span></summary><div class="exp">${rows}</div></details>`
           :'<div style="font-size:11.5px;color:var(--mut);padding:4px 14px 10px">brak parametrów – czekam na odczyt</div>'}
    <details data-k="r:${d.ieee}" ontoggle="tog(this)"${op('r:'+d.ieee)}><summary>Surowe dane (DP Tuya, klastry ZigBee)</summary><pre>DP: ${esc(JSON.stringify(d.raw_dps))}\nZCL: ${esc(JSON.stringify(d.zcl_raw||{}))}\n${clh||'brak ramek z danymi aplikacji'}</pre></details>
    <div class="foot">
      <span><span class="st ${stCls(d.last_seen_ago)}"></span>${TYPEPL[d.type]||d.type}</span>
      <span>${d.msgs||0} wiad. · ${d.last_seen_ago}s temu</span>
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
  if(EDIT===null) render();   // v1.0.8: nie przerywaj wpisywania nazwy
 }catch(e){console.error(e);}
}
tick(); setInterval(tick,3000);
</script></body></html>"""


def make_handler(registry, on_rename=None):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            # v1.0.8: zmiana nazwy z pulpitu: {"ieee": "aa:bb:..", "name": "Salon"}
            if "api/rename" not in self.path:
                self.send_response(404)
                self.end_headers()
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
                req = json.loads(self.rfile.read(min(n, 4096)).decode("utf-8") or "{}")
                dev = registry.rename(str(req.get("ieee", "")), str(req.get("name", "")))
                if dev and on_rename:
                    on_rename(dev)
                body = json.dumps({"ok": bool(dev)}).encode("utf-8")
                self.send_response(200 if dev else 404)
            except Exception as e:
                body = json.dumps({"ok": False, "error": str(e)}).encode("utf-8")
                self.send_response(400)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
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
    def on_rename(dev):
        # nowa nazwa -> ponowne discovery MQTT (HA zaktualizuje nazwe urzadzenia i encji)
        print(f"[nazwy] {dev['ieee']} -> {dev['name']}", file=sys.stderr)
        if dev.get("sensors"):
            try:
                mqtt.forget(dev)
                mqtt.publish_device(dev)
            except Exception as e:
                print("[mqtt] blad:", e, file=sys.stderr)

    srv = ThreadingHTTPServer((cfg["web_host"], int(cfg["web_port"])), make_handler(reg, on_rename))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"[web] pulpit: http://{cfg['web_host']}:{cfg['web_port']}/", file=sys.stderr)
    threading.Thread(target=status_loop, args=(reg,), daemon=True).start()

    for m in source:
        reg.frames_total += 1
        # Sila sygnalu + CRC z 2 koncowych bajtow ramki (TI CC24xx FCS):
        #   przedostatni bajt = RSSI, ostatni = bit7 CRC_OK + bits0-6 LQI/korelacja.
        lqi = rssi = None
        crc_ok = True
        if len(m) >= 2:
            # v1.0.7: bajt RSSI z CC2531 ma przesuniecie -73 dB (TI SWRU187) -> dBm
            rssi = (m[-2] - 256 if m[-2] > 127 else m[-2]) - 73
            lqi = m[-1] & 0x7f
            crc_ok = bool((m[-1] >> 7) & 1)
        if not crc_ok:
            continue   # pomijamy ramki z bledna suma kontrolna (szum/zaklocenia)
        reg.frames_crc_ok += 1
        sniff_stats(reg, m)
        info = {}
        r = decrypt_nwk(m, key, info)
        if not r:
            continue
        dstn, srcn, hop_ieee, pt = r
        reg.frames_decrypted += 1
        reg.last_decrypt_ok = time.time()
        # v1.0.8: kto NADAL ramke? Szyfrowanie NWK jest skok-po-skoku: adres w naglowku
        # bezpieczenstwa to ostatni przekazujacy router. Nadawca = krotki adres NWK (srcn);
        # jego IEEE z naglowka NWK, z ramki bez przekazywania (MAC src == NWK src) albo z pamieci.
        mac_src = info.get("mac_src")
        direct = (mac_src is None or mac_src == srcn)
        ieee = info.get("nwk_ieee") or (hop_ieee if direct else reg.short2ieee.get(srcn))
        if ieee:
            reg.learn(srcn, ieee)
        else:
            ieee = "0000000000ff" + f"{srcn:04x}"   # tymczasowo: IEEE jeszcze nieznany
        if not direct:
            # router, ktory przekazal ramke - obecnosc i sila JEGO sygnalu
            reg.update(hop_ieee, mac_src, [], lqi=lqi, rssi=rssi)
            reg.learn(mac_src, hop_ieee)
            lqi = rssi = None                     # sygnal nadawcy nieznany (nie slyszymy go)
        if info.get("nwk_cmd"):
            reg.update(ieee, srcn, [], lqi=lqi, rssi=rssi)   # polecenie NWK (np. stan laczy)
            continue
        ap = parse_aps(pt)
        if not ap:
            reg.update(ieee, srcn, [], lqi=lqi, rssi=rssi)
            continue
        cluster, src_ep, zcl, profile = ap
        # Auto-wykrywanie: rejestrujemy KAZDE urzadzenie widziane w sieci bramki,
        # klaster Tuya (0xEF00) -> DP, standardowe klastry ZCL -> atrybuty.
        dps, items = [], []
        if profile == 0x0000:                     # ZDO (zarzadzanie siecia) - tylko obecnosc
            reg.update(ieee, srcn, [], lqi=lqi, rssi=rssi)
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
        print("[start] ENGO ZigBee Bridge 1.0.9", file=sys.stderr)
        usb_check()
        run(cfg, frames_from_whsniff(cfg))


if __name__ == "__main__":
    main()
