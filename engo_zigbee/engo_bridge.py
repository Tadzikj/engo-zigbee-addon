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


def decrypt_nwk(m, key):
    """Dla ramki 802.15.4 Data z zaszyfrowana warstwa NWK zwraca
    (dst_short, src_short, src_ieee_hex, plaintext_APS) lub None."""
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
            j += 8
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
        return dstn, srcn, src_ieee[::-1].hex(), pt
    except Exception:
        return None


def parse_aps(pt):
    """Z odszyfrowanego APS zwraca (cluster, src_ep, zcl_payload) lub None (tylko ramki danych)."""
    if len(pt) < 8:
        return None
    afc = pt[0]
    if (afc & 0x3) != 0:   # tylko APS data
        return None
    cluster = pt[2] | (pt[3] << 8)
    src_ep = pt[6]
    return cluster, src_ep, pt[8:]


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

    def name_for(self, ieee):
        return self.cfg["devices"].get(fmt_ieee(ieee))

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

    def update(self, ieee, srcn, dps, lqi=None, rssi=None):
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
                    "name": f"{dev['name']} {s['label']}",
                    "unique_id": uid,
                    "state_topic": state_topic,
                    "value_template": "{{ value_json.%s }}" % key,
                    "device": {
                        "identifiers": [f"engo_{node}"],
                        "name": dev["name"],
                        "manufacturer": "ENGO/Tuya",
                        "model": "ZigBee TS0601",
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
 .grid{padding:16px;display:grid;grid-template-columns:repeat(auto-fill,minmax(310px,1fr));gap:14px}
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
 details{padding:0 14px 12px}
 summary{font-size:11px;color:var(--mut);cursor:pointer;user-select:none}
 details pre{font-size:11px;background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:8px;overflow:auto;margin:8px 0 0}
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
function render(){
 const q=(document.getElementById('q').value||'').toLowerCase();
 const g=document.getElementById('grid'); g.innerHTML='';
 for(const d of DATA.devices){
  if(q && !(d.name.toLowerCase().includes(q)||d.ieee.includes(q)||(d.type||'').includes(q)))continue;
  const s=d.sensors||{};
  const temp=s.temperature, set=s.setpoint||s.setpoint_alt;
  let rows='';
  for(const k in s){
   if(['temperature','setpoint','setpoint_alt'].includes(k))continue;
   rows+=`<div class="row"><span class="k">${s[k].label}</span><span class="v">${s[k].value}${s[k].unit||''}</span></div>`;
  }
  const big = (temp||set)? `<div class="big">
     <div class="b"><div class="v">${temp?temp.value+'°':'—'}</div><div class="l">temp. bieżąca</div></div>
     <div class="b"><div class="v">${set?set.value+'°':'—'}</div><div class="l">nastawa</div></div></div>`:'';
  g.innerHTML+=`<div class="card">
    <div class="chead">
      <div class="ic">${ICON[d.type]||'❓'}</div>
      <div><div class="nm">${d.name}</div><div class="mt">${d.ieee} · ${d.short}</div></div>
      <div class="sig"><div class="bars">${bars(d.lqi)}</div><div class="sigtxt">${d.lqi!=null?('LQI '+d.lqi):''}${d.rssi!=null?(' · '+d.rssi+'dBm'):''}</div></div>
    </div>
    ${big}
    <div class="exp">${rows||'<div class="row"><span class="k">brak dodatkowych parametrów w tym oknie</span></div>'}</div>
    <details><summary>surowe DP</summary><pre>${JSON.stringify(d.raw_dps,null,1)}</pre></details>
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
  render();
 }catch(e){console.error(e);}
}
tick(); setInterval(tick,3000);
</script></body></html>"""


def make_handler(registry):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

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
    srv = ThreadingHTTPServer((cfg["web_host"], int(cfg["web_port"])), make_handler(reg))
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
        r = decrypt_nwk(m, key)
        if not r:
            continue
        dstn, srcn, ieee, pt = r
        ap = parse_aps(pt)
        if not ap:
            continue   # bez sensownego APS - pomijamy (odfiltrowuje obce/uszkodzone)
        cluster, src_ep, zcl = ap
        reg.frames_decrypted += 1
        reg.last_decrypt_ok = time.time()
        # Auto-wykrywanie: rejestrujemy KAZDE urzadzenie widziane w sieci bramki,
        # a dla klastra Tuya (0xEF00) dokladamy odczyty czujnikow (DP).
        dps = parse_tuya_dps(zcl) if cluster == 0xEF00 else []
        dps = dps or []
        reg.update(ieee, srcn, dps, lqi=lqi, rssi=rssi)
        if dps:   # publikuj do HA tylko gdy sa realne odczyty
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
        print("[start] ENGO ZigBee Bridge 1.0.7", file=sys.stderr)
        usb_check()
        run(cfg, frames_from_whsniff(cfg))


if __name__ == "__main__":
    main()
