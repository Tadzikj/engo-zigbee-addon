# ENGO ZigBee Bridge — dodatek (add-on) do Home Assistant

Pasywny podsłuch termostatów **ENGO / Tuya ZigBee** przez sniffer **CC2531**.
Odszyfrowuje ruch kluczem sieci i:
- pokazuje **pulpit urządzeń w panelu bocznym HA** (kafelki w stylu zigbee2mqtt),
- tworzy **czujniki w Home Assistant** (przez MQTT, automatyczne wykrywanie encji).

**Nie łączy się z bramką i niczego nie zmienia.** ENGO i aplikacja ENGO działają dalej.

---

## Instalacja (dodatek lokalny)
1. W Home Assistant miej dodatek **Samba share** albo **Advanced SSH & Web Terminal** (żeby wgrać pliki).
2. Skopiuj folder **`engo_zigbee`** do katalogu **`/addons/`** w HA
   (przez Sambę: udział `addons`; przez SSH: `/addons/engo_zigbee`).
3. W HA: **Ustawienia → Dodatki → Sklep z dodatkami**, prawy górny róg **⋮ → Sprawdź aktualizacje**.
4. Na dole pojawi się sekcja **Local add-ons** → **ENGO ZigBee Bridge** → **Zainstaluj**.
   (Pierwsza instalacja chwilę trwa — buduje się obraz z whsniff.)
5. Włóż sniffer **CC2531** do portu USB Raspberry/serwera HA.
6. Włącz **Start**, a najlepiej też **Uruchom przy starcie** i **Watchdog**.
7. Kliknij **OTWÓRZ INTERFEJS WWW** (albo ikonę 🌡️ w pasku bocznym) — zobaczysz urządzenia.

## Konfiguracja (zakładka „Konfiguracja” dodatku)
- **channel** — kanał ZigBee (Twoja bramka: **15**). Tu zmieniasz kanał podsłuchu.
- **network_key** — klucz sieci (32 znaki hex). **Nie jest wpisany w repozytorium** – wpisz go tutaj
  (bez klucza dodatek się nie uruchomi). Jeśli odczyty znikną → patrz niżej.

## Nazwy urządzeń (od 1.0.8, od 1.0.10 jak w zigbee2mqtt)
Jedna nazwa wszędzie: kafelek = temat MQTT `engo/<nazwa>` = nazwa urządzenia w HA.
Domyślnie nazwą jest adres, np. `0xa49e69fffe490ffb` (temat `engo/0xa49e69fffe490ffb`).
Na kafelku kliknij **✎** – okno „Zmień nazwę urządzenia”: **Przyjazna nazwa** i pole
**Aktualizuj ID encji Home Assistant**:
- bez zaznaczenia – zmienia się nazwa urządzenia w HA i temat MQTT, ID encji zostają;
- z zaznaczeniem – encje urządzenia są usuwane z HA i tworzone od nowa z ID z nowej nazwy
  (np. `sensor.salon_temperature`); usuwa to też stare, niepotrzebne encje. Historia zostaje pod
  starymi ID, obszar urządzenia i karty pulpitu trzeba poprawić.

Nazwa musi być unikalna. Pusta nazwa = powrót do nazwy z `device_names` / domyślnej.
Od 1.0.10 lista urządzeń i ostatnie odczyty zapisują się w `/data/devices.json` (co 60 s) –
restart dodatku ich nie kasuje.

## Rozszerzone wykrywanie (od 1.1.0)
- **Sieć: adresy urządzeń widziane w ruchu** (rozwijana sekcja nad kafelkami, licznik w nagłówku):
  każdy adres z ruchu sieci – nadawca, adresat, router przekazujący ramkę, router na trasie
  (source route, Route Record), sąsiad routera (Link Status) – także urządzeń, których ramek sniffer
  nie słyszy. „bez IEEE” = adres, dla którego pełny adres urządzenia nie jest jeszcze znany.
- Pełne adresy IEEE także z ZDO: ogłoszenie urządzenia (Device Announce), odpowiedzi adresowe,
  tablica sąsiadów; adres krótki zmieniony po ponownym dołączeniu jest aktualizowany.
- Na kafelku „przez …” – router, od którego sniffer słyszy ramki urządzenia.
- **📱 przy wartości** – polecenie z aplikacji ENGO (np. nowa nastawa) usłyszane od bramki;
  termostat jeszcze nie potwierdził. Raport termostatu zastępuje je zwykłą wartością.
- Dziennik `[stan]`: adresy w sieci, ramki przez routery, polecenia z aplikacji, ramki APS
  szyfrowane kluczem łącza (tych nie da się odczytać kluczem sieci).

## 🧪 Test odbioru (1.2.0-beta1, wersja testowa)
Sekcja na pulpicie nad kafelkami:
- **ACK bez ramki** – bramka / router potwierdził ramkę, której sniffer nie usłyszał (ile ginie).
- **Nadajniki** – dla każdego nadajnika (ostatni skok radiowy): ramki, utracone (luki w numerach MAC),
  powtórzenia, RSSI średnie / min / maks. **Urządzenia** – luki w numerach NWK nadawcy (orientacyjnie).
- **CRC zły / odzyskane przez MIC** – opcja `crc_recover` (domyślnie wł.): ramka z błędną sumą CRC
  jest przyjmowana tylko, gdy przejdzie sprawdzenie MIC (dane nieuszkodzone); nagłówek radiowy takiej
  ramki nie jest używany (bez RSSI, ostatni skok z adresu w nagłówku bezpieczeństwa).
- **Klucz ZigBeeAlliance09** – opcja `aps_known_keys` (domyślnie wł.): przy parowaniu urządzenia bramka
  przesyła klucz sieci zaszyfrowany publicznym kluczem; dodatek go odczytuje i zapisuje w
  `/data/keys_found.json` (bez wypisywania). Gdy bramka zmieni klucz – nowy jest używany od razu
  i w dzienniku pojawia się `[klucz] … NOWY`.
- **Pomiar porównawczy** – nazwa + czas (5–60 min) → ▶ Start; wynik zapisywany i porównywany
  z innymi (np. „przy HA”, „przedłużacz 1 m”, „Wi‑Fi kanał 11”).
- **⬇ Nagranie (pcap)** – ostatnie ok. 40 000 ramek (Wireshark: FCS format TI CC24xx).
- Na kafelku: **odczyt … temu** (ostatni odczyt parametrów; w podpowiedzi odstępy między odczytami).

## Listwa ENGO ECB62-ZB (od 1.1.2)
Raporty listwy (klaster Tuya 0xEF00) dekodowane wg mapy DP z zigbee2mqtt
(`zigbee-herdsman-converters`, `src/devices/engo.ts`): DP 1–6 grzanie stref bezprzewodowych,
101 pompa, 102 kocioł, 103/104 strefy przewodowe A/B, 105–110 połączenie regulatora strefy 1–6,
111–118 nazwy stref, 119 opóźnienie wyłączenia pompy, 120 napięcie (÷10).
Listwę rozpoznaje producent `_TZE200_oahqgdig` / `_TZE200_zaabefnt` (gdy sniffer usłyszy klaster
Basic) albo układ DP (strefy 5/6 i 105–110 jako bool, nazwy stref jako tekst). Kafelek 🎛️,
w HA czujniki binarne „grzanie” (klasa heat) i „regulator połączony” (connectivity).
Stany pojawią się dopiero, gdy sniffer usłyszy raport listwy.

## Urządzenia tymczasowe (od 1.1.1)
Gdy pełny adres IEEE nadawcy nie jest jeszcze znany, kafelek ma adres tymczasowy
`0x0000000000ff<adres krótki>`. Takie urządzenie **nie jest wysyłane do HA/MQTT**. Gdy adres
zostanie poznany, odczyty i nadana nazwa przechodzą na właściwe urządzenie (w nazwie adres
tymczasowy zamieniany na prawdziwy), a tematy MQTT i encje tymczasowego są usuwane.
Encje z adresem `engo_00_00_00_00_00_ff_…` pozostawione przez wersje < 1.1.1 są usuwane
automatycznie po starcie (historia w HA zostaje).

## Co słyszy sniffer
Sniffer odbiera tylko to, co **nadano w jego zasięgu radiowym**. Ramki z dalszych urządzeń są
odczytane, jeśli przekazuje je router w zasięgu sniffera (od 1.0.8 przypisywane właściwemu nadawcy).
Ramki sprawdzane są sumą MIC – dane odszyfrowane złym kluczem są odrzucane.

## Diagnostyka w dzienniku (od 1.0.5)
- `[usb] …` przy starcie – czy kontener widzi CC2531 z firmware sniffera (0451:16ae).
- `[stan] ramki … | CRC OK … | odszyfr. … | urzadzen …` co 60 s:
  ramki = 0 → problem z USB/whsniff; ramki są, odszyfr. = 0 → zły klucz albo kanał.
- `[mqtt] polaczenie … OK/BLAD` – czy czujniki mogą trafić do HA.
- **pan_id** — identyfikator sieci (filtr), u Ciebie `0x55da`.
- **mqtt_enabled** — `true` = czujniki wchodzą do HA (wymaga dodatku **Mosquitto broker** + integracji MQTT).
- **device_names** — lista `ieee → nazwa pokoju`. Po pierwszym uruchomieniu zobacz na pulpicie,
  który adres ma jaką temperaturę, i wpisz właściwe nazwy pokoi.

Po zmianie konfiguracji kliknij **Zapisz** i **Restart** dodatku.

## Tematy MQTT (od 1.0.11, jak w zigbee2mqtt)
- `engo/bridge/state` – `{"state":"online"}` / `"offline"` (most działa / zatrzymany – LWT),
- `engo/bridge/info` – wersja, kanał, PAN, ustawienia; `engo/bridge/devices` – lista urządzeń
  (`ieee_address`, `friendly_name`, `network_address`, typ, model),
- `engo/<nazwa>` – stan urządzenia (JSON, z `linkquality`),
- `engo/<nazwa>/availability` – `{"state":"online"}` / `"offline"`: offline, gdy przez
  **availability_timeout** minut (domyślnie 60, 0 = wyłączone) sniffer nic od urządzenia nie usłyszał.
  Encje w HA są wtedy „niedostępne”.

Nazwę możesz nadać jak w zigbee2mqtt, np. `Łazienka_(0xa49e69fffe490ffb)`. Nazwa `bridge` jest zarezerwowana.

## Czujniki w Home Assistant
Przy `mqtt_enabled: true` każdy termostat pojawi się jako **urządzenie** z czujnikami:
temperatura bieżąca (°C), nastawa, tryb, włącznik oraz pozostałe punkty danych (DP).
Gotowe do wykresów, kart i automatyzacji.

## Dostęp do sniffera USB
Dodatek ma `usb: true` i `full_access: true`, żeby whsniff (libusb) widział CC2531.
Jeśli wolisz nie dawać pełnego dostępu, możesz spróbować usunąć `full_access` w `config.yaml`
i zostawić samo `usb: true` — przy części systemów wystarczy.

## Gdy odczyty znikną (rotacja klucza)
Bramki Tuya potrafią co jakiś czas zmienić klucz sieci. Pulpit pokaże wtedy ostrzeżenie.
Wtedy złap ponownie jedno **parowanie** (TI Packet Sniffer, kanał 15), wyciągnij nowy klucz
i wklej go w pole **network_key**, potem **Restart**.

## Uwaga sprzętowa
CC2531 musi mieć wgrany **firmware sniffera** (ten, który już masz). To nie jest firmware
koordynatora — tu dongiel tylko słucha.
