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

## Nazwy urządzeń (od 1.0.8)
Na kafelku kliknij **✎** obok nazwy, wpisz nazwę i **Zapisz** (Enter). Nazwa zapisuje się w dodatku
(przetrwa restart) i trafia do HA. Pusta nazwa = powrót do nazwy z `device_names` / domyślnej.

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
