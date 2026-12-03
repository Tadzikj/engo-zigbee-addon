#!/usr/bin/with-contenv bashio
# Start dodatku ENGO ZigBee Bridge: buduje config.json z opcji HA i uruchamia aplikacje.
set -e

OPT=/data/options.json
CFG=/tmp/config.json

CHANNEL=$(bashio::config 'channel')
NETKEY=$(bashio::config 'network_key')
PANID=$(bashio::config 'pan_id')
AVAIL=$(bashio::config 'availability_timeout' 60)
# v1.2.0: diagnostyka odbioru (beta)
CRCREC=true; bashio::config.false 'crc_recover' && CRCREC=false
APSKEYS=true; bashio::config.false 'aps_known_keys' && APSKEYS=false

# Klucz sieci: tylko z zakladki Konfiguracja (32 znaki hex, spacje dozwolone)
NETKEY=$(echo "$NETKEY" | tr -d ' :')
if ! echo "$NETKEY" | grep -Eq '^[0-9a-fA-F]{32}$'; then
  bashio::log.fatal "Brak lub bledny klucz sieci (network_key). Wpisz 32 znaki hex w zakladce Konfiguracja dodatku, zapisz i uruchom ponownie."
  exit 1
fi

# Mapa urzadzen: lista {ieee,name} -> obiekt {ieee: name}
DEVICES=$(jq -c '[.device_names[]? | {(.ieee): .name}] | add // {}' "$OPT")

# MQTT - jesli wlaczone, bierz dane z uslugi MQTT w HA (dodatek Mosquitto)
MQTT_ENABLED=false
MQTT_HOST="core-mosquitto"
MQTT_PORT=1883
MQTT_USER=""
MQTT_PASS=""
if bashio::config.true 'mqtt_enabled'; then
  MQTT_ENABLED=true
  if bashio::services.available 'mqtt'; then
    MQTT_HOST=$(bashio::services 'mqtt' 'host')
    MQTT_PORT=$(bashio::services 'mqtt' 'port')
    MQTT_USER=$(bashio::services 'mqtt' 'username')
    MQTT_PASS=$(bashio::services 'mqtt' 'password')
    bashio::log.info "MQTT z HA: ${MQTT_HOST}:${MQTT_PORT}"
  else
    bashio::log.warning "MQTT wlaczony, ale usluga MQTT niedostepna. Zainstaluj i skonfiguruj dodatek Mosquitto."
  fi
fi

jq -n \
  --argjson channel "$CHANNEL" \
  --arg key "$NETKEY" \
  --arg pan "$PANID" \
  --argjson devices "$DEVICES" \
  --arg men "$MQTT_ENABLED" \
  --arg mh "$MQTT_HOST" \
  --argjson mp "$MQTT_PORT" \
  --arg mu "$MQTT_USER" \
  --arg mpw "$MQTT_PASS" \
  --argjson avail "${AVAIL:-60}" \
  --argjson crcrec "$CRCREC" \
  --argjson apskeys "$APSKEYS" \
  '{
     channel: $channel,
     network_key: $key,
     pan_id: $pan,
     whsniff_path: "whsniff",
     web_host: "0.0.0.0",
     web_port: 8777,
     mqtt: {
       enabled: ($men == "true"),
       host: $mh, port: $mp, username: $mu, password: $mpw,
       base_topic: "engo", discovery_prefix: "homeassistant"
     },
     devices: $devices,
     availability_timeout: $avail,
     crc_recover: $crcrec,
     aps_known_keys: $apskeys
   }' > "$CFG"

bashio::log.info "Kanal ZigBee: ${CHANNEL} | PAN: ${PANID}"
bashio::log.info "Start mostka ENGO ZigBee..."
exec python3 /app/engo_bridge.py --config "$CFG"
