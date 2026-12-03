ARG BUILD_FROM
FROM ${BUILD_FROM}

# Zaleznosci: python + kryptografia (gotowy pakiet, bez kompilacji) + whsniff do CC2531
RUN apk add --no-cache \
      python3 py3-pip py3-cryptography jq coreutils \
      git build-base libusb-dev libusb \
    && python3 -m pip install --no-cache-dir --break-system-packages paho-mqtt \
    && git clone --depth 1 https://github.com/homewsn/whsniff.git /tmp/whsniff \
    && make -C /tmp/whsniff \
    && make -C /tmp/whsniff install \
    && rm -rf /tmp/whsniff \
    && apk del git build-base

COPY engo_bridge.py /app/engo_bridge.py
COPY run.sh /run.sh
RUN chmod a+x /run.sh

CMD [ "/run.sh" ]
