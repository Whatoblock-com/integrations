FROM python:3.12-alpine
ENV CONNECTOR_TYPE=INTERNAL_ENRICHMENT
ENV PYTHONDONTWRITEBYTECODE=1

COPY src /opt/opencti-connector-whatoblock

# hadolint ignore=DL3003
RUN apk --no-cache upgrade && \
    apk --no-cache add build-base libffi-dev && \
    cd /opt/opencti-connector-whatoblock && \
    pip3 install --no-cache-dir -r requirements.txt && \
    apk del build-base libffi-dev

COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh

# Run as an unprivileged user: the connector only reads its code and opens
# outbound connections
RUN adduser -D -H -s /sbin/nologin connector
USER connector

ENTRYPOINT ["/entrypoint.sh"]
