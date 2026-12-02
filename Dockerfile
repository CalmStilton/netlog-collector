FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin collector \
 && mkdir /state && chown collector /state

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY netlog_collector ./netlog_collector

USER collector
VOLUME /state
EXPOSE 9140

# Healthy when every enabled source has succeeded recently. If METRICS_PORT is
# changed or set to 0, override or disable this check.
HEALTHCHECK --interval=60s --timeout=5s --start-period=60s --retries=3 \
  CMD python -c "import os,sys,urllib.request as u; p=os.environ.get('METRICS_PORT','9140'); sys.exit(0 if u.urlopen('http://127.0.0.1:%s/healthz' % p, timeout=4).status == 200 else 1)"

CMD ["python", "-m", "netlog_collector"]
