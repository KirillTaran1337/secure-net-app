FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 app
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY server ./server
COPY netproto ./netproto
RUN chown -R app:app /app
USER app
EXPOSE 8443
# сертифікати генеруються при першому запуску, якщо їх не змонтовано ззовні
CMD ["sh", "-c", "[ -f server/certs/server.crt ] || bash server/scripts/gencerts.sh; exec python -m server.run_server --host 0.0.0.0 --port 8443"]
