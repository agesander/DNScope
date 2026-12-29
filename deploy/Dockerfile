# docker build -t domains-ips .
# docker run -d --name domains-ips -p 8000:8000 --restart unless-stopped domains-ips
FROM python:3.12-slim
WORKDIR /app
COPY server.py dnsclient.py ./
COPY static ./static
ENV DOMAINS_IPS_HOST=0.0.0.0 \
    DOMAINS_IPS_PORT=8000 \
    PYTHONUNBUFFERED=1
EXPOSE 8000
USER nobody
CMD ["python", "server.py"]
