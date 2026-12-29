# Развёртывание «Домены → IP-адреса» на другом хосте

Нужен только **Python 3.8+**, сторонние библиотеки не нужны. Интернет нужен лишь для DNS-запросов.

## Состав

| Файл | Назначение |
|---|---|
| `server.py` | веб-сервер и API |
| `dnsclient.py` | DNS-клиент (обычный DNS по UDP/TCP и DNS-over-HTTPS) |
| `static/index.html` | веб-интерфейс |
| `run.bat` / `run.sh` | запуск на Windows / Linux / macOS |
| `domains-ips.service` | служба systemd (Linux) |
| `Dockerfile`, `docker-compose.yml` | запуск в Docker |

## Параметры

| Параметр командной строки | Переменная окружения | По умолчанию |
|---|---|---|
| `--host` | `DOMAINS_IPS_HOST` | `127.0.0.1`: доступ только с этого компьютера. `0.0.0.0` открывает доступ из сети |
| `--port` | `DOMAINS_IPS_PORT` | `8000` |

## Windows

1. Установите Python 3 с https://www.python.org (отметьте «Add python.exe to PATH»).
2. Скопируйте папку на хост и запустите `run.bat`. Откройте http://127.0.0.1:8000.
3. Для доступа из сети запустите `run.bat 8000 0.0.0.0` и разрешите порт в брандмауэре (PowerShell от администратора):
   ```powershell
   New-NetFirewallRule -DisplayName "domains-ips" -Direction Inbound -Protocol TCP -LocalPort 8000 -Action Allow
   ```
4. Автозапуск: «Планировщик заданий» → задача «При запуске компьютера»:
   программа `python`, аргументы `server.py --host 0.0.0.0 --port 8000`, рабочая папка — папка приложения.

## Linux (systemd)

```sh
sudo mkdir -p /opt/domains-ips
sudo cp -r server.py dnsclient.py static /opt/domains-ips/
sudo cp domains-ips.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now domains-ips
systemctl status domains-ips        # проверить
journalctl -u domains-ips -f        # логи
```

Порт и адрес меняются в `Environment=` в файле службы. Затем выполните `sudo systemctl daemon-reload && sudo systemctl restart domains-ips`.

Быстрый запуск без службы: `chmod +x run.sh && ./run.sh 8000 0.0.0.0`.

## Docker

```sh
docker compose up -d            # или:
docker build -t domains-ips . && docker run -d -p 8000:8000 --restart unless-stopped domains-ips
```

В контейнере «локальный» резолвер — это DNS Docker, а не хоста. Если нужны внутренние зоны (`*.local`, корпоративный DNS), используйте `network_mode: host` (см. `docker-compose.yml`) или выберите в интерфейсе «Свой DNS-сервер».

## Обновление

Замените `server.py`, `dnsclient.py`, `static/index.html` и перезапустите приложение (`systemctl restart domains-ips` / `docker compose up -d --build`).

## Безопасность

- **Авторизации нет.** Не открывайте порт в интернет. Слушайте `127.0.0.1` или внутреннюю сеть.
  Если доступ всё же нужен снаружи, поставьте приложение за nginx с паролем:
  ```nginx
  server {
      listen 443 ssl;
      server_name dns-tool.example.ru;
      # ssl_certificate ...; ssl_certificate_key ...;
      auth_basic "domains-ips";
      auth_basic_user_file /etc/nginx/.htpasswd;     # htpasswd -c /etc/nginx/.htpasswd user
      location / { proxy_pass http://127.0.0.1:8000; }
  }
  ```
- DNS-запросы выполняет хост, на котором запущен сервер. Результат «локального» резолвера зависит от DNS-настроек этого хоста.
- Если сеть хоста перехватывает DNS (порт 53), интерфейс покажет предупреждение. Google и Cloudflare работают через DNS-over-HTTPS и этому не подвержены.

## Проверка

```sh
curl http://127.0.0.1:8000/api/resolvers
curl -X POST http://127.0.0.1:8000/api/resolve -H "Content-Type: application/json" \
     -d '{"domains":["example.com"],"resolver":"cloudflare"}'
```
