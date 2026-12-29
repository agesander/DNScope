#!/bin/sh
# Запуск на Linux/macOS. Параметры: ./run.sh [порт] [адрес]
#   ./run.sh               -> http://127.0.0.1:8000 (только с этого компьютера)
#   ./run.sh 8080 0.0.0.0  -> доступ из сети на порту 8080
cd "$(dirname "$0")" || exit 1
PORT="${1:-${DOMAINS_IPS_PORT:-8000}}"
HOST="${2:-${DOMAINS_IPS_HOST:-127.0.0.1}}"
exec python3 server.py --host "$HOST" --port "$PORT"
