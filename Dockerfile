# Мастерская «Паяльник» — образ клиентского портала.
# Сервер работает на стандартной библиотеке Python, поэтому зависимости не ставятся.
FROM python:3.12-slim

# Логи уходят в поток сразу; кириллица в сообщениях сервера выводится как есть.
ENV PYTHONUNBUFFERED=1 \
    LANG=C.UTF-8

WORKDIR /app

# Сервер работает не от root. Папка базы принадлежит этому пользователю:
# именованный том при первом подключении получает те же права.
RUN groupadd --gid 10001 portal \
    && useradd --uid 10001 --gid portal --home-dir /app --no-create-home portal \
    && mkdir -p /app/data \
    && chown portal:portal /app/data

# Только файлы портала; .dockerignore не пропускает в сборку базу, .env и документацию.
COPY index.html styles.css script.js __selftest.html __selftest_portal.html server.py ./

USER portal

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/', timeout=3)"]

# В контейнере сервер ждёт подключения на всех адресах; наружу Compose открывает
# только 127.0.0.1:8000. Проверки Host и Origin на сервере остаются прежними.
CMD ["python", "server.py", "--host", "0.0.0.0", "--port", "8000", "--no-browser"]
