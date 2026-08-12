# Message Need — запуск в Docker

Файлы `index.html` и `api.php` — это твои исходные `index-3.html` и `api-1.php`,
переименованные (без изменений внутри). Всё остальное — обвязка для Docker.

## Запуск

1. Установи Docker Desktop (если ещё нет): https://www.docker.com/products/docker-desktop/
2. Открой терминал в папке с этими файлами
3. Выполни:

```bash
docker compose up -d --build
```

4. Открой в браузере: **http://localhost:8080**

## Что где хранится

- `./data/data.db` — база SQLite (аккаунты, сообщения) — сохраняется на диске,
  не пропадает при перезапуске контейнера
- `./uploads/` — загруженные фото/видео/файлы/аватарки — тоже сохраняется

## Остановить

```bash
docker compose down
```

Данные (`./data`, `./uploads`) останутся на диске — при следующем `docker compose up`
всё будет на месте.

## Полный сброс (удалить всех пользователей и файлы)

```bash
docker compose down
rm -rf ./data ./uploads
docker compose up -d --build
```

## Если нужен другой порт

В `docker-compose.yml` поменяй `"8080:80"` на, например, `"3000:80"`,
тогда сайт будет на http://localhost:3000
