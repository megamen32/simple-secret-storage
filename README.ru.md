# Simple Secret Storage

[English](README.md) · [简体中文](README.zh.md)

Вместо отправки секрета в чат откройте форму по запросу агента. В ответ на запрос агент получает ссылку и статус, без значения секрета.

```mermaid
flowchart LR
  A["Запрос агента"] --> B["Приватная форма"] --> C["Разрешённый получатель"]
```

## Установка

```sh
git clone https://github.com/megamen32/simple-secret-storage.git
cd simple-secret-storage
npm ci
npm run build
SSS_API_KEY="${SSS_API_KEY:?Set SSS_API_KEY first}" npm start
```

## Первый запуск

Нужны Node.js, npm и Git. До запуска задайте `SSS_API_KEY` в окружении сервера и настройте то же значение как Bearer-токен MCP-клиента. Подключитесь локально к `http://127.0.0.1:8743/mcp`.

Вызовите `ask_secret` с `{}`. В ответ придут `pending`, автоматически выбранное имя и `input_url`. Покажите адресату точную ссылку. Для проверки оставьте форму пустой. Введённые значения обрабатывает отдельный авторизованный получатель.

[Запросы человеку](docs/human-request.md) · [Пример работы с формой](test/secret-form.test.mjs) · [Справочник](docs/USAGE.md)
