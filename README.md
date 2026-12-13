# Simple Secret Storage

[Русский](README.ru.md) · [简体中文](README.zh.md)

Let an agent request a private input form instead of asking you to paste a secret into chat. The form request returns a link and status, not the secret.

```mermaid
flowchart LR
  A["Agent request"] --> B["Private form"] --> C["Authorized consumer"]
```

## Install

```sh
git clone https://github.com/megamen32/simple-secret-storage.git
cd simple-secret-storage
npm ci
npm run build
SSS_API_KEY="${SSS_API_KEY:?Set SSS_API_KEY first}" npm start
```

## First use

Use Node.js, npm and Git. Before starting, provision `SSS_API_KEY` in the server environment and configure the same value as the MCP client’s bearer credential. Connect locally to `http://127.0.0.1:8743/mcp`.

Call `ask_secret` with `{}`. Expect `pending`, an automatic name and `input_url`. Show the exact link to the intended user. For this check leave the form empty. A separate authorized consumer handles submitted values.

[Human requests](docs/human-request.md) · [Form integration example](test/secret-form.test.mjs) · [Reference](docs/USAGE.md)
