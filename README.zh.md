# Simple Secret Storage

[English](README.md) · [Русский](README.ru.md)

让代理请求专用输入表单，无需把密钥粘贴到聊天中。表单请求只返回链接和状态，不返回密钥。

```mermaid
flowchart LR
  A["代理请求"] --> B["专用表单"] --> C["已授权的使用方"]
```

## 安装

```sh
git clone https://github.com/megamen32/simple-secret-storage.git
cd simple-secret-storage
npm ci
npm run build
SSS_API_KEY="${SSS_API_KEY:?Set SSS_API_KEY first}" npm start
```

## 首次使用

需要 Node.js、npm 和 Git。启动前在服务器环境中设置 `SSS_API_KEY`，并在 MCP 客户端中将相同的值配置为 Bearer 令牌。本地连接地址为 `http://127.0.0.1:8743/mcp`。

用 `{}` 调用 `ask_secret`。应返回 `pending`、自动生成的名称和 `input_url`。向指定用户展示原始链接。验证时请留空表单。提交的值由另行授权的使用方处理。

[人工请求](docs/human-request.md) · [表单集成示例](test/secret-form.test.mjs) · [参考手册](docs/USAGE.md)
