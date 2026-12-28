# Simple Secret Storage

[English](README.md) · [Русский](README.ru.md)

不要把机密粘贴到聊天里：让智能体请求一个私密表单。表单请求只返回链接和状态，不返回机密本身。完整说明、威胁模型和 nginx 配置见 [README.md](README.md)（英文）。

```mermaid
flowchart LR
  A["智能体请求"] --> B["私密表单"] --> C["授权的接收方"]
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

需要 Node.js、npm 和 Git。启动前，在服务器环境中设置 `SSS_API_KEY`，并把同一个值配置为 MCP 客户端的 Bearer 凭据。在本机连接 `http://127.0.0.1:8743/mcp`。

> **注意。** `SSS_API_KEY` 可使用所有 MCP 工具，包括 `get_secret` 和 `delete_secret`，即整个保管库。只把它交给被授权完全访问的客户端，或使用独立的测试保管库。如果密钥已交给不可信的客户端，请更换它。

用 `{}` 调用 `ask_secret`。预期返回 `pending`、自动生成的名称和 `input_url`。把原样的链接展示给目标用户。此次检查请保持表单为空。提交的值由单独的授权接收方处理。

形如 `http://127.0.0.1:…` 的链接只能在服务器本机的浏览器中打开。若要让用户在自己的设备上打开表单，请把 `SSS_SERVER_URL` 设为公开的 HTTPS 地址并配置反向代理（示例见 `nginx/`，不要记录带令牌的路径）。在索要真实机密之前，先从接收方的网络检查该表单。

[向人请求](docs/human-request.md) · [表单示例](test/secret-form.test.mjs) · [参考](docs/USAGE.md)
