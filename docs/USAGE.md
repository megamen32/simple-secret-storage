# Simple Secret Storage: MCP tools

## MCP tools

The MCP server identifies itself as `simple-secret-storage`. Existing client
configuration aliases such as `AskSecret` remain valid; all harnesses use the
same SSS backend.

| Tool             | Parameters                                                | What it returns                                                                                                                  |
| ---------------- | --------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `ask_secret` | `name?`, `request_id?` | `pending` with a one-time browser input URL, or `ready`; never a secret value or download URL. |
| `list_secret_run_profiles` | — | Configured consumer profile names only; never executable paths or arguments. |
| `ask_secret_run` | `name`, `profile` | Runs an exact configured profile with the secret on stdin; no value in the result, arguments or environment. |
| `register_agent` | `agent_id`, `public_key` (age1...), `label?`              | Confirmation. Persists the public key in `~/.sss/agents.json`.                                                                   |
| `get_secret`     | `name?`, `request_id?`, `agent_id?`                                     | If pending → returns `/i/<token>` URL for the user to submit the value. If ready → returns `/d/<token>` URL (age if `agent_id`, else base64) with pipe-usage hint. Omit `name` to get an automatic one; `request_id` (UUID) correlates retries. |
| `list_secrets`   | —                                                         | Names + metadata (no values).                                                                                                    |
| `delete_secret`  | `name`                                                    | Confirmation.                                                                                                                    |
| `rename_secret` | `name`, `new_name` | Renames the stored entry without reading or returning its value. |
