# moodle-mcp

Generic, read-only Moodle Model Context Protocol (MCP) server written in Rust, supporting:

- **Local `stdio`** (`agy` CLI, Claude Code, Claude Desktop, Codex) — 11 tools including local resource downloads
- **Remote Stateless Streamable HTTP** (`claude.ai` Web, Claude Android/iOS, `agy` HTTP) — 10 read-only tools with OAuth 2.1 + PKCE (`S256`) and Static Bearer authentication
- **Cloudflare Workers WASM** (`crates/moodle-mcp-worker`) — 24/7 free HTTPS endpoint backed by Cloudflare KV (`OAUTH_STORE`)

## Workspace Structure

- `crates/moodle-core`: Transport-independent Moodle REST logic, HTML sanitizer, MCP JSON-RPC 2.0 protocol core, and OAuth 2.1 + PKCE state machine.
- `crates/moodle-mcp-cli`: Native binary (`moodle-mcp`) for Termux/Android, Linux, and macOS (`ureq` + `rustls`/`webpki-roots`, `tiny_http`).
- `crates/moodle-mcp-worker`: Cloudflare Workers WASM entrypoint (`workers-rs` + `KvOAuthStore`).

## Local Setup (Termux / Linux / macOS)

1. Save your Moodle mobile web service token with `0600` permissions:

```bash
mkdir -p ~/.config/moodle-mcp && chmod 700 ~/.config/moodle-mcp
printf '%s\n' '<YOUR_MOODLE_TOKEN>' > ~/.config/moodle-mcp/token
chmod 600 ~/.config/moodle-mcp/token
```

2. Register in `agy` CLI:

```bash
agy mcp add \
  --env MOODLE_URL=https://moodle.example.edu \
  --env MOODLE_TOKEN_FILE="$HOME/.config/moodle-mcp/token" \
  moodle -- "$HOME/.local/bin/moodle-mcp"
```

3. Register in Claude Code:

```bash
claude mcp add moodle \
  -e MOODLE_URL=https://moodle.example.edu \
  -e MOODLE_TOKEN_FILE="$HOME/.config/moodle-mcp/token" \
  -- "$HOME/.local/bin/moodle-mcp"
```

4. Register in Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "moodle": {
      "command": "/path/to/moodle-mcp",
      "env": {
        "MOODLE_URL": "https://moodle.example.edu",
        "MOODLE_TOKEN_FILE": "/path/to/.config/moodle-mcp/token"
      }
    }
  }
}
```

## Cloudflare Workers Deployment (for `claude.ai` Web & Android App)

From `crates/moodle-mcp-worker` (on a machine with `wrangler` or via GitHub Actions):

1. Copy `wrangler.toml.example` to `wrangler.toml`, create the KV namespace, and paste its `id` into `wrangler.toml`:
   ```bash
   cp wrangler.toml.example wrangler.toml
   wrangler kv namespace create OAUTH_STORE
   ```
2. Set `MOODLE_URL` in `wrangler.toml` (`MCP_PUBLIC_URL` is optional and inferred from the incoming HTTPS Worker origin if omitted).
3. Set secrets:
   ```bash
   wrangler secret put MOODLE_TOKEN
   wrangler secret put MCP_OAUTH_PASSWORD
   wrangler secret put MCP_OAUTH_SIGNING_KEY   # >= 32 random chars
   # Optional static bearer for agy/CLI HTTP:
   wrangler secret put MCP_AUTH_TOKEN
   ```
4. Deploy:
   ```bash
   wrangler deploy
   ```
5. In `claude.ai` Web → **Settings → Connectors → Add Custom Connector**, enter `https://<your-worker>.workers.dev/mcp` and approve with your `MCP_OAUTH_PASSWORD`. The connector automatically syncs to the Claude Android app.
