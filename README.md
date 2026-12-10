# moodle-mcp

Generic, read-only Moodle Model Context Protocol (MCP) server written in Rust, supporting:

- **Local `stdio`** (`agy` CLI, Claude Code, Claude Desktop, Codex) — 11 tools including local resource downloads
- **Remote Stateless Streamable HTTP** (`claude.ai` Web, Claude Android/iOS, `agy` HTTP) — 10 read-only tools with OAuth 2.1 + PKCE (`S256`) and Static Bearer authentication
- **Cloudflare Workers WASM** (`crates/moodle-mcp-worker`) — 24/7 free HTTPS endpoint backed by Cloudflare KV (`OAUTH_STORE`)

## Workspace Structure

- `crates/moodle-core`: Transport-independent Moodle REST logic, HTML sanitizer, MCP JSON-RPC 2.0 protocol core, and OAuth 2.1 + PKCE state machine.
- `crates/moodle-mcp-cli`: Native binary (`moodle-mcp`) for Termux/Android, Linux, and macOS (`ureq` + `rustls`/`webpki-roots`, `tiny_http`).
- `crates/moodle-mcp-worker`: Cloudflare Workers WASM entrypoint (`workers-rs` + `KvOAuthStore`).

## Obtaining Your Moodle Token

`moodle-mcp` authenticates with a **Moodle mobile web service** token (`moodle_mobile_app`).

> **Note:** Do **not** use the RSS feed security key (`Flux RSS` / `RSS key`) from Security Keys — Moodle's REST API rejects RSS keys with `invalidtoken`.

How you obtain the token depends on your Moodle version and login method:

### Method 1: Security Keys Page (Moodle 4.3 and earlier, or sites showing mobile keys)

1. Log in to your Moodle site in a browser and open:
   `https://<your-moodle>/user/managetoken.php`
   *(Profile → Preferences → Security keys)*
2. Look for the row labeled **`Moodle mobile web service`** and copy its 32-character hex key.
   - If that row does not exist yet, sign in once with the official Moodle Mobile app (or open Method 3's `launch.php` URL), then refresh `user/managetoken.php`.

### Method 2: Moodle Mobile QR Login (when enabled on your profile)

1. On a desktop browser (or **Desktop site** mode on mobile), open `https://<your-moodle>/user/profile.php` and check the **Mobile app** section for a QR code.
2. Decode the QR code to get a one-time URL of the form `moodlemobile://https://<your-moodle>?qrlogin=<KEY>&userid=<ID>`.
3. Exchange it for a token via Moodle's official `tool_mobile_get_tokens_for_qr_login` endpoint:
   ```bash
   python3 - 'https://<your-moodle>' '<MOODLEMOBILE_QR_URL>' <<'PY'
   import json, sys, urllib.parse, urllib.request
   from pathlib import Path

   base, qr_url = sys.argv[1].rstrip("/"), sys.argv[2]
   q = urllib.parse.parse_qs(urllib.parse.urlparse(qr_url).query)
   payload = json.dumps([{
       "index": 0,
       "methodname": "tool_mobile_get_tokens_for_qr_login",
       "args": {"qrloginkey": q["qrlogin"][0], "userid": int(q["userid"][0])},
   }]).encode()
   req = urllib.request.Request(
       f"{base}/lib/ajax/service-nologin.php?info=tool_mobile_get_tokens_for_qr_login",
       data=payload,
       headers={"Content-Type": "application/json"},
   )
   with urllib.request.urlopen(req, timeout=15) as r:
       res = json.loads(r.read())[0]
   if res.get("error"):
       raise SystemExit(res.get("exception", {}).get("message", res))
   dest = Path.home() / ".config/moodle-mcp/token"
   dest.parent.mkdir(parents=True, exist_ok=True)
   dest.parent.chmod(0o700)
   dest.write_text(res["data"]["token"].strip() + "\n", encoding="utf-8")
   dest.chmod(0o600)
   print(f"Saved token to {dest}")
   PY
   ```

### Method 3: SSO / Moodle 4.4+ & 5.x (when Security Keys hides mobile tokens)

Newer Moodle versions hide `Moodle mobile web service` tokens from `user/managetoken.php` for security. You can obtain your own token through Moodle's official mobile SSO launch endpoint while logged in:

**On a desktop browser:**
1. Log in to Moodle (including SSO/MFA).
2. Open DevTools (`F12`) → **Network** tab → enable **Preserve log**.
3. Open:
   `https://<your-moodle>/admin/tool/mobile/launch.php?service=moodle_mobile_app&passport=12345`
4. Select the `launch.php` entry and copy the `Location` response header:
   `moodlemobile://token=<BASE64>`
5. Decode `<BASE64>` — it has the format `<signature>:::<TOKEN>:::<privatetoken>`. Save the middle `<TOKEN>` field:
   ```bash
   python3 - '<BASE64>' <<'PY'
   import base64, sys
   from pathlib import Path

   raw = sys.argv[1]
   raw += "=" * ((-len(raw)) % 4)
   parts = base64.b64decode(raw).decode("utf-8").split(":::")
   if len(parts) < 2 or not parts[1].strip():
       raise SystemExit("unexpected token payload")
   dest = Path.home() / ".config/moodle-mcp/token"
   dest.parent.mkdir(parents=True, exist_ok=True)
   dest.parent.chmod(0o700)
   dest.write_text(parts[1].strip() + "\n", encoding="utf-8")
   dest.chmod(0o600)
   print(f"Saved token to {dest}")
   PY
   ```

**On Android without a PC (using Chrome `chrome://net-export`):**
1. Open a new tab in Android Chrome at `chrome://net-export`, select **Include cookies and credentials**, and tap **Start Logging to Disk**.
2. In your logged-in Moodle tab, open `https://<your-moodle>/admin/tool/mobile/launch.php?service=moodle_mobile_app&passport=12345`.
3. Return to `chrome://net-export`, tap **Stop Logging**, export the `.json` log to your local directory, extract the `moodlemobile://token=<BASE64>` entry (same `:::` base64 format as above), and **immediately delete the net-export log file** because it contains browser session cookies.

### Token Security & Expiration

- Keep the local token file at mode `0600` inside your private home directory (`moodle-mcp` refuses group/world-readable files). Never commit tokens to Git.
- Moodle mobile tokens expire according to your institution's Moodle policy (commonly ~12 weeks of inactivity). When expired (`invalidtoken`), obtain a new token and update `~/.config/moodle-mcp/token` (and for Cloudflare Workers, run `tr -d '\r\n' < ~/.config/moodle-mcp/token | wrangler secret put MOODLE_TOKEN`).

## Local Setup (Termux / Linux / macOS)

1. Build and install the binary:

```bash
cargo build --release -p moodle-mcp-cli
mkdir -p ~/.local/bin
cp target/release/moodle-mcp ~/.local/bin/moodle-mcp
chmod 700 ~/.local/bin/moodle-mcp
```

2. Save your Moodle mobile web service token with `0600` permissions (if not already saved by one of the scripts above):

```bash
mkdir -p ~/.config/moodle-mcp && chmod 700 ~/.config/moodle-mcp
printf '%s\n' '<YOUR_MOODLE_TOKEN>' > ~/.config/moodle-mcp/token
chmod 600 ~/.config/moodle-mcp/token
```

3. Register in `agy` CLI:

```bash
agy mcp add \
  --env MOODLE_URL=https://moodle.example.edu \
  --env MOODLE_TOKEN_FILE="$HOME/.config/moodle-mcp/token" \
  moodle -- "$HOME/.local/bin/moodle-mcp"
```

4. Register in Claude Code:

```bash
claude mcp add moodle \
  -e MOODLE_URL=https://moodle.example.edu \
  -e MOODLE_TOKEN_FILE="$HOME/.config/moodle-mcp/token" \
  -- "$HOME/.local/bin/moodle-mcp"
```

5. Register in Claude Desktop (`claude_desktop_config.json`):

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
