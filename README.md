# secretgate — Agent Secret Gateway

A secure HTTP proxy that allows autonomous agents to interact with external APIs without ever receiving or observing secret values.

## How It Works

Agents send HTTP requests to the gateway using JSON envelopes with template expressions referencing secrets. The gateway resolves those expressions, injects credentials, validates the destination, forwards the request, and returns a sanitized response. Secrets never leave the gateway process.

```
Agent → JSON envelope with {{ secret@store }} → secretgate → External API
                                                     ↓
Agent ← Sanitized response (no secrets) ← secretgate ←
```

## Quick Start

```bash
# Build
go build -o secretgate .

# Start the daemon (auto-creates config on first run)
./secretgate serve &

# Store a secret
./secretgate set github_token ghp_xxxxxxxxxxxx

# List secrets
./secretgate list
```

## Agent Integration Examples

### Python

```python
import requests

resp = requests.post("http://localhost:8080/proxy", json={
    "method": "GET",
    "url": "https://api.github.com/user",
    "headers": {
        "Authorization": "Bearer {{ github_token@secrets }}",
        "Accept": "application/json"
    }
}, headers={"X-Agent-ID": "my-agent"})

data = resp.json()
print(f"Status: {data['status']}")
print(f"Body: {data['body']}")
```

### Go

```go
package main

import (
    "bytes"
    "encoding/json"
    "fmt"
    "net/http"
)

func main() {
    payload := map[string]interface{}{
        "method": "POST",
        "url":    "https://api.openai.com/v1/chat/completions",
        "headers": map[string]string{
            "Authorization": "Bearer {{ openai_key@secrets }}",
            "Content-Type":  "application/json",
        },
        "body": `{"model":"gpt-4","messages":[{"role":"user","content":"Hello"}]}`,
    }

    data, _ := json.Marshal(payload)
    req, _ := http.NewRequest("POST", "http://localhost:8080/proxy", bytes.NewReader(data))
    req.Header.Set("Content-Type", "application/json")
    req.Header.Set("X-Agent-ID", "my-agent")

    resp, err := http.DefaultClient.Do(req)
    if err != nil {
        panic(err)
    }
    defer resp.Body.Close()

    var result map[string]interface{}
    json.NewDecoder(resp.Body).Decode(&result)
    fmt.Printf("Status: %v\nBody: %v\n", result["status"], result["body"])
}
```

### Bash / curl

```bash
curl -s -X POST http://localhost:8080/proxy \
  -H "Content-Type: application/json" \
  -H "X-Agent-ID: my-agent" \
  -d '{
    "method": "GET",
    "url": "https://api.github.com/user",
    "headers": {
      "Authorization": "Bearer {{ github_token@secrets }}"
    }
  }' | jq .
```

## Template Expressions

Reference secrets in any part of the request envelope:

```
{{ secret_name@store_name }}
{{ base64(secret_name@store_name) }}
{{ trim(secret_name@store_name) }}
{{ upper(secret_name@store_name) }}
{{ lower(secret_name@store_name) }}
```

## Configuration

Default config path: `~/.config/secretgate/config.toml`

```toml
[server]
proxy_addr  = "127.0.0.1:8080"
admin_addr  = "127.0.0.1:8081"
admin_token = "{{env:SECRETGATE_ADMIN_TOKEN}}"
log_level   = "warn"

[[stores]]
name     = "secrets"
backend  = "local"
path     = "~/.config/secretgate/secrets.enc"
key_path = "~/.config/secretgate/key"
```

## Per-Agent Access Control

Define agent permissions in `~/.config/secretgate/agents.toml`:

```toml
[[agents]]
id = "research-agent"
allowed_secrets = ["github_token@secrets", "openai_key@secrets"]
allowed_oauth = ["azure_graph"]

[[agents]]
id = "ops-agent"
allowed_secrets = ["*@secrets"]
allowed_oauth = []
```

## CLI Reference

```bash
secretgate serve                          # Start daemon
secretgate set KEY VALUE [--store NAME]   # Set secret
secretgate get KEY [--store NAME]         # Get secret (disabled by default)
secretgate list [--store NAME] [--all]    # List keys
secretgate delete KEY [--store NAME]      # Delete secret
secretgate stores                         # List stores
secretgate agents list                    # List agents
secretgate agents show AGENT_ID           # Show agent
secretgate agents add AGENT_ID --allow KEY@STORE
secretgate agents update AGENT_ID --allow KEY@STORE
secretgate agents remove AGENT_ID         # Remove agent
secretgate rotate-key [--store NAME]      # Rotate encryption key
secretgate export [--store NAME]          # Export to tar.gz (stdout)
secretgate import ARCHIVE.tar.gz          # Import from archive
secretgate status                         # Daemon status
secretgate version                        # Print version
```

## Security Model

- Secrets exist in plaintext only inside the gateway process during template expansion
- Secrets never appear in logs, responses, or error messages
- SSRF protection blocks private IPs, loopback, and link-local addresses (with DNS resolution)
- Response headers containing credentials are stripped before delivery
- Per-agent ACLs constrain which secrets each agent may reference
- Encryption: ChaCha20-Poly1305 (XChaCha20) for local store

## Installation (systemd)

```bash
go build -o secretgate .
sudo ./install.sh ./secretgate
sudo systemctl start secretgate
```
