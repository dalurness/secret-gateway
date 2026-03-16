Tool Gateway Design Specification

Purpose

The gateway is a secure credential injection HTTP proxy intended for use by autonomous agents. The gateway allows agents to interact with external APIs without ever receiving or observing secret values. Agents send normal HTTP requests through the gateway, but may embed template expressions that reference secrets. The gateway resolves these expressions, injects the credentials, validates the request, executes the HTTP call, sanitizes the response, and returns the result.

The gateway must ensure that secrets are never exposed to agents, while still allowing agents to define arbitrary integrations with external APIs.

The gateway does not store tool definitions. Tool logic and API integration definitions live entirely on the agent side. The gateway acts only as an execution layer.

Core Responsibilities

The gateway performs the following responsibilities:

secret storage and retrieval
OAuth token management
template evaluation and credential expansion
destination validation and SSRF protection
HTTP proxy forwarding
response sanitization
agent-based secret access control

The gateway should remain stateless with respect to tool definitions and request configurations. The only persistent state maintained by the gateway is secret storage and OAuth token storage.

Architecture Overview

Agent sends HTTP request to gateway.
Request may contain template expressions referencing secrets.
Gateway scans request for expressions.
Gateway resolves and replaces expressions with secret values.
Gateway validates the final destination URL.
Gateway executes the HTTP request to the destination service.
Gateway sanitizes the response before returning it to the agent.

Agents never see secret values during this process.

Template Expression Syntax

Secrets are referenced using template expressions surrounded by double braces.

{{ expression }}

Expressions are evaluated by the gateway before forwarding the request.

Example

Authorization: Bearer {{ github@secrets }}

Expressions may appear anywhere in:

headers
URL
query parameters
request body

Example request

POST https://api.github.com/repos/org/repo/issues

Authorization: Bearer {{ github@secrets }}
Content-Type: application/json

{
"title": "Agent generated issue"
}

The gateway replaces the expression before sending the request to the API.

Secret Reference Syntax

Secrets are referenced using the format

secret_name@secret_store

Example

github@secrets

This resolves to the stored secret named "github" from the secret store named "secrets".

Example usage

Authorization: Bearer {{ github@secrets }}

Transform Functions

Expressions may optionally include transform functions.

Example

{{ base64(github@secrets) }}

Functions are evaluated by the gateway during template expansion.

Supported functions for initial implementation

base64(value)

Encodes the value using Base64.

Example

Authorization: Basic {{ base64(github@secrets) }}

Additional transform functions may be added later.

Template Parsing Rules

Template expressions must use the syntax

{{ expression }}

Whitespace inside braces is allowed.

Example

{{ base64(github@secrets) }}

The parser must not allow arbitrary code execution. Only whitelisted functions and secret references are allowed.

Expressions must not allow dynamic evaluation, scripting, or arbitrary computation.

Allowed expression components

secret references
whitelisted transform functions
function nesting if implemented later

Disallowed constructs

eval
imports
file access
network access
arbitrary code execution

Secret Stores

Secrets are stored in secure storage managed by the gateway.

Example secret store

secrets

Example secret entries

github
openai
stripe

Agents reference secrets using the syntax

secret_name@store_name

Example

{{ openai@secrets }}

Agent Secret Access Control

Each agent has an allowlist of secrets it may access.

Example configuration

agent_id: research-agent

allowed_secrets:
github
openai

If an agent attempts to reference a secret that is not permitted, the gateway rejects the request.

Example

{{ stripe@secrets }}

If stripe is not allowed for that agent, the request is rejected.

OAuth Token Support

The gateway must support OAuth-based services.

OAuth tokens are stored in a dedicated token store.

Example usage

Authorization: Bearer {{ azure_graph@oauth }}

Gateway behavior

Retrieve access token
Check expiration
Refresh token if expired
Inject token into request

Agents never receive OAuth tokens.

Azure OAuth Support

Azure OAuth flows must be supported.

Typical endpoints

authorization endpoint

https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize

token endpoint

https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token

The gateway must support refresh tokens and automatic renewal of access tokens.

Agents interact with Azure services using standard Authorization headers referencing the OAuth store.

Destination Validation

Before executing any HTTP request, the gateway must validate the destination URL to prevent SSRF attacks.

Blocked destinations include

localhost
127.0.0.1
0.0.0.0

Private IPv4 ranges

10.0.0.0/8
172.16.0.0/12
192.168.0.0/16

Link local

169.254.0.0/16

IPv6 loopback and private ranges

::1
fc00::/7

The gateway must also block

file:// URLs
unix sockets

DNS resolution must be performed before execution to verify the resolved IP address is not in a restricted range.

Gateway Self Access Prevention

The gateway must block requests targeting its own address or internal services.

Agents must not be able to access the gateway itself through proxy forwarding.

Template Expansion Process

Upon receiving a request, the gateway performs the following steps

Parse request headers, URL, and body.
Scan for template expressions using {{ }} syntax.
For each expression
parse expression
resolve referenced secret
apply transform functions
replace template with evaluated value

After expansion, the gateway executes the final request.

HTTP Proxy Execution

After template expansion and validation, the gateway forwards the request to the target API using a standard HTTP client.

The request should preserve original headers and body except for template replacements.

Response Sanitization

Before returning responses to the agent, the gateway must sanitize sensitive headers.

Headers to remove

authorization
cookie
set-cookie
x-api-key

Additional credential-like headers may be added later.

This prevents APIs that echo headers from leaking credentials.

Logging Rules

Gateway logs must never include evaluated secrets.

Logs should contain original template expressions rather than expanded values.

Example safe log entry

Authorization: Bearer {{ github@secrets }}

Example unsafe log entry

Authorization: Bearer ghp_xxxxxxxxx

The gateway must ensure secrets never appear in logs.

Security Guarantees

Secrets are never returned to agents.
Secrets exist only inside the gateway during template expansion.
Agents cannot access internal networks through the proxy.
Agents cannot retrieve secrets via response reflection due to sanitization.
OAuth tokens are handled entirely inside the gateway.

Extensibility

The system should allow future extensions including

additional template transform functions
multiple secret stores
OpenAPI-driven agent tool generation
request tracing and metrics
additional response sanitization rules

The core gateway architecture should remain a stateless credential-aware proxy with template-based secret expansion.
