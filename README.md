# fatcat-mqtt

A lightweight MQTT broker based on [mochi-mqtt/server](https://github.com/mochi-mqtt/server).

- **Protocols**: MQTT v3.1, v3.1.1 and v5.
- **Auth**: anonymous or username/password (TOML config).
- **Transport**: TCP, TLS (with optional mTLS), WebSocket.
- **Configuration**: a single TOML file.

## Build

```sh
go build -o fatcat-mqtt ./cmd/fatcat-mqtt
```

## Run

```sh
./fatcat-mqtt --config config.toml
```

The default path is `config.toml` in the working directory.

## Configuration

See [`config.example.toml`](config.example.toml) for a full reference. Quick example:

```toml
[[listeners]]
id      = "tcp-plain"
address = ":1883"

[[listeners]]
id      = "tcp-tls"
address = ":8883"
  [listeners.tls]
  cert_file = "certs/server.crt"
  key_file  = "certs/server.key"

[auth]
mode = "password"

[[auth.users]]
username = "alice"
password = "s3cret"
```

### Auth Modes

| `auth.mode`  | Behavior                                                        |
|--------------|-----------------------------------------------------------------|
| `anonymous`  | All clients are accepted without credentials.                   |
| `password`   | Connections require a valid `username` / `password` pair.       |

ACL is optional. Without an ACL entry, an authenticated user has access to all
topics. Use `[[auth.acl]]` to define per-user filters with
`0=deny`, `1=read-only`, `2=write-only`, `3=read+write`.

### TLS

Each listener can have a `[listeners.tls]` block. `cert_file` and `key_file`
are required. For mTLS, additionally set `client_ca_file` and
`require_client_cert = true`.

Self-signed test certificates can be generated like this:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout certs/server.key -out certs/server.crt \
  -subj "/CN=localhost"
```

## Smoke Test

```sh
# Anonymous config
mosquitto_sub -h localhost -p 1883 -t test &
mosquitto_pub -h localhost -p 1883 -t test -m hello

# Check v5
mosquitto_sub -h localhost -p 1883 -t test -V mqttv5
```
