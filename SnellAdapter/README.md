# Snell adapter

The optional GPL-3.0-or-later helper uses SagerNet's [sing-snell](https://github.com/SagerNet/sing-snell) protocol library and the [OpenSnell](https://github.com/missuo/opensnell) v1.0.4 UDP envelope encoder for v5 QUIC Proxy Mode. It runs separately for Snell v4–v6 client flows or as the authenticated v6 listener. The application gives it connected local sockets. It reads its configuration and PSK through an inherited pipe. The core resolves the proxy endpoint and opens the connection through the selected underlying policy.

The bundle includes the helper's corresponding source and vendored dependencies in Resources/snell-adapter-source.tar.gz. Extract that archive and run the command below with Go 1.24.2 or newer to build the helper independently.

```sh
go build -mod=vendor -trimpath -ldflags="-s -w" -o snell-adapter .
```

Set OPEN_SURGE_SNELL_ADAPTER=0 when running scripts/build.sh to omit the helper. Legacy Snell v1–v3 use the native core.

The helper supports ordinary TCP and UDP-over-TCP for v4, v5 and v6, HTTP obfs for v4 and v5, and the three v6 modes. Snell v5 QUIC flows relay over UDP. With `reuse=true`, each direct-carrier v4–v6 policy keeps a worker for successive TCP streams. It requests physical connections to its configured server through a private Unix socket. The core retires the worker after the final flow on profile change or after 30 seconds of inactivity. Chained carrier policies currently require `reuse=false`.
