# Snell and device interoperability

## Snell reference peers

| Open Surge role | Peer | Successful loopback checks |
| --- | --- | --- |
| v4 client | Official snell-server 4.1.1, Linux arm64 | TCP and UDP-over-TCP with plain Snell and HTTP obfs |
| v5 client | Official snell-server 5.0.1, Linux arm64 | TCP and UDP-over-TCP with plain Snell and HTTP obfs, plus a live end-to-end QUIC handshake and 6,000-byte bidirectional stream via UDP QUIC Proxy Mode |
| v6 client | Official snell-server 6.0.0, macOS arm64 | TCP and UDP for default, unshaped and unsafe-raw modes |
| v1 server | Native v1 client | TCP forwarding and half-close |
| v6 server | Independent adapter processes on each end using sing-snell | TCP forwarding, half-close and UDP in default mode |

The incoming v6 peer test exercises the published library on both ends. A licensed Surge Mac/iOS client against the new listener remains a separate acceptance check. The v6 listener forwards through the running core's loopback SOCKS5 port. Its request log therefore identifies the local adapter connection. Listener or PSK changes take effect on restart. Outbound TCP `reuse=true` uses one persistent helper per active direct-carrier Snell v4–v6 policy. Three successive streams reused one physical socket with each listed official server and obfs/mode combination. Four overlapping streams used four carriers. The tests retire the configuration while all four streams are open, reject subsequent acquisitions, complete the existing exchanges, and wait for worker exit. Reuse with `underlying-proxy`, legacy v2 always-on reuse, and HTTP/TLS obfs for v1–v3 remain unsupported.

The fixture starts ephemeral local servers from paths supplied by the operator. It uses disposable PSKs and echo targets, and stops each reference server. Get the appropriate release directly from the vendor. [Snell release notes and downloads](https://kb.nssurge.com/surge-knowledge-base/release-notes/snell)

Run from the repository root on the same OS and architecture as the reference peer. Versions 4 and 5 were checked inside a Linux container with networking disabled except for loopback. The paths for the server and helper must be absolute.

```sh
work=$(mktemp -d)
(cd SnellAdapter && go build -o "$work/snell-adapter" .)
(cd NativeCore && OPEN_SURGE_SNELL_REFERENCE=/path/to/vendor/snell-server \
  OPEN_SURGE_SNELL_VERSION=6 OPEN_SURGE_SNELL_HELPER="$work/snell-adapter" \
  go test -race -count=1 -run 'TestSnellOfficialServer|TestSnellInbound' -v)
```

## Ponte and self-managed devices

A local device name produces a DIRECT policy. Its reserved `.sgponte` hostname connects to loopback. The native `[Ponte]` section preserves client/server relay-policy references. Remote devices can be reached through an explicitly configured listener on the original, signed-in Surge Mac app. Surge holds the device registrations and keys, authorizes access and selects the Vector channel. [Ponte manual](https://manual.nssurge.com/features/ponte.html) · [Vendor connection guide](https://kb.nssurge.com/surge-knowledge-base/guidelines/ponte)

### Original Surge bridge

Complete the Ponte wizard and register or accept the peer in the original Surge app. Select an existing HTTP or SOCKS5 listener from its settings. Choose different listening ports for Open Surge and Surge. In Open Surge, add the listener as an HTTP or SOCKS5 policy on a literal loopback IP. If the listener requires proxy credentials, supply them on that policy. Open **Device Connectivity → Remote .sgponte hostnames** and select the policy, or use this profile section. [Original Surge listener options](https://manual.nssurge.com/profile/general.html)

```ini
[Proxy]
Original Surge = socks5, 127.0.0.1, 6153, udp-relay=true

[Open Surge Ponte Bridge]
hostname-proxy = Original Surge
```

The bridge checks for overlap with Open Surge’s mixed proxy, controller, Snell server, device server, TCP port forwards and running HTTP debugger. A separate original listener may use the same port on a non-overlapping address. Hostname or wildcard binds on a conflicting port require an unambiguous address before activation. A rejected reload preserves the prior configuration.

A client sends `HomeMac.sgponte:8080` to Open Surge's HTTP CONNECT or SOCKS5 listener. Open Surge forwards the hostname intact to the selected original Surge input and delegates DNS and device selection to Surge. SOCKS5 supports TCP and UDP when both listeners allow UDP. HTTP CONNECT supports TCP. A plain DNS query outside the proxy cannot resolve the remote name through this bridge. Without the original listener or authorization, the proxy request fails.

For general `DEVICE:<name>` egress, assign a **dedicated** original Surge listener port for each authorized device and configure an `IN-PORT` rule above competing rules in that app's **rule-based mode**. Standard HTTP CONNECT and SOCKS5 send only the destination. Correct remote-device selection for these general destinations depends on that original Surge rule remaining active. A broken or changed owner-side rule can route traffic according to the original client's other policies. [Source and port rules](https://manual.nssurge.com/rules/source-and-port.html)

```ini
# Original Surge example. Preserve existing listeners and unrelated rules.
[General]
socks5-listen = 127.0.0.1:6153, 127.0.0.1:16153
[Rule]
IN-PORT,16153,DEVICE:HomeMac
FINAL,DIRECT
```

```ini
# Open Surge example
[Proxy]
Original Surge = socks5, 127.0.0.1, 6153, udp-relay=true
Via HomeMac = socks5, 127.0.0.1, 16153, udp-relay=true
[Open Surge Ponte Bridge]
hostname-proxy = Original Surge
DEVICE:HomeMac = Via HomeMac
[Rule]
DOMAIN,private.home,DEVICE:HomeMac
FINAL,DIRECT
```

The checked-in `TestPonteOriginalBridgeForwarding` uses private mock proxy listeners with separate destinations. It verifies HTTP CONNECT, SOCKS5 TCP and UDP, hostname preservation and refusal of unknown or unavailable peers. The installed original Surge Mac 6.12.0 listener accepted SOCKS5 method negotiation on loopback. The official offline `surge-cli --check` returned `OK` for the example original profile. The live handshake sent no destination or device name. A real iCloud peer transfer still requires an owned or explicitly shared second device. The bridge does not independently register, discover, share or host original Ponte devices.

### Self-managed TLS peers

For self-managed TCP peers, assign a private CA, valid server and client certificates, and an endpoint explicitly. PEM file paths are relative to the profile directory or absolute. Protect the private keys as normal TLS credentials. An existing listener reads the active profile's trust settings on each handshake and request. An address change requires a core restart.

Example server profile section:

```ini
[Open Surge Device Server]
listen = 127.0.0.1:7443
ca-file = client-ca.pem
cert-file = server-chain.pem
key-file = server.key
```

Example client profile section and route:

```ini
[Open Surge Devices]
home = 127.0.0.1:7443, server-name=home.test, ca-file=server-ca.pem, cert-file=client-chain.pem, key-file=client.key

[Rule]
DOMAIN,private.test,DEVICE:home
FINAL,DIRECT
```

The configured name home.opensurge-device connects to loopback on the authenticated peer. An explicit DEVICE:home policy sends its original destination through the peer. The server applies its own routing rules to each CONNECT. The example binds loopback for local testing. A connection between different networks requires a reachable configured server endpoint.

```sh
(cd NativeCore && go test -race -count=1 -run 'Test(SelfManagedDeviceTwoProcesses|DeviceAdmissionRejectsStaleHandshake|Ponte)' -v)
swift test --filter TransportProfileTests
```

The two-process regression creates a temporary CA and separate client/server identities and runs two independent cores on ephemeral loopback ports. It checks both addressing paths, half-close and rejection of missing client certificates. The stale-authorization regression rotates profiles while the outbound dial is pending and verifies rejection before tunnel publication.
