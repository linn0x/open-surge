module net.opensurge/core

go 1.24.2

require (
	github.com/andybalholm/brotli v1.0.6
	github.com/anytls/sing-anytls v0.0.13
	github.com/dop251/goja v0.0.0-20250630131328-58d95d85e994
	github.com/gofrs/uuid/v5 v5.3.2
	github.com/noisysockets/netstack v0.9.0
	github.com/oschwald/maxminddb-golang/v2 v2.2.0
	github.com/robfig/cron/v3 v3.0.1
	github.com/sagernet/quic-go v0.52.0-beta.1
	github.com/sagernet/sing v0.7.7
	github.com/sagernet/sing-quic v0.5.3
	github.com/sagernet/sing-shadowsocks v0.2.9
	github.com/sagernet/sing-vmess v0.2.7
	golang.org/x/crypto v0.37.0
	golang.org/x/net v0.35.0
	gopkg.in/yaml.v3 v3.0.1
	lukechampine.com/blake3 v1.4.1
)

require (
	github.com/cloudflare/circl v1.3.7 // indirect
	github.com/dlclark/regexp2 v1.11.4 // indirect
	github.com/go-sourcemap/sourcemap v2.1.3+incompatible // indirect
	github.com/google/btree v1.1.2 // indirect
	github.com/google/pprof v0.0.0-20230207041349-798e818bf904 // indirect
	github.com/klauspost/compress v1.17.9 // indirect
	github.com/klauspost/cpuid/v2 v2.0.12 // indirect
	github.com/metacubex/utls v1.7.3 // indirect
	github.com/quic-go/qpack v0.5.1 // indirect
	golang.org/x/exp v0.0.0-20240904232852-e7e105dedf7e // indirect
	golang.org/x/mod v0.20.0 // indirect
	golang.org/x/sync v0.13.0 // indirect
	golang.org/x/sys v0.41.0 // indirect
	golang.org/x/text v0.24.0 // indirect
	golang.org/x/time v0.5.0 // indirect
	golang.org/x/tools v0.24.0 // indirect
)

replace github.com/sagernet/quic-go => ./third_party/quic-go
