package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net.opensurge/core/internal/dhcp"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ss "github.com/sagernet/sing-shadowsocks"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
)

type CoreConfig struct {
	// A local launch setting. Profile and controller reloads cannot weaken it.
	udpProtection      string
	ResourceDNSHosts   []string `json:"resource-dns-hosts"`
	AlwaysRealIP       []string `json:"always-real-ip"`
	virtualDNSBypass   map[string]bool
	virtualDNS         *virtualDNSPool
	automatic          atomic.Pointer[automaticChoices]
	SnellServer        snellInbound              `json:"snell-server"`
	ManagedDevices     map[string]*managedDevice `json:"open-surge-devices"`
	DeviceServer       *managedDevice            `json:"open-surge-device-server"`
	Ponte              ponteSettings             `json:"ponte"`
	DHCP               dhcp.Policy               `json:"dhcp"`
	scriptHost         atomic.Pointer[scriptSession]
	dnsScriptMu        sync.Mutex
	scriptCache        map[string]scriptAnswer
	smart              *smartStore
	smartGroups        map[string]*smartGroup
	PortForwarding     []portForward `json:"port-forwarding"`
	byListener         map[string]portForward
	Scripts            map[string]*RuleScript `json:"rule-scripts"`
	ProxyTestURL       string                 `json:"proxy-test-url"`
	TestTimeout        float64                `json:"test-timeout"`
	MixedPort          int                    `json:"mixed-port"`
	BindAddress        string                 `json:"bind-address"`
	AllowLAN           bool                   `json:"allow-lan"`
	ExternalController string                 `json:"external-controller"`
	Secret             string                 `json:"secret"`
	Mode               string                 `json:"mode"`
	LogLevel           string                 `json:"log-level"`
	IPv6               *bool                  `json:"ipv6"`
	Rules              []string               `json:"rules"`
	InlineSets         map[string][]string    `json:"rule-sets"`
	ProfileDirectory   string                 `json:"profile-directory"`
	CountryDatabase    string                 `json:"geoip-country-database"`
	ASNDatabase        string                 `json:"geoip-asn-database"`
	geo                atomic.Pointer[geoDatabases]
	Proxies            []PolicyConfig    `json:"proxies"`
	Groups             []GroupConfig     `json:"proxy-groups"`
	Hosts              map[string]string `json:"hosts"`
	DNS                struct {
		Enable     bool     `json:"enable"`
		Nameserver []string `json:"nameserver"`
		Encrypted  []string `json:"encrypted-nameserver"`
		SkipVerify bool     `json:"skip-cert-verify"`
	} `json:"dns"`
	policies         map[string]PolicyConfig
	groupByName      map[string]GroupConfig
	compiled         []routeRule
	domainRuns       map[int]*domainRun
	extendedRules    bool
	mappings         []hostMapping
	resolvers        []*net.Resolver
	dnsCache         *dnsCache
	dnsFlight        flightGroup
	dnsClosers       []io.Closer
	h2Sessions       h2Pool
	snellSessions    snellPool
	advancedSessions advancedPool
	resources        map[string]*setResource
	published        atomic.Pointer[ruleSnapshot]
	retired          bool
	mu               sync.RWMutex
	health           map[string]map[string]time.Duration
}

type PolicyConfig struct {
	TFO                                                                                         bool              `json:"tfo,omitempty"`
	VMessAEAD                                                                                   *bool             `json:"vmess-aead,omitempty"`
	TestURL                                                                                     string            `json:"test-url,omitempty"`
	TestTimeout                                                                                 float64           `json:"test-timeout,omitempty"`
	IPVersion                                                                                   string            `json:"ip-version,omitempty"`
	HTTPTransportPath                                                                           string            `json:"http-transport-path"`
	HTTPTransportHost                                                                           string            `json:"http-transport-host"`
	HTTPTransportHeaders                                                                        map[string]string `json:"http-transport-headers"`
	XHTTPMode                                                                                   string            `json:"xhttp-mode"`
	TLSPin                                                                                      string            `json:"tls-cert-sha256"`
	Transport                                                                                   string            `json:"transport"`
	GRPCServiceName                                                                             string            `json:"grpc-service-name"`
	GRPCAuthority                                                                               string            `json:"grpc-authority"`
	GRPCMultiMode                                                                               bool              `json:"grpc-multi-mode"`
	RealityPublicKey                                                                            string            `json:"reality-public-key"`
	RealityShortID                                                                              string            `json:"reality-short-id"`
	RealitySpiderX                                                                              string            `json:"reality-spider-x"`
	ClientFingerprint                                                                           string            `json:"client-fingerprint"`
	PortHopping                                                                                 string            `json:"port-hopping,omitempty"`
	PortHoppingInterval                                                                         int               `json:"port-hopping-interval,omitempty"`
	SnellMode                                                                                   string            `json:"snell-mode"`
	Obfs                                                                                        string            `json:"obfs"`
	ObfsHost                                                                                    string            `json:"obfs-host"`
	ObfsURI                                                                                     string            `json:"obfs-uri"`
	UDPPort                                                                                     int               `json:"udp-port"`
	Reuse                                                                                       bool              `json:"reuse"`
	MaxStreams                                                                                  int               `json:"max-streams"`
	PrivateKey                                                                                  string            `json:"private-key-base64"`
	ServerFingerprint                                                                           string            `json:"server-fingerprint"`
	Name, Type, Server, Username, Password, SNI, ServerName, UUID, PSK, Token, Cipher, Up, Down string
	Port, Version, AlterID                                                                      int
	TLS, UDP                                                                                    bool
	ALPN                                                                                        []string
	DialerProxy                                                                                 string            `json:"dialer-proxy"`
	SkipCertVerify                                                                              bool              `json:"skip-cert-verify"`
	Flow                                                                                        string            `json:"flow"`
	WS                                                                                          bool              `json:"ws"`
	WSPath                                                                                      string            `json:"ws-path"`
	WSHeaders                                                                                   map[string]string `json:"ws-headers"`
	ssMethod                                                                                    ss.Method
	vmessClient                                                                                 *vmess.Client
	vlessClient                                                                                 *vless.Client
}
type GroupConfig struct {
	Priority            string `json:"policy-priority"`
	Evaluate            bool   `json:"evaluate-before-use"`
	Name, Type, URL     string
	Proxies             []string
	Interval, Tolerance int
	selectionMembers    map[string]struct{}
}
type hostMapping struct {
	script             string
	suffix             string
	wildcard           bool
	addrs              []netip.Addr
	resolvers          []*net.Resolver
	bootstrapResolvers []*net.Resolver
	serverSpec         string
}
type routeRule struct {
	asn                                    uint32
	expression                             *regexp.Regexp
	requiresResolve                        bool
	set                                    *setResource
	updateSeconds                          int64
	children                               []routeRule
	kind, label, value, normalized, policy string
	prefix                                 netip.Prefix
	firstPort, lastPort                    int
	noResolve                              bool
	dnsFailed                              bool
	extended                               bool
}

func loadConfig(path string) (*CoreConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseConfigInDir(data, filepath.Dir(path))
}

func parseConfig(data []byte) (*CoreConfig, error) {
	return parseConfigInDir(data, "")
}

func parseConfigInDir(data []byte, directory string) (*CoreConfig, error) {
	c := &CoreConfig{Mode: "rule", BindAddress: "127.0.0.1", health: make(map[string]map[string]time.Duration)}
	if err := json.Unmarshal(data, c); err != nil {
		return nil, err
	}
	if c.ProxyTestURL == "" {
		c.ProxyTestURL = "http://www.gstatic.com/generate_204"
	}
	if !validProbeURL(c.ProxyTestURL) || !validProbeSeconds(c.TestTimeout) {
		return nil, fmt.Errorf("invalid default probe URL or timeout")
	}
	policy, err := c.DHCP.Normalized()
	if err != nil {
		return nil, err
	}
	c.DHCP = policy
	if c.ProfileDirectory == "" {
		c.ProfileDirectory = directory
	}
	c.geo.Store(&geoDatabases{
		countryPath: c.CountryDatabase,
		country:     localGeoReader(c.ProfileDirectory, c.CountryDatabase, "Country", false),
		asn:         localGeoReader(c.ProfileDirectory, c.ASNDatabase, "ASN", false),
	})
	c.resources = make(map[string]*setResource)
	if c.MixedPort < 1 || c.MixedPort > 65535 {
		return nil, fmt.Errorf("invalid mixed-port: %d", c.MixedPort)
	}
	if c.BindAddress != "127.0.0.1" && c.BindAddress != "::1" && c.BindAddress != "localhost" || c.AllowLAN {
		return nil, fmt.Errorf("only loopback listeners are supported")
	}
	if c.ExternalController != "" {
		host, p, err := net.SplitHostPort(c.ExternalController)
		port, portErr := strconv.Atoi(p)
		ip := net.ParseIP(host)
		if err != nil || portErr != nil || port < 1 || port > 65535 || ip == nil || !ip.IsLoopback() || c.Secret == "" {
			return nil, fmt.Errorf("controller requires a loopback address, port and secret")
		}
		if port == c.MixedPort {
			return nil, fmt.Errorf("controller and mixed-port must differ")
		}
	}
	if !slices.Contains([]string{"direct", "global", "rule"}, c.Mode) {
		return nil, fmt.Errorf("invalid outbound mode %q", c.Mode)
	}
	if err := c.compileDNS(); err != nil {
		return nil, err
	}
	defined := map[string]bool{
		"DIRECT": true, "REJECT": true, "REJECT-TINYGIF": true, "REJECT-DROP": true, "REJECT-NO-DROP": true, "GLOBAL": true,
	}
	c.policies = make(map[string]PolicyConfig)
	c.groupByName = make(map[string]GroupConfig)
	c.smart, _ = openSmart("")
	c.smartGroups = map[string]*smartGroup{}
	for i := range c.Proxies {
		p := c.Proxies[i]
		if p.Name == "" || defined[p.Name] || devicePolicy(p.Name) {
			return nil, fmt.Errorf("invalid or duplicate policy %q", p.Name)
		}
		if p.Server == "" || strings.ContainsAny(p.Server, "\r\n\t /") || p.Port < 1 || p.Port > 65535 {
			return nil, fmt.Errorf("%s: invalid proxy endpoint", p.Name)
		}
		if (p.TestURL != "" && !validProbeURL(p.TestURL)) || !validProbeSeconds(p.TestTimeout) {
			return nil, fmt.Errorf("%s: invalid test-url or test-timeout", p.Name)
		}
		if err := compileOutbound(&p); err != nil {
			return nil, fmt.Errorf("%s: %w", p.Name, err)
		}
		c.Proxies[i] = p
		defined[p.Name] = true
		c.policies[p.Name] = p
	}
	for _, g := range c.Groups {
		if g.Name == "" || defined[g.Name] || devicePolicy(g.Name) {
			return nil, fmt.Errorf("invalid or duplicate policy group %q", g.Name)
		}
		if len(g.Proxies) == 0 || !slices.Contains([]string{"select", "url-test", "fallback", "load-balance", "smart"}, g.Type) {
			return nil, fmt.Errorf("%s: invalid group type or members", g.Name)
		}
		if g.Interval < 0 || g.Interval > 31536000 || g.Tolerance < 0 || g.Tolerance > 3600000 {
			return nil, fmt.Errorf("%s: invalid interval or tolerance", g.Name)
		}
		if g.Type == "smart" {
			sg, err := compileSmart(g, c.policies)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", g.Name, err)
			}
			c.smartGroups[g.Name] = sg
			g.Interval = 300
		} else if g.Priority != "" || g.Evaluate {
			return nil, fmt.Errorf("smart-only parameters on group %s", g.Name)
		}
		if g.Type != "select" {
			if g.URL == "" {
				g.URL = c.ProxyTestURL
			}
			if !validProbeURL(g.URL) {
				return nil, fmt.Errorf("%s: invalid test URL", g.Name)
			}
			if g.Interval == 0 {
				g.Interval = 600
			}
		}
		defined[g.Name] = true
		if g.Type == "select" && len(g.Proxies) > 16 {
			g.selectionMembers = make(map[string]struct{}, len(g.Proxies))
			for _, member := range g.Proxies {
				g.selectionMembers[member] = struct{}{}
			}
		}
		c.groupByName[g.Name] = g
	}
	state := map[string]int{}
	var visit func(string) error
	visit = func(n string) error {
		if devicePolicy(n) {
			return nil
		}
		if !defined[n] || n == "GLOBAL" {
			return fmt.Errorf("unknown member or underlying policy %q", n)
		}
		if state[n] == 1 {
			return fmt.Errorf("policy dependency cycle at %s", n)
		}
		if state[n] == 2 {
			return nil
		}
		state[n] = 1
		for _, child := range c.groupByName[n].Proxies {
			if err := visit(child); err != nil {
				return err
			}
		}
		if child := c.policies[n].DialerProxy; child != "" {
			if err := visit(child); err != nil {
				return err
			}
		}
		state[n] = 2
		return nil
	}
	for name := range defined {
		if name != "GLOBAL" {
			if err := visit(name); err != nil {
				return nil, err
			}
		}
	}
	if err := c.compileScripts(); err != nil {
		return nil, err
	}
	if err := c.validateSnellServer(); err != nil {
		return nil, err
	}
	if err := c.compileForwards(defined); err != nil {
		return nil, err
	}
	if err := c.compilePonte(defined); err != nil {
		return nil, err
	}
	if err := c.compileDevices(); err != nil {
		return nil, err
	}
	for i, line := range c.Rules {
		r, err := compileRule(line)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
		if (!defined[r.policy] && !devicePolicy(r.policy)) || r.policy == "GLOBAL" {
			return nil, fmt.Errorf("rule %d: unknown policy %s", i+1, r.policy)
		}
		if err := c.geo.Load().prepare(r); err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
		if err := c.bindRuleSets(&r, nil); err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
		c.compiled = append(c.compiled, r)
		c.extendedRules = c.extendedRules || r.usesExtendedHost()
	}
	if len(c.compiled) == 0 || c.compiled[len(c.compiled)-1].kind != "MATCH" {
		return nil, fmt.Errorf("rules must end with MATCH")
	}
	c.domainRuns = indexDomainRuns(c.compiled)
	initial := make(map[*setResource]*setIndex, len(c.resources))
	for _, resource := range c.resources {
		initial[resource] = resource.current.Load()
	}
	c.storeRuleSnapshot(initial)
	c.prepareVirtualDNSBypass()
	return c, nil
}
