package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

type subscriptionProvider struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Interval int    `json:"interval,omitempty"`
}

type subscriptionResult struct {
	Lines                  []string               `json:"lines"`
	Warnings               []string               `json:"warnings"`
	Providers              []subscriptionProvider `json:"providers,omitempty"`
	used                   map[string]int
	reportedClientSettings bool
}

func convertSubscription(input io.Reader, output io.Writer) error {
	const limit = 32 << 20
	raw, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil {
		return err
	}
	if len(raw) > limit {
		return errors.New("subscription exceeds 32 MiB")
	}
	if !utf8.Valid(raw) {
		return errors.New("subscription must be UTF-8 text")
	}
	text := strings.TrimSpace(strings.TrimPrefix(string(raw), "\ufeff"))
	text = unwrapLinkSubscription(text)
	result := subscriptionResult{Lines: []string{}, Warnings: []string{}, used: map[string]int{}}
	// Links can contain colons and look like valid YAML scalars. Check their
	// format first, without rewriting the contents of structured documents.
	structured := false
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		structured = strings.HasPrefix(line, "{") || strings.HasPrefix(line, "[") || strings.HasPrefix(line, "-") ||
			strings.Contains(line, ": ") && !strings.Contains(line, "=") && !strings.Contains(line, "://") || strings.HasSuffix(line, ":")
		break
	}
	var nodes []map[string]any
	var warnings []string
	var recognized bool
	if !structured {
		nodes, warnings, recognized = decodeLinkSubscription(text)
	}
	if recognized {
		result.Warnings = append(result.Warnings, warnings...)
		for _, node := range nodes {
			result.add(node, "clash")
		}
	} else {
		doc, err := subscriptionDocument(text)
		if err != nil {
			return err
		}
		switch root := doc.(type) {
		case []any:
			result.addList(root, "auto")
		case map[string]any:
			if err := result.addDocument(root); err != nil {
				return err
			}

		default:
			return errors.New("unrecognized subscription format")
		}
	}
	return json.NewEncoder(output).Encode(result)
}

// JSON permits supplementary characters as two UTF-16 escapes. yaml.v3
// handles literal UTF-8 but rejects even a valid escaped pair. Match escaped
// backslashes first to keep literal text such as "\\ud83d\\udc3c" intact.
var jsonSurrogateEscape = regexp.MustCompile(`\\\\|\\u[dD][89aAbB][[:xdigit:]]{2}\\u[dD][c-fC-F][[:xdigit:]]{2}`)

func subscriptionDocument(text string) (any, error) {
	// yaml.v3 also parses JSON and flow-style Clash files. Preserve the scalar
	// spelling of credentials even when YAML would infer a number or timestamp.
	if (strings.Contains(text, `\ud`) || strings.Contains(text, `\uD`)) && json.Valid([]byte(text)) {
		text = jsonSurrogateEscape.ReplaceAllStringFunc(text, func(match string) string {
			if len(match) == 2 {
				return match
			}
			high, _ := strconv.ParseUint(match[2:6], 16, 16)
			low, _ := strconv.ParseUint(match[8:12], 16, 16)
			return string(utf16.DecodeRune(rune(high), rune(low)))
		})
	}
	decoder := yaml.NewDecoder(strings.NewReader(text))
	var doc, extra yaml.Node
	if err := decoder.Decode(&doc); err != nil {
		return nil, errors.New("invalid JSON or YAML subscription")
	}
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("expected one subscription document")
	}
	// yaml.v3 limits excessive alias ratios. Bound absolute expansion as well:
	// even a legal merge/alias graph can otherwise replicate a large profile.
	visits, mapComparisons := 0, int64(0)
	var check func(*yaml.Node, int) error
	check = func(n *yaml.Node, depth int) error {
		visits++
		if visits > 1_000_000 || depth > 128 {
			return errors.New("subscription YAML nesting or alias expansion exceeds the limit")
		}
		switch n.Kind {
		case yaml.AliasNode:
			return check(n.Alias, depth+1)
		case yaml.MappingNode:
			pairs := int64(len(n.Content) / 2)
			mapComparisons += pairs * (pairs - 1) / 2 // yaml.v3 checks duplicate keys pairwise
			if mapComparisons > 50_000_000 {
				return errors.New("subscription has too many mapping entries")
			}
		case yaml.ScalarNode:
			if n.ShortTag() != "!!merge" && n.ShortTag() != "!!null" {
				n.Tag = "!!str"
			}
		}
		for _, child := range n.Content {
			if err := check(child, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := check(&doc, 0); err != nil {
		return nil, err
	}
	var value any
	if err := doc.Decode(&value); err != nil {
		return nil, errors.New("invalid or repeated subscription fields")
	}
	return value, nil
}

func (r *subscriptionResult) addDocument(root map[string]any) error {
	for _, k := range []string{"route", "routing", "rules", "rule-providers", "proxy-groups", "inbounds", "dns"} {
		if root[k] != nil {
			const notice = "Imported outbound nodes only; client-specific routing, groups, DNS and inbound settings are not applied."
			if !r.reportedClientSettings {
				r.reportedClientSettings = true
				r.Warnings = append(r.Warnings, notice)
			}
			break
		}
	}
	switch {
	case root["proxies"] != nil || root["payload"] != nil || root["proxy-providers"] != nil:
		for _, k := range []string{"proxies", "payload"} {
			if v := root[k]; v != nil {
				r.addList(v, "clash")
			}
		}
		if v := root["proxy-providers"]; v != nil {
			r.addProviders(v)
		}
	case root["outbounds"] != nil:
		list, ok := root["outbounds"].([]any)
		if !ok {
			return errors.New("expected a list of outbounds")
		}
		label, _ := root["remarks"].(string)
		for _, v := range list {
			node, ok := v.(map[string]any)
			if !ok {
				r.Warnings = append(r.Warnings, "Invalid outbound definition.")
				continue
			}
			if node["protocol"] != nil {
				r.addXray(node, label)
			} else {
				r.add(node, "sing-box")
			}
		}
	case root["protocol"] != nil:
		r.addXray(root, "")
	case root["servers"] != nil:
		if version, ok := root["version"]; ok && fmt.Sprint(version) != "1" {
			return errors.New("unsupported SIP008 version")
		}
		r.addList(root["servers"], "sip008")
	case root["server"] != nil && (root["port"] != nil || root["server_port"] != nil || root["server_ports"] != nil || root["ports"] != nil):
		r.addList([]any{root}, "auto")
	default:
		return errors.New("no supported subscription node list or proxy providers found")
	}
	return nil
}

func (r *subscriptionResult) addList(value any, format string) {
	list, ok := value.([]any)
	if !ok {
		r.Warnings = append(r.Warnings, "Expected a list of proxy definitions.")
		return
	}
	for _, item := range list {
		node, ok := item.(map[string]any)
		if !ok {
			r.Warnings = append(r.Warnings, "Skipped a list entry that is not a proxy definition.")
			continue
		}
		kind := format
		if kind == "auto" {
			if node["proxies"] != nil || node["outbounds"] != nil || node["servers"] != nil || node["proxy-providers"] != nil {
				if err := r.addDocument(node); err != nil {
					r.Warnings = append(r.Warnings, err.Error())
				}
				continue
			}
			if node["protocol"] != nil {
				r.addXray(node, "")
				continue
			}
			switch {
			case node["method"] != nil && node["server_port"] != nil && node["type"] == nil:
				kind = "sip008"
			case node["server_port"] != nil || node["server_ports"] != nil || node["tag"] != nil:
				kind = "sing-box"
			default:
				kind = "clash"
			}
		}
		r.add(node, kind)
	}
}

func (r *subscriptionResult) addProviders(value any) {
	providers, ok := value.(map[string]any)
	if !ok {
		r.Warnings = append(r.Warnings, "Expected named Clash proxy providers.")
		return
	}
	for _, name := range slices.Sorted(maps.Keys(providers)) {
		m, ok := providers[name].(map[string]any)
		if !ok {
			r.Warnings = append(r.Warnings, "Invalid provider definition.")
			continue
		}
		f := subscriptionFields{data: maps.Clone(m)}
		kind := f.text("type")
		address := f.text("url")
		payload := f.take("payload")
		updateInterval := f.number("interval")
		for _, k := range []string{"path", "health-check", "size-limit", "format"} {
			delete(f.data, k)
		}
		if err := f.finish(); err != nil {
			r.Warnings = append(r.Warnings, fmt.Sprintf("Skipped provider %q: %s.", name, err))
			continue
		}
		switch kind {
		case "inline":
			r.addList(payload, "clash")
		case "http":
			link, err := url.Parse(address)
			if err != nil || (link.Scheme != "https" && link.Scheme != "http") || link.Hostname() == "" {
				r.Warnings = append(r.Warnings, fmt.Sprintf("Skipped provider %q: expected an HTTP or HTTPS URL.", name))
				continue
			}
			r.Providers = append(r.Providers, subscriptionProvider{Name: name, URL: address, Interval: updateInterval})
		default:
			r.Warnings = append(r.Warnings, fmt.Sprintf("Skipped provider %q: unsupported provider type.", name))
		}
	}
}

func (r *subscriptionResult) add(node map[string]any, format string) {
	f := subscriptionFields{data: maps.Clone(node)}
	name := f.text("name", "tag", "remarks")
	p, err := readSubscriptionPolicy(&f, format)
	if name == "" {
		name = p.Server
	}
	if name == "" {
		name = "Unnamed proxy"
	}
	if err == nil {
		err = f.finish()
	}
	if err == nil {
		err = validateOutbound(p)
	}
	if err == nil {
		// Display names can be de-duplicated. Changing credentials or transport
		// parameters to make them fit the profile grammar would change the node.
		base := subscriptionName(name)
		p.Name = base
		if suffix, exists := r.used[base]; exists {
			for {
				suffix++
				p.Name = fmt.Sprintf("%s (%d)", base, suffix)
				if r.used[p.Name] == 0 {
					break
				}
			}
			r.used[base] = suffix
		}
		var line string
		line, err = subscriptionLine(p)
		if err == nil {
			r.used[p.Name] = 1
			r.Lines = append(r.Lines, line)
			return
		}
	}
	r.Warnings = append(r.Warnings, fmt.Sprintf("Skipped %q: %s.", name, err))
}

func subscriptionName(name string) string {
	s := strings.NewReplacer(",", "，", "=", "＝", "\"", "”", "#", "＃", ";", "；", "//", "／／").Replace(name)
	s = strings.TrimSpace(strings.Map(func(ch rune) rune {
		if unicode.IsControl(ch) || ch == '\u2028' || ch == '\u2029' {
			return ' '
		}
		return ch
	}, s))
	if s == "" {
		s = "Proxy"
	}
	if slices.Contains([]string{"DIRECT", "GLOBAL", "REJECT", "REJECT-TINYGIF", "REJECT-DROP", "REJECT-NO-DROP"}, s) || devicePolicy(s) {
		s = "Proxy " + s
	}
	return s
}

// Each adapter consumes the source fields that it can represent. Remaining
// active options reject this node, so disabling a transport feature, security
// setting, or chain can never accidentally turn into a successful import.
type subscriptionFields struct {
	data map[string]any
	err  error
}

func (f *subscriptionFields) take(keys ...string) any {
	for _, key := range keys {
		if v, ok := f.data[key]; ok {
			delete(f.data, key)
			return v
		}
	}
	return nil
}
func (f *subscriptionFields) bad(key string) {
	if f.err == nil {
		f.err = fmt.Errorf("invalid %s", key)
	}
}
func (f *subscriptionFields) text(keys ...string) string {
	v := f.take(keys...)
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number, int, int64, uint64, bool, float64:
		return fmt.Sprint(x)
	default:
		f.bad(keys[0])
		return ""
	}
}
func (f *subscriptionFields) flag(keys ...string) bool {
	s := f.text(keys...)
	switch strings.ToLower(s) {
	case "", "false", "no", "off", "0":
		return false
	case "true", "yes", "on", "1":
		return true
	default:
		f.bad(keys[0])
		return false
	}
}
func (f *subscriptionFields) number(keys ...string) int {
	s := f.text(keys...)
	if s == "" {
		return 0
	}
	n, e := strconv.Atoi(s)
	if e != nil || n < 0 {
		f.bad(keys[0])
		return 0
	}
	return n
}
func (f *subscriptionFields) child(keys ...string) *subscriptionFields {
	v := f.take(keys...)
	m, ok := v.(map[string]any)
	if v != nil && !ok {
		f.bad(keys[0])
	}
	return &subscriptionFields{data: maps.Clone(m)}
}
func (f *subscriptionFields) list(key string) []string {
	v := f.take(key)
	switch a := v.(type) {
	case nil:
		return nil
	case string:
		if a != "" {
			return []string{a}
		}
	case []string:
		return a
	case []any:
		var s []string
		for _, v := range a {
			t, ok := v.(string)
			if !ok {
				f.bad(key)
				return nil
			}
			s = append(s, t)
		}
		return s
	default:
		f.bad(key)
	}
	return nil
}
func (f *subscriptionFields) finish() error {
	if f.err != nil {
		return f.err
	}
	for _, k := range slices.Sorted(maps.Keys(f.data)) {
		v := f.data[k]
		switch a := v.(type) {
		case nil:
			continue
		case string:
			if a == "" {
				continue
			}
		case map[string]any:
			if len(a) == 0 {
				continue
			}
		case []any:
			if len(a) == 0 {
				continue
			}
		}
		return fmt.Errorf("unsupported option %s", k)
	}
	return nil
}
