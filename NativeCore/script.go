package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/robfig/cron/v3"
)

type RuleScript struct {
	BinaryBody                    bool `json:"binary-body-mode"`
	latest                        atomic.Pointer[compiledScript]
	UpdateInterval                int64 `json:"script-update-interval"`
	Pattern                       string
	Order                         int
	RequiresBody                  bool  `json:"requires-body"`
	FullHeaders                   bool  `json:"full-header-mode"`
	MaxSize                       int64 `json:"max-size"`
	pattern                       *regexp.Regexp
	Path, Argument, Type, Cronexp string
	EventName                     string `json:"event-name"`
	Debug                         bool
	schedule                      cron.Schedule
	Timeout                       float64
	program                       *compiledScript
	Engine                        string
}
type httpInfoKey struct{}
type httpInfo struct{ URL, Agent string }

func scriptSource(directory, location string) ([]byte, error) {
	return scriptSourceContext(context.Background(), directory, location)
}
func scriptSourceContext(ctx context.Context, directory, location string) ([]byte, error) {
	u, err := url.Parse(location)
	if err != nil {
		return nil, err
	}
	var reader io.ReadCloser
	if allowedScriptURL(u) {
		client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if !allowedScriptURL(r.URL) || (u.Scheme == "https" && r.URL.Scheme != "https") || len(via) >= 5 {
				return errors.New("invalid HTTPS script redirect")
			}
			return nil
		}}
		req, e := http.NewRequestWithContext(ctx, "GET", location, nil)
		if e != nil {
			return nil, e
		}
		res, e := client.Do(req)
		if e != nil {
			return nil, e
		}
		if res.StatusCode != http.StatusOK {
			res.Body.Close()
			return nil, fmt.Errorf("script download returned HTTP %d", res.StatusCode)
		}
		reader = res.Body
	} else {
		if u.Scheme != "" {
			return nil, errors.New("expected a JavaScript file or HTTPS URL")
		}
		if !filepath.IsAbs(location) {
			if directory == "" {
				return nil, errors.New("relative script requires a profile directory")
			}
			location = filepath.Join(directory, location)
		}
		f, e := os.Open(location)
		if e != nil {
			return nil, e
		}
		info, e := f.Stat()
		if e != nil || !info.Mode().IsRegular() {
			f.Close()
			return nil, errors.New("expected a regular JavaScript file")
		}
		reader = f
	}
	defer reader.Close()
	const maximum = 2 << 20
	data, err := io.ReadAll(io.LimitReader(reader, maximum+1))
	if len(data) > maximum {
		return nil, errors.New("script exceeds 2 MiB")
	}
	return data, err
}
func (c *CoreConfig) compileScripts() error {
	for name, s := range c.Scripts {
		if name == "" || s == nil || s.Path == "" || s.Timeout < 0 || s.Timeout > 60 || s.UpdateInterval < -1 || s.UpdateInterval > 2147483647 {
			return fmt.Errorf("invalid script definition %q", name)
		}
		switch s.Engine {
		case "", "auto", "jsc", "webview":
		default:
			return fmt.Errorf("unknown script engine %q", s.Engine)
		}
		if s.Timeout == 0 {
			s.Timeout = 5
		}
		if s.Type == "" {
			s.Type = "rule"
		} // Core configurations written before named jobs contained only rule scripts.
		switch s.Type {
		case "cron":
			var err error
			s.schedule, err = cronParser.Parse(s.Cronexp)
			if err != nil {
				return fmt.Errorf("script %s cron expression: %w", name, err)
			}
		case "event":
			switch s.EventName {
			case "", "engine-started", "profile-reloaded", "network-changed", "notification":
			default:
				return fmt.Errorf("unknown event %q", s.EventName)
			}
		case "http-request", "http-response":
			var err error
			s.pattern, err = regexp.Compile(s.Pattern)
			if err != nil || s.Pattern == "" || s.MaxSize < -1 {
				return fmt.Errorf("invalid HTTP script pattern or max-size for %s", name)
			}
		case "generic", "rule", "dns":
		default:
			return fmt.Errorf("unsupported script type %q", s.Type)
		}
		var err error
		s.program, err = s.initialProgram(name, c.ProfileDirectory)
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *CoreConfig) scriptMatches(ctx context.Context, state *matchState, r routeRule) bool {
	if result, ok := state.scriptResults[r.value]; ok {
		return result
	}
	if state.scriptResults == nil {
		state.scriptResults = make(map[string]bool)
	}
	s := c.Scripts[r.value]
	if s == nil {
		return false
	}
	input := state.in
	data := object{"hostname": input.Host, "destPort": input.Port, "sourcePort": input.SourcePort, "listenPort": input.InPort,
		"processPath": nil, "userAgent": nil, "url": nil, "sourceIP": input.SourceIP, "protocol": strings.ToUpper(input.Protocol), "dnsResult": nil}
	if input.Process != "" {
		data["processPath"] = input.Process
	}
	if info, ok := ctx.Value(httpInfoKey{}).(httpInfo); ok {
		if info.URL != "" {
			data["url"] = info.URL
		}
		if info.Agent != "" {
			data["userAgent"] = info.Agent
		}
	}
	if r.requiresResolve && !state.noResolve {
		if state.addresses == nil {
			state.addresses, _ = c.lookup(ctx, input.Host)
		}
		v4, v6 := []string{}, []string{}
		for _, ip := range state.addresses {
			if ip.Is4() {
				v4 = append(v4, ip.String())
			} else {
				v6 = append(v6, ip.String())
			}
		}
		data["dnsResult"] = object{"v4Addresses": v4, "v6Addresses": v6}
	}
	result, err := c.executeScript(ctx, r.value, object{"$request": data})
	if err != nil {
		log.Printf("Rule script %q failed: %s", r.value, err)
	}
	matched, _ := result["matched"].(bool)
	state.scriptResults[r.value] = err == nil && matched
	return state.scriptResults[r.value]
}
