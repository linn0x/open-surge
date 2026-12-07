package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/dop251/goja"
	"golang.org/x/net/publicsuffix"
)

type scriptHTTPOptions struct {
	policy                                 string
	body                                   []byte
	jsonBody                               bool
	url                                    string
	headers                                http.Header
	timeout                                time.Duration
	redirect, cookies, binary, fullHeaders bool
}

func scriptRequestOptions(vm *goja.Runtime, value goja.Value) (scriptHTTPOptions, error) {
	opts := scriptHTTPOptions{headers: http.Header{}, timeout: 5 * time.Second, redirect: true, cookies: true}
	if o, ok := value.(*goja.Object); ok {
		for _, key := range o.Keys() {
			v := o.Get(key)
			switch key {
			case "url":
				opts.url = v.String()
			case "headers":
				if !goja.IsNull(v) && !goja.IsUndefined(v) {
					headers := v.ToObject(vm)
					for _, field := range headers.Keys() {
						opts.headers.Set(field, headers.Get(field).String())
					}
				}
			case "timeout":
				n := v.ToFloat()
				if math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 {
					return opts, errors.New("timeout must be positive")
				}
				opts.timeout = time.Duration(min(n, 86400) * float64(time.Second))
			case "auto-redirect":
				opts.redirect = v.ToBoolean()
			case "auto-cookie":
				opts.cookies = v.ToBoolean()
			case "binary-mode":
				opts.binary = v.ToBoolean()
			case "full-header-mode":
				opts.fullHeaders = v.ToBoolean()
			case "insecure":
				if v.ToBoolean() {
					return opts, errors.New("script HTTP requests require a verified TLS certificate")
				}
			case "body":
				switch {
				case goja.IsUndefined(v) || goja.IsNull(v):
				case v.ExportType() == reflect.TypeOf([]byte{}):
					opts.body = append([]byte(nil), v.Export().([]byte)...)
				case v.ExportType() == reflect.TypeOf(""):
					opts.body = []byte(v.String())
				default:
					if _, ok := v.(*goja.Object); !ok {
						return opts, errors.New("expected a string, Uint8Array, or JSON object body")
					}
					stringify, _ := goja.AssertFunction(vm.Get("JSON").ToObject(vm).Get("stringify"))
					if stringify == nil {
						return opts, errors.New("JSON.stringify must be callable")
					}
					encoded, e := stringify(goja.Undefined(), v)
					if e != nil {
						return opts, e
					}
					opts.body = []byte(encoded.String())
					opts.jsonBody = true
				}
				if len(opts.body) > 4<<20 {
					return opts, errors.New("script HTTP body exceeds 4 MiB")
				}
			case "policy":
				opts.policy = v.String()
			case "policy-descriptor":
				return opts, errors.New("unsupported script HTTP option: " + key)
			}
		}
	} else {
		opts.url = value.String()
	}
	u, e := url.Parse(opts.url)
	if e != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return opts, errors.New("expected an HTTP(S) URL")
	}
	return opts, nil
}

func (s *scriptSession) scriptPolicyTransport(policy string) (*http.Transport, error) {
	cfg, _, choices := s.runtime.snapshot()
	if cfg != s.config {
		return nil, context.Canceled
	}
	return &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		chain, err := cfg.ResolvePolicy(ctx, policy, host, choices)
		if err != nil {
			return nil, err
		}
		return cfg.DialSelected(ctx, network, address, chain[len(chain)-1], choices)
	}}, nil
}

func httpsScriptOrigin(u *url.URL) string {
	if u.Scheme != "https" || u.User != nil || u.Hostname() == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" || port == "443" {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return "https://" + host
	}
	return "https://" + net.JoinHostPort(host, port)
}
func parseScriptWriteOrigin(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	u, e := url.Parse(raw)
	if e != nil || (u.EscapedPath() != "" && u.EscapedPath() != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || httpsScriptOrigin(u) == "" {
		return "", errors.New("enter an HTTPS origin, e.g. https://api.example.com")
	}
	return httpsScriptOrigin(u), nil
}
func (s *scriptSession) acceptsScriptWriteURL(u *url.URL) bool {
	if s == nil || u.User != nil {
		return false
	}
	if u.Scheme == "http" {
		return s.runtime.localScripts(u) == s.config
	}
	origin := httpsScriptOrigin(u)
	r := s.runtime
	r.mu.RLock()
	defer r.mu.RUnlock()
	return origin != "" && s.currentLocked() && r.scriptWriteOrigin == origin
}

func installScriptHTTPClient(vm *goja.Runtime, ctx context.Context, enqueue func(scriptCallback), session *scriptSession) {
	pending := 0
	jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	method := func(verb string) func(goja.FunctionCall) goja.Value {
		return func(call goja.FunctionCall) goja.Value {
			callback, ok := goja.AssertFunction(call.Argument(1))
			if !ok || pending >= 20 {
				panic(vm.NewTypeError("expected a callback and up to 20 concurrent requests"))
			}
			opts, err := scriptRequestOptions(vm, call.Argument(0))
			if err != nil {
				panic(vm.NewTypeError(err.Error()))
			}
			read := verb == "GET" || verb == "HEAD"
			if read && opts.body != nil {
				panic(vm.NewTypeError("unexpected request body"))
			}
			req, err := http.NewRequestWithContext(ctx, verb, opts.url, bytes.NewReader(opts.body))
			if err != nil {
				panic(vm.NewTypeError("invalid HTTP request"))
			}
			if !read && !session.acceptsScriptWriteURL(req.URL) {
				panic(vm.NewTypeError("choose this HTTPS origin or loopback HTTP service in Scripts first"))
			}
			req.Header = opts.headers
			if opts.jsonBody && req.Header.Get("Content-Type") == "" {
				req.Header.Set("Content-Type", "application/json")
			}
			client := http.Client{Timeout: opts.timeout}
			if opts.policy != "" {
				if !read && req.URL.Scheme == "http" && opts.policy != "DIRECT" {
					panic(vm.NewTypeError("requests to the selected local service require DIRECT"))
				}
				tr, e := session.scriptPolicyTransport(opts.policy)
				if e != nil {
					panic(vm.NewTypeError(e.Error()))
				}
				client.Transport = tr
			}
			if opts.cookies {
				client.Jar = jar
			}
			client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
				if !opts.redirect {
					return http.ErrUseLastResponse
				}
				if len(via) >= 10 {
					return errors.New("too many redirects")
				}
				if !read {
					sameOrigin := strings.EqualFold(next.URL.Host, req.URL.Host) && next.URL.Scheme == req.URL.Scheme
					if req.URL.Scheme == "https" {
						sameOrigin = httpsScriptOrigin(req.URL) == httpsScriptOrigin(next.URL)
					}
					if !sameOrigin || !session.acceptsScriptWriteURL(next.URL) {
						return errors.New("script request redirect left its selected origin")
					}
				}
				return nil
			}
			pending++
			go func() {
				var metadata object
				var data []byte
				res, e := client.Do(req)
				if e == nil {
					defer res.Body.Close()
					data, e = io.ReadAll(io.LimitReader(res.Body, (4<<20)+1))
					if len(data) > 4<<20 {
						e = errors.New("script HTTP response exceeds 4 MiB")
					}
					if e == nil {
						metadata = object{"status": res.StatusCode, "headers": scriptHeaders(res.Header, opts.fullHeaders)}
						if len(res.Trailer) > 0 {
							metadata["trailers"] = scriptHeaders(res.Trailer, opts.fullHeaders)
						}
					}
				}
				enqueue(func() error {
					pending--
					if e != nil {
						_, err := callback(goja.Undefined(), vm.ToValue(e.Error()), goja.Null(), goja.Null())
						return err
					}
					var payload goja.Value
					if opts.binary {
						bytes, err := vm.New(vm.Get("Uint8Array"), vm.ToValue(vm.NewArrayBuffer(data)))
						if err != nil {
							return err
						}
						payload = bytes
					} else {
						payload = vm.ToValue(string(data))
					}
					_, err := callback(goja.Undefined(), goja.Null(), vm.ToValue(metadata), payload)
					return err
				})
			}()
			return goja.Undefined()
		}
	}
	methods := object{}
	for _, verb := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		methods[strings.ToLower(verb)] = method(verb)
	}
	vm.Set("$httpClient", methods)
}
