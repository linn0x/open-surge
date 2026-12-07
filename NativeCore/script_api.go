package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log"
	"reflect"
	"strings"

	"github.com/dop251/goja"
)

func (s *scriptSession) setOutbound(ctx context.Context, mode string) bool {
	switch mode {
	case "global-proxy", "proxy":
		mode = "global"
	case "direct", "rule", "global":
	default:
		return false
	}
	if s == nil {
		return false
	}
	r := s.runtime
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil || !s.currentLocked() {
		return false
	}
	r.mode = mode
	return true
}
func (s *scriptSession) localAPI(ctx context.Context, method, path string, body object) object {
	if s == nil {
		return object{"error": "no active engine"}
	}
	text := func(key string) string { value, _ := body[key].(string); return value }
	if method == "POST" {
		var ok bool
		switch path {
		case "/v1/outbound":
			ok = s.setOutbound(ctx, text("mode"))
		case "/v1/policy_groups/select":
			ok = s.choose(ctx, text("group_name"), text("policy"))
		case "/v1/outbound/global":
			ok = s.choose(ctx, "GLOBAL", text("policy"))
		default:
			return object{"error": "unsupported script API path"}
		}
		if !ok {
			return object{"error": "setting rejected"}
		}
		return object{}
	}
	if method != "GET" {
		return object{"error": "unsupported script API method"}
	}
	r := s.runtime
	r.mu.RLock()
	defer r.mu.RUnlock()
	if ctx.Err() != nil || !s.currentLocked() {
		return object{"error": "engine changed"}
	}
	switch path {
	case "/v1/outbound":
		mode := r.mode
		if mode == "global" {
			mode = "proxy"
		}
		return object{"mode": mode}
	case "/v1/outbound/global":
		return object{"policy": s.config.CurrentGroup("GLOBAL", r.selections)}
	case "/v1/policy_groups/select":
		return object{"policy": s.config.CurrentGroup(text("group_name"), r.selections)}
	case "/v1/policies":
		names := []string{"DIRECT", "REJECT"}
		for _, p := range s.config.Proxies {
			names = append(names, p.Name)
		}
		groups := []string{}
		for _, g := range s.config.Groups {
			groups = append(groups, g.Name)
		}
		return object{"proxies": names, "policy-groups": groups}
	}
	return object{"error": "unsupported script API path"}
}

func installScriptControls(ctx context.Context, vm *goja.Runtime, h *scriptSession, name string, queue chan<- scriptCallback) {
	// Slots remain owned until the script thread consumes the callback.
	pendingRetests := 0
	retest := func(call goja.FunctionCall) goja.Value {
		group := call.Argument(0).String()
		callback, ok := goja.AssertFunction(call.Argument(1))
		if !ok || pendingRetests >= 4 {
			panic(vm.NewTypeError("expected a callback and up to four pending group tests"))
		}
		cfg, _, selected := h.runtime.snapshot()
		if cfg != h.config || ctx.Err() != nil {
			panic(vm.NewTypeError("script session expired"))
		}
		pendingRetests++
		go func() {
			available, err := cfg.retestGroup(ctx, group, selected)
			if ctx.Err() != nil {
				return
			}
			result := object{"availablePolicyNames": available}
			if err != nil {
				result = object{"error": err.Error(), "availablePolicyNames": []string{}}
			}
			select {
			case <-ctx.Done():
			case queue <- func() error {
				pendingRetests--
				_, e := callback(goja.Undefined(), vm.ToValue(result))
				return e
			}:
			}
		}()
		return goja.Undefined()
	}
	vm.Set("$surge", object{
		"setSelectGroupPolicy": func(g, p string) bool { return h.choose(ctx, g, p) },
		"selectGroupDetails":   h.details,
		"setOutboundMode":      func(v string) bool { return h.setOutbound(ctx, v) },
		"retestGroup":          retest,
		"logbook":              func(message string) { log.Printf("Script %s: %s", name, message) },
	})
	vm.Set("$httpAPI", func(call goja.FunctionCall) goja.Value {
		callback, ok := goja.AssertFunction(call.Argument(3))
		if !ok {
			panic(vm.NewTypeError("expected HTTP API callback"))
		}
		body := object{}
		if v := call.Argument(2); !goja.IsUndefined(v) && !goja.IsNull(v) {
			o := v.ToObject(vm)
			for _, k := range []string{"group_name", "mode", "policy"} {
				if field := o.Get(k); field != nil {
					body[k] = field.String()
				}
			}
		}
		method, path := strings.ToUpper(call.Argument(0).String()), call.Argument(1).String()
		result := h.localAPI(ctx, method, path, body)
		// Enqueuing a host callback must not block the VM when callers issue a burst.
		select {
		case queue <- func() error { _, e := callback(goja.Undefined(), vm.ToValue(result)); return e }:
		default:
			panic(vm.NewTypeError("too many pending callbacks"))
		}
		return goja.Undefined()
	})
}
func installScriptUtils(vm *goja.Runtime) {
	vm.Set("$utils", object{"ungzip": func(call goja.FunctionCall) goja.Value {
		input := call.Argument(0)
		if input.ExportType() != reflect.TypeOf([]uint8{}) {
			return goja.Null()
		}
		data := input.Export().([]uint8)
		z, e := gzip.NewReader(bytes.NewReader(data))
		if e != nil {
			return goja.Null()
		}
		defer z.Close()
		b, e := io.ReadAll(io.LimitReader(z, (128<<20)+1))
		if e != nil || len(b) > 128<<20 {
			return goja.Null()
		}
		value, e := vm.New(vm.Get("Uint8Array"), vm.ToValue(vm.NewArrayBuffer(b)))
		if e != nil {
			panic(e)
		}
		return value
	}})
}
