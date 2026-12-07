package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/dop251/goja"
)

type scriptCallback func() error

// Only the calling goroutine touches JavaScript values. Timers and HTTP workers
// deliver closures to its event loop and are detached by context cancellation.
func (c *CoreConfig) executeScript(parent context.Context, name string, globals object) (object, error) {
	j := c.Scripts[name]
	if j == nil {
		return nil, errors.New("unknown script")
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(j.Timeout*float64(time.Second)))
	defer cancel()
	h := c.scriptHost.Load()
	if h != nil {
		r := h.runtime
		r.mu.Lock()
		if !h.currentLocked() {
			r.mu.Unlock()
			return nil, context.Canceled
		}
		r.scriptTasks.Add(1)
		r.mu.Unlock()
		defer r.scriptTasks.Done()
		detach := context.AfterFunc(h.ctx, cancel)
		defer detach()
		if !j.native() {
			select {
			case h.slots <- struct{}{}:
				defer func() { <-h.slots }()
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	program := j.program
	if latest := j.latest.Load(); latest != nil {
		program = latest
	}
	if j.Debug && !strings.Contains(j.Path, "://") {
		source, err := scriptSource(c.ProfileDirectory, j.Path)
		if err != nil {
			return nil, err
		}
		program, err = j.compile(ctx, name, source)
		if err != nil {
			return nil, err
		}
	}
	if j.native() {
		return c.executeNative(ctx, name, j, program, globals, h)
	}
	vm := goja.New()
	vm.SetMaxCallStackSize(512)
	interrupt := context.AfterFunc(ctx, func() { vm.Interrupt("script cancelled") })
	defer interrupt()
	sessionID := make([]byte, 5)
	_, _ = rand.Read(sessionID)
	vm.Set("$script", object{"name": name, "type": j.Type, "startTime": float64(time.Now().UnixMilli()) / 1000, "sessionID": fmt.Sprintf("%x", sessionID), "binaryBodyMode": j.BinaryBody})
	system := runtime.GOOS
	if system == "darwin" {
		system = "macOS"
	}
	vm.Set("$environment", object{"system": system, "language": strings.Split(os.Getenv("LANG"), ".")[0], "device-model": runtime.GOARCH})
	if h != nil {
		var info goja.Value
		vm.GlobalObject().DefineAccessorProperty("$network", vm.ToValue(func(goja.FunctionCall) goja.Value {
			if info == nil {
				info = vm.ToValue(scriptNetwork(c.DNS.Nameserver))
			}
			return info
		}), nil, goja.FLAG_FALSE, goja.FLAG_TRUE)
	} else {
		vm.Set("$network", object{"dns": []string{}, "v4": object{}, "v6": object{}, "wifi": object{}})
	}
	vm.Set("$argument", j.Argument)
	for key, value := range globals {
		vm.Set(key, scriptGlobal(vm, key, value, j.BinaryBody))
	}
	path := j.Path
	if !strings.Contains(path, "://") && !filepath.IsAbs(path) {
		path = filepath.Join(c.ProfileDirectory, path)
	}
	key := func(v goja.Value) string {
		if goja.IsUndefined(v) {
			return storageKey(path, nil)
		}
		k := v.String()
		return storageKey(path, &k)
	}
	if j.Type != "http-request" && j.Type != "http-response" {
		vm.Set("$persistentStore", object{
			"read": func(call goja.FunctionCall) goja.Value { return vm.ToValue(h.read(key(call.Argument(0)))) },
			"write": func(call goja.FunctionCall) goja.Value {
				k := key(call.Argument(1))
				v := call.Argument(0)
				if goja.IsNull(v) {
					return vm.ToValue(h.write(ctx, k, nil))
				}
				value, ok := v.(goja.String)
				if !ok {
					return vm.ToValue(false)
				}
				text := value.String()
				return vm.ToValue(h.write(ctx, k, &text))
			},
		})
	}
	logMessage := func(call goja.FunctionCall) goja.Value {
		parts := make([]string, len(call.Arguments))
		for i, v := range call.Arguments {
			parts[i] = v.String()
		}
		log.Printf("Script %s: %s", name, strings.Join(parts, " "))
		return goja.Undefined()
	}
	vm.Set("console", object{"log": logMessage, "info": logMessage, "warn": logMessage, "error": logMessage})
	vm.Set("$notification", object{"post": func(call goja.FunctionCall) goja.Value {
		if ev, ok := globals["$event"].(object); ok && ev["name"] == "notification" {
			panic(vm.NewTypeError("notification handler cannot post notifications"))
		}
		data := object{}
		for i, k := range []string{"title", "subtitle", "body"} {
			if v := call.Argument(i); !goja.IsUndefined(v) {
				data[k] = v.String()
			}
		}
		if options, ok := call.Argument(3).(*goja.Object); ok {
			raw := object{}
			for _, key := range []string{"action", "url", "text", "identifier"} {
				if v := options.Get(key); v != nil && !goja.IsUndefined(v) {
					raw[key] = v.String()
				}
			}
			data["script-options"] = raw
		}
		if h != nil && j.Type != "http-request" && j.Type != "http-response" && h.event(ctx, "notification", data) {
			log.Printf("Notification: %v", data["title"])
		}
		return goja.Undefined()
	}})
	vm.Set("btoa", func(s string) string {
		var b []byte
		for _, r := range s {
			if r > 255 {
				panic(vm.NewTypeError("expected Latin-1"))
			}
			b = append(b, byte(r))
		}
		return base64.StdEncoding.EncodeToString(b)
	})
	vm.Set("atob", func(s string) string {
		b, e := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
		if e != nil {
			panic(vm.NewTypeError("invalid base64"))
		}
		r := make([]rune, len(b))
		for i, v := range b {
			r[i] = rune(v)
		}
		return string(r)
	})
	stringify, _ := goja.AssertFunction(vm.Get("JSON").ToObject(vm).Get("stringify"))
	var result object
	done := false
	vm.Set("$done", func(call goja.FunctionCall) goja.Value {
		v := call.Argument(0)
		if j.Type == "rule" {
			matched := false
			if fields, ok := v.(*goja.Object); ok {
				if flag := fields.Get("matched"); flag != nil {
					matched = flag.ToBoolean()
				}
			}
			result = object{"matched": matched}
			done = true
			vm.Interrupt("done")
			return goja.Undefined()
		}
		if !goja.IsUndefined(v) && !goja.IsNull(v) {
			raw, bodies, err := stringifyResult(vm, stringify, v, j.BinaryBody)
			if err != nil {
				panic(err)
			}
			limit := 4 << 20
			if j.Type == "http-request" || j.Type == "http-response" {
				limit = 32 << 20
			}
			if len(raw.String()) > limit || json.Unmarshal([]byte(raw.String()), &result) != nil {
				panic(vm.NewTypeError("invalid or oversized script result object"))
			}
			for k, data := range bodies {
				if k == "body" {
					result[k] = data
				} else if response, ok := result["response"].(object); ok {
					response["body"] = data
				}
			}
		}
		if result == nil {
			result = object{}
		}
		done = true
		vm.Interrupt("done")
		return goja.Undefined()
	})
	queue := make(chan scriptCallback, 64)
	installScriptUtils(vm)
	if h != nil && j.Type != "http-request" && j.Type != "http-response" {
		installScriptControls(ctx, vm, h, name, queue)
	}
	enqueue := func(f scriptCallback) {
		select {
		case queue <- f:
		case <-ctx.Done():
		}
	}
	timers := map[int]*time.Timer{}
	defer func() {
		for _, timer := range timers {
			timer.Stop()
		}
	}()
	nextID := 0
	vm.Set("setTimeout", func(call goja.FunctionCall) goja.Value {
		cb, ok := goja.AssertFunction(call.Argument(0))
		if !ok || len(timers) >= 64 {
			panic(vm.NewTypeError("invalid timer callback or too many timers"))
		}
		delay := min(max(call.Argument(1).ToInteger(), 0), int64(86400000))
		args := []goja.Value{}
		if len(call.Arguments) > 2 {
			args = append(args, call.Arguments[2:]...)
		}
		nextID++
		id := nextID
		timers[id] = time.AfterFunc(time.Duration(delay)*time.Millisecond, func() {
			enqueue(func() error {
				if _, ok := timers[id]; !ok {
					return nil
				}
				delete(timers, id)
				_, err := cb(goja.Undefined(), args...)
				return err
			})
		})
		return vm.ToValue(id)
	})
	vm.Set("clearTimeout", func(id int) {
		if t := timers[id]; t != nil {
			t.Stop()
			delete(timers, id)
		}
	})
	if h != nil && (j.Type == "generic" || j.Type == "dns" || j.Type == "cron" || j.Type == "event") {
		installScriptHTTPClient(vm, ctx, enqueue, h)
	}
	_, err := vm.RunProgram(program.goja)
	for !done && err == nil {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case cb := <-queue:
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			err = cb()
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !done {
		return nil, err
	}
	if h != nil {
		h.runtime.mu.RLock()
		current := h.currentLocked()
		h.runtime.mu.RUnlock()
		if !current {
			return nil, context.Canceled
		}
	}
	return result, nil
}
