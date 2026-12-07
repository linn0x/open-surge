package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/dop251/goja"
)

var nativeSyntaxSlots = make(chan struct{}, 2)

type compiledScript struct {
	goja   *goja.Program
	source string
}

func (j *RuleScript) native() bool { return j.Engine == "jsc" || j.Engine == "webview" }
func (j *RuleScript) compile(ctx context.Context, name string, data []byte) (*compiledScript, error) {
	if j.native() {
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		select {
		case nativeSyntaxSlots <- struct{}{}:
			defer func() { <-nativeSyntaxSlots }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		_, err := callNative(ctx, object{"engine": j.Engine, "source": string(data), "check": true}, 4096)
		if err != nil {
			return nil, err
		}
		return &compiledScript{source: string(data)}, nil
	}
	p, err := goja.Compile(name, string(data), false)
	if err != nil {
		return nil, err
	}
	return &compiledScript{goja: p}, nil
}

type nativeReply struct {
	Store  nativeStoreChanges `json:"store"`
	Result object             `json:"result"`
	Error  string             `json:"error"`
	Bodies map[string]string  `json:"bodies"`
	Logs   []string           `json:"logs"`
}
type scriptOutput struct {
	buffer bytes.Buffer
	max    int
}

func (w *scriptOutput) Write(p []byte) (int, error) {
	if w.buffer.Len()+len(p) > w.max {
		return 0, errors.New("native script output exceeds limit")
	}
	return w.buffer.Write(p)
}
func callNative(ctx context.Context, frame object, limit int) (nativeReply, error) {
	var reply nativeReply
	if runtime.GOOS != "darwin" {
		return reply, errors.New("native JavaScript engines require macOS")
	}
	helper := os.Getenv("OPENSURGE_SCRIPT_RUNTIME")
	if helper == "" {
		main, err := os.Executable()
		if err != nil {
			return reply, err
		}
		helper = filepath.Join(filepath.Dir(main), "ScriptRuntime")
	}
	if deadline, ok := ctx.Deadline(); ok {
		frame["remaining"] = max(0.001, time.Until(deadline).Seconds())
	}
	payload, err := json.Marshal(frame)
	if err != nil {
		return reply, err
	}
	cmd := exec.CommandContext(ctx, helper)
	cmd.Stdin = bytes.NewReader(payload)
	output := &scriptOutput{max: limit}
	diagnostic := &scriptOutput{max: 65536}
	cmd.Stdout = output
	cmd.Stderr = diagnostic
	cmd.WaitDelay = 300 * time.Millisecond
	if err = cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return reply, ctx.Err()
		}
		return reply, fmt.Errorf("native script engine: %w", err)
	}
	if err = json.Unmarshal(output.buffer.Bytes(), &reply); err != nil {
		return reply, err
	}
	if reply.Error != "" {
		return reply, errors.New(reply.Error)
	}
	if reply.Result == nil {
		return reply, errors.New("native script did not return an object")
	}
	return reply, nil
}

var jscSlots = make(chan struct{}, 2)
var webkitSlots = make(chan struct{}, 3)

func (c *CoreConfig) executeNative(ctx context.Context, name string, j *RuleScript, program *compiledScript, globals object, h *scriptSession) (object, error) {
	slots := jscSlots
	if j.Engine == "webview" {
		slots = webkitSlots
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if h != nil {
		h.runtime.mu.RLock()
		current := h.currentLocked()
		h.runtime.mu.RUnlock()
		if !current {
			return nil, context.Canceled
		}
	}
	args := maps.Clone(globals)
	if args == nil {
		args = object{}
	}
	id := make([]byte, 5)
	_, _ = rand.Read(id)
	args["$script"] = object{"name": name, "type": j.Type, "startTime": float64(time.Now().UnixMilli()) / 1000, "sessionID": fmt.Sprintf("%x", id), "binaryBodyMode": j.BinaryBody}
	args["$environment"] = object{"system": "macOS", "language": strings.Split(os.Getenv("LANG"), ".")[0], "device-model": runtime.GOARCH}
	args["$network"] = object{"dns": []string{}, "v4": object{}, "v6": object{}, "wifi": object{}}
	if h != nil {
		args["$network"] = scriptNetwork(c.DNS.Nameserver)
	}
	args["$argument"] = j.Argument
	if j.BinaryBody {
		for _, key := range []string{"$request", "$response"} {
			if input, ok := args[key].(object); ok {
				if body, ok := input["body"].(string); ok {
					cloned := maps.Clone(input)
					cloned["body"] = base64.StdEncoding.EncodeToString([]byte(body))
					args[key] = cloned
				}
			}
		}
	}
	limit := 5 << 20
	if j.Type == "http-request" || j.Type == "http-response" {
		limit = 48 << 20
	}
	frame := object{"engine": j.Engine, "source": program.source, "type": j.Type, "binary": j.BinaryBody, "globals": args}
	var snapshot *nativeStoreSnapshot
	if h != nil && j.Type != "http-request" && j.Type != "http-response" {
		var err error
		snapshot, err = h.nativeSnapshot(j.Path, c.ProfileDirectory)
		if err != nil {
			return nil, err
		}
		frame["store"] = snapshot.export()
		limit = 48 << 20
	}
	out, err := callNative(ctx, frame, limit)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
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
	for _, line := range out.Logs {
		log.Printf("Script %s: %s", name, line)
	}
	for key, encoded := range out.Bodies {
		if !j.BinaryBody {
			return nil, errors.New("unexpected binary script output")
		}
		body, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(body) > 32<<20 {
			return nil, errors.New("invalid binary script output")
		}
		switch key {
		case "body":
			out.Result["body"] = string(body)
		case "response":
			r, ok := out.Result["response"].(object)
			if !ok {
				return nil, errors.New("missing binary response")
			}
			r["body"] = string(body)
		default:
			return nil, errors.New("invalid binary result field")
		}
	}
	if snapshot != nil {
		// Validate the entire result before changing persistent user data.
		data, err := json.Marshal(out.Result)
		if err != nil || len(data) > 4<<20 {
			return nil, errors.New("script result exceeds 4 MiB")
		}
		if err = h.commitNativeStore(ctx, snapshot, out.Store); err != nil {
			return nil, err
		}
	} else if len(out.Store.Writes) > 0 || len(out.Store.Reads) > 0 {
		return nil, errors.New("persistent store is unavailable for this script")
	}
	return out.Result, nil
}
