package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// The Swift application owns the module catalog and reload transaction. The
// core forwards these API methods over its dedicated parent pipes and replies
// only after the application returns the outcome of that transaction.
type moduleBridgeKey struct{}
type moduleAnswer struct {
	UDPProtection string          `json:"udpProtection,omitempty"`
	ID            string          `json:"id"`
	Status        int             `json:"status"`
	Value         json.RawMessage `json:"value"`
}
type moduleBridge struct {
	writer  *json.Encoder
	writeMu sync.Mutex
	mu      sync.Mutex
	next    uint64
	pending map[string]chan moduleAnswer
}

func newModuleBridge(w io.Writer) *moduleBridge {
	return &moduleBridge{writer: json.NewEncoder(w), pending: map[string]chan moduleAnswer{}}
}
func (m *moduleBridge) readReplies(r io.Reader, rt *Runtime) {
	dec := json.NewDecoder(r)
	for {
		var answer moduleAnswer
		if err := dec.Decode(&answer); err != nil {
			return
		}
		if answer.UDPProtection != "" {
			ok := rt.switchUDPProtection(answer.UDPProtection)
			m.writeMu.Lock()
			err := m.writer.Encode(object{"id": answer.ID, "action": "udp-protection-result", "name": answer.UDPProtection, "ok": ok})
			m.writeMu.Unlock()
			if err != nil {
				return
			}
			continue
		}
		m.mu.Lock()
		ch := m.pending[answer.ID]
		m.mu.Unlock()
		if ch != nil {
			select {
			case ch <- answer:
			default:
			}
		}
	}
}
func (m *moduleBridge) submit(ctx context.Context, action, name string, body any) (moduleAnswer, error) {
	if m == nil {
		return moduleAnswer{}, errors.New("module operations require a running Open Surge application")
	}
	m.mu.Lock()
	if len(m.pending) >= 16 {
		m.mu.Unlock()
		return moduleAnswer{}, errors.New("too many simultaneous module operations")
	}
	m.next++
	id := strconv.FormatUint(m.next, 10)
	ch := make(chan moduleAnswer, 1)
	m.pending[id] = ch
	m.mu.Unlock()
	defer func() { m.mu.Lock(); delete(m.pending, id); m.mu.Unlock() }()
	m.writeMu.Lock()
	err := m.writer.Encode(object{"id": id, "action": action, "name": name, "body": body})
	m.writeMu.Unlock()
	if err != nil {
		return moduleAnswer{}, err
	}
	select {
	case <-ctx.Done():
		return moduleAnswer{}, ctx.Err()
	case answer := <-ch:
		if answer.Status < 200 || answer.Status > 599 || !json.Valid(answer.Value) {
			return moduleAnswer{}, errors.New("invalid module response from application")
		}
		return answer, nil
	}
}
func (r *Runtime) moduleEndpoints(mux *http.ServeMux) {
	for pattern, action := range map[string]string{
		"GET /v1/modules": "list", "GET /v1/modules/detail": "show",
		"POST /v1/modules": "set", "POST /modules/update": "update",
		"POST /profile/rules":     "add-rule",
		"POST /v1/profile/manage": "manage-profile",
		"POST /v1/events":         "events",
	} {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, req *http.Request) {
			var body any
			if req.Method == "POST" {
				limit := int64(64 << 10)
				if action == "manage-profile" {
					limit = 4 << 20
				}
				req.Body = http.MaxBytesReader(w, req.Body, limit)
				if err := readBody(w, req, &body); err != nil {
					bad(w, err)
					return
				}
			}
			ctx, cancel := context.WithTimeout(req.Context(), 120*time.Second)
			defer cancel()
			result, err := r.moduleBridge.submit(ctx, action, req.URL.Query().Get("name"), body)
			if err != nil {
				reply(w, 503, object{"message": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(result.Status)
			_, _ = w.Write(result.Value)
		})
	}
}
