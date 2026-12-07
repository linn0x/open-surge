package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
)

var cronParser = cron.NewParser(cron.SecondOptional | cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)

type scriptSession struct {
	slots   chan struct{}
	runtime *Runtime
	config  *CoreConfig
	ctx     context.Context
	cancel  context.CancelFunc
}

func (r *Runtime) loadScriptValues() error {
	r.scriptValues = make(map[string]string)
	if r.stateDir == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(r.stateDir, "script-store.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err = json.Unmarshal(data, &r.scriptValues); err != nil || r.scriptValues == nil {
		return errors.New("invalid persistent script store")
	}
	return nil
}

// Called during initialization or under Runtime.mu. Install the generation before dispatch.
func (r *Runtime) activateScripts(event string) {
	ctx, cancel := context.WithCancel(r.lifetime)
	s := &scriptSession{slots: r.scriptSlots, runtime: r, config: r.config, ctx: ctx, cancel: cancel}
	r.config.scriptHost.Store(s)
	for name, job := range r.config.Scripts {
		if isScriptURL(job.Path) && job.UpdateInterval >= 0 {
			r.scriptTasks.Add(1)
			go func() { defer r.scriptTasks.Done(); s.refreshLoop(ctx, name, job) }()
		}
		if job.Type == "cron" {
			r.scriptTasks.Add(1)
			go func() {
				defer r.scriptTasks.Done()
				for {
					now := time.Now()
					next := job.schedule.Next(now)
					if next.IsZero() {
						return
					}
					timer := time.NewTimer(time.Until(next))
					select {
					case <-ctx.Done():
						timer.Stop()
						return
					case <-timer.C:
						s.runEvent(name, object{"$cronexp": job.Cronexp})
					}
				}
			}()
		} else if job.Type == "event" && job.EventName == event {
			s.launch(name, event, object{})
		}
	}
}

// The caller holds the admission lock or is initializing the runtime.
func (s *scriptSession) launch(name, event string, data object) {
	// Each event VM owns its data. Notification options are the only nested
	// object and may also be retained by the controller for display.
	data = maps.Clone(data)
	if options, ok := data["script-options"].(object); ok {
		data["script-options"] = maps.Clone(options)
	}
	s.runtime.scriptTasks.Add(1)
	go func() {
		defer s.runtime.scriptTasks.Done()
		s.runEvent(name, object{"$event": object{"name": event, "data": data}})
	}()
}
func (s *scriptSession) runEvent(name string, globals object) {
	_, err := s.config.executeScript(s.ctx, name, globals)
	if err != nil && s.ctx.Err() == nil {
		log.Printf("Script %q: %v", name, err)
	}
}
func (s *scriptSession) currentLocked() bool {
	r := s.runtime
	return !r.closed && r.config.scriptHost.Load() == s && s.ctx.Err() == nil
}
func (s *scriptSession) event(ctx context.Context, name string, data object) bool {
	r := s.runtime
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil || !s.currentLocked() {
		return false
	}
	if name == "notification" {
		r.noticeID++
		notice := maps.Clone(data)
		notice["id"] = r.noticeID
		if len(r.notices) == 32 {
			r.notices = r.notices[1:]
		}
		r.notices = append(r.notices, notice)
	}
	for script, job := range s.config.Scripts {
		if job.Type == "event" && job.EventName == name {
			s.launch(script, name, data)
		}
	}
	return true
}
func storageKey(path string, key *string) string {
	if key == nil {
		sum := sha256.Sum256([]byte(path))
		return "path:" + hex.EncodeToString(sum[:])
	}
	if *key == "" || strings.ContainsAny(*key, "/\\\x00") {
		return ""
	}
	return "key:" + *key
}
func (s *scriptSession) read(key string) any {
	if s == nil || key == "" {
		return nil
	}
	r := s.runtime
	r.mu.RLock()
	defer r.mu.RUnlock()
	if value, ok := r.scriptValues[key]; ok && s.currentLocked() {
		return value
	}
	return nil
}
func (s *scriptSession) write(ctx context.Context, key string, value *string) bool {
	if s == nil || key == "" || value != nil && len(*value) > 32<<20 {
		return false
	}
	r := s.runtime
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil || !s.currentLocked() {
		return false
	}
	next := maps.Clone(r.scriptValues)
	if value == nil {
		delete(next, key)
	} else {
		next[key] = *value
	}
	return r.saveScriptValuesLocked(next) == nil
}

func (r *Runtime) saveScriptValuesLocked(next map[string]string) error {
	if r.stateDir != "" {
		data, err := json.Marshal(next)
		if err != nil {
			return err
		}
		if err = storeSet(filepath.Join(r.stateDir, "script-store.json"), data); err != nil {
			return err
		}
	}
	r.scriptValues = next
	return nil
}
func (s *scriptSession) choose(ctx context.Context, group, policy string) bool {
	if s == nil {
		return false
	}
	r := s.runtime
	r.mu.Lock()
	defer r.mu.Unlock()
	return ctx.Err() == nil && s.currentLocked() && r.chooseLocked(group, policy) == nil
}
func (s *scriptSession) details() object {
	groups := map[string][]string{}
	decisions := map[string]string{}
	if s != nil {
		r := s.runtime
		r.mu.RLock()
		defer r.mu.RUnlock()
		if s.currentLocked() {
			for _, g := range s.config.Groups {
				if g.Type == "select" && len(g.Proxies) > 0 {
					groups[g.Name] = slices.Clone(g.Proxies)
					decisions[g.Name] = g.Proxies[0]
					if v := r.selections[g.Name]; v != "" {
						decisions[g.Name] = v
					}
				}
			}
		}
	}
	return object{"groups": groups, "decisions": decisions}
}

func (r *Runtime) scriptEndpoints(mux *http.ServeMux) {
	mux.HandleFunc("GET /scripts", func(w http.ResponseWriter, req *http.Request) {
		cfg, _, _ := r.snapshot()
		names := make([]string, 0, len(cfg.Scripts))
		for k := range cfg.Scripts {
			names = append(names, k)
		}
		sort.Strings(names)
		rows := make([]object, 0, len(names))
		for _, name := range names {
			j := cfg.Scripts[name]
			rows = append(rows, object{"name": name, "type": j.Type, "cronexp": j.Cronexp, "event-name": j.EventName})
		}
		reply(w, 200, object{"scripts": rows})
	})
	run := func(w http.ResponseWriter, req *http.Request) {
		var b struct {
			Name           string `json:"script_name"`
			Trigger, Panel string
		}
		if err := readBody(w, req, &b); err != nil {
			bad(w, err)
			return
		}
		cfg, _, _ := r.snapshot()
		job := cfg.Scripts[b.Name]
		if job == nil {
			reply(w, 404, object{"message": "unknown script"})
			return
		}
		if (req.URL.Path == "/v1/scripting/cron/evaluate" && job.Type != "cron") || (job.Type != "cron" && job.Type != "generic" && job.Type != "event") {
			bad(w, errors.New("script requires its declared trigger"))
			return
		}
		globals := object{"$trigger": "http-api"}
		if b.Panel != "" && job.Type == "generic" && (b.Trigger == "button" || b.Trigger == "auto-interval") {
			globals["$trigger"] = b.Trigger
			globals["$input"] = object{"purpose": "panel", "position": "policy-selection", "panelName": b.Panel}
		} else if b.Trigger == "editor" {
			globals["$trigger"] = "editor"
		}
		if job.Type == "cron" {
			globals["$cronexp"] = job.Cronexp
		}
		if job.Type == "event" {
			globals["$event"] = object{"name": "manually", "data": object{}}
		}
		result, err := cfg.executeScript(req.Context(), b.Name, globals)
		if err != nil {
			bad(w, err)
			return
		}
		reply(w, 200, object{"result": result})
	}
	mux.HandleFunc("POST /scripts/run", run)
	mux.HandleFunc("POST /v1/scripting/cron/evaluate", run)
	mux.HandleFunc("POST /scripts/network-changed", func(w http.ResponseWriter, req *http.Request) {
		cfg, _, _ := r.snapshot()
		if !cfg.scriptHost.Load().event(req.Context(), "network-changed", object{}) {
			bad(w, fmt.Errorf("engine changed"))
			return
		}
		reply(w, 200, object{})
	})
}
