package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"strings"
)

// Runtime replaces the entire map on every durable write. Holding its old map
// therefore gives a job a stable view without holding the lock while JS runs.
type nativeStoreSnapshot struct {
	defaultKey string
	values     map[string]string
}
type nativeStoreChanges struct {
	Reads  []string           `json:"reads"`
	Writes map[string]*string `json:"writes"`
}

func (s *scriptSession) nativeSnapshot(path, directory string) (*nativeStoreSnapshot, error) {
	s.runtime.mu.RLock()
	defer s.runtime.mu.RUnlock()
	if !s.currentLocked() {
		return nil, context.Canceled
	}
	if !strings.Contains(path, "://") && !filepath.IsAbs(path) {
		path = filepath.Join(directory, path)
	}
	return &nativeStoreSnapshot{defaultKey: storageKey(path, nil), values: s.runtime.scriptValues}, nil
}
func (t *nativeStoreSnapshot) allows(key string) bool {
	if key == t.defaultKey {
		return true
	}
	plain, ok := strings.CutPrefix(key, "key:")
	return ok && key == storageKey("", &plain)
}
func (t *nativeStoreSnapshot) export() object {
	visible := map[string]string{}
	for key, value := range t.values {
		if t.allows(key) {
			visible[key] = value
		}
	}
	return object{"defaultKey": t.defaultKey, "values": visible}
}
func (s *scriptSession) commitNativeStore(ctx context.Context, t *nativeStoreSnapshot, changes nativeStoreChanges) error {
	r := s.runtime
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil || !s.currentLocked() {
		return context.Canceled
	}
	check := func(key string) error {
		if !t.allows(key) {
			return errors.New("invalid persistent store key")
		}
		before, existed := t.values[key]
		now, exists := r.scriptValues[key]
		if existed != exists || now != before {
			return fmt.Errorf("persistent store conflict on %q; script changes were discarded", key)
		}
		return nil
	}
	for _, k := range changes.Reads {
		if err := check(k); err != nil {
			return err
		}
	}
	if len(changes.Writes) == 0 {
		return nil
	}
	next := maps.Clone(r.scriptValues)
	for k, v := range changes.Writes {
		if err := check(k); err != nil {
			return err
		}
		if v == nil {
			delete(next, k)
		} else {
			if len(*v) > 32<<20 {
				return errors.New("persistent store value exceeds 32 MiB")
			}
			next[k] = *v
		}
	}
	return r.saveScriptValuesLocked(next)
}
