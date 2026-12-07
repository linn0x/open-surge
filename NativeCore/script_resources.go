package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func isScriptURL(path string) bool {
	u, e := url.Parse(path)
	return e == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != ""
}
func allowedScriptURL(u *url.URL) bool {
	if u.Scheme == "https" {
		return u.Hostname() != ""
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return u.Scheme == "http" && (u.Hostname() == "localhost" || err == nil && ip.IsLoopback())
}
func scriptCachePath(directory, path string) string {
	if directory == "" {
		return ""
	}
	hash := sha256.Sum256([]byte(path))
	return filepath.Join(directory, ".open-surge-script-cache", hex.EncodeToString(hash[:])+".js")
}
func (j *RuleScript) cacheSource(directory string, source []byte) {
	path := scriptCachePath(directory, j.Path)
	if path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".update-*")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	_, err = f.Write(source)
	closeErr := f.Close()
	if err == nil && closeErr == nil {
		_ = os.Rename(f.Name(), path)
	}
}
func (j *RuleScript) initialProgram(name, directory string) (*compiledScript, error) {
	var previous *compiledScript
	if isScriptURL(j.Path) {
		path := scriptCachePath(directory, j.Path)
		if path != "" {
			if data, e := scriptSource(directory, path); e == nil {
				previous, _ = j.compile(context.Background(), name, data)
				info, e := os.Stat(path)
				if previous != nil && e == nil && (j.UpdateInterval < 0 || time.Since(info.ModTime()) < j.refreshPeriod()) {
					return previous, nil
				}
			}
		}
	}
	source, err := scriptSource(directory, j.Path)
	if err == nil {
		var p *compiledScript
		p, err = j.compile(context.Background(), name, source)
		if err == nil {
			if isScriptURL(j.Path) {
				j.cacheSource(directory, source)
			}
			return p, nil
		}
	}
	if previous != nil {
		log.Printf("Retaining cached script %q after update failed", name)
		return previous, nil
	}
	return nil, fmt.Errorf("load script %s: %w", name, err)
}
func (j *RuleScript) refreshPeriod() time.Duration {
	if j.UpdateInterval <= 0 {
		return 24 * time.Hour
	}
	return time.Duration(j.UpdateInterval) * time.Second
}
func (s *scriptSession) refreshLoop(ctx context.Context, name string, j *RuleScript) {
	period := j.refreshPeriod()
	delay := period
	if info, err := os.Stat(scriptCachePath(s.config.ProfileDirectory, j.Path)); err == nil {
		delay = max(time.Millisecond, time.Until(info.ModTime().Add(period)))
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		data, err := scriptSourceContext(ctx, s.config.ProfileDirectory, j.Path)
		if err == nil {
			var program *compiledScript
			program, err = j.compile(ctx, name, data)
			if err == nil {
				r := s.runtime
				r.mu.Lock()
				if s.currentLocked() {
					j.latest.Store(program)
					j.cacheSource(s.config.ProfileDirectory, data)
				}
				r.mu.Unlock()
			}
		}
		if err != nil && ctx.Err() == nil {
			log.Printf("Script %q refresh failed: %s", name, strings.ReplaceAll(err.Error(), "\n", " "))
		}
		timer.Reset(period)
	}
}
