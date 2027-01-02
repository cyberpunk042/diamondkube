package guard

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	kjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"
)

const (
	controllerStateVersion = 1
	maxControllerHistory   = 50
	maxControllerStateSize = 2 * 1024 * 1024
)

// ControllerState persists bounded reconciliation cycle history and counters across restarts
// with a canonical SHA-256 digest protecting against silent tampering.
type ControllerState struct {
	Version int           `json:"version"`
	Cluster string        `json:"cluster"`
	Cycles  int           `json:"cycles"`
	Last    CycleStatus   `json:"last"`
	History []CycleStatus `json:"history,omitempty"`
	Digest  string        `json:"digest"`
}

// stateHash computes the canonical SHA-256 of s without its Digest field.
func (s *ControllerState) stateHash() (string, error) {
	c := *s
	c.Digest = ""
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum), nil
}

// Verify checks required fields, bounded history, and the canonical SHA-256 digest.
func (s *ControllerState) Verify() error {
	if s == nil {
		return errors.New("controller state is required")
	}
	if s.Version != controllerStateVersion || s.Cluster == "" || s.Cycles < 0 {
		return errors.New("controller state is missing required version, cluster or valid cycle count")
	}
	if len(s.History) > maxControllerHistory {
		return fmt.Errorf("controller state history exceeds maximum of %d entries", maxControllerHistory)
	}
	want, err := s.stateHash()
	if err != nil {
		return err
	}
	if s.Digest != want {
		return errors.New("controller state digest does not match its contents")
	}
	return nil
}

// Snapshot returns a digest-sealed ControllerState representing the controller's current progress.
func (c *Controller) Snapshot() (*ControllerState, error) {
	c.mu.Lock()
	cycles, last, history := c.cycles, c.last, append([]CycleStatus(nil), c.history...)
	c.mu.Unlock()
	if len(history) > maxControllerHistory {
		history = history[len(history)-maxControllerHistory:]
	}
	s := &ControllerState{
		Version: controllerStateVersion,
		Cluster: c.cfg.Cluster,
		Cycles:  cycles,
		Last:    last,
		History: history,
	}
	d, err := s.stateHash()
	if err != nil {
		return nil, err
	}
	s.Digest = d
	return s, nil
}

// RestoreState validates s and resumes cycle counters and recent history on c.
func (c *Controller) RestoreState(s *ControllerState) error {
	if err := s.Verify(); err != nil {
		return err
	}
	if c.cfg.Cluster != "" && s.Cluster != c.cfg.Cluster {
		return fmt.Errorf("controller state belongs to another cluster (%q != %q)", s.Cluster, c.cfg.Cluster)
	}
	c.mu.Lock()
	c.cycles = s.Cycles
	c.last = s.Last
	c.ran = s.Cycles > 0
	c.history = append([]CycleStatus(nil), s.History...)
	c.mu.Unlock()
	return nil
}

// SaveControllerState atomically writes a verified ControllerState (0600) through os.OpenRoot,
// refusing symlinks and oversized files.
func SaveControllerState(path string, s *ControllerState) error {
	if err := s.Verify(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > maxControllerStateSize {
		return errors.New("controller state exceeds maximum size")
	}
	dir, base := filepath.Dir(path), filepath.Base(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if info, err := root.Lstat(base); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("controller state path %q is not a regular file", base)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp := ".controller-state-" + rand.Text()
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return root.Rename(tmp, base)
}

// LoadControllerState reads and strictly verifies a bounded regular ControllerState file.
// An absent file returns nil, nil.
func LoadControllerState(path string) (*ControllerState, error) {
	dir, base := filepath.Dir(path), filepath.Base(path)
	root, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(base)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("controller state path %q is not a regular file", base)
	}
	if info.Size() > maxControllerStateSize {
		return nil, fmt.Errorf("controller state file %q exceeds maximum size", base)
	}
	b, err := root.ReadFile(base)
	if err != nil {
		return nil, err
	}
	j, err := yaml.YAMLToJSONStrict(b)
	if err != nil {
		return nil, fmt.Errorf("controller state is not valid YAML: %w", err)
	}
	s := &ControllerState{}
	unknown, err := kjson.UnmarshalStrict(j, s)
	if err := errors.Join(append(unknown, err)...); err != nil {
		return nil, fmt.Errorf("controller state is invalid: %w", err)
	}
	if err := s.Verify(); err != nil {
		return nil, err
	}
	return s, nil
}

// Ensure time import is used cleanly when formatting timestamps in future extensions.
var _ = time.UTC
