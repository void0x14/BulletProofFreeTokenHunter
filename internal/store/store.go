package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
)

// Store is a directory of plain-text .txt files. There is no database, no
// index, no lock and no append log. Every record is its own file. Writers
// only touch their own record file and last-writer-wins per file; one broken
// or overwritten file can never corrupt another record.
type Store struct {
	Root            string
	ItemsDir        string
	GatewaysDir     string
	OutboxDir       string
	StateDir        string
	KeysDir         string
	ProvidersDir    string
	FlowsDir        string
	AccountsDir     string
	TrajectoriesDir string
}

var tempSeq atomic.Uint64

func New(root string) (*Store, error) {
	if root == "" {
		root = "./data"
	}
	s := &Store{
		Root:            root,
		ItemsDir:        filepath.Join(root, "items"),
		GatewaysDir:     filepath.Join(root, "gateways"),
		OutboxDir:       filepath.Join(root, "outbox"),
		StateDir:        filepath.Join(root, "state"),
		KeysDir:         filepath.Join(root, "keys"),
		ProvidersDir:    filepath.Join(root, "providers"),
		FlowsDir:        filepath.Join(root, "flows"),
		AccountsDir:     filepath.Join(root, "accounts"),
		TrajectoriesDir: filepath.Join(root, "trajectories"),
	}
	for _, d := range []string{s.Root, s.ItemsDir, s.GatewaysDir, s.OutboxDir, s.StateDir, s.KeysDir, s.ProvidersDir, s.FlowsDir, s.AccountsDir, s.TrajectoriesDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func ItemKey(source, externalID string) string {
	if strings.TrimSpace(externalID) == "" {
		externalID = ""
	}
	sum := sha256.Sum256([]byte(source + "\x00" + externalID))
	return hex.EncodeToString(sum[:12])
}

// ItemKeyFor derives a stable ID from source + external ID (or URL/title when
// external ID is missing).
func ItemKeyFor(it *model.Item) string {
	ext := it.ExternalID
	if strings.TrimSpace(ext) == "" {
		ext = it.URL + "\x00" + it.Title
	}
	return ItemKey(it.Source, ext)
}

func Sanitize(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "_"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" || out == "_" {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:8])
	}
	if len(out) > 120 {
		sum := sha256.Sum256([]byte(out))
		out = out[:80] + "-" + hex.EncodeToString(sum[:6])
	}
	return out
}

func (s *Store) itemPath(source, id string) string {
	return filepath.Join(s.ItemsDir, Sanitize(source), Sanitize(id)+".txt")
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// Atomic rename means a reader never sees a half-written file. This is not
	// a lock and does not coordinate writers: last rename wins.
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+Sanitize(filepath.Base(path))+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writeAtomic(path, b)
}

func (s *Store) SaveItem(it *model.Item) error {
	if it.ID == "" {
		it.ID = ItemKeyFor(it)
	}
	if it.Source == "" {
		it.Source = "unknown"
	}
	now := time.Now().UTC()
	if it.FirstSeenAt.IsZero() {
		it.FirstSeenAt = now
	}
	it.LastSeenAt = now
	return writeJSON(s.itemPath(it.Source, it.ID), it)
}

func (s *Store) GetItem(source, id string) (*model.Item, bool) {
	b, err := os.ReadFile(s.itemPath(source, id))
	if err != nil {
		return nil, false
	}
	var it model.Item
	if err := json.Unmarshal(b, &it); err != nil {
		return nil, false
	}
	if it.ID == "" {
		it.ID = id
	}
	return &it, true
}

// GetItemByID finds an item by ID without knowing its source.
func (s *Store) GetItemByID(id string) (*model.Item, bool) {
	srcs, err := os.ReadDir(s.ItemsDir)
	if err != nil {
		return nil, false
	}
	for _, d := range srcs {
		if !d.IsDir() {
			continue
		}
		if it, ok := s.GetItem(d.Name(), id); ok {
			return it, true
		}
	}
	return nil, false
}

func (s *Store) ListItems() []*model.Item {
	var out []*model.Item
	_ = filepath.WalkDir(s.ItemsDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".txt") || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		var it model.Item
		if err := json.Unmarshal(b, &it); err != nil {
			// A corrupt file is isolated; skip it and keep reading the rest.
			return nil
		}
		if it.ID == "" {
			it.ID = strings.TrimSuffix(d.Name(), ".txt")
		}
		out = append(out, &it)
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].FirstSeenAt.Equal(out[j].FirstSeenAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].FirstSeenAt.After(out[j].FirstSeenAt)
	})
	return out
}

// GatewayID returns the file stem used for a gateway (the sanitized host).
func GatewayID(baseURL, host string) string {
	if strings.TrimSpace(host) == "" {
		host = baseURL
	}
	return Sanitize(strings.ToLower(host))
}

func (s *Store) gatewayPath(id string) string {
	return filepath.Join(s.GatewaysDir, Sanitize(id)+".txt")
}

func (s *Store) SaveGateway(g *model.Gateway) error {
	if g.ID == "" {
		g.ID = GatewayID(g.BaseURL, g.Host)
	}
	if g.FirstSeenAt.IsZero() {
		g.FirstSeenAt = time.Now().UTC()
	}
	return writeJSON(s.gatewayPath(g.ID), g)
}

func (s *Store) GetGateway(id string) (*model.Gateway, bool) {
	b, err := os.ReadFile(s.gatewayPath(id))
	if err != nil {
		return nil, false
	}
	var g model.Gateway
	if err := json.Unmarshal(b, &g); err != nil {
		return nil, false
	}
	return &g, true
}

func (s *Store) ListGateways() []*model.Gateway {
	var out []*model.Gateway
	entries, err := os.ReadDir(s.GatewaysDir)
	if err != nil {
		return out
	}
	for _, d := range entries {
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".txt") || strings.HasPrefix(d.Name(), ".") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.GatewaysDir, d.Name()))
		if err != nil {
			continue
		}
		var g model.Gateway
		if err := json.Unmarshal(b, &g); err != nil {
			continue
		}
		if g.ID == "" {
			g.ID = strings.TrimSuffix(d.Name(), ".txt")
		}
		out = append(out, &g)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Store) EnqueuePush(msg *model.PushMessage) error {
	if msg.Key == "" {
		msg.Key = msg.ItemID
	}
	if msg.CreatedAt.IsZero() {
		msg.CreatedAt = time.Now().UTC()
	}
	path := filepath.Join(s.OutboxDir, Sanitize(msg.Key)+".txt")
	if _, err := os.Stat(path); err == nil {
		return nil // already queued; last-writer-wins would be fine too
	}
	return writeJSON(path, msg)
}

func (s *Store) ListOutbox() []*model.PushMessage {
	var out []*model.PushMessage
	entries, err := os.ReadDir(s.OutboxDir)
	if err != nil {
		return out
	}
	for _, d := range entries {
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".txt") || strings.HasPrefix(d.Name(), ".") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.OutboxDir, d.Name()))
		if err != nil {
			continue
		}
		var m model.PushMessage
		if err := json.Unmarshal(b, &m); err != nil {
			continue
		}
		if m.Key == "" {
			m.Key = strings.TrimSuffix(d.Name(), ".txt")
		}
		out = append(out, &m)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) UpdatePush(msg *model.PushMessage) error {
	return writeJSON(filepath.Join(s.OutboxDir, Sanitize(msg.Key)+".txt"), msg)
}

func (s *Store) DeletePush(key string) error {
	err := os.Remove(filepath.Join(s.OutboxDir, Sanitize(key)+".txt"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// WriteState overwrites a collector's own plain-text state file.
func (s *Store) WriteState(job string, fields map[string]string) error {
	var b strings.Builder
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := strings.ReplaceAll(fields[k], "\n", " ")
		v = strings.ReplaceAll(v, "\r", " ")
		fmt.Fprintf(&b, "%s=%s\n", k, v)
	}
	return writeAtomic(filepath.Join(s.StateDir, Sanitize(job)+".txt"), []byte(b.String()))
}

func (s *Store) ReadStates() map[string]map[string]string {
	out := map[string]map[string]string{}
	entries, err := os.ReadDir(s.StateDir)
	if err != nil {
		return out
	}
	for _, d := range entries {
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".txt") || strings.HasPrefix(d.Name(), ".") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.StateDir, d.Name()))
		if err != nil {
			continue
		}
		m := map[string]string{}
		for _, line := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(line, "=")
			if ok {
				m[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		out[strings.TrimSuffix(d.Name(), ".txt")] = m
	}
	return out
}

// KeyID derives a stable file id from provider + key without exposing the key
// in the file name.
func KeyID(provider, key string) string {
	sum := sha256.Sum256([]byte(provider + "\x00" + key))
	return Sanitize(strings.ToLower(provider)) + "-" + hex.EncodeToString(sum[:8])
}

func (s *Store) keyPath(id string) string {
	return filepath.Join(s.KeysDir, Sanitize(id)+".txt")
}

func (s *Store) SaveKey(k *model.Key) error {
	if k.ID == "" {
		k.ID = KeyID(k.Provider, k.Key)
	}
	if k.ObtainedAt.IsZero() {
		k.ObtainedAt = time.Now().UTC()
	}
	return writeJSON(s.keyPath(k.ID), k)
}

func (s *Store) GetKey(id string) (*model.Key, bool) {
	b, err := os.ReadFile(s.keyPath(id))
	if err != nil {
		return nil, false
	}
	var k model.Key
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, false
	}
	if k.ID == "" {
		k.ID = strings.TrimSuffix(filepath.Base(s.keyPath(id)), ".txt")
	}
	return &k, true
}

func (s *Store) ListKeys() []*model.Key {
	var out []*model.Key
	entries, err := os.ReadDir(s.KeysDir)
	if err != nil {
		return out
	}
	for _, d := range entries {
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".txt") || strings.HasPrefix(d.Name(), ".") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.KeysDir, d.Name()))
		if err != nil {
			continue
		}
		var k model.Key
		if err := json.Unmarshal(b, &k); err != nil {
			continue
		}
		if k.ID == "" {
			k.ID = strings.TrimSuffix(d.Name(), ".txt")
		}
		out = append(out, &k)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ObtainedAt.Equal(out[j].ObtainedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].ObtainedAt.After(out[j].ObtainedAt)
	})
	return out
}

// FindActiveKey returns the newest active verified key for a provider.
func (s *Store) FindActiveKey(provider string) (*model.Key, bool) {
	for _, k := range s.ListKeys() {
		if k.Provider == provider && k.Status == "active" && k.Verified && strings.TrimSpace(k.Key) != "" {
			return k, true
		}
	}
	return nil, false
}

func (s *Store) providerPath(id string) string {
	return filepath.Join(s.ProvidersDir, Sanitize(id)+".txt")
}

func (s *Store) SaveProvider(p *model.Provider) error {
	if p.ID == "" {
		p.ID = Sanitize(strings.ToLower(p.Name))
	}
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	return writeJSON(s.providerPath(p.ID), p)
}

func (s *Store) GetProvider(id string) (*model.Provider, bool) {
	b, err := os.ReadFile(s.providerPath(id))
	if err != nil {
		return nil, false
	}
	var p model.Provider
	if json.Unmarshal(b, &p) != nil {
		return nil, false
	}
	if p.ID == "" {
		p.ID = id
	}
	return &p, true
}

func (s *Store) ListProviders() []*model.Provider {
	var out []*model.Provider
	entries, err := os.ReadDir(s.ProvidersDir)
	if err != nil {
		return out
	}
	for _, d := range entries {
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".txt") || strings.HasPrefix(d.Name(), ".") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.ProvidersDir, d.Name()))
		if err != nil {
			continue
		}
		var p model.Provider
		if json.Unmarshal(b, &p) != nil {
			continue
		}
		if p.ID == "" {
			p.ID = strings.TrimSuffix(d.Name(), ".txt")
		}
		out = append(out, &p)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Store) flowPath(id string) string {
	return filepath.Join(s.FlowsDir, Sanitize(id)+".txt")
}

func (s *Store) SaveFlow(f *model.Flow) error {
	if f.ID == "" {
		f.ID = Sanitize(strings.ToLower(f.Provider))
	}
	now := time.Now().UTC()
	if f.CreatedAt.IsZero() {
		f.CreatedAt = now
	}
	f.UpdatedAt = now
	return writeJSON(s.flowPath(f.ID), f)
}

func (s *Store) GetFlow(id string) (*model.Flow, bool) {
	b, err := os.ReadFile(s.flowPath(id))
	if err != nil {
		return nil, false
	}
	var f model.Flow
	if json.Unmarshal(b, &f) != nil {
		return nil, false
	}
	if f.ID == "" {
		f.ID = id
	}
	return &f, true
}

func (s *Store) ListFlows() []*model.Flow {
	var out []*model.Flow
	entries, err := os.ReadDir(s.FlowsDir)
	if err != nil {
		return out
	}
	for _, d := range entries {
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".txt") || strings.HasPrefix(d.Name(), ".") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.FlowsDir, d.Name()))
		if err != nil {
			continue
		}
		var f model.Flow
		if json.Unmarshal(b, &f) != nil {
			continue
		}
		if f.ID == "" {
			f.ID = strings.TrimSuffix(d.Name(), ".txt")
		}
		out = append(out, &f)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Store) accountPath(id string) string {
	return filepath.Join(s.AccountsDir, Sanitize(id)+".txt")
}

func (s *Store) SaveAccount(a *model.Account) error {
	if a.ID == "" {
		a.ID = Sanitize(a.Provider + "-" + a.Email)
	}
	now := time.Now().UTC()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	a.UpdatedAt = now
	return writeJSON(s.accountPath(a.ID), a)
}

func (s *Store) ListAccounts() []*model.Account {
	var out []*model.Account
	entries, err := os.ReadDir(s.AccountsDir)
	if err != nil {
		return out
	}
	for _, d := range entries {
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".txt") || strings.HasPrefix(d.Name(), ".") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.AccountsDir, d.Name()))
		if err != nil {
			continue
		}
		var a model.Account
		if json.Unmarshal(b, &a) != nil {
			continue
		}
		if a.ID == "" {
			a.ID = strings.TrimSuffix(d.Name(), ".txt")
		}
		out = append(out, &a)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (s *Store) SaveTrajectory(id string, data []byte) error {
	return writeAtomic(filepath.Join(s.TrajectoriesDir, Sanitize(id)+".txt"), data)
}
