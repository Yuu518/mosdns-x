package recursor

import (
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.uber.org/zap"
)

const (
	encryptedCacheFormat   = "mosdns-x/encrypted-authorities/v1"
	encryptedCacheLimit    = 4 << 20
	legacyEncryptedFailTTL = 24 * time.Hour
)

type encryptedCache struct {
	Format  string            `json:"format"`
	Servers []encryptedServer `json:"servers"`
}

type encryptedServer struct {
	Addr     netip.Addr `json:"addr"`
	Protocol string     `json:"protocol"`
	OK       bool       `json:"ok"`
	Fails    int        `json:"fails,omitempty"`
	Until    time.Time  `json:"until"`
}

func checkEncryptedCachePath(opts Opts) error {
	if opts.EncryptedCacheFile == "" || !opts.OpportunisticDoQ && !opts.OpportunisticDoT {
		return nil
	}
	path, err := filepath.Abs(opts.EncryptedCacheFile)
	if err != nil {
		return err
	}
	for _, file := range []string{opts.LocalRootFile, opts.AutoTrustFile} {
		if file == "" {
			continue
		}
		other, err := filepath.Abs(file)
		if err != nil {
			return err
		}
		if path == other || os.PathSeparator == '\\' && strings.EqualFold(path, other) {
			return errors.New("recursor: encrypted cache requires a separate file")
		}
	}
	return nil
}

func (in *infra) loadEncryptedCache(path string) error {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, encryptedCacheLimit+1))
	if err != nil {
		return err
	}
	if len(data) > encryptedCacheLimit {
		return errors.New("recursor: encrypted cache too large")
	}
	var cache encryptedCache
	if err := json.Unmarshal(data, &cache); err != nil {
		return err
	}
	if cache.Format != encryptedCacheFormat || len(cache.Servers) > 2*infraSize {
		return errors.New("recursor: invalid encrypted cache")
	}
	now := in.now()
	for _, e := range cache.Servers {
		if !e.Addr.IsValid() || e.Addr.Zone() != "" || e.Fails < 0 || e.Fails > len(encryptedBackoff) {
			continue
		}
		var p proto
		switch e.Protocol {
		case "dot":
			p = protoDoT
		case "doq":
			p = protoDoQ
		default:
			continue
		}
		t := encryptedTransport{state: encryptedOK, until: e.Until, fails: e.Fails}
		if e.OK {
			if e.Fails > 1 || e.Until.Sub(now) > encryptedOKDuration {
				continue
			}
		} else {
			if t.fails == 0 {
				if !t.until.After(now) {
					continue
				}
				t.fails = 1
				t.until = t.until.Add(encryptedBackoff[0] - legacyEncryptedFailTTL)
				in.encryptedDirty.Store(true)
			}
			if t.until.Sub(now) > encryptedBackoff[t.fails-1] {
				continue
			}
			t.state = encryptedFailed
		}
		if t.retain(now) {
			*in.get(e.Addr).transport(p) = t
		}
	}
	return nil
}

func (in *infra) encryptedSnapshot() encryptedCache {
	cache := encryptedCache{Format: encryptedCacheFormat}
	now := in.now()
	for i := range in.shards {
		sh := &in.shards[i]
		sh.mu.Lock()
		sh.servers.Clean(func(addr netip.Addr, s *serverInfo) bool {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.encrypted != nil {
				for j, protocol := range [...]string{"dot", "doq"} {
					t := &s.encrypted[j]
					if t.retain(now) {
						cache.Servers = append(cache.Servers, encryptedServer{
							Addr: addr, Protocol: protocol, OK: t.state == encryptedOK,
							Fails: t.fails, Until: t.until.UTC(),
						})
					}
				}
			}
			return false
		})
		sh.mu.Unlock()
	}
	return cache
}

func (r *Resolver) saveEncryptedCache() {
	path := r.opts.EncryptedCacheFile
	if path == "" || !r.infra.encryptedDirty.Swap(false) {
		return
	}
	data, err := json.Marshal(r.infra.encryptedSnapshot())
	if err == nil {
		err = writeFileAtomic(path, data)
	}
	if err != nil {
		r.infra.encryptedDirty.Store(true)
		r.logger.Warn("failed to save encrypted authority cache", zap.String("path", path), zap.Error(err))
	}
}
