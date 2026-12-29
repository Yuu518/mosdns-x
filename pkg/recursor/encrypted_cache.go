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
	encryptedCacheFormat = "mosdns-x/encrypted-authorities/v1"
	encryptedCacheLimit  = 4 << 20
)

type encryptedCache struct {
	Format  string            `json:"format"`
	Servers []encryptedServer `json:"servers"`
}

type encryptedServer struct {
	Addr     netip.Addr `json:"addr"`
	Protocol string     `json:"protocol"`
	OK       bool       `json:"ok"`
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
		if !e.Addr.IsValid() || e.Addr.Zone() != "" || !e.Until.After(now) {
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
		state, ttl := encryptedResult(e.OK)
		if e.Until.Sub(now) > ttl {
			continue
		}
		t := in.get(e.Addr).transport(p)
		t.state, t.until = state, e.Until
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
					if t.state != encryptedUnknown && now.Before(t.until) {
						cache.Servers = append(cache.Servers, encryptedServer{Addr: addr, Protocol: protocol, OK: t.state == encryptedOK, Until: t.until.UTC()})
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
