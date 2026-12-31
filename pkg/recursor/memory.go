package recursor

import (
	"slices"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/miekg/dns"

	"github.com/pmkol/mosdns-x/pkg/concurrent_lru"
)

type cacheMemory struct {
	bytes     atomic.Int64
	evictions atomic.Uint64
	limit     int64
	mu        sync.Mutex
	next      int
	tables    []func(int) bool
	indexMu   sync.Mutex
	byName    map[string][]uint16
}

func (m *cacheMemory) trim() {
	if m.limit <= 0 || m.bytes.Load() <= m.limit {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cycle := cacheShards * len(m.tables)
	for misses := 0; misses < cycle && m.bytes.Load() > m.limit; {
		i := m.next
		m.next = (i + 1) % cycle
		if m.tables[i%len(m.tables)](i / len(m.tables)) {
			m.evictions.Add(1)
			misses = 0
		} else {
			misses++
		}
	}
}

func (m *cacheMemory) trackType(name string, typ uint16, delta int32) int {
	m.indexMu.Lock()
	defer m.indexMu.Unlock()
	types := m.byName[name]
	if delta > 0 {
		m.byName[name] = append(types, typ)
	} else if len(types) == 1 {
		delete(m.byName, name)
	} else {
		i := slices.Index(types, typ)
		m.byName[name] = slices.Delete(types, i, i+1)
	}
	if len(types) == 0 || delta < 0 && len(types) == 1 {
		return int(unsafe.Sizeof(name) + unsafe.Sizeof(types) + unsafe.Sizeof(typ))
	}
	return int(unsafe.Sizeof(typ))
}

func (m *cacheMemory) typesFor(name string) []uint16 {
	m.indexMu.Lock()
	defer m.indexMu.Unlock()
	return slices.Clone(m.byName[name])
}

type cacheTable[V comparable] struct {
	*concurrent_lru.ShardedLRU[V]
	mem   *cacheMemory
	count atomic.Int64
}

func newTable[V comparable](mem *cacheMemory, per int) *cacheTable[V] {
	t := &cacheTable[V]{mem: mem}
	t.ShardedLRU = concurrent_lru.NewShardedLRU[V](cacheShards, per, t.remove)
	mem.tables = append(mem.tables, func(i int) bool { return t.count.Load() > 0 && t.EvictOldest(i) })
	return t
}

func (t *cacheTable[V]) remove(key string, v V) {
	t.count.Add(-1)
	t.mem.bytes.Add(t.cost(key, v, -1))
}

func (t *cacheTable[V]) Add(key string, v V) {
	t.AddIf(key, v, nil)
}

func (t *cacheTable[V]) AddIf(key string, v V, replace func(V) bool) {
	size := t.cost(key, v, 1)
	if t.mem.limit > 0 && size > t.mem.limit {
		t.mem.bytes.Add(size + t.cost(key, v, -1))
		t.mem.trim()
		return
	}
	t.mem.bytes.Add(size)
	t.count.Add(1)
	evicted := t.ShardedLRU.AddIf(key, v, func(old V) bool {
		if replace != nil && !replace(old) {
			t.remove(key, v)
			return false
		}
		t.remove(key, old)
		return true
	})
	if evicted {
		t.mem.evictions.Add(1)
	}
	t.mem.trim()
}

func (t *cacheTable[V]) cost(key string, v V, delta int32) int64 {
	size := 64 + len(key)
	var data int64
	switch x := any(v).(type) {
	case *rrset:
		if x.trust == trustAnswer {
			size += t.mem.trackType(x.name, x.rtype, delta)
		}
		data = x.adjust(delta)
	case *negative:
		if x.rcode != dns.RcodeNameError {
			size += t.mem.trackType(x.name, x.qtype, delta)
		}
		size += int(unsafe.Sizeof(*x)) + len(x.name) + len(x.zone) + cap(x.proof)*8
		data = x.soa.adjust(delta)
		for _, p := range x.proof {
			data += p.adjust(delta)
		}
	case *zoneSec:
		size += int(unsafe.Sizeof(*x)) + len(x.zone) + cap(x.keys)*8
		data = x.keySet.adjust(delta)
	case *bogusEntry:
		size += int(unsafe.Sizeof(*x))
	case *failureEntry:
		size += int(unsafe.Sizeof(*x)) + len(x.err.Error())
	case *nsecZone:
		size += int(unsafe.Sizeof(*x)) + len(x.zone)
		x.mu.Lock()
		if delta > 0 {
			x.mem = t.mem
		} else {
			x.mem = nil
		}
		data = x.soa.adjust(delta)
		for _, e := range x.entries {
			data += e.adjust(delta)
		}
		x.mu.Unlock()
	}
	return int64(delta)*int64(size) + data
}

func (s *rrset) adjust(delta int32) int64 {
	if s == nil {
		return 0
	}
	refs := s.refs.Add(delta)
	if delta > 0 && refs != 1 || delta < 0 && refs != 0 {
		return 0
	}
	size := int(unsafe.Sizeof(*s)) + len(s.name) + len(s.zone) + cap(s.rrs)*16 + cap(s.sigs)*8 + cap(s.proof)*8
	for _, rr := range s.rrs {
		size += 40 + dns.Len(rr)
	}
	for _, sig := range s.sigs {
		size += 64 + dns.Len(sig)
	}
	n := int64(delta) * int64(size)
	for _, p := range s.proof {
		n += p.adjust(delta)
	}
	return n
}

func (e nsecEntry) adjust(delta int32) int64 {
	return int64(delta)*int64(int(unsafe.Sizeof(e))+len(e.name)) + e.set.adjust(delta)
}

func (z *nsecZone) replaceSet(slot **rrset, s *rrset) {
	if z.mem != nil && *slot != s {
		z.mem.bytes.Add(s.adjust(1) + (*slot).adjust(-1))
	}
	*slot = s
}

func (z *nsecZone) removeEntry(e nsecEntry) {
	if z.mem != nil {
		z.mem.bytes.Add(e.adjust(-1))
	}
}
