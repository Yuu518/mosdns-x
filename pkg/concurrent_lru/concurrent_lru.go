/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package concurrent_lru

import (
	"hash/maphash"
	"sync"

	"github.com/pmkol/mosdns-x/pkg/lru"
)

type ShardedLRU[V any] struct {
	seed maphash.Seed
	l    []*ConcurrentLRU[string, V]
}

func NewShardedLRU[V any](
	shardNum, maxSizePerShard int,
	onEvict func(key string, v V),
) *ShardedLRU[V] {
	cl := &ShardedLRU[V]{
		seed: maphash.MakeSeed(),
		l:    make([]*ConcurrentLRU[string, V], shardNum),
	}

	for i := range cl.l {
		cl.l[i] = &ConcurrentLRU[string, V]{
			lru: lru.NewLRU[string, V](maxSizePerShard, onEvict),
		}
	}

	return cl
}

func (c *ShardedLRU[V]) Add(key string, v V) {
	sl := c.getShard(key)
	sl.Add(key, v)
}

func (c *ShardedLRU[V]) Del(key string) {
	sl := c.getShard(key)
	sl.Del(key)
}

func (c *ShardedLRU[V]) AddIf(key string, v V, replace func(V) bool) (evicted bool) {
	s := c.getShard(key)
	s.Lock()
	defer s.Unlock()
	old, ok := s.lru.Get(key)
	if ok && !replace(old) {
		return false
	}
	n := s.lru.Len()
	s.lru.Add(key, v)
	return !ok && s.lru.Len() == n
}

func (c *ShardedLRU[V]) EvictOldest(i int) bool {
	s := c.l[i]
	s.Lock()
	defer s.Unlock()
	var cursor lru.CleanCursor[string, V]
	n, _ := s.lru.CleanBatch(&cursor, 1, func(string, V) bool { return true })
	return n > 0
}

func (c *ShardedLRU[V]) DelIf(key string, match func(V) bool) {
	s := c.getShard(key)
	s.Lock()
	defer s.Unlock()
	if v, ok := s.lru.Get(key); ok && match(v) {
		s.lru.Del(key)
	}
}

func (c *ShardedLRU[V]) Clean(f func(key string, v V) (remove bool)) (removed int) {
	for i := range c.l {
		removed += c.l[i].Clean(f)
	}
	return removed
}

func (c *ShardedLRU[V]) TryCleanShard(i int, f func(key string, v V) bool) (removed int) {
	s := c.l[i]
	var cursor lru.CleanCursor[string, V]
	for {
		n, more := s.tryCleanBatch(&cursor, f)
		removed += n
		if !more {
			return removed
		}
	}
}

func (c *ShardedLRU[V]) Get(key string) (v V, ok bool) {
	sl := c.getShard(key)
	v, ok = sl.Get(key)
	return
}

func (c *ShardedLRU[V]) Len() int {
	sum := 0
	for _, shard := range c.l {
		sum += shard.Len()
	}
	return sum
}

func (c *ShardedLRU[V]) getShard(key string) *ConcurrentLRU[string, V] {
	n := maphash.String(c.seed, key) % uint64(len(c.l))
	return c.l[n]
}

// ConcurrentLRU is a lru.LRU with a lock.
// It is concurrent safe.
type ConcurrentLRU[K comparable, V any] struct {
	sync.Mutex
	lru *lru.LRU[K, V]
}

func NewConecurrentLRU[K comparable, V any](maxSize int, onEvict func(key K, v V)) *ConcurrentLRU[K, V] {
	return &ConcurrentLRU[K, V]{
		lru: lru.NewLRU[K, V](maxSize, onEvict),
	}
}

func (c *ConcurrentLRU[K, V]) Add(key K, v V) {
	c.Lock()
	defer c.Unlock()

	c.lru.Add(key, v)
}

func (c *ConcurrentLRU[K, V]) Del(key K) {
	c.Lock()
	defer c.Unlock()

	c.lru.Del(key)
}

func (c *ConcurrentLRU[K, V]) Clean(f func(key K, v V) (remove bool)) (removed int) {
	c.Lock()
	defer c.Unlock()

	return c.lru.Clean(f)
}

func (c *ConcurrentLRU[K, V]) tryCleanBatch(cursor *lru.CleanCursor[K, V], f func(K, V) bool) (int, bool) {
	if !c.TryLock() {
		return 0, false
	}
	defer c.Unlock()
	return c.lru.CleanBatch(cursor, 64, f)
}

func (c *ConcurrentLRU[K, V]) Get(key K) (v V, ok bool) {
	c.Lock()
	defer c.Unlock()

	v, ok = c.lru.Get(key)
	return
}

func (c *ConcurrentLRU[K, V]) Len() int {
	c.Lock()
	defer c.Unlock()

	return c.lru.Len()
}
