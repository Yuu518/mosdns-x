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

package lru

import (
	"testing"
)

func TestCleanBatch(t *testing.T) {
	q := NewLRU[int, int](8, nil)
	for i := range 8 {
		q.Add(i, i)
	}
	var cursor CleanCursor[int, int]
	removeEven := func(k, v int) bool { return k%2 == 0 }
	for i := range 4 {
		n, more := q.CleanBatch(&cursor, 2, removeEven)
		if n != 1 || more != (i < 3) {
			t.Fatalf("batch %d: removed %d, more %v", i, n, more)
		}
	}
	for _, want := range []int{1, 3, 5, 7} {
		if k, _, ok := q.PopOldest(); !ok || k != want {
			t.Fatalf("eviction order changed: got %d, want %d", k, want)
		}
	}
}

func TestCleanBatchReplacedCursor(t *testing.T) {
	q := NewLRU[int, int](2, nil)
	q.Add(1, 1)
	q.Add(2, 2)
	var cursor CleanCursor[int, int]
	remove := func(int, int) bool { return true }
	if n, more := q.CleanBatch(&cursor, 1, remove); n != 1 || !more {
		t.Fatal("expected a second batch")
	}
	q.Del(2)
	q.Add(2, 3)
	if n, more := q.CleanBatch(&cursor, 1, remove); n != 0 || more {
		t.Fatal("resumed from a detached entry")
	}
	if v, ok := q.Get(2); !ok || v != 3 {
		t.Fatal("removed replacement")
	}
}

func Test_lru(t *testing.T) {
	var q *LRU[int, int]
	reset := func(maxSize int) {
		t.Helper()
		q = NewLRU[int, int](maxSize, nil)
	}

	add := func(keys ...int) {
		t.Helper()
		for _, key := range keys {
			q.Add(key, key)
		}
	}

	mustGet := func(keys ...int) {
		t.Helper()
		for _, key := range keys {
			gotV, ok := q.Get(key)
			if !ok || gotV != key {
				t.Fatalf("want %v, got %v", key, gotV)
			}
		}
	}

	emptyGet := func(keys ...int) {
		t.Helper()
		for _, key := range keys {
			gotV, ok := q.Get(key)
			if ok {
				t.Fatalf("want empty, got %v", gotV)
			}
		}
	}

	mustPopOldest := func(keys ...int) {
		t.Helper()
		for _, key := range keys {
			gotKey, gotV, ok := q.PopOldest()
			if !ok {
				t.Fatal()
			}
			if gotKey != key || gotV != gotKey {
				t.Fatalf("want key: %v, v: %v, got key: %v, v:%v", key, key, gotKey, gotV)
			}
		}
	}

	emptyPop := func() {
		t.Helper()
		gotKey, gotV, ok := q.PopOldest()
		if ok {
			t.Fatalf("want empty result, got key: %v, v:%v", gotKey, gotV)
		}
	}

	checkLen := func(want int) {
		t.Helper()
		if q.l.Len() != len(q.m) {
			t.Fatalf("possible mem leak: q.l.Len() %v != len(q.m){ %v", q.l.Len(), len(q.m))
		}
		if want != q.Len() {
			t.Fatalf("want %v, got %v", want, q.Len())
		}
	}

	// test add
	reset(4)
	add(1, 1, 1, 1, 1, 1, 2, 3)
	checkLen(3)
	mustGet(1, 2, 3)

	// test add overflow
	reset(2)
	add(1, 2, 3, 4, 5)
	checkLen(2)
	mustGet(4, 5)
	emptyGet(1, 2, 3)

	// test pop
	reset(3)
	add(1, 2, 3)
	mustPopOldest(1, 2, 3)
	checkLen(0)
	emptyPop()

	// test del
	reset(3)
	add(1, 2, 3)
	q.Del(2)
	q.Del(9999)
	mustPopOldest(1, 3)

	// test clean
	reset(4)
	add(1, 2, 3, 4)
	cleanFunc := func(key int, v int) (remove bool) {
		switch key {
		case 1, 3:
			return true
		}
		return false
	}
	if cleaned := q.Clean(cleanFunc); cleaned != 2 {
		t.Fatalf("q.Clean want cleaned = 2, got %v", cleaned)
	}
	mustPopOldest(2, 4)

	// test lru
	reset(4)
	add(1, 2, 3, 4) // 1 2 3 4
	mustGet(2, 3)   // 1 4 2 3
	mustPopOldest(1, 4, 2, 3)
}
