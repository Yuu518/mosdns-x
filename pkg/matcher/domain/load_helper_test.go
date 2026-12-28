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

package domain

import (
	"reflect"
	"sync"
	"testing"
)

func TestMatcherGroupNormalization(t *testing.T) {
	static := NewMixMatcher[string]()
	if err := static.Add("full:static.test", "static"); err != nil {
		t.Fatal(err)
	}
	dynamic := NewDynamicMatcher(func(b []byte) (Matcher[string], error) {
		m := NewMixMatcher[string]()
		return m, m.Add(string(b), "dynamic")
	})
	full := NewFullMatcher[string]()
	if err := full.Add("other.test", "other"); err != nil {
		t.Fatal(err)
	}
	group := new(MatcherGroup[string])
	group.Append(static)
	group.Append(dynamic)
	group.Append(full)
	if err := dynamic.Update([]byte("domain:test")); err != nil {
		t.Fatal(err)
	}
	if v, ok := group.Match("STATIC.test."); !ok || v != "static" {
		t.Fatalf("unexpected matcher priority: %q, %v", v, ok)
	}
	if err := dynamic.Update([]byte("full:ä.test")); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"Ä.TEST.":      "dynamic",
		"Ä.TEST..":     "",
		"OTHER.TEST.":  "other",
		"OTHER.TEST..": "",
		"unknown.test": "",
	} {
		if v, ok := group.Match(name); v != want || ok != (want != "") {
			t.Errorf("%q: got (%q, %v), want %q", name, v, ok, want)
		}
	}
}

func TestDynamicDomainReload(t *testing.T) {
	d := NewDynamicMatcher(func(b []byte) (Matcher[struct{}], error) {
		return ParseTextDomainFile(b)
	})
	if err := d.Update([]byte("old.test")); err != nil {
		t.Fatal(err)
	}
	if err := d.Update([]byte("new.test\nregexp:[")); err == nil {
		t.Fatal("accepted invalid update")
	}
	if _, ok := d.Match("OLD.TEST."); !ok {
		t.Fatal("lost previous rules")
	}
	if _, ok := d.Match("new.test"); ok {
		t.Fatal("published a partial update")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 1000 {
				if _, ok := d.Match("old.test"); !ok || d.Len() < 1 {
					t.Error("incomplete snapshot")
					return
				}
			}
		})
	}
	for i := range 100 {
		rules := "old.test"
		if i%2 == 0 {
			rules += "\nnew.test"
		}
		if err := d.Update([]byte(rules)); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
	if err := d.Update(nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Match("old.test"); ok || d.Len() != 0 {
		t.Fatal("empty update did not clear rules")
	}
}

func TestParseV2Suffix(t *testing.T) {
	tests := []struct {
		name string
		args string
		want []*V2filter
	}{
		{"1", "test@a1@a2,,", []*V2filter{{Tag: "test", Attrs: []string{"a1", "a2"}}}},
		{"1", ",test@a1,,test@a1", []*V2filter{{Tag: "test", Attrs: []string{"a1"}}, {Tag: "test", Attrs: []string{"a1"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ParseV2Suffix(tt.args); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseV2Suffix() = %v, want %v", got, tt.want)
			}
		})
	}
}
