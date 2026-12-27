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

package redis_cache

import (
	"encoding/binary"
	"reflect"
	"testing"
	"time"
)

func Test_RedisValue(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name           string
		storedTime     time.Time
		expirationTime time.Time
		m              []byte
	}{
		{"test", now, now.Add(time.Second), make([]byte, 1024)},
		{"fractional seconds", time.Unix(1700000000, 900000001), time.Unix(1700000010, 900000001), []byte("response")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := packRedisData(tt.storedTime, tt.expirationTime, tt.m)
			defer data.Release()

			storedTime, expirationTime, m, err := unpackRedisValue(data.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if !storedTime.Equal(tt.storedTime) {
				t.Fatalf("storedTime: want %v, got %v", tt.storedTime, storedTime)
			}
			if !expirationTime.Equal(tt.expirationTime) {
				t.Fatalf("expirationTime: want %v, got %v", tt.expirationTime, expirationTime)
			}
			if !reflect.DeepEqual(m, tt.m) {
				t.Fatalf("m: want %v, got %v", tt.m, m)
			}
		})
	}
}

func TestLegacyRedisValue(t *testing.T) {
	b := make([]byte, 16)
	binary.BigEndian.PutUint64(b[:8], 1700000000)
	binary.BigEndian.PutUint64(b[8:], 1700000010)
	stored, expires, msg, err := unpackRedisValue(append(b, "response"...))
	if err != nil {
		t.Fatal(err)
	}
	if !stored.Equal(time.Unix(1700000000, 0)) || !expires.Equal(time.Unix(1700000010, 0)) || string(msg) != "response" {
		t.Fatalf("unexpected legacy value: %v, %v, %q", stored, expires, msg)
	}
}
