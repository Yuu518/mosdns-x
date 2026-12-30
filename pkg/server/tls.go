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

package server

import (
	"crypto/tls"
	"errors"
	"net"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/quic-go/quic-go"
	eTLS "gitlab.com/go-extension/tls"
	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/pkg/utils"
)

type cert[T tls.Certificate | eTLS.Certificate] struct {
	p atomic.Pointer[T]
}

func (c *cert[T]) get() *T {
	return c.p.Load()
}

func calculateTimeUntilMidnight() time.Duration {
	now := time.Now()
	nextMidnight := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, now.Location())
	return nextMidnight.Sub(now)
}

func tryCreateWatchCert[T tls.Certificate | eTLS.Certificate](certFile string, keyFile string, logger *zap.Logger, createFunc func(string, string) (T, error)) (*cert[T], error) {
	c, err := createFunc(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	cc := new(cert[T])
	cc.p.Store(&c)
	reload := func() {
		c, err := createFunc(certFile, keyFile)
		if err != nil {
			logger.Warn("failed to reload certificate", zap.String("cert", certFile), zap.String("key", keyFile), zap.Error(err))
			return
		}
		cc.p.Store(&c)
	}
	go func() {
		var watcherEvents <-chan fsnotify.Event
		var watcherErrors <-chan error
		watcher, err := fsnotify.NewWatcher()
		if err != nil {
			logger.Warn("failed to create cert watcher, falling back to daily reload", zap.Error(err))
		} else {
			defer watcher.Close()
			certDir, keyDir := filepath.Dir(certFile), filepath.Dir(keyFile)
			if err := watcher.Add(certDir); err != nil {
				logger.Warn("failed to watch cert dir", zap.String("dir", certDir), zap.Error(err))
			}
			if keyDir != certDir {
				if err := watcher.Add(keyDir); err != nil {
					logger.Warn("failed to watch key dir", zap.String("dir", keyDir), zap.Error(err))
				}
			}
			watcherEvents = watcher.Events
			watcherErrors = watcher.Errors
		}
		certName, keyName := filepath.Base(certFile), filepath.Base(keyFile)

		reloadTimer := time.NewTimer(time.Hour)
		reloadTimer.Stop()
		defer reloadTimer.Stop()
		dailyCheckTimer := time.NewTimer(calculateTimeUntilMidnight())
		defer dailyCheckTimer.Stop()
		for {
			select {
			case e, ok := <-watcherEvents:
				if !ok {
					watcherEvents = nil
					continue
				}
				if e.Op == fsnotify.Chmod {
					continue
				}
				if name := filepath.Base(e.Name); name != certName && name != keyName {
					continue
				}
				reloadTimer.Reset(time.Second)
			case err, ok := <-watcherErrors:
				if !ok {
					watcherErrors = nil
					continue
				}
				logger.Warn("cert watcher error", zap.Error(err))
			case <-reloadTimer.C:
				reload()
			case <-dailyCheckTimer.C:
				reload()
				dailyCheckTimer.Reset(calculateTimeUntilMidnight())
			}
		}
	}()
	return cc, nil
}

func (s *Server) CreateQUICListner(conn net.PacketConn, nextProtos []string) (*quic.EarlyListener, error) {
	if s.opts.Cert == "" || s.opts.Key == "" {
		return nil, errors.New("missing certificate for tls listener")
	}
	c, err := tryCreateWatchCert(s.opts.Cert, s.opts.Key, s.opts.Logger, tls.LoadX509KeyPair)
	if err != nil {
		return nil, err
	}
	return quic.ListenEarly(conn, &tls.Config{
		NextProtos: nextProtos,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return c.get(), nil
		},
	}, &quic.Config{
		Allow0RTT:                      true,
		InitialStreamReceiveWindow:     1252,
		MaxStreamReceiveWindow:         4 * 1024,
		InitialConnectionReceiveWindow: 8 * 1024,
		MaxConnectionReceiveWindow:     16 * 1024,
	})
}

func (s *Server) CreateETLSListner(l net.Listener, nextProtos []string) (net.Listener, error) {
	if s.opts.Cert == "" || s.opts.Key == "" {
		return nil, errors.New("missing certificate for tls listener")
	}
	c, err := tryCreateWatchCert(s.opts.Cert, s.opts.Key, s.opts.Logger, eTLS.LoadX509KeyPair)
	if err != nil {
		return nil, err
	}
	return eTLS.NewListener(l, &eTLS.Config{
		KernelOptions:  utils.ETLSKernelOptions(s.opts.KernelTX, s.opts.KernelRX),
		AllowEarlyData: true,
		MaxEarlyData:   4096,
		NextProtos:     nextProtos,
		Defaults: eTLS.Defaults{
			AllSecureCipherSuites: true,
			AllSecureCurves:       true,
		},
		GetCertificate: func(_ *eTLS.ClientHelloInfo) (*eTLS.Certificate, error) {
			return c.get(), nil
		},
	}), nil
}
