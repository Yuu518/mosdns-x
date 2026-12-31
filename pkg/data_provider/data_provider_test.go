package data_provider

import (
	"os"
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

type reloadListener struct {
	data   string
	reload func()
}

func (l *reloadListener) Update(b []byte) error {
	l.data = string(b)
	if l.data == "old" {
		l.reload()
	}
	return nil
}

func TestReloadDuringInitialUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.txt")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := NewDataProvider(zap.NewNop(), DataProviderConfig{File: path})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	l := &reloadListener{reload: func() {
		data := []byte("new")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		p.pushData(data)
	}}
	if err := p.LoadAndAddListener(l); err != nil {
		t.Fatal(err)
	}
	if l.data != "new" {
		t.Fatalf("listener got %q after reload", l.data)
	}
	p.pushData([]byte("next"))
	if l.data != "next" {
		t.Fatalf("listener got %q after registration", l.data)
	}
}
