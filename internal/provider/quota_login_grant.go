package provider

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/yetone/magpie/internal/appdir"
	"github.com/yetone/magpie/internal/edit"
)

// The local grant is deliberately outside provider config, sync and backup.
// A different query, provider or key needs a fresh grant on this device.
func quotaGrantPath(id, name string) string {
	file := sha256.Sum256([]byte(id + "\x00" + name))
	return filepath.Join(appdir.Cache(), "quota-login-grants", fmt.Sprintf("%x", file))
}

func quotaGrant(g QuotaGroup, id, key string) string {
	config, _ := json.Marshal(g)
	sum := sha256.New()
	sum.Write(config)
	sum.Write([]byte(id + "\x00" + key))
	return fmt.Sprintf("%x", sum.Sum(nil))
}

func (g QuotaGroup) loginAllowed(id, key string) bool {
	b, err := os.ReadFile(quotaGrantPath(id, g.Name))
	if err != nil {
		return false
	}
	return bytes.Contains(b, []byte("\n"+quotaGrant(g, id, key)+"\n"))
}

// SetQuotaLogin lets the local operator grant or revoke a saved group's
// key exchange. A grant covers exactly the keys currently switched on.
func SetQuotaLogin(p Provider, name, login string) error {
	file := quotaGrantPath(p.ID, name)
	if login == "" {
		err := os.Remove(file)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, g := range p.QuotaGroups {
		if g.Name != name {
			continue
		}
		r := g.request(g.URL, g.Method)
		address, err := r.loginURL()
		if err != nil {
			return err
		}
		if address != login {
			return errors.New("confirm the exact saved quota login URL")
		}
		var grants strings.Builder
		grants.WriteByte('\n')
		for _, k := range p.KeysOn() {
			grants.WriteString(quotaGrant(g, p.ID, k.Key))
			grants.WriteByte('\n')
		}
		if grants.Len() == 1 {
			return errors.New("no active keys for quota login")
		}
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			return err
		}
		return edit.WriteAtomic(file, []byte(grants.String()))
	}
	return errors.New("save the quota group before authorizing login")
}
