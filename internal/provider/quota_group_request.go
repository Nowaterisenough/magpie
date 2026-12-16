package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// A provider-wide group can reuse a response only for the same query.
type groupRequest struct {
	method, url                         string
	login, keyField, tokenField, header string
}

// readWithLogin exchanges this key for a query token on the same origin.
// Neither request inherits model headers or the provider's balance token.
func (r groupRequest) readWithLogin(ctx context.Context, key string) ([]byte, error) {
	target, err := url.Parse(r.url)
	if err != nil || target.Hostname() == "" || target.User != nil || target.Scheme != "https" && !(target.Scheme == "http" && isLoopback(target.Hostname())) {
		return nil, errors.New("a quota login needs an HTTPS quota URL")
	}
	if !strings.HasPrefix(r.login, "/") || strings.HasPrefix(r.login, "//") || r.keyField == "" || r.tokenField == "" || !validHeaderName(r.header) {
		return nil, errors.New("give a login path, key field, token field and token header")
	}
	login := url.URL{Scheme: target.Scheme, Host: target.Host, Path: r.login}
	payload, err := json.Marshal(map[string]string{r.keyField: key})
	if err != nil {
		return nil, err
	}
	post, err := http.NewRequestWithContext(ctx, http.MethodPost, login.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	post.Header.Set("Content-Type", "application/json")
	b, err := sendBalanceRequest(post, Provider{}, balanceSource{}, true)
	if err != nil {
		return nil, fmt.Errorf("quota login: %w", err)
	}
	value, err := readBalanceValue(b, r.tokenField)
	token, ok := value.(string)
	if err != nil || !ok || strings.TrimSpace(token) == "" {
		return nil, errors.New("missing quota login token")
	}
	req, err := http.NewRequestWithContext(ctx, r.method, r.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(r.header, token)
	return sendBalanceRequest(req, Provider{}, balanceSource{}, true)
}
