package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// A provider-wide group can reuse a response only for the same query.
type groupRequest struct {
	method, url                         string
	login, keyField, tokenField, header string
}

func (g QuotaGroup) request(u, method string) groupRequest {
	return groupRequest{method: method, url: u, login: g.LoginPath, keyField: g.KeyField, tokenField: g.TokenField, header: g.TokenHeader}
}

func (g QuotaGroup) needsLogin() bool {
	return g.LoginPath != "" || g.KeyField != "" || g.TokenField != "" || g.TokenHeader != ""
}

// Both endpoints are literal paths on one public HTTPS origin. No URL
// templates, user info or query parameters take part in a key exchange.
func (r groupRequest) loginURL() (string, error) {
	u, err := url.Parse(r.url)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Port() != "" && u.Port() != "443" || strings.ContainsAny(r.url, "?#%{}\\") || !safeQuotaPath(u.Path) {
		return "", errors.New("use an HTTPS quota URL with a public host and a plain path")
	}
	if !safeQuotaPath(r.login) || r.login == u.Path || r.keyField == "" || r.tokenField == "" || !quotaTokenHeader(r.header) {
		return "", errors.New("check the login path, key field, token field and token header")
	}
	u.Path = r.login
	return u.String(), nil
}

func quotaTokenHeader(header string) bool {
	name := strings.ToLower(header)
	return name == "authorization" || (strings.HasPrefix(name, "x-") && len(name) > 2 && validHeaderName(header) && !strings.HasPrefix(name, "x-forwarded-"))
}

// Exchange this key for a query token. Only the second request gets the
// token and neither inherits model headers, cookies or the balance token.
func (r groupRequest) readWithLogin(ctx context.Context, key string) ([]byte, error) {
	login, err := r.loginURL()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client := quotaLoginClient()
	defer client.CloseIdleConnections()
	payload, err := json.Marshal(map[string]string{r.keyField: key})
	if err != nil {
		return nil, errors.New("cannot encode quota login")
	}
	post, err := http.NewRequestWithContext(ctx, http.MethodPost, login, bytes.NewReader(payload))
	if err != nil {
		return nil, errors.New("invalid quota login URL")
	}
	post.Header.Set("Content-Type", "application/json")
	b, err := sendQuotaRequest(client, post)
	if err != nil {
		return nil, fmt.Errorf("quota login: %w", err)
	}
	value, err := readBalanceValue(b, r.tokenField)
	token, ok := value.(string)
	if err != nil || !ok || token == "" || len(token) > 8192 || strings.IndexFunc(token, func(c rune) bool { return c < 0x21 || c > 0x7e }) >= 0 || token == key {
		return nil, errors.New("invalid quota login token")
	}
	req, err := http.NewRequestWithContext(ctx, r.method, r.url, nil)
	if err != nil {
		return nil, errors.New("invalid quota query URL")
	}
	if strings.EqualFold(r.header, "Authorization") {
		token = "Bearer " + token
	}
	req.Header.Set(r.header, token)
	return sendQuotaRequest(client, req)
}

// Only locally generated diagnostics reach cards and logs. A service can
// echo credentials in its response body, status text or response headers.
func sendQuotaRequest(c *http.Client, req *http.Request) ([]byte, error) {
	req.Header.Set("Accept", "application/json")
	u := req.URL.String()
	if err := balanceReadLimits.take(req.Context(), u); err != nil {
		return nil, err
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, errors.New("quota service unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusTooManyRequests {
		return nil, balanceReadLimits.rateLimited(u, res.Header.Get("Retry-After"), nil)
	}
	balanceReadLimits.clear(u)
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("quota service returned HTTP %d", res.StatusCode)
	}
	const maxBody = 1 << 20
	b, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil || len(b) > maxBody || !json.Valid(b) {
		return nil, errors.New("invalid quota response")
	}
	if _, refused := balanceRefusal(b); refused {
		return nil, errors.New("quota request declined")
	}
	return b, nil
}
