// Package mcpserver exposes the DFIR Lab REST API as an MCP server, so that
// AI agents can drive collectors, imports, analyses and investigations.
package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Client talks to the DFIR Lab API with a user account. The session cookie
// is renewed transparently when it expires.
type Client struct {
	base     *url.URL
	username string
	password string
	// token: an API token (dfl_…), used instead of username and password.
	token string
	http  *http.Client

	mu       sync.Mutex
	loggedIn bool
}

type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("API %d : %s", e.Status, e.Message) }

// NewClient signs in with an API token when one is given (the only way
// for an account of the identity provider), else with a password.
func NewClient(baseURL, token, username, password string) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("DFIRLAB_URL invalide : %q", baseURL)
	}
	if token != "" {
		if !strings.HasPrefix(token, "dfl_") {
			return nil, errors.New("DFIRLAB_TOKEN invalide : un jeton d'API commence par dfl_")
		}
		if u.Scheme != "https" && !local(u.Hostname()) {
			log.Printf("dfirlab-mcp : attention, le jeton d'API circule en clair (%s) ; utilisez https", u.Scheme)
		}
		return &Client{base: u, token: token, http: &http.Client{}}, nil
	}
	if username == "" || password == "" {
		return nil, errors.New("DFIRLAB_TOKEN, ou DFIRLAB_USERNAME et DFIRLAB_PASSWORD, sont requis")
	}
	jar, _ := cookiejar.New(nil)
	return &Client{base: u, username: username, password: password,
		http: &http.Client{Jar: jar, Timeout: 0}}, nil
}

func local(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Client) url(path string, q url.Values) string {
	u := *c.base
	u.Path = c.base.Path + "/api" + path
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func (c *Client) login(ctx context.Context) error {
	body, _ := json.Marshal(map[string]string{"username": c.username, "password": c.password})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url("/auth/login", nil), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "dfirlab-mcp")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("connexion à DFIR Lab impossible : %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return decodeError(resp)
	}
	c.loggedIn = true
	return nil
}

func decodeError(resp *http.Response) error {
	var e struct {
		Error string `json:"error"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if json.Unmarshal(b, &e) == nil && e.Error != "" {
		return &APIError{Status: resp.StatusCode, Message: e.Error}
	}
	return &APIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(b))}
}

// do sends a request, logging in first and retrying once on 401.
func (c *Client) do(ctx context.Context, newReq func() (*http.Request, error)) (*http.Response, error) {
	for attempt := 0; attempt < 2; attempt++ {
		c.mu.Lock()
		if !c.loggedIn && c.token == "" {
			if err := c.login(ctx); err != nil {
				c.mu.Unlock()
				return nil, err
			}
		}
		c.mu.Unlock()
		req, err := newReq()
		if err != nil {
			return nil, err
		}
		req.Header.Set("X-Requested-With", "dfirlab-mcp")
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && c.token != "" {
			resp.Body.Close()
			return nil, errors.New("jeton d'API refusé : expiré, révoqué, ou compte désactivé")
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			resp.Body.Close()
			c.mu.Lock()
			c.loggedIn = false
			c.mu.Unlock()
			continue
		}
		if resp.StatusCode >= 300 {
			defer resp.Body.Close()
			return nil, decodeError(resp)
		}
		return resp, nil
	}
	return nil, errors.New("authentification refusée")
}

// JSON performs a JSON request and decodes the response into out (if set).
func (c *Client) JSON(ctx context.Context, method, path string, q url.Values, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	resp, err := c.do(ctx, func() (*http.Request, error) {
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.url(path, q), r)
		if err == nil && body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, err
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	return json.Unmarshal(b, out)
}

// Text performs a GET and returns the body as text, up to max bytes.
func (c *Client) Text(ctx context.Context, path string, q url.Values, max int64) (string, error) {
	resp, err := c.do(ctx, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, "GET", c.url(path, q), nil)
	})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return "", err
	}
	if int64(len(b)) > max {
		return string(b[:max]) + "\n\n[… rapport tronqué]\n", nil
	}
	return string(b), nil
}

// Upload streams a local file to POST /api/collections. Text fields are
// written before the file, as the API requires.
func (c *Client) Upload(ctx context.Context, path string, fields map[string]string, out any) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s n'est pas un fichier", path)
	}
	resp, err := c.do(ctx, func() (*http.Request, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		pr, pw := io.Pipe()
		mw := multipart.NewWriter(pw)
		go func() {
			defer f.Close()
			for _, k := range []string{"case_id", "name", "hostname", "password"} {
				if v := fields[k]; v != "" {
					if err := mw.WriteField(k, v); err != nil {
						pw.CloseWithError(err)
						return
					}
				}
			}
			part, err := mw.CreateFormFile("file", filepath.Base(path))
			if err == nil {
				_, err = io.Copy(part, f)
			}
			if err == nil {
				err = mw.Close()
			}
			pw.CloseWithError(err)
		}()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url("/collections", nil), pr)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", mw.FormDataContentType())
		return req, nil
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(out)
}

// Download saves an API file response to dest (written atomically).
func (c *Client) Download(ctx context.Context, path string, q url.Values, dest string) (int64, error) {
	resp, err := c.do(ctx, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, c.url(path, q), nil)
	})
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return 0, err
	}
	tmp := dest + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(f, resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return 0, err
	}
	return n, os.Rename(tmp, dest)
}

// pollInterval is shortened by tests.
var pollInterval = 5 * time.Second
