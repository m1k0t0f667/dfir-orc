package sources

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/archive"
)

// Installer resolves and downloads sources. It has no database dependency so
// it can also be used at image build time to pre-seed an offline bundle.
type Installer struct {
	HTTP        *http.Client
	GitHubToken string
	Arch        string // amd64 | arm64
}

func NewInstaller(token, arch string) *Installer {
	return &Installer{HTTP: &http.Client{Timeout: 30 * time.Minute}, GitHubToken: token, Arch: arch}
}

type ghRelease struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func (in *Installer) request(ctx context.Context, method, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "dfirlab-updater")
	if pu, err := url.Parse(u); err == nil && pu.Host == "api.github.com" {
		req.Header.Set("Accept", "application/vnd.github+json")
		if in.GitHubToken != "" {
			req.Header.Set("Authorization", "Bearer "+in.GitHubToken)
		}
	}
	resp, err := in.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, fmt.Errorf("%s %s: HTTP %d: %s", method, u, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return resp, nil
}

func (in *Installer) getJSON(ctx context.Context, u string, v any) error {
	resp, err := in.request(ctx, http.MethodGet, u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(v)
}

func (in *Installer) release(ctx context.Context, repo, tag string) (*ghRelease, error) {
	u := "https://api.github.com/repos/" + repo + "/releases/latest"
	if tag != "" {
		u = "https://api.github.com/repos/" + repo + "/releases/tags/" + url.PathEscape(tag)
	}
	var rel ghRelease
	if err := in.getJSON(ctx, u, &rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

// Resolve returns the version that should be installed: the pinned one if
// set, otherwise the latest upstream version.
func (in *Installer) Resolve(ctx context.Context, spec Spec, pinned string) (string, error) {
	switch spec.Type {
	case TypeGitHubRelease:
		rel, err := in.release(ctx, spec.Repo, pinned)
		if err != nil {
			return "", err
		}
		return rel.TagName, nil
	case TypeGitHubRepo:
		ref := pinned
		if ref == "" {
			ref = spec.Ref
		}
		if ref == "" {
			ref = "HEAD"
		}
		var c struct {
			SHA string `json:"sha"`
		}
		if err := in.getJSON(ctx, "https://api.github.com/repos/"+spec.Repo+"/commits/"+url.PathEscape(ref), &c); err != nil {
			return "", err
		}
		return c.SHA, nil
	case TypeHTTP:
		if pinned != "" {
			return pinned, nil
		}
		return in.httpFingerprint(ctx, spec)
	}
	return "", fmt.Errorf("unknown source type %q", spec.Type)
}

// httpFingerprint derives a version from the remote validators (ETag,
// Last-Modified, length) of every URL, without downloading the content.
func (in *Installer) httpFingerprint(ctx context.Context, spec Spec) (string, error) {
	h := sha256.New()
	for _, raw := range spec.URLs {
		u := expand(raw, "", in.Arch)
		resp, err := in.request(ctx, http.MethodHead, u)
		if err != nil {
			return "", err
		}
		resp.Body.Close()
		et, lm := resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
		if et == "" && lm == "" {
			lm = time.Now().UTC().Format("2006-01-02") // no validator: refresh daily
		}
		fmt.Fprintf(h, "%s|%s|%s|%d\n", u, et, lm, resp.ContentLength)
	}
	return "h-" + hex.EncodeToString(h.Sum(nil))[:12], nil
}

// Install downloads the given version into dest (which must not exist).
func (in *Installer) Install(ctx context.Context, spec Spec, version, dest string) error {
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	var err error
	switch spec.Type {
	case TypeGitHubRelease:
		err = in.installRelease(ctx, spec, version, dest)
	case TypeGitHubRepo:
		err = in.installRepo(ctx, spec, version, dest)
	case TypeHTTP:
		err = in.installHTTP(ctx, spec, dest)
	default:
		err = fmt.Errorf("unknown source type %q", spec.Type)
	}
	if err != nil {
		return err
	}
	if spec.Entry != "" {
		entry, err := findEntry(dest, spec.Entry)
		if err != nil {
			return err
		}
		if err := os.Chmod(entry, 0o755); err != nil {
			return err
		}
		rel, _ := filepath.Rel(dest, entry)
		if err := os.WriteFile(filepath.Join(dest, ".entry"), []byte(rel), 0o644); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(dest, ".version"), []byte(version), 0o644)
}

func (in *Installer) installRelease(ctx context.Context, spec Spec, tag, dest string) error {
	rel, err := in.release(ctx, spec.Repo, tag)
	if err != nil {
		return err
	}
	for _, pattern := range spec.Assets {
		want := expand(pattern, rel.TagName, in.Arch)
		found := false
		for _, a := range rel.Assets {
			if ok, _ := path.Match(want, a.Name); ok {
				if err := in.fetchAndUnpack(ctx, a.URL, a.Name, dest); err != nil {
					return err
				}
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("release %s %s has no asset %q", spec.Repo, rel.TagName, want)
		}
	}
	return nil
}

func (in *Installer) installRepo(ctx context.Context, spec Spec, sha, dest string) error {
	resp, err := in.request(ctx, http.MethodGet, "https://codeload.github.com/"+spec.Repo+"/tar.gz/"+sha)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var filter archive.Filter
	if len(spec.Subpaths) > 0 {
		filter = func(name string) string {
			for _, sp := range spec.Subpaths {
				sp = strings.Trim(sp, "/")
				if name == sp || strings.HasPrefix(name, sp+"/") {
					return name
				}
			}
			return ""
		}
	}
	return archive.ExtractTarGz(resp.Body, dest, 1, filter)
}

func (in *Installer) installHTTP(ctx context.Context, spec Spec, dest string) error {
	for _, raw := range spec.URLs {
		u := expand(raw, "", in.Arch)
		pu, err := url.Parse(u)
		if err != nil {
			return err
		}
		name := path.Base(pu.Path)
		if name == "" || name == "/" || name == "." {
			name = "download"
		}
		if err := in.fetchAndUnpack(ctx, u, name, dest); err != nil {
			return err
		}
	}
	return nil
}

// Download fetches a URL into dest (written atomically).
func (in *Installer) Download(ctx context.Context, u, dest string) error {
	resp, err := in.request(ctx, http.MethodGet, u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	tmp := dest + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}

func (in *Installer) fetchAndUnpack(ctx context.Context, u, name, dest string) error {
	tmp := filepath.Join(dest, ".download-"+safeName(name))
	resp, err := in.request(ctx, http.MethodGet, u)
	if err != nil {
		return err
	}
	f, err := os.Create(tmp)
	if err != nil {
		resp.Body.Close()
		return err
	}
	_, err = io.Copy(f, resp.Body)
	resp.Body.Close()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		f, err := os.Open(tmp)
		if err != nil {
			return err
		}
		defer f.Close()
		return archive.ExtractTarGz(f, dest, 0, nil)
	case strings.HasSuffix(lower, ".zip"), strings.HasSuffix(lower, ".whl"):
		// A Python wheel is a zip of the package, importable once unpacked.
		return archive.ExtractZip(tmp, dest, nil)
	case strings.HasSuffix(lower, ".gz"):
		return archive.Gunzip(tmp, filepath.Join(dest, strings.TrimSuffix(name, name[len(name)-3:])))
	default:
		return os.Rename(tmp, filepath.Join(dest, name))
	}
}

func findEntry(dir, pattern string) (string, error) {
	var matches []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			if ok, _ := filepath.Match(pattern, d.Name()); ok && !strings.HasPrefix(d.Name(), ".") {
				matches = append(matches, p)
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("no file matching %q after install", pattern)
	}
	// Prefer the shortest path (top-most match), skipping archives.
	sort.Slice(matches, func(i, j int) bool { return len(matches[i]) < len(matches[j]) })
	for _, m := range matches {
		l := strings.ToLower(m)
		if !strings.HasSuffix(l, ".zip") && !strings.HasSuffix(l, ".gz") && !strings.HasSuffix(l, ".sig") {
			return m, nil
		}
	}
	return matches[0], nil
}

// DirSize returns the total size of regular files under dir.
func DirSize(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}
