package web

import (
	"embed"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

//go:embed locales/*.json
var localesFS embed.FS

var localeCodeRE = regexp.MustCompile(`^[a-z]{2}$`)

func (s *Server) localeDir() string {
	if strings.TrimSpace(s.cfg.DataDir) == "" {
		return ""
	}
	return filepath.Join(s.cfg.DataDir, "locales")
}

// ensureLocales writes the embedded dictionaries to the data directory on
// first start and merges in any new keys on later starts. Existing external
// values win, so translator edits are preserved.
func (s *Server) ensureLocales() error {
	dir := s.localeDir()
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, lang := range []string{"ru", "en"} {
		merged := map[string]string{}
		if raw, err := localesFS.ReadFile("locales/" + lang + ".json"); err == nil {
			_ = json.Unmarshal(raw, &merged)
		}
		path := filepath.Join(dir, lang+".json")
		if raw, err := os.ReadFile(path); err == nil {
			var ext map[string]string
			if json.Unmarshal(raw, &ext) == nil {
				for k, v := range ext {
					merged[k] = v
				}
			}
		}
		raw, err := json.MarshalIndent(merged, "", "  ")
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) localeMessages(lang string) map[string]string {
	lang = strings.ToLower(strings.TrimSpace(lang))
	if !localeCodeRE.MatchString(lang) || lang == "ru" {
		return map[string]string{}
	}
	out := map[string]string{}
	if raw, err := localesFS.ReadFile("locales/" + lang + ".json"); err == nil {
		_ = json.Unmarshal(raw, &out)
	}
	if dir := s.localeDir(); dir != "" {
		if raw, err := os.ReadFile(filepath.Join(dir, lang+".json")); err == nil {
			var ext map[string]string
			if json.Unmarshal(raw, &ext) == nil {
				for k, v := range ext {
					out[k] = v
				}
			}
		}
	}
	return out
}

func (s *Server) localeExists(lang string) bool {
	lang = strings.ToLower(strings.TrimSpace(lang))
	if lang == "ru" {
		return true
	}
	if !localeCodeRE.MatchString(lang) {
		return false
	}
	if dir := s.localeDir(); dir != "" {
		if _, err := os.Stat(filepath.Join(dir, lang+".json")); err == nil {
			return true
		}
	}
	_, err := localesFS.ReadFile("locales/" + lang + ".json")
	return err == nil
}

func (s *Server) requestLang(r *http.Request) string {
	if v := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang"))); localeCodeRE.MatchString(v) && s.localeExists(v) {
		return v
	}
	if c, err := r.Cookie("hs_lang"); err == nil {
		v := strings.ToLower(strings.TrimSpace(c.Value))
		if localeCodeRE.MatchString(v) && s.localeExists(v) {
			return v
		}
	}
	for _, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		tag := strings.ToLower(strings.TrimSpace(strings.SplitN(part, ";", 2)[0]))
		if i := strings.IndexAny(tag, "-_"); i > 0 {
			tag = tag[:i]
		}
		if localeCodeRE.MatchString(tag) && s.localeExists(tag) {
			return tag
		}
	}
	return "ru"
}

func (s *Server) handleLocale(w http.ResponseWriter, r *http.Request) {
	lang := strings.ToLower(strings.TrimSpace(r.PathValue("lang")))
	lang = strings.TrimSuffix(lang, ".json")
	if !localeCodeRE.MatchString(lang) || !s.localeExists(lang) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, max-age=0")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	_ = json.NewEncoder(w).Encode(s.localeMessages(lang))
}
