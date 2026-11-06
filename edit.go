package main

// Rename a file and/or move it to another archive day.
//
// Why it matters here: the folder a photo lands in comes from its timestamp,
// and anything saved out of WeChat or re-exported by an editor carries a wrong
// one. Without this endpoint the only fix was a PC with a card reader.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var badNameChars = regexp.MustCompile(`[\\/:*?"<>|\x00-\x1f]`)

// POST /api/edit {path, vault?, name?, date?}
func (s *server) editFile(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "修改文件名或归档日期") {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Path  string `json:"path"`
		Vault bool   `json:"vault"`
		Name  string `json:"name"`
		Date  string `json:"date"` // YYYY-MM-DD
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
		return
	}
	if req.Vault && !s.vaultGuard(w, r) {
		return
	}

	root := s.dir
	resolve := s.resolveMedia
	if req.Vault {
		root = s.vaultDir
		resolve = s.resolveVault
	}
	oldFull, err := resolve(req.Path)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "路径无效"})
		return
	}
	st, err := os.Stat(oldFull)
	if err != nil || st.IsDir() {
		writeJSON(w, 404, map[string]string{"error": "文件不存在"})
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = filepath.Base(oldFull)
	}
	if badNameChars.MatchString(name) || name == "." || name == ".." || strings.HasPrefix(name, ".") {
		writeJSON(w, 400, map[string]string{"error": "文件名不能包含 / \\ : * ? \" < > | 等字符"})
		return
	}
	if len([]rune(name)) > 120 {
		writeJSON(w, 400, map[string]string{"error": "文件名过长（最多 120 字）"})
		return
	}
	if mediaType(name) == "" {
		writeJSON(w, 400, map[string]string{"error": "扩展名必须是照片或视频格式"})
		return
	}

	// Keep the current day folder unless a new date was given.
	relOld, err := filepath.Rel(root, oldFull)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "路径计算失败"})
		return
	}
	relOld = filepath.ToSlash(relOld)
	dirRel := filepath.ToSlash(filepath.Dir(filepath.FromSlash(relOld)))
	var mt time.Time
	if d := strings.TrimSpace(req.Date); d != "" {
		t, err := time.ParseInLocation("2006-01-02", d, beijing)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": "日期格式应为 2006-01-02"})
			return
		}
		if t.Year() < 2000 || t.After(time.Now().Add(48*time.Hour)) {
			writeJSON(w, 400, map[string]string{"error": "日期超出合理范围"})
			return
		}
		// Noon keeps the file inside the chosen day in every timezone.
		mt = time.Date(t.Year(), t.Month(), t.Day(), 12, 0, 0, 0, beijing)
		dirRel = mt.Format("2006/01/02")
	}

	destDir := filepath.Join(root, filepath.FromSlash(dirRel))
	if err := os.MkdirAll(destDir, 0755); err != nil {
		writeJSON(w, 500, map[string]string{"error": "创建目录失败: " + err.Error()})
		return
	}
	dest := filepath.Join(destDir, name)
	if dest != oldFull {
		if _, err := os.Stat(dest); err == nil {
			writeJSON(w, 409, map[string]string{"error": "同目录下已有同名文件"})
			return
		}
		s.writeMu.Lock()
		err = os.Rename(oldFull, dest)
		s.writeMu.Unlock()
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": "重命名失败: " + err.Error()})
			return
		}
	}
	if !mt.IsZero() {
		os.Chtimes(dest, mt, mt)
	}

	relNew, _ := filepath.Rel(root, dest)
	relNew = filepath.ToSlash(relNew)
	s.moveThumb(relOld, relNew)
	s.invalidateList()
	s.appendHistory(historyEntry{
		Time: time.Now().In(beijing).Format("2006-01-02 15:04:05"),
		User: s.userOf(r), Action: "edit", Name: name, Size: st.Size(),
		Type: mediaType(name), Result: "ok", Path: relNew,
	})
	writeJSON(w, 200, map[string]interface{}{
		"ok": true, "path": relNew, "name": name,
		"dir": filepath.ToSlash(dirRel), "vault": req.Vault,
	})
}
