package main

// Share links.
//
// Handing a family member a 24-hour read-only link beats handing out an
// account. A share is a signed random token plus a whitelist of relative
// paths kept in shares.json next to settings.json, so links survive a service
// restart and expire on their own.

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type shareEntry struct {
	Token   string   `json:"token"`
	Paths   []string `json:"paths"`
	Vault   bool     `json:"vault"`
	Exp     int64    `json:"exp"`
	Created int64    `json:"created"`
	By      string   `json:"by"`
}

func sharesPath() string {
	cur := selfPath()
	if cur == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(cur), "shares.json")
}

func (s *server) loadShares() map[string]shareEntry {
	out := make(map[string]shareEntry)
	p := sharesPath()
	if p == "" {
		return out
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return out
	}
	json.Unmarshal(b, &out)
	return out
}

func (s *server) saveShares(m map[string]shareEntry) error {
	p := sharesPath()
	if p == "" {
		return nil
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// liveShare returns the entry when the token exists and has not expired.
func (s *server) liveShare(tok string) (shareEntry, bool) {
	if tok == "" {
		return shareEntry{}, false
	}
	m := s.loadShares()
	e, ok := m[tok]
	if !ok {
		return shareEntry{}, false
	}
	if time.Now().Unix() > e.Exp {
		delete(m, tok)
		s.saveShares(m)
		return shareEntry{}, false
	}
	return e, true
}

func shareAllows(e shareEntry, rel string) bool {
	rel = filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
	for _, p := range e.Paths {
		if subtle.ConstantTimeCompare([]byte(p), []byte(rel)) == 1 {
			return true
		}
	}
	return false
}

// POST /api/share {paths, vault, hours} -> {token, url, expires}
func (s *server) shareCreate(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Paths []string `json:"paths"`
		Vault bool     `json:"vault"`
		Hours int      `json:"hours"`
	}
	if err := jsonDecode(w, r, &req); err != nil || len(req.Paths) == 0 {
		writeJSON(w, 400, map[string]string{"error": "请先选择文件"})
		return
	}
	if req.Vault {
		if s.roleOf(r) != "admin" {
			writeJSON(w, 403, map[string]string{"error": "无权分享私密相册"})
			return
		}
		if !s.vaultGuard(w, r) {
			return
		}
	}
	if req.Hours <= 0 || req.Hours > 168 {
		req.Hours = 24
	}
	kept := make([]string, 0, len(req.Paths))
	for _, p := range req.Paths {
		var full string
		var err error
		if req.Vault {
			full, err = s.resolveVault(p)
		} else {
			full, err = s.resolveMedia(p)
		}
		if err != nil {
			continue
		}
		if st, err := os.Stat(full); err != nil || st.IsDir() {
			continue
		}
		kept = append(kept, filepath.ToSlash(filepath.Clean(filepath.FromSlash(p))))
	}
	if len(kept) == 0 {
		writeJSON(w, 400, map[string]string{"error": "选中的文件都不存在了"})
		return
	}
	tok := newToken(16)
	now := time.Now()
	entry := shareEntry{Token: tok, Paths: kept, Vault: req.Vault,
		Exp:     now.Add(time.Duration(req.Hours) * time.Hour).Unix(),
		Created: now.Unix(), By: s.userOf(r)}
	m := s.loadShares()
	for k, v := range m { // sweep expired entries while we are here
		if now.Unix() > v.Exp {
			delete(m, k)
		}
	}
	m[tok] = entry
	if err := s.saveShares(m); err != nil {
		writeJSON(w, 500, map[string]string{"error": "保存分享失败: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]interface{}{
		"token": tok, "count": len(kept), "expires": entry.Exp,
		"url": "/s/" + tok,
	})
}

// GET /api/shares - admin list, GET /api/share-revoke?t= - admin revoke.
func (s *server) shareManage(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "管理分享链接") {
		return
	}
	m := s.loadShares()
	now := time.Now().Unix()
	changed := false
	for k, v := range m {
		if now > v.Exp {
			delete(m, k)
			changed = true
		}
	}
	if changed {
		s.saveShares(m)
	}
	if r.Method == http.MethodGet {
		list := make([]map[string]interface{}, 0, len(m))
		for _, v := range m {
			list = append(list, map[string]interface{}{
				"token": v.Token, "count": len(v.Paths), "vault": v.Vault,
				"expires": v.Exp, "created": v.Created, "by": v.By,
			})
		}
		sort.Slice(list, func(i, j int) bool {
			return list[i]["created"].(int64) > list[j]["created"].(int64)
		})
		writeJSON(w, 200, map[string]interface{}{"shares": list, "total": len(list)})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Token string `json:"token"`
		All   bool   `json:"all"`
	}
	if err := jsonDecode(w, r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
		return
	}
	removed := 0
	if req.All {
		removed = len(m)
		m = map[string]shareEntry{}
	} else if _, ok := m[req.Token]; ok {
		delete(m, req.Token)
		removed = 1
	}
	s.saveShares(m)
	writeJSON(w, 200, map[string]interface{}{"ok": true, "removed": removed})
}

// GET /api/share-info?t= - what the shared page may show. No login.
func (s *server) shareInfo(w http.ResponseWriter, r *http.Request) {
	e, ok := s.liveShare(r.URL.Query().Get("t"))
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "链接已失效或不存在"})
		return
	}
	files := make([]map[string]interface{}, 0, len(e.Paths))
	for _, rel := range e.Paths {
		var full string
		var err error
		if e.Vault {
			full, err = s.resolveVault(rel)
		} else {
			full, err = s.resolveMedia(rel)
		}
		if err != nil {
			continue
		}
		st, err := os.Stat(full)
		if err != nil || st.IsDir() {
			continue
		}
		files = append(files, map[string]interface{}{
			"path": rel, "name": filepath.Base(full), "size": st.Size(),
			"type": mediaType(full),
		})
	}
	writeJSON(w, 200, map[string]interface{}{"files": files, "expires": e.Exp})
}

// GET /api/share-media?t=&f= and /api/share-thumb?t=&f=
func (s *server) shareMedia(w http.ResponseWriter, r *http.Request) {
	e, ok := s.liveShare(r.URL.Query().Get("t"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	rel := r.URL.Query().Get("f")
	if !shareAllows(e, rel) {
		http.NotFound(w, r)
		return
	}
	var full string
	var err error
	if e.Vault {
		full, err = s.resolveVault(rel)
	} else {
		full, err = s.resolveMedia(rel)
	}
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if strings.HasSuffix(r.URL.Path, "share-thumb") {
		if t, e2 := s.thumbPath(rel); e2 == nil {
			full = t
		}
	}
	f, err := os.Open(full)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		http.NotFound(w, r)
		return
	}
	if strings.HasSuffix(r.URL.Path, "share-thumb") {
		w.Header().Set("Content-Type", "image/jpeg")
	} else {
		w.Header().Set("Content-Type", mimeFor(full))
	}
	w.Header().Set("Cache-Control", "private, max-age=600")
	http.ServeContent(w, r, filepath.Base(full), st.ModTime(), f)
}

// GET /s/<token> - standalone page for the recipient, no session needed.
func (s *server) sharePage(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.URL.Path, "/s/")
	if i := strings.IndexAny(tok, "?"); i >= 0 {
		tok = tok[:i]
	}
	if _, ok := s.liveShare(tok); !ok {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(410)
		w.Write([]byte(shareGoneHTML))
		return
	}
	page := strings.Replace(sharePageHTML, "__TOKEN__", tok, 1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte(page))
}

const shareGoneHTML = `<!doctype html><meta charset="utf-8"><title>链接已失效</title>
<div style="font:15px/1.7 -apple-system,system-ui,sans-serif;max-width:420px;margin:18vh auto;padding:0 24px;color:#3A3F47">
<h2 style="font-size:18px">这个分享链接已失效</h2>
<p>链接有效期最长 24 小时，或已被主人撤销。</p></div>`

const sharePageHTML = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>分享的照片</title>
<style>
:root{--bg:#F7F5F1;--card:#fff;--ink:#2A2E35;--muted:#7C8492;--line:#E7E2D9;--brand:#3F4BD8}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;padding-bottom:28px}
header{padding:18px 18px 8px}
h1{margin:0;font-size:17px;letter-spacing:.3px}
p.sub{margin:6px 0 0;color:var(--muted);font-size:12.5px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(120px,1fr));gap:6px;padding:14px 12px}
.cell{position:relative;aspect-ratio:1;border-radius:12px;overflow:hidden;background:#E8EAEE}
.cell img,.cell video{width:100%;height:100%;object-fit:cover;display:block}
.badge{position:absolute;right:6px;bottom:6px;background:rgba(0,0,0,.55);color:#fff;font-size:10px;padding:2px 6px;border-radius:999px}
.empty{padding:60px 20px;text-align:center;color:var(--muted)}
footer{text-align:center;color:var(--muted);font-size:11.5px;padding:16px}
#viewer{position:fixed;inset:0;background:#000;display:none;align-items:center;justify-content:center;z-index:9}
#viewer.on{display:flex}
#viewer img,#viewer video{max-width:100%;max-height:100%}
#viewer .close{position:absolute;top:14px;right:16px;width:34px;height:34px;border-radius:50%;border:0;background:rgba(255,255,255,.16);color:#fff;font-size:18px}
</style></head>
<body>
<header><h1>分享的照片</h1><p class="sub" id="sub">加载中…</p></header>
<div class="grid" id="grid"></div>
<footer>由 Route NAS 分享 · 只读，不能上传或删除</footer>
<div id="viewer"><button class="close" id="vclose">✕</button><div id="vbody"></div></div>
<script>
var T = "__TOKEN__";
function fmt(n){ if(n<1048576) return (n/1024).toFixed(0)+' KB'; if(n<1073741824) return (n/1048576).toFixed(1)+' MB'; return (n/1073741824).toFixed(2)+' GB'; }
fetch('/api/share-info?t='+encodeURIComponent(T)).then(r=>r.json()).then(function(d){
  var files = d.files||[];
  var sub = document.getElementById('sub');
  if(!files.length){ document.getElementById('grid').innerHTML='<div class="empty" style="grid-column:1/-1">文件已被删除</div>'; sub.textContent=''; return; }
  sub.textContent = files.length+' 项 · 有效至 '+new Date(d.expires*1000).toLocaleString('zh-CN');
  var g = document.getElementById('grid');
  files.forEach(function(f, i){
    var cell = document.createElement('div'); cell.className='cell';
    var url = '/api/share-media?t='+encodeURIComponent(T)+'&f='+encodeURIComponent(f.path);
    var thumb = '/api/share-thumb?t='+encodeURIComponent(T)+'&f='+encodeURIComponent(f.path);
    var el;
    if(f.type==='video'){
      // A cover stored by the gallery renders on every browser; a <video> with
      // preload=metadata does not paint a frame on some Android browsers.
      el=document.createElement('img'); el.loading='lazy'; el.src=thumb;
      el.onerror=function(){
        var v=document.createElement('video'); v.preload='metadata'; v.muted=true; v.playsInline=true;
        v.setAttribute('playsinline',''); v.src=url+(url.indexOf('#')===-1?'#t=0.1':'');
        if(el.parentNode) el.parentNode.replaceChild(v,el);
      };
    }
    else { el=document.createElement('img'); el.loading='lazy'; el.src=thumb; el.onerror=function(){ el.src=url; }; }
    cell.appendChild(el);
    if(f.type==='video'){ var b=document.createElement('span'); b.className='badge'; b.textContent='视频'; cell.appendChild(b); }
    cell.onclick=function(){ open(f, url); };
    g.appendChild(cell);
  });
}).catch(function(){ document.getElementById('sub').textContent='加载失败，请重新打开链接'; });

function open(f, url){
  var v=document.getElementById('viewer'), b=document.getElementById('vbody');
  b.innerHTML='';
  if(f.type==='video'){ var el=document.createElement('video'); el.controls=true; el.autoplay=true; el.src=url; b.appendChild(el); }
  else { var im=document.createElement('img'); im.src=url; b.appendChild(im); }
  v.classList.add('on');
}
document.getElementById('vclose').onclick=function(){
  var v=document.getElementById('viewer'); v.classList.remove('on');
  document.getElementById('vbody').innerHTML='';
};
</script></body></html>`
