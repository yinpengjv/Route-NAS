package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html
var webFS embed.FS

const maxChunk = 4 << 20 // server-side cap for one PUT, browser sends 2 MiB

// Bump this whenever a new binary is built; /api/version exposes it and
// /api/update uses "-version" to prove a candidate binary can actually run.
const buildTag = "2026-11-06.21"

// The ONT has no reliable /etc/localtime. Pin archive dates to Beijing time
// so a photo taken just after midnight does not land in the previous UTC day.
var beijing = time.FixedZone("CST", 8*3600)

const maxListFiles = 3000
const maxHistoryLines = 500 // rotate the jsonl so it cannot grow forever
const maxHistoryReturn = 300

type mediaFile struct {
	Path  string `json:"path"`
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"`
	Type  string `json:"type"`
	Date  string `json:"date"`
	Thumb bool   `json:"thumb"`
}

const passSalt = "photobak-v1|"

type account struct {
	Name string
	Hash string
	Role string
}

type session struct {
	User string `json:"u"`
	Role string `json:"r"`
	Exp  int64  `json:"e"`
}

// settings are admin-controlled, persisted on the USB stick and applied to
// every client. Limits are in KiB/s; 0 means unlimited.
type settings struct {
	UploadLimitKBs    int  `json:"uploadLimitKBs"`
	DownloadLimitKBs  int  `json:"downloadLimitKBs"`
	SkipExisting      bool `json:"skipExisting"`
	SlowMode          bool `json:"slowMode"`
	CleanEnabled      bool `json:"cleanEnabled"`
	CleanIntervalDays int  `json:"cleanIntervalDays"`
	CleanDays         int  `json:"cleanDays"`
	CleanHistory      bool `json:"cleanHistory"`
	CleanParts        bool `json:"cleanParts"`
	CleanTmp          bool `json:"cleanTmp"`
	CleanBackups      bool `json:"cleanBackups"`
	CleanTrash        bool `json:"cleanTrash"`
	// VaultPinHash is the sha256 of the private-album PIN. Empty means the
	// album opens as soon as an admin is logged in. Never serialised to the
	// client - settingsPayload() strips it.
	VaultPinHash string `json:"vaultPinHash,omitempty"`
}

func defaultSettings() settings {
	return settings{SkipExisting: true, CleanEnabled: true, CleanIntervalDays: 1, CleanDays: 30,
		CleanHistory: true, CleanParts: true, CleanTmp: true}
}

func settingsPath() string {
	cur := selfPath()
	if cur == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(cur), "settings.json")
}

func sanitizeSettings(s settings) settings {
	// 100 MB/s is well past anything the USB stick can do; the upper bound only
	// exists to reject nonsense, and it must not clip the 15 MB/s preset.
	const maxLimitKBs = 102400
	if s.UploadLimitKBs < 0 || s.UploadLimitKBs > maxLimitKBs {
		s.UploadLimitKBs = 0
	}
	if s.DownloadLimitKBs < 0 || s.DownloadLimitKBs > maxLimitKBs {
		s.DownloadLimitKBs = 0
	}
	if s.CleanDays <= 0 || s.CleanDays > 365 {
		s.CleanDays = 30
	}
	if s.CleanIntervalDays <= 0 || s.CleanIntervalDays > 30 {
		s.CleanIntervalDays = 1
	}
	return s
}

func loadSettings() settings {
	d := defaultSettings()
	p := settingsPath()
	if p == "" {
		return d
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return d
	}
	// Start from the defaults so a key that is absent from an older
	// settings.json (e.g. skipExisting) keeps its default instead of
	// collapsing to the zero value.
	s := d
	if json.Unmarshal(b, &s) != nil {
		return d
	}
	return sanitizeSettings(s)
}

// pace spreads a transfer over time instead of letting a 128 KiB buffer
// burst onto the single ARM core all at once.
func pace(n, limit int64) {
	if n <= 0 || limit <= 0 {
		return
	}
	d := time.Duration(float64(n) / float64(limit) * float64(time.Second))
	if d > 2*time.Second {
		d = 2 * time.Second
	}
	if d > 0 {
		time.Sleep(d)
	}
}

type rateReader struct {
	r     io.Reader
	limit int64
}

func (rr *rateReader) Read(p []byte) (int, error) {
	n, err := rr.r.Read(p)
	pace(int64(n), rr.limit)
	return n, err
}

// rateReadSeeker keeps http.ServeContent's Range support (video seeking)
// while still limiting how fast bytes leave the USB stick.
type rateReadSeeker struct {
	io.ReadSeeker
	limit int64
}

func (rs *rateReadSeeker) Read(p []byte) (int, error) {
	n, err := rs.ReadSeeker.Read(p)
	pace(int64(n), rs.limit)
	return n, err
}

type historyEntry struct {
	Time   string `json:"time"`
	User   string `json:"user"`
	Action string `json:"action"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Type   string `json:"type"`
	Path   string `json:"path"`
	Result string `json:"result"`
	State  string `json:"state,omitempty"` // ok / trashed / missing, filled by /api/history
}

// Passwords are stored as salted hashes, never in plaintext. To change them,
// drop a users.json in .nas/ (see -users) with plaintext passwords; it is
// converted to hashes in memory at startup.
var defaultAccounts = []account{
	{"user", "8492f1e0be9a48501c987980a6ab99c39d91190f4c003bd495f4d966b13d35a2", "user"},
	{"admin", "7daf9a647de2731af932c2260a50169f63129302e3aa73e58faac8627d2922d8", "admin"},
}

func passHash(p string) string {
	sum := sha256.Sum256([]byte(passSalt + p))
	return hex.EncodeToString(sum[:])
}

type job struct {
	mu       sync.Mutex
	ID       string
	Name     string
	Size     int64
	Uploaded int64
	Tmp      string
	Final    string
	MTime    int64 // photo capture time in unix ms, used for the file timestamp
	Vault    bool  // destination is .private/ rather than the public archive
}

type server struct {
	dir         string
	tmpDir      string
	trashDir    string
	vaultDir    string
	secret      []byte
	accounts    map[string]account
	writeMu     sync.Mutex // serialize USB writes, a flash stick hates concurrency
	mediaSem    chan struct{}
	histMu      sync.Mutex
	histWrites  int
	mu          sync.Mutex
	jobs        map[string]*job
	listMu      sync.Mutex
	listCache   []mediaFile
	listAt      time.Time
	setMu       sync.RWMutex
	cfg         settings
	cleanMu     sync.Mutex
	lastCleanup time.Time
	pinMu       sync.Mutex
	pinFails    map[string]int
	pinLocked   map[string]time.Time
	dlMu        sync.Mutex
	dlJobs      map[string]*zipJob
}

func (s *server) getSettings() settings {
	s.setMu.RLock()
	defer s.setMu.RUnlock()
	return s.cfg
}

// A shared 128 KiB buffer would race between concurrent requests, so keep
// them in a pool. Fewer read/write syscalls matter a lot on this ARM core.
var copyBufPool = sync.Pool{New: func() interface{} {
	b := make([]byte, 128<<10)
	return &b
}}

func main() {
	// Be a polite guest on the ONT: one core, fewer GC cycles, lower OS
	// priority. Built in so older start.sh installs get it too.
	runtime.GOMAXPROCS(1)
	debug.SetGCPercent(150)
	lowerPriority()

	addr := flag.String("addr", "192.168.1.1:8088", "listen address, LAN only")
	dir := flag.String("dir", "/mnt/usb1_1/Pictures", "archive root on the USB disk")
	usersFile := flag.String("users", "", "optional JSON file overriding the built-in accounts")
	secretFile := flag.String("secret", "", "session signing secret (auto-created on first run)")
	showVersion := flag.Bool("version", false, "print build tag and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("photobak " + buildTag)
		return
	}

	accounts := make(map[string]account)
	for _, a := range defaultAccounts {
		accounts[a.Name] = a
	}
	if *usersFile != "" {
		b, err := os.ReadFile(*usersFile)
		if err != nil {
			log.Fatal("cannot read users file: ", err)
		}
		var cfg struct {
			Users []struct {
				Name     string `json:"name"`
				Password string `json:"password"`
				Role     string `json:"role"`
			} `json:"users"`
		}
		if err := json.Unmarshal(b, &cfg); err != nil || len(cfg.Users) == 0 {
			log.Fatal("invalid users file")
		}
		accounts = make(map[string]account)
		for _, u := range cfg.Users {
			if u.Name == "" {
				continue
			}
			role := u.Role
			if role != "admin" {
				role = "user"
			}
			accounts[u.Name] = account{u.Name, passHash(u.Password), role}
		}
	}

	sp := *secretFile
	if sp == "" {
		sp = filepath.Join(filepath.Dir(*dir), ".nas", "secret")
	}
	secret, err := loadSecret(sp)
	if err != nil {
		log.Fatal("session secret: ", err)
	}

	if err := os.MkdirAll(*dir, 0755); err != nil {
		log.Fatal("archive dir: ", err)
	}
	tmpDir := filepath.Join(*dir, ".uploading")
	if err := os.MkdirAll(tmpDir, 0755); err != nil {
		log.Fatal("temp dir: ", err)
	}
	// Deleted media is moved here instead of being unlinked. The leading dot
	// keeps listFiles from scanning it, and the original relative path is
	// preserved so restoring needs no separate index file.
	trashDir := filepath.Join(*dir, ".trash")
	if err := os.MkdirAll(trashDir, 0755); err != nil {
		log.Fatal("trash dir: ", err)
	}
	// The private album lives beside the archive in a dot directory, so the
	// gallery walk skips it and normal accounts never see the paths at all.
	// Only an admin session can list, view or move files in or out of it.
	vaultDir := filepath.Join(*dir, ".private")
	if err := os.MkdirAll(vaultDir, 0755); err != nil {
		log.Fatal("vault dir: ", err)
	}

	s := &server{dir: *dir, tmpDir: tmpDir, trashDir: trashDir, vaultDir: vaultDir, secret: secret,
		accounts: accounts, jobs: make(map[string]*job),
		mediaSem: make(chan struct{}, 4), cfg: loadSettings()}

	// Housekeeping checks once per day. When the scheduled cleanup is
	// enabled and the configured interval (1–30 days) has elapsed since the
	// last run, it scans; if there is nothing to clean it performs no
	// deletions at all. Changing the period or toggling cleanup in the web
	// UI takes effect without restarting the service.
	s.lastCleanup = time.Now()
	go func() {
		time.Sleep(2 * time.Minute)
		s.maybeCleanup()
		for {
			time.Sleep(24 * time.Hour)
			s.maybeCleanup()
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.page)
	mux.HandleFunc("/api/status", s.status)
	mux.HandleFunc("/api/init", s.init)
	mux.HandleFunc("/api/chunk", s.chunk)
	mux.HandleFunc("/api/finish", s.finish)
	mux.HandleFunc("/api/list", s.listFiles)
	mux.HandleFunc("/api/media", s.media)
	mux.HandleFunc("/api/system", s.system)
	mux.HandleFunc("/api/login", s.login)
	mux.HandleFunc("/api/delete", s.deleteFile)
	mux.HandleFunc("/api/delete-batch", s.deleteBatch)
	mux.HandleFunc("/api/trash", s.trashList)
	mux.HandleFunc("/api/trash-restore", s.trashRestore)
	mux.HandleFunc("/api/trash-delete", s.trashDelete)
	mux.HandleFunc("/api/trash-empty", s.trashEmpty)
	mux.HandleFunc("/api/vault", s.vaultList)
	mux.HandleFunc("/api/vault-unlock", s.vaultUnlock)
	mux.HandleFunc("/api/vault-pin", s.vaultPinSet)
	mux.HandleFunc("/api/edit", s.editFile)
	mux.HandleFunc("/api/zip-create", s.zipCreate)
	mux.HandleFunc("/api/zip", s.zipDownload)
	mux.HandleFunc("/api/share", s.shareCreate)
	mux.HandleFunc("/api/shares", s.shareManage)
	mux.HandleFunc("/api/share-revoke", s.shareManage)
	mux.HandleFunc("/api/share-info", s.shareInfo)
	mux.HandleFunc("/api/share-media", s.shareMedia)
	mux.HandleFunc("/api/share-thumb", s.shareMedia)
	mux.HandleFunc("/s/", s.sharePage)
	mux.HandleFunc("/api/vault-move", s.vaultMove)
	mux.HandleFunc("/api/vault-restore", s.vaultRestore)
	mux.HandleFunc("/api/vault-delete", s.vaultDelete)
	mux.HandleFunc("/api/history", s.history)
	mux.HandleFunc("/api/history-event", s.historyEvent)
	mux.HandleFunc("/api/history-clear", s.historyClear)
	mux.HandleFunc("/api/settings", s.settingsAPI)
	mux.HandleFunc("/api/upload-policy", s.uploadPolicy)
	mux.HandleFunc("/api/thumb", s.thumb)
	mux.HandleFunc("/api/cleanup", s.cleanupAPI)
	mux.HandleFunc("/api/version", s.version)
	mux.HandleFunc("/api/update", s.update)
	mux.HandleFunc("/api/restart", s.restart)
	mux.HandleFunc("/api/rollback", s.rollback)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	log.Printf("photobak ready: http://%s  archive=%s", *addr, *dir)
	log.Fatal(srv.ListenAndServe())
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// current extracts the signed session from a header (normal API calls) or
// from a query parameter (<img>/<video> cannot send custom headers).
func (s *server) current(r *http.Request) (session, bool) {
	tok := r.Header.Get("X-Session")
	if tok == "" {
		tok = r.URL.Query().Get("s")
	}
	if tok == "" {
		return session{}, false
	}
	parts := strings.SplitN(tok, ".", 2)
	if len(parts) != 2 {
		return session{}, false
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(parts[0]))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(want)) != 1 {
		return session{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return session{}, false
	}
	var c session
	if json.Unmarshal(raw, &c) != nil || c.Exp < time.Now().Unix() || c.User == "" {
		return session{}, false
	}
	return c, true
}

func (s *server) ok(w http.ResponseWriter, r *http.Request) bool {
	if _, valid := s.current(r); !valid {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "请先登录"})
		return false
	}
	return true
}

func (s *server) roleOf(r *http.Request) string {
	c, valid := s.current(r)
	if !valid {
		return ""
	}
	return c.Role
}

func (s *server) userOf(r *http.Request) string {
	c, valid := s.current(r)
	if !valid || c.User == "" {
		return "unknown"
	}
	return c.User
}

func (s *server) signSession(c session) string {
	raw, _ := json.Marshal(c)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		User string `json:"user"`
		Pass string `json:"pass"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
		return
	}
	a, found := s.accounts[req.User]
	if !found || subtle.ConstantTimeCompare([]byte(a.Hash), []byte(passHash(req.Pass))) != 1 {
		writeJSON(w, 401, map[string]string{"error": "账号或密码不正确"})
		return
	}
	c := session{User: a.Name, Role: a.Role, Exp: time.Now().Add(7 * 24 * time.Hour).Unix()}
	writeJSON(w, 200, map[string]interface{}{
		"token": s.signSession(c), "user": a.Name, "role": a.Role,
	})
}

// loadSecret keeps sessions valid across reboots by persisting the signing
// key on the USB stick. It is created once on first run.
func loadSecret(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(b))) >= 16 {
		return []byte(strings.TrimSpace(string(b))), nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	secret := []byte(hex.EncodeToString(buf))
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, secret, 0644); err != nil {
		return nil, err
	}
	return secret, nil
}

func (s *server) page(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	b, err := webFS.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	// The page compares this tag with /api/version so an old tab can offer a
	// reload instead of running stale markup after an update.
	b = bytes.Replace(b, []byte("__BUILD__"), []byte(buildTag), 1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

func (s *server) status(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	free, total, err := diskFree(s.dir)
	if err != nil {
		writeJSON(w, 200, map[string]interface{}{"dir": s.dir, "free": 0, "total": 0})
		return
	}
	writeJSON(w, 200, map[string]interface{}{"dir": s.dir, "free": free, "total": total})
}

type initReq struct {
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"`
	Vault bool   `json:"vault"` // upload straight into the private album (admin only)
}

func safeName(n string) string {
	n = strings.ReplaceAll(n, "\\", "/")
	n = filepath.Base(n)
	n = strings.Trim(n, " .\t\r\n")
	var b strings.Builder
	for _, r := range n {
		if r < 32 || r == '/' || r == ':' {
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	if out == "" || out == "." || out == ".." {
		return ""
	}
	runes := []rune(out)
	if len(runes) > 160 {
		out = string(runes[:160])
	}
	return out
}

func jobID(name string, size, mtime int64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%d", name, size, mtime)))
	return hex.EncodeToString(sum[:])[:24]
}

func (s *server) init(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req initReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
		return
	}
	name := safeName(req.Name)
	if name == "" || req.Size < 0 {
		writeJSON(w, 400, map[string]string{"error": "文件名无效"})
		return
	}
	// The USB stick is FAT32: refuse anything a single file cannot hold.
	if req.Size > (4<<30 - 1) {
		writeJSON(w, 400, map[string]string{"error": "单个文件超过 4GB，FAT32 存不下，请先在电脑上处理"})
		return
	}

	// Uploads can target the private album directly. That is admin-only and
	// lands in .private/, so the gallery never lists these files.
	destRoot := s.dir
	if req.Vault {
		if s.roleOf(r) != "admin" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "只有管理员可以上传到私密相册"})
			return
		}
		if !s.vaultGuard(w, r) {
			return
		}
		destRoot = s.vaultDir
	}

	mt := req.MTime
	if mt <= 0 {
		mt = time.Now().UnixNano() / int64(time.Millisecond)
	}
	t := time.Unix(0, mt*int64(time.Millisecond)).In(beijing)
	day := filepath.Join(destRoot, t.Format("2006"), t.Format("01"), t.Format("02"))
	id := jobID(name, req.Size, mt)
	if req.Vault {
		id = "v" + id // keep .part checkpoints of both targets apart
	}
	tmp := filepath.Join(s.tmpDir, id+".part")
	final := filepath.Join(day, name)

	if st, err := os.Stat(final); err == nil {
		if st.Size() == req.Size {
			rel, _ := filepath.Rel(destRoot, final)
			s.appendHistory(historyEntry{
				Time:   time.Now().In(beijing).Format("2006-01-02 15:04:05"),
				User:   s.userOf(r),
				Action: "upload", Name: name, Size: req.Size,
				Type: mediaType(name), Path: filepath.ToSlash(rel), Result: "duplicate",
			})
			writeJSON(w, 200, map[string]interface{}{"id": id, "uploaded": req.Size, "done": true, "path": final})
			return
		}
		ext := filepath.Ext(name)
		base := strings.TrimSuffix(name, ext)
		final = filepath.Join(day, fmt.Sprintf("%s-%d%s", base, time.Now().UnixNano()%100000, ext))
	}

	if req.Size == 0 {
		if err := os.MkdirAll(filepath.Dir(final), 0755); err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		f, err := os.OpenFile(final, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		f.Close()
		writeJSON(w, 200, map[string]interface{}{"id": id, "uploaded": 0, "done": true, "path": final})
		return
	}

	s.mu.Lock()
	j := s.jobs[id]
	s.mu.Unlock()
	if j == nil {
		j = &job{ID: id, Name: name, Size: req.Size, Tmp: tmp, Final: final, MTime: mt, Vault: req.Vault}
		// A leftover .part from an interrupted upload is a resumable checkpoint.
		if st, err := os.Stat(tmp); err == nil {
			j.Uploaded = st.Size()
			if j.Uploaded > req.Size {
				j.Uploaded = req.Size
				os.Truncate(tmp, req.Size)
			}
		}
		s.mu.Lock()
		s.jobs[id] = j
		s.mu.Unlock()
	}
	writeJSON(w, 200, map[string]interface{}{"id": id, "uploaded": j.Uploaded, "done": false})
}

func (s *server) chunk(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	if r.Method != http.MethodPut {
		http.Error(w, "PUT only", http.StatusMethodNotAllowed)
		return
	}
	id := r.URL.Query().Get("id")
	offset, err := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	if err != nil || offset < 0 {
		writeJSON(w, 400, map[string]string{"error": "offset 无效"})
		return
	}
	s.mu.Lock()
	j := s.jobs[id]
	s.mu.Unlock()
	if j == nil {
		writeJSON(w, 404, map[string]string{"error": "上传任务已失效，请重新选择文件"})
		return
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	j.mu.Lock()
	defer j.mu.Unlock()

	if offset != j.Uploaded {
		writeJSON(w, 409, map[string]interface{}{"error": "offset 不匹配", "uploaded": j.Uploaded})
		return
	}
	f, err := os.OpenFile(j.Tmp, os.O_WRONLY|os.O_CREATE, 0644)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "无法写入 U 盘（可能已变只读或被拔出）: " + err.Error()})
		return
	}
	if _, err = f.Seek(offset, io.SeekStart); err != nil {
		f.Close()
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	// Stream straight to disk; never buffer a whole photo or video in RAM.
	bp := copyBufPool.Get().(*[]byte)
	var body io.Reader = http.MaxBytesReader(w, r.Body, maxChunk+4096)
	if lim := int64(s.getSettings().UploadLimitKBs) * 1024; lim > 0 {
		body = &rateReader{r: body, limit: lim}
	}
	n, err := io.CopyBuffer(f, body, *bp)
	copyBufPool.Put(bp)
	f.Close()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "写入失败（空间不足或 U 盘变只读）: " + err.Error()})
		return
	}
	j.Uploaded += n
	writeJSON(w, 200, map[string]interface{}{"uploaded": j.Uploaded})
}

func (s *server) finish(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
		return
	}
	s.mu.Lock()
	j := s.jobs[req.ID]
	s.mu.Unlock()
	if j == nil {
		writeJSON(w, 404, map[string]string{"error": "上传任务已失效"})
		return
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	j.mu.Lock()
	defer j.mu.Unlock()

	if j.Uploaded != j.Size {
		writeJSON(w, 409, map[string]interface{}{"error": "数据不完整", "uploaded": j.Uploaded})
		return
	}
	f, err := os.OpenFile(j.Tmp, os.O_WRONLY, 0)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	if err = f.Sync(); err != nil {
		f.Close()
		writeJSON(w, 500, map[string]string{"error": "sync 失败: " + err.Error()})
		return
	}
	f.Close()

	if err = os.MkdirAll(filepath.Dir(j.Final), 0755); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	if err = os.Rename(j.Tmp, j.Final); err != nil {
		writeJSON(w, 500, map[string]string{"error": "归档失败: " + err.Error()})
		return
	}
	// Keep the capture time as the file timestamp, so the web viewer and
	// a PC file manager both show when the photo was actually taken.
	// Best effort: FAT32 rounds to 2 seconds and may refuse some values.
	if j.MTime > 0 {
		t := time.Unix(0, j.MTime*int64(time.Millisecond))
		os.Chtimes(j.Final, t, t)
	}
	if d, e := os.Open(filepath.Dir(j.Final)); e == nil {
		d.Sync()
		d.Close()
	}
	s.mu.Lock()
	delete(s.jobs, req.ID)
	s.mu.Unlock()
	s.invalidateList()

	root := s.dir
	if j.Vault {
		root = s.vaultDir
	}
	rel, relErr := filepath.Rel(root, j.Final)
	if relErr != nil {
		rel = j.Final
	}
	s.appendHistory(historyEntry{
		Time:   time.Now().In(beijing).Format("2006-01-02 15:04:05"),
		User:   s.userOf(r),
		Action: "upload",
		Name:   j.Name,
		Size:   j.Size,
		Type:   mediaType(j.Name),
		Path:   filepath.ToSlash(rel),
		Result: "ok",
	})
	writeJSON(w, 200, map[string]interface{}{"ok": true, "path": filepath.ToSlash(rel), "abs": j.Final})
}

func mediaType(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".heic", ".heif":
		return "image"
	case ".mp4", ".m4v", ".mov", ".3gp", ".webm", ".mkv", ".avi":
		return "video"
	}
	return ""
}

func mimeFor(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".png":
		return "image/png"
	case ".gif":
		return "image/gif"
	case ".webp":
		return "image/webp"
	case ".bmp":
		return "image/bmp"
	case ".heic":
		return "image/heic"
	case ".heif":
		return "image/heif"
	case ".mp4", ".m4v":
		return "video/mp4"
	case ".mov":
		return "video/quicktime"
	case ".3gp":
		return "video/3gpp"
	case ".webm":
		return "video/webm"
	case ".mkv":
		return "video/x-matroska"
	case ".avi":
		return "video/x-msvideo"
	}
	return "application/octet-stream"
}

func (s *server) invalidateList() {
	s.listMu.Lock()
	s.listAt = time.Time{}
	s.listMu.Unlock()
}

func writeList(w http.ResponseWriter, files []mediaFile) {
	writeJSON(w, 200, map[string]interface{}{
		"files":     files,
		"total":     len(files),
		"truncated": len(files) >= maxListFiles,
	})
}

// listFiles walks the archive tree. No database and no thumbnail generation:
// the browser loads originals directly and scales them with CSS. A short
// cache matters here: FAT32 long-name lookups are linear and expensive on a
// single ARM core when the gallery refreshes repeatedly.
func (s *server) listFiles(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	if r.URL.Query().Get("fresh") != "1" {
		s.listMu.Lock()
		fresh := !s.listAt.IsZero() && time.Since(s.listAt) < 5*time.Second
		cached := s.listCache
		s.listMu.Unlock()
		if fresh {
			writeList(w, cached)
			return
		}
	}
	root := s.dir
	files := make([]mediaFile, 0, 64)
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil {
			return nil
		}
		if info.IsDir() {
			if p != root && strings.HasPrefix(info.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(info.Name(), ".") || len(files) >= maxListFiles {
			return nil
		}
		typ := mediaType(info.Name())
		if typ == "" {
			return nil
		}
		rel, e := filepath.Rel(root, p)
		if e != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		rel = filepath.ToSlash(rel)
		parts := strings.Split(rel, "/")
		date := ""
		if len(parts) >= 3 {
			date = parts[0] + "-" + parts[1] + "-" + parts[2]
		}
		_, te := os.Stat(filepath.Join(root, ".thumbs", filepath.FromSlash(rel)))
		files = append(files, mediaFile{
			Path:  rel,
			Name:  info.Name(),
			Size:  info.Size(),
			MTime: info.ModTime().UnixNano() / int64(time.Millisecond),
			Type:  typ,
			Date:  date,
			Thumb: te == nil,
		})
		return nil
	})
	sort.Slice(files, func(i, j int) bool { return files[i].MTime > files[j].MTime })
	s.listMu.Lock()
	s.listCache = files
	s.listAt = time.Now()
	s.listMu.Unlock()
	writeList(w, files)
}

// media streams the original file. http.ServeContent handles Range requests,
// which is exactly what a <video> element needs in order to seek.
func (s *server) media(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	rel := r.URL.Query().Get("f")
	if rel == "" {
		http.Error(w, "missing f", http.StatusBadRequest)
		return
	}
	// Vault playback is admin-only and must be asked for explicitly, so a
	// leaked relative path is useless to a normal account.
	wantVault := r.URL.Query().Get("vault") == "1"
	if wantVault && s.roleOf(r) != "admin" {
		http.Error(w, "无权访问私密相册", http.StatusForbidden)
		return
	}
	if wantVault && !s.vaultGuard(w, r) {
		return
	}
	var full string
	var err error
	if wantVault {
		full, err = s.resolveVault(rel)
	} else {
		full, err = s.resolveMedia(rel)
	}
	if err != nil {
		http.Error(w, "bad path", http.StatusBadRequest)
		return
	}
	// Cap simultaneous transfers. A gallery grid firing a dozen original-image
	// requests at once would saturate the single ARM core and starve the ONT's
	// own voice/IPTV workloads.
	select {
	case s.mediaSem <- struct{}{}:
		defer func() { <-s.mediaSem }()
	case <-time.After(15 * time.Second):
		http.Error(w, "设备繁忙，请稍后重试", http.StatusServiceUnavailable)
		return
	}
	f, err := os.Open(full)
	if err != nil && !wantVault {
		// A deleted photo still lives in .trash under the very same relative
		// path, so history thumbnails and viewers keep working after deletion.
		if t, e := s.resolveTrash(rel); e == nil {
			if tf, te := os.Open(t); te == nil {
				f = tf
				full = t
				w.Header().Set("X-Photobak-Trashed", "1")
				err = nil
			}
		}
	}
	if err != nil || f == nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		http.NotFound(w, r)
		return
	}
	if r.URL.Query().Get("dl") == "1" {
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(filepath.Base(full)))
	}
	w.Header().Set("Content-Type", mimeFor(full))
	w.Header().Set("Cache-Control", "private, max-age=3600")
	var src io.ReadSeeker = f
	if lim := int64(s.getSettings().DownloadLimitKBs) * 1024; lim > 0 {
		src = &rateReadSeeker{ReadSeeker: f, limit: lim}
	}
	http.ServeContent(w, r, filepath.Base(full), st.ModTime(), src)
}

func readMem() (total, avail uint64) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	var free, buffers, cached uint64
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			total = v
		case "MemAvailable:":
			avail = v
		case "MemFree:":
			free = v
		case "Buffers:":
			buffers = v
		case "Cached:":
			cached = v
		}
	}
	if avail == 0 {
		avail = free + buffers + cached
	}
	return total * 1024, avail * 1024
}

// procRSS reads this process's resident set size from /proc/self/statm.
// It is much cheaper than runtime.ReadMemStats, which stops the world to
// gather heap stats — worth avoiding on a single-core ONT polled every few
// seconds.
func procRSS() uint64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0
	}
	pages, _ := strconv.ParseUint(f[1], 10, 64)
	return pages * uint64(os.Getpagesize())
}

func readCPU() (busy, total uint64) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		f := strings.Fields(line)
		var vals []uint64
		for _, s := range f[1:] {
			v, _ := strconv.ParseUint(s, 10, 64)
			vals = append(vals, v)
			total += v
		}
		if len(vals) >= 5 {
			busy = total - vals[3] - vals[4] // exclude idle and iowait
		} else if len(vals) >= 4 {
			busy = total - vals[3]
		}
		return busy, total
	}
	return 0, 0
}

// system reports ONT resource usage. Values come straight from /proc,
// so on non-Linux hosts they are simply zero.
func (s *server) system(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	memTotal, memAvail := readMem()
	b1, t1 := readCPU()
	time.Sleep(250 * time.Millisecond)
	b2, t2 := readCPU()
	cpu := 0.0
	if t2 > t1 {
		cpu = float64(b2-b1) / float64(t2-t1) * 100
		if cpu < 0 {
			cpu = 0
		}
		if cpu > 100 {
			cpu = 100
		}
	}
	load1, load5, load15 := 0.0, 0.0, 0.0
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 3 {
			load1, _ = strconv.ParseFloat(f[0], 64)
			load5, _ = strconv.ParseFloat(f[1], 64)
			load15, _ = strconv.ParseFloat(f[2], 64)
		}
	}
	uptime := 0.0
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 1 {
			uptime, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	free, total, err := diskFree(s.dir)
	if err != nil {
		free, total = 0, 0
	}
	writeJSON(w, 200, map[string]interface{}{
		"diskFree": free, "diskTotal": total,
		"memTotal": memTotal, "memAvailable": memAvail,
		"procRss": procRSS(), "goroutines": runtime.NumGoroutine(),
		"cpuPercent": cpu, "cpuCount": runtime.NumCPU(),
		"load1": load1, "load5": load5, "load15": load15,
		"uptime": uptime,
	})
}

// resolveMedia keeps every media path inside the archive root and refuses
// non-media files, so neither viewing nor deleting can touch other data.
func (s *server) resolveMedia(rel string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(rel))
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("bad path")
	}
	root, err := filepath.Abs(s.dir)
	if err != nil {
		return "", err
	}
	full, err := filepath.Abs(filepath.Join(root, clean))
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(full, root+string(os.PathSeparator)) {
		return "", fmt.Errorf("bad path")
	}
	for _, part := range strings.Split(clean, string(os.PathSeparator)) {
		if strings.HasPrefix(part, ".") {
			return "", fmt.Errorf("bad path")
		}
	}
	if mediaType(filepath.Base(full)) == "" {
		return "", fmt.Errorf("not a media file")
	}
	return full, nil
}

// thumbPath maps a media path to <root>/.thumbs/<same relative path>. The
// thumbnail needs no extension: it is always a JPEG and is served as such.
func (s *server) thumbPath(rel string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == "." || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("bad path")
	}
	for _, part := range strings.Split(clean, string(os.PathSeparator)) {
		if strings.HasPrefix(part, ".") {
			return "", fmt.Errorf("bad path")
		}
	}
	if mediaType(filepath.Base(clean)) == "" {
		return "", fmt.Errorf("not a media file")
	}
	root, err := filepath.Abs(s.dir)
	if err != nil {
		return "", err
	}
	base := filepath.Join(root, ".thumbs")
	full, err := filepath.Abs(filepath.Join(base, clean))
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(full, base+string(os.PathSeparator)) {
		return "", fmt.Errorf("bad path")
	}
	return full, nil
}

func looksLikeImage(b []byte) bool {
	if len(b) >= 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF {
		return true // JPEG
	}
	if len(b) >= 8 && b[0] == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G' {
		return true // PNG
	}
	if len(b) >= 12 && string(b[0:4]) == "RIFF" && string(b[8:12]) == "WEBP" {
		return true // WebP
	}
	return false
}

// thumb stores and serves the small preview image. The browser generates it
// (canvas), so the ONT never decodes a photo or video.
func (s *server) thumb(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	full, err := s.thumbPath(r.URL.Query().Get("f"))
	if err != nil {
		http.Error(w, "bad path", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodGet:
		// Posters of private-album items keep the archive's relative path, so
		// they would otherwise be readable by any logged-in account.
		held := s.vaultHolds(r.URL.Query().Get("f"))
		if s.roleOf(r) != "admin" && held {
			http.NotFound(w, r)
			return
		}
		if held && !s.vaultGuard(w, r) {
			return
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
		w.Header().Set("Content-Type", "image/jpeg")
		w.Header().Set("Cache-Control", "private, max-age=86400")
		http.ServeContent(w, r, filepath.Base(full), st.ModTime(), f)
	case http.MethodPost:
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil || !looksLikeImage(data) {
			writeJSON(w, 400, map[string]string{"error": "缩略图格式无效"})
			return
		}
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		tmp := full + ".tmp"
		if err := os.WriteFile(tmp, data, 0644); err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		if err := os.Rename(tmp, full); err != nil {
			os.Remove(tmp)
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		s.invalidateList()
		writeJSON(w, 200, map[string]interface{}{"ok": true, "bytes": len(data)})
	default:
		http.Error(w, "GET or POST", http.StatusMethodNotAllowed)
	}
}

// ---- Recycle bin ----------------------------------------------------------
// Deleting now moves the file under .trash/<original relative path> instead
// of unlinking it. That keeps history thumbnails viewable and makes restore
// a single rename, with no metadata database to corrupt on a power cut.

func (s *server) resolveTrash(rel string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(rel))
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("bad path")
	}
	root, err := filepath.Abs(s.trashDir)
	if err != nil {
		return "", err
	}
	full, err := filepath.Abs(filepath.Join(root, clean))
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(full, root+string(os.PathSeparator)) {
		return "", fmt.Errorf("bad path")
	}
	if mediaType(filepath.Base(full)) == "" {
		return "", fmt.Errorf("not a media file")
	}
	return full, nil
}

// ---- Private album --------------------------------------------------------
// A second dot directory, .private/, mirrors the archive. The gallery walk
// never descends into a dot directory, media needs an admin session plus an
// explicit vault=1 flag, and posters are gated the same way, so a normal
// account cannot list, open or even guess at a private item.

func (s *server) resolveVault(rel string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(rel))
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("bad path")
	}
	root, err := filepath.Abs(s.vaultDir)
	if err != nil {
		return "", err
	}
	full, err := filepath.Abs(filepath.Join(root, clean))
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(full, root+string(os.PathSeparator)) {
		return "", fmt.Errorf("bad path")
	}
	if mediaType(filepath.Base(full)) == "" {
		return "", fmt.Errorf("not a media file")
	}
	return full, nil
}

// vaultHolds is true when the path is no longer part of the public archive but
// does exist in the private album.
func (s *server) vaultHolds(rel string) bool {
	if rel == "" {
		return false
	}
	if _, err := os.Stat(filepath.Join(s.dir, filepath.FromSlash(filepath.Clean(rel)))); err == nil {
		return false
	}
	v, err := s.resolveVault(rel)
	if err != nil {
		return false
	}
	_, err = os.Stat(v)
	return err == nil
}

func (s *server) vaultList(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "查看私密相册") {
		return
	}
	if !s.vaultGuard(w, r) {
		return
	}
	files := make([]mediaFile, 0, 32)
	filepath.Walk(s.vaultDir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		typ := mediaType(info.Name())
		if typ == "" {
			return nil
		}
		rel, e := filepath.Rel(s.vaultDir, p)
		if e != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		mt := info.ModTime().UnixNano() / int64(time.Millisecond)
		_, te := os.Stat(filepath.Join(s.dir, ".thumbs", filepath.FromSlash(rel)))
		files = append(files, mediaFile{
			Path: filepath.ToSlash(rel), Name: info.Name(), Size: info.Size(),
			MTime: mt, Type: typ,
			Date:  time.Unix(0, mt*int64(time.Millisecond)).In(beijing).Format("2006-01-02"),
			Thumb: te == nil,
		})
		return nil
	})
	sort.Slice(files, func(i, j int) bool { return files[i].MTime > files[j].MTime })
	writeJSON(w, 200, map[string]interface{}{"files": files, "total": len(files)})
}

func decodePaths(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	var req struct {
		Paths []string `json:"paths"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil || len(req.Paths) == 0 {
		writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
		return nil, false
	}
	return req.Paths, true
}

// vaultMove hides a batch of archive files. Moving keeps the relative path so
// restoring is a plain rename; a name clash in the vault gets a -1 suffix, and
// the cached poster follows the new name.
func (s *server) vaultMove(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "移动文件到私密相册") {
		return
	}
	if !s.vaultGuard(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	paths, good := decodePaths(w, r)
	if !good {
		return
	}
	moved, failed := 0, 0
	for _, rel := range paths {
		full, err := s.resolveMedia(rel)
		if err != nil {
			failed++
			continue
		}
		dest := uniqueDest(filepath.Join(s.vaultDir, filepath.FromSlash(filepath.Clean(rel))))
		if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
			failed++
			continue
		}
		if err := os.Rename(full, dest); err != nil {
			failed++
			continue
		}
		if destRel, e := filepath.Rel(s.vaultDir, dest); e == nil {
			s.moveThumb(rel, destRel)
		}
		moved++
	}
	if moved > 0 {
		s.invalidateList()
		s.noteHistory(r, "vault", strconv.Itoa(moved)+" 个文件", "", "hidden", 0, "")
	}
	writeJSON(w, 200, map[string]interface{}{"moved": moved, "failed": failed})
}

func (s *server) vaultRestore(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "移出私密相册") {
		return
	}
	if !s.vaultGuard(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	paths, good := decodePaths(w, r)
	if !good {
		return
	}
	moved, failed := 0, 0
	for _, rel := range paths {
		src, err := s.resolveVault(rel)
		if err != nil {
			failed++
			continue
		}
		dest := uniqueDest(filepath.Join(s.dir, filepath.FromSlash(filepath.Clean(rel))))
		if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
			failed++
			continue
		}
		if err := os.Rename(src, dest); err != nil {
			failed++
			continue
		}
		if newRel, e := filepath.Rel(s.dir, dest); e == nil {
			s.moveThumb(rel, newRel)
		}
		moved++
	}
	if moved > 0 {
		s.invalidateList()
		s.noteHistory(r, "vault-restore", strconv.Itoa(moved)+" 个文件", "", "ok", 0, "")
	}
	writeJSON(w, 200, map[string]interface{}{"moved": moved, "failed": failed})
}

func (s *server) vaultDelete(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "彻底删除私密文件") {
		return
	}
	if !s.vaultGuard(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	paths, good := decodePaths(w, r)
	if !good {
		return
	}
	deleted, failed := 0, 0
	for _, rel := range paths {
		full, err := s.resolveVault(rel)
		if err != nil {
			failed++
			continue
		}
		if err := os.Remove(full); err != nil {
			failed++
			continue
		}
		s.dropThumb(rel)
		deleted++
	}
	if deleted > 0 {
		s.noteHistory(r, "vault-purge", strconv.Itoa(deleted)+" 个文件", "", "ok", 0, "")
	}
	writeJSON(w, 200, map[string]interface{}{"deleted": deleted, "failed": failed})
}

func uniqueDest(dest string) string {
	if _, err := os.Stat(dest); err != nil {
		return dest
	}
	ext := filepath.Ext(dest)
	base := strings.TrimSuffix(dest, ext)
	for i := 1; i < 1000; i++ {
		c := fmt.Sprintf("%s-%d%s", base, i, ext)
		if _, err := os.Stat(c); err != nil {
			return c
		}
	}
	return fmt.Sprintf("%s-%d%s", base, time.Now().UnixNano(), ext)
}

// moveThumb carries the cached preview along when a file is renamed between
// the archive and the recycle bin, so the trash grid and the gallery both keep
// showing a real preview instead of an empty box.
func (s *server) moveThumb(fromRel, toRel string) {
	fromRel = filepath.ToSlash(filepath.Clean(filepath.FromSlash(fromRel)))
	toRel = filepath.ToSlash(filepath.Clean(filepath.FromSlash(toRel)))
	if fromRel == toRel {
		return
	}
	src, err := s.thumbPath(fromRel)
	if err != nil {
		return
	}
	if _, err := os.Stat(src); err != nil {
		return
	}
	dst, err := s.thumbPath(toRel)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return
	}
	if err := os.Rename(src, dst); err != nil {
		os.Remove(src)
	}
}

func (s *server) dropThumb(rel string) {
	if p, err := s.thumbPath(rel); err == nil {
		os.Remove(p)
	}
}

func (s *server) moveToTrash(rel string) (string, error) {
	full, err := s.resolveMedia(rel)
	if err != nil {
		return "", err
	}
	dest := uniqueDest(filepath.Join(s.trashDir, filepath.FromSlash(filepath.Clean(rel))))
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return "", err
	}
	if err := os.Rename(full, dest); err != nil {
		return "", err
	}
	if destRel, e := filepath.Rel(s.trashDir, dest); e == nil {
		s.moveThumb(rel, destRel)
	}
	return dest, nil
}

func (s *server) adminOnly(w http.ResponseWriter, r *http.Request, what string) bool {
	if !s.ok(w, r) {
		return false
	}
	if s.roleOf(r) != "admin" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "只有管理员可以" + what})
		return false
	}
	return true
}

func (s *server) noteHistory(r *http.Request, action, name, typ, result string, size int64, path string) {
	s.appendHistory(historyEntry{
		Time: time.Now().In(beijing).Format("2006-01-02 15:04:05"),
		User: s.userOf(r), Action: action, Name: name, Size: size,
		Type: typ, Path: filepath.ToSlash(path), Result: result,
	})
}

func (s *server) trashList(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "查看回收站") {
		return
	}
	files := make([]mediaFile, 0, 32)
	filepath.Walk(s.trashDir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		typ := mediaType(info.Name())
		if typ == "" {
			return nil
		}
		rel, e := filepath.Rel(s.trashDir, p)
		if e != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		mt := info.ModTime().UnixNano() / int64(time.Millisecond)
		// The stored poster/thumbnail keeps the original relative path, so a
		// trashed file still previews without re-reading the original bytes.
		_, te := os.Stat(filepath.Join(s.dir, ".thumbs", filepath.FromSlash(rel)))
		files = append(files, mediaFile{
			Path: filepath.ToSlash(rel), Name: info.Name(), Size: info.Size(),
			MTime: mt, Type: typ,
			Date:  time.Unix(0, mt*int64(time.Millisecond)).In(beijing).Format("2006-01-02"),
			Thumb: te == nil,
		})
		return nil
	})
	sort.Slice(files, func(i, j int) bool { return files[i].MTime > files[j].MTime })
	writeJSON(w, 200, map[string]interface{}{"files": files, "total": len(files)})
}

func decodePath(w http.ResponseWriter, r *http.Request) (string, bool) {
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.Path == "" {
		writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
		return "", false
	}
	return req.Path, true
}

func (s *server) trashRestore(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "恢复文件") {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	rel, good := decodePath(w, r)
	if !good {
		return
	}
	src, err := s.resolveTrash(rel)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "路径无效"})
		return
	}
	dest := uniqueDest(filepath.Join(s.dir, filepath.FromSlash(filepath.Clean(rel))))
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	if err := os.Rename(src, dest); err != nil {
		writeJSON(w, 500, map[string]string{"error": "恢复失败: " + err.Error()})
		return
	}
	s.invalidateList()
	newRel, _ := filepath.Rel(s.dir, dest)
	s.moveThumb(rel, filepath.ToSlash(newRel))
	s.noteHistory(r, "restore", filepath.Base(dest), mediaType(dest), "ok", 0, filepath.ToSlash(newRel))
	writeJSON(w, 200, map[string]interface{}{"ok": true, "path": filepath.ToSlash(newRel)})
}

func (s *server) trashDelete(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "彻底删除") {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	rel, good := decodePath(w, r)
	if !good {
		return
	}
	full, err := s.resolveTrash(rel)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "路径无效"})
		return
	}
	if err := os.Remove(full); err != nil {
		writeJSON(w, 500, map[string]string{"error": "删除失败: " + err.Error()})
		return
	}
	s.noteHistory(r, "purge", filepath.Base(full), mediaType(full), "ok", 0, rel)
	s.dropThumb(rel)
	writeJSON(w, 200, map[string]interface{}{"ok": true})
}

func (s *server) trashEmpty(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "清空回收站") {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	count := 0
	filepath.Walk(s.trashDir, func(p string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() && mediaType(info.Name()) != "" {
			count++
			// Drop the cached poster of every purged file too, otherwise the
			// .thumbs folder would keep growing with orphaned JPEGs.
			if rel, e := filepath.Rel(s.trashDir, p); e == nil {
				s.dropThumb(rel)
			}
		}
		return nil
	})
	if err := os.RemoveAll(s.trashDir); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	if err := os.MkdirAll(s.trashDir, 0755); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	s.invalidateList()
	s.noteHistory(r, "trash-empty", "", "", "ok", 0, "")
	writeJSON(w, 200, map[string]interface{}{"ok": true, "removed": count})
}

// deleteFile is admin-only and guarded by the same path checks as media.
func (s *server) deleteFile(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	if s.roleOf(r) != "admin" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "只有管理员可以删除"})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
		return
	}
	full, err := s.resolveMedia(req.Path)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "路径无效"})
		return
	}
	if _, err := s.moveToTrash(req.Path); err != nil {
		writeJSON(w, 500, map[string]string{"error": "删除失败: " + err.Error()})
		return
	}
	s.invalidateList()
	s.noteHistory(r, "delete", filepath.Base(full), mediaType(full), "trashed", 0, req.Path)
	writeJSON(w, 200, map[string]interface{}{"ok": true, "trashed": true})
}

func selfPath() string {
	p, err := os.Executable()
	if err != nil {
		return ""
	}
	return p
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

func validARMBinary(head []byte) bool {
	if len(head) < 20 || string(head[:4]) != "\x7fELF" {
		return false
	}
	if head[4] != 1 || head[5] != 1 { // 32-bit, little endian
		return false
	}
	machine := uint16(head[18]) | uint16(head[19])<<8
	return machine == 40 // EM_ARM
}

func (s *server) version(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	cur := selfPath()
	_, statErr := os.Stat(cur + ".bak")
	writeJSON(w, 200, map[string]interface{}{
		"version":   buildTag,
		"hasBackup": statErr == nil,
		"role":      s.roleOf(r),
	})
}

// update lets an admin upload a replacement binary over HTTP, so the USB
// stick never has to be moved to a PC again. The candidate is validated
// (ELF header + a real "-version" run) before the running file is touched.
func (s *server) update(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	if s.roleOf(r) != "admin" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "只有管理员可以更新程序"})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	cur := selfPath()
	if cur == "" {
		writeJSON(w, 500, map[string]string{"error": "无法定位当前程序"})
		return
	}
	tmp := cur + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "无法写入 U 盘: " + err.Error()})
		return
	}
	n, err := io.Copy(f, http.MaxBytesReader(w, r.Body, 20<<20))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		writeJSON(w, 400, map[string]string{"error": "接收失败: " + err.Error()})
		return
	}
	if n < 1<<20 || n > 20<<20 {
		os.Remove(tmp)
		writeJSON(w, 400, map[string]string{"error": "文件大小不合理"})
		return
	}

	head := make([]byte, 20)
	hf, err := os.Open(tmp)
	if err == nil {
		_, err = hf.Read(head)
		hf.Close()
	}
	if err != nil || !validARMBinary(head) {
		os.Remove(tmp)
		writeJSON(w, 400, map[string]string{"error": "不是 32 位 ARM 的 Linux 可执行文件"})
		return
	}

	// The decisive check: a wrong GOARM binary raises SIGILL here rather
	// than bricking the service after replacement.
	os.Chmod(tmp, 0755)
	out, err := exec.Command(tmp, "-version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "photobak ") {
		os.Remove(tmp)
		writeJSON(w, 400, map[string]string{"error": "新程序无法在这台光猫上运行，已放弃替换"})
		return
	}

	if err := copyFile(cur, cur+".bak"); err != nil {
		os.Remove(tmp)
		writeJSON(w, 500, map[string]string{"error": "备份失败: " + err.Error()})
		return
	}
	if err := os.Rename(tmp, cur); err != nil {
		os.Remove(tmp)
		writeJSON(w, 500, map[string]string{"error": "替换失败: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]interface{}{
		"ok": true, "bytes": n, "newVersion": strings.TrimSpace(string(out)),
	})
}

// deleteBatch supports multi-select deletion from the gallery grid.
func (s *server) deleteBatch(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	if s.roleOf(r) != "admin" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "只有管理员可以删除"})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Paths []string `json:"paths"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
		return
	}
	if len(req.Paths) == 0 || len(req.Paths) > 500 {
		writeJSON(w, 400, map[string]string{"error": "请选择 1–500 个文件"})
		return
	}
	deleted, failed := 0, 0
	for _, rel := range req.Paths {
		if _, err := s.moveToTrash(rel); err != nil {
			failed++
			continue
		}
		deleted++
	}
	if deleted > 0 {
		s.invalidateList()
		// One summary line instead of N fsync()-per-line writes on the stick.
		s.noteHistory(r, "delete-batch", fmt.Sprintf("%d 个文件", deleted), "", "trashed", 0, "")
	}
	writeJSON(w, 200, map[string]interface{}{"deleted": deleted, "failed": failed})
}

// restart exits after answering; the existing watchdog / crond loop starts
// the (possibly updated) binary again within a minute.
func (s *server) restart(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	if s.roleOf(r) != "admin" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "只有管理员可以重启服务"})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, 200, map[string]interface{}{"ok": true})
	go func() {
		time.Sleep(600 * time.Millisecond)
		os.Exit(0)
	}()
}

func (s *server) rollback(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	if s.roleOf(r) != "admin" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "只有管理员可以回滚"})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	cur := selfPath()
	bak := cur + ".bak"
	if _, err := os.Stat(bak); err != nil {
		writeJSON(w, 404, map[string]string{"error": "没有可恢复的备份"})
		return
	}
	tmp := cur + ".new"
	if err := copyFile(bak, tmp); err != nil {
		writeJSON(w, 500, map[string]string{"error": "恢复失败: " + err.Error()})
		return
	}
	os.Chmod(tmp, 0755)
	if err := os.Rename(tmp, cur); err != nil {
		os.Remove(tmp)
		writeJSON(w, 500, map[string]string{"error": "替换失败: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]interface{}{"ok": true})
}

// historyPath keeps the upload log on the USB stick next to the binary,
// so it survives reboots and firmware upgrades.
func historyPath() string {
	cur := selfPath()
	if cur == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(cur), "history.jsonl")
}

// readHistoryLines drops blank and half-written lines (a power cut can leave
// a truncated final line) while keeping the original JSON text for rewriting.
func readHistoryLines(p string) []string {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	out := make([]string, 0, 64)
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var e historyEntry
		if json.Unmarshal([]byte(line), &e) == nil {
			out = append(out, line)
		}
	}
	return out
}

// writeHistoryLines atomically rewrites the log. Caller holds histMu.
func writeHistoryLines(p string, lines []string) error {
	content := ""
	if len(lines) > 0 {
		content = strings.Join(lines, "\n") + "\n"
	}
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}

func (s *server) appendHistory(e historyEntry) {
	p := historyPath()
	if p == "" {
		return
	}
	s.histMu.Lock()
	defer s.histMu.Unlock()
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	if b, err := json.Marshal(e); err == nil {
		f.Write(append(b, '\n'))
		f.Sync()
	}
	f.Close()
	// Rotate every 25 writes so the jsonl never grows without bound, without
	// re-reading the whole file on every single upload.
	s.histWrites++
	if s.histWrites%25 == 0 {
		if lines := readHistoryLines(p); len(lines) > maxHistoryLines {
			writeHistoryLines(p, lines[len(lines)-maxHistoryLines:])
		}
	}
}

// history is admin-only and annotates every entry with where its file is now:
// still archived, sitting in the recycle bin, or gone for good.
func (s *server) history(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "查看上传记录") {
		return
	}
	p := historyPath()
	s.histMu.Lock()
	lines := readHistoryLines(p)
	s.histMu.Unlock()
	total := len(lines)
	entries := make([]historyEntry, 0)
	for i := total - 1; i >= 0 && len(entries) < maxHistoryReturn; i-- {
		var e historyEntry
		if json.Unmarshal([]byte(lines[i]), &e) == nil {
			entries = append(entries, e)
		}
	}
	for i := range entries {
		e := &entries[i]
		if e.Path == "" {
			e.State = "none"
			continue
		}
		clean := filepath.Clean(filepath.FromSlash(e.Path))
		if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
			e.State = "missing"
			continue
		}
		if _, err := os.Stat(filepath.Join(s.dir, clean)); err == nil {
			e.State = "ok"
		} else if _, err := os.Stat(filepath.Join(s.trashDir, clean)); err == nil {
			e.State = "trashed"
		} else if _, err := os.Stat(filepath.Join(s.vaultDir, clean)); err == nil {
			e.State = "vault"
		} else {
			e.State = "missing"
		}
	}
	writeJSON(w, 200, map[string]interface{}{"entries": entries, "total": total})
}

// historyEvent lets the browser report a client-side skip/failure. The server
// always fills in the account from the session, so it cannot be spoofed.
func (s *server) historyEvent(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Action string `json:"action"`
		Name   string `json:"name"`
		Size   int64  `json:"size"`
		Type   string `json:"type"`
		Result string `json:"result"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
		return
	}
	if req.Action != "skip" && req.Action != "fail" {
		writeJSON(w, 400, map[string]string{"error": "事件类型无效"})
		return
	}
	name := safeName(req.Name)
	if name == "" {
		name = "-"
	}
	typ := req.Type
	if typ != "image" && typ != "video" {
		typ = ""
	}
	result := req.Result
	if result == "" {
		result = "failed"
	}
	s.appendHistory(historyEntry{
		Time: time.Now().In(beijing).Format("2006-01-02 15:04:05"),
		User: s.userOf(r), Action: req.Action, Name: name,
		Size: req.Size, Type: typ, Path: "", Result: result,
	})
	writeJSON(w, 200, map[string]interface{}{"ok": true})
}

// historyClear is admin-only. It rewrites the log atomically and never
// touches the photos themselves.
func (s *server) historyClear(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "清理上传记录") {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Mode string `json:"mode"`
		Days int    `json:"days"`
		Keep int    `json:"keep"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
		return
	}
	p := historyPath()
	if p == "" {
		writeJSON(w, 500, map[string]string{"error": "无法定位记录文件"})
		return
	}
	s.histMu.Lock()
	defer s.histMu.Unlock()
	lines := readHistoryLines(p)
	before := len(lines)
	kept := lines
	switch req.Mode {
	case "all":
		kept = nil
	case "days":
		d := req.Days
		if d <= 0 || d > 3650 {
			d = 30
		}
		cutoff := time.Now().In(beijing).Add(-time.Duration(d) * 24 * time.Hour).Format("2006-01-02 15:04:05")
		out := make([]string, 0, len(lines))
		for _, line := range lines {
			var e historyEntry
			if json.Unmarshal([]byte(line), &e) == nil && e.Time >= cutoff {
				out = append(out, line)
			}
		}
		kept = out
	case "keep":
		k := req.Keep
		if k <= 0 || k > maxHistoryLines {
			k = 100
		}
		if len(lines) > k {
			kept = lines[len(lines)-k:]
		}
	default:
		writeJSON(w, 400, map[string]string{"error": "清理方式无效"})
		return
	}
	if err := writeHistoryLines(p, kept); err != nil {
		writeJSON(w, 500, map[string]string{"error": "清理失败: " + err.Error()})
		return
	}
	s.histWrites = 0
	writeJSON(w, 200, map[string]interface{}{
		"ok": true, "removed": before - len(kept), "kept": len(kept),
	})
}

// ---- Global settings, throttling and housekeeping ------------------------

// uploadPolicy exposes only the settings an upload client needs, so ordinary
// users can honour the admin's "skip already backed up" choice without seeing
// the full global settings (limits, cleanup schedule, …).
func (s *server) uploadPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	cfg := s.getSettings()
	writeJSON(w, 200, map[string]interface{}{"skipExisting": cfg.SkipExisting, "slowMode": cfg.SlowMode})
}

func (s *server) settingsAPI(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "修改全局设置") {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, 200, s.settingsPayload())
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	// Start from the current settings and overlay the request, so a client
	// that doesn't know about a newer field (e.g. an old cached page) can't
	// silently reset it to the zero value.
	cfg := s.getSettings()
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&cfg); err != nil {
		writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
		return
	}
	if err := s.saveSettings(cfg); err != nil {
		writeJSON(w, 500, map[string]string{"error": "保存失败: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]interface{}{"ok": true, "settings": s.settingsPayload()})
}

// settingsPayload is what the browser sees: every field except the PIN hash,
// which is replaced by a boolean so the UI can show "已设置 / 未设置".
func (s *server) settingsPayload() map[string]interface{} {
	c := s.getSettings()
	return map[string]interface{}{
		"uploadLimitKBs":    c.UploadLimitKBs,
		"downloadLimitKBs":  c.DownloadLimitKBs,
		"skipExisting":      c.SkipExisting,
		"slowMode":          c.SlowMode,
		"cleanEnabled":      c.CleanEnabled,
		"cleanIntervalDays": c.CleanIntervalDays,
		"cleanDays":         c.CleanDays,
		"cleanHistory":      c.CleanHistory,
		"cleanParts":        c.CleanParts,
		"cleanTmp":          c.CleanTmp,
		"cleanBackups":      c.CleanBackups,
		"cleanTrash":        c.CleanTrash,
		"vaultPinSet":       c.VaultPinHash != "",
	}
}

func (s *server) saveSettings(cfg settings) error {
	cfg = sanitizeSettings(cfg)
	p := settingsPath()
	if p == "" {
		return fmt.Errorf("无法定位设置文件")
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return err
	}
	s.setMu.Lock()
	s.cfg = cfg
	s.setMu.Unlock()
	return nil
}

// cleanCounts is one row of the cleanup report.
type cleanCounts struct {
	History int `json:"history"`
	Parts   int `json:"parts"`
	Backups int `json:"backups"`
	Tmp     int `json:"tmp"`
	Trash   int `json:"trash"`
}

func (c cleanCounts) total() int {
	return c.History + c.Parts + c.Backups + c.Tmp + c.Trash
}

type cleanupReport struct {
	cleanCounts
	// Young counts what exists but is still inside the retention window, so
	// the UI can explain "nothing was cleaned because it is only 2 days old"
	// instead of silently reporting zeros.
	Young cleanCounts `json:"young"`
	Days  int         `json:"days"`
}

// maybeCleanup runs the daily check: only when cleanup is enabled and the
// configured interval (1–30 days) has elapsed since the last run. If the scan
// finds nothing to remove, no files are touched and the timer is left as-is so
// the next daily check can re-evaluate.
func (s *server) maybeCleanup() {
	cfg := s.getSettings()
	if !cfg.CleanEnabled {
		return
	}
	s.cleanMu.Lock()
	due := time.Since(s.lastCleanup) >= time.Duration(cfg.CleanIntervalDays)*24*time.Hour
	s.cleanMu.Unlock()
	if !due {
		return
	}
	if rep := s.runCleanup(false); rep.total() > 0 {
		s.cleanMu.Lock()
		s.lastCleanup = time.Now()
		s.cleanMu.Unlock()
	}
}

// runCleanup removes upload-log lines, abandoned .part checkpoints, stray
// temporary files and (opt-in) the binary backup / old trash files.
//
// Scheduled runs only touch items older than the retention window. A manual
// run ("立即清理") is an explicit admin request, so it ignores both the
// schedule toggle and the retention window: whatever is ticked in the
// settings is removed right away. The scan-then-delete split is kept so a
// scheduled run with nothing to do still never touches a single file.
func (s *server) runCleanup(manual bool) cleanupReport {
	var rep cleanupReport
	var found cleanCounts // items the read-only scan will delete
	var young cleanCounts // exists but inside the retention window
	cfg := s.getSettings()
	rep.Days = cfg.CleanDays
	if !cfg.CleanEnabled && !manual {
		return rep
	}
	cutoff := time.Now().Add(-time.Duration(cfg.CleanDays) * 24 * time.Hour)
	// In-flight uploads are writing their .part right now; never sweep a
	// checkpoint that a running transfer still needs. This only relaxes the
	// manual mode, where the cutoff would otherwise be "everything".
	tmpCutoff := cutoff
	if manual {
		cutoff = time.Now().Add(time.Minute) // everything that exists is eligible
		tmpCutoff = time.Now().Add(-10 * time.Minute)
	}
	var histPath string
	var histOut []string
	if p := historyPath(); cfg.CleanHistory && p != "" {
		s.histMu.Lock()
		lines := readHistoryLines(p)
		cut := cutoff.In(beijing).Format("2006-01-02 15:04:05")
		out := make([]string, 0, len(lines))
		for _, line := range lines {
			var e historyEntry
			if json.Unmarshal([]byte(line), &e) == nil && e.Time >= cut {
				out = append(out, line)
			}
		}
		found.History = len(lines) - len(out)
		young.History = len(out)
		histPath, histOut = p, out
		s.histMu.Unlock()
	}
	if cfg.CleanParts {
		filepath.Walk(s.tmpDir, func(p string, info os.FileInfo, err error) error {
			if err == nil && info != nil && !info.IsDir() && strings.HasSuffix(p, ".part") {
				if info.ModTime().Before(tmpCutoff) {
					found.Parts++
				} else {
					young.Parts++
				}
			}
			return nil
		})
	}
	dir := filepath.Dir(selfPath())
	var entries []os.DirEntry
	if cfg.CleanTmp {
		entries, _ = os.ReadDir(dir)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if !strings.HasSuffix(n, ".new") && !strings.HasSuffix(n, ".tmp") {
			continue
		}
		if info, err := e.Info(); err == nil {
			if info.ModTime().Before(tmpCutoff) {
				found.Tmp++
			} else {
				young.Tmp++
			}
		}
	}
	if cfg.CleanBackups {
		if st, err := os.Stat(selfPath() + ".bak"); err == nil {
			if st.ModTime().Before(cutoff) {
				found.Backups++
			} else {
				young.Backups++
			}
		}
	}
	if cfg.CleanTrash {
		filepath.Walk(s.trashDir, func(p string, info os.FileInfo, err error) error {
			if err == nil && info != nil && !info.IsDir() && mediaType(info.Name()) != "" {
				if info.ModTime().Before(cutoff) {
					found.Trash++
				} else {
					young.Trash++
				}
			}
			return nil
		})
	}
	rep.Young = young
	if found.total() == 0 {
		return rep
	}
	if cfg.CleanHistory && histPath != "" && found.History > 0 {
		if writeHistoryLines(histPath, histOut) == nil {
			rep.History = found.History
		}
	}
	if cfg.CleanParts {
		filepath.Walk(s.tmpDir, func(p string, info os.FileInfo, err error) error {
			if err == nil && info != nil && !info.IsDir() && strings.HasSuffix(p, ".part") && info.ModTime().Before(tmpCutoff) {
				if os.Remove(p) == nil {
					rep.Parts++
				}
			}
			return nil
		})
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if !strings.HasSuffix(n, ".new") && !strings.HasSuffix(n, ".tmp") {
			continue
		}
		info, err := e.Info()
		if err == nil && info.ModTime().Before(tmpCutoff) {
			if os.Remove(filepath.Join(dir, n)) == nil {
				rep.Tmp++
			}
		}
	}
	if cfg.CleanBackups {
		bak := selfPath() + ".bak"
		if st, err := os.Stat(bak); err == nil && st.ModTime().Before(cutoff) {
			if os.Remove(bak) == nil {
				rep.Backups++
			}
		}
	}
	if cfg.CleanTrash {
		filepath.Walk(s.trashDir, func(p string, info os.FileInfo, err error) error {
			if err == nil && info != nil && !info.IsDir() && info.ModTime().Before(cutoff) && mediaType(info.Name()) != "" {
				if os.Remove(p) == nil {
					if rel, e := filepath.Rel(s.trashDir, p); e == nil {
						s.dropThumb(rel)
					}
					rep.Trash++
				}
			}
			return nil
		})
	}
	return rep
}

func (s *server) cleanupAPI(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "执行清理") {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	rep := s.runCleanup(true)
	s.invalidateList()
	writeJSON(w, 200, map[string]interface{}{
		"ok": true, "history": rep.History, "parts": rep.Parts,
		"backups": rep.Backups, "tmp": rep.Tmp, "trash": rep.Trash,
		"young": rep.Young, "days": rep.Days,
	})
}
