package main

// Streaming ZIP download.
//
// Grabbing thirty photos one by one is painful, so selected files can be
// packed into a single archive. Everything is stored uncompressed: photos and
// videos are already compressed, and a deflate pass would burn the ONT's only
// core for nothing. Instead the bytes go straight through a crc32 counter, so
// each file is read from the stick exactly once.

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

type zipJob struct {
	Paths []string
	Vault bool
	Exp   time.Time
	Name  string
}

// 4 GiB is the practical cap: without zip64 the offsets are 32-bit, and a
// bigger archive would be broken anyway.
const zipMaxBytes = 3900 << 20

func (s *server) zipJobsInit() {
	s.dlMu.Lock()
	if s.dlJobs == nil {
		s.dlJobs = make(map[string]*zipJob)
	}
	s.dlMu.Unlock()
}

func newToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// POST /api/zip {paths, vault} -> {id, count, bytes, name}
func (s *server) zipCreate(w http.ResponseWriter, r *http.Request) {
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
	}
	if err := jsonDecode(w, r, &req); err != nil || len(req.Paths) == 0 {
		writeJSON(w, 400, map[string]string{"error": "请先选择文件"})
		return
	}
	if req.Vault {
		if s.roleOf(r) != "admin" {
			writeJSON(w, 403, map[string]string{"error": "无权访问私密相册"})
			return
		}
		if !s.vaultGuard(w, r) {
			return
		}
	}
	var total int64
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
		} else {
			total += st.Size()
		}
		kept = append(kept, filepath.ToSlash(filepath.Clean(filepath.FromSlash(p))))
	}
	if len(kept) == 0 {
		writeJSON(w, 400, map[string]string{"error": "选中的文件都不存在了"})
		return
	}
	if total > zipMaxBytes {
		writeJSON(w, 400, map[string]string{"error": "一次最多打包 3.9GB，请分几批下载"})
		return
	}
	s.zipJobsInit()
	id := newToken(12)
	name := "photobak-" + time.Now().In(beijing).Format("20060102-1504") + ".zip"
	s.dlMu.Lock()
	for k, v := range s.dlJobs { // drop expired jobs on the way in
		if time.Now().After(v.Exp) {
			delete(s.dlJobs, k)
		}
	}
	s.dlJobs[id] = &zipJob{Paths: kept, Vault: req.Vault, Exp: time.Now().Add(15 * time.Minute), Name: name}
	s.dlMu.Unlock()
	writeJSON(w, 200, map[string]interface{}{
		"id": id, "count": len(kept), "bytes": total, "name": name,
		"url": "/api/zip?id=" + id + "&s=" + s.currentToken(r),
	})
}

// GET /api/zip?id=&s= streams the archive. The browser handles it as a normal
// download, so a multi-GB file never sits in memory on either side.
func (s *server) zipDownload(w http.ResponseWriter, r *http.Request) {
	if !s.ok(w, r) {
		return
	}
	id := r.URL.Query().Get("id")
	s.dlMu.Lock()
	job := s.dlJobs[id]
	if job != nil && time.Now().After(job.Exp) {
		delete(s.dlJobs, id)
		job = nil
	}
	s.dlMu.Unlock()
	if job == nil {
		http.Error(w, "下载链接已过期，请重新选择文件", http.StatusGone)
		return
	}

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+job.Name+"\"")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")

	flusher, _ := w.(http.Flusher)
	limit := int64(s.getSettings().DownloadLimitKBs) * 1024
	var cd []byte
	var offset uint64
	written := 0

	for _, rel := range job.Paths {
		var full string
		var err error
		if job.Vault {
			full, err = s.resolveVault(rel)
		} else {
			full, err = s.resolveMedia(rel)
		}
		if err != nil {
			continue
		}
		f, err := os.Open(full)
		if err != nil {
			continue
		}
		st, err := f.Stat()
		if err != nil || st.IsDir() {
			f.Close()
			continue
		}
		name := rel // keep the year/month/day folders inside the archive
		lh := zipLocalHeader(name, st.ModTime())
		lhOff := offset
		if _, err = w.Write(lh); err != nil {
			f.Close()
			return
		}
		offset += uint64(len(lh))

		crc := crc32.NewIEEE()
		var src io.Reader = f
		if limit > 0 {
			src = &rateReader{r: f, limit: limit}
		}
		bp := copyBufPool.Get().(*[]byte)
		n, err := io.CopyBuffer(io.MultiWriter(w, crc), src, *bp)
		copyBufPool.Put(bp)
		f.Close()
		if err != nil {
			return // stick hiccup: abort rather than ship a corrupt archive
		}
		sum := crc.Sum32()
		dd := make([]byte, 16)
		binary.LittleEndian.PutUint32(dd[0:], 0x08074b50)
		binary.LittleEndian.PutUint32(dd[4:], sum)
		binary.LittleEndian.PutUint32(dd[8:], uint32(n))
		binary.LittleEndian.PutUint32(dd[12:], uint32(n))
		if _, err := w.Write(dd); err != nil {
			return
		}
		offset += uint64(n) + 16
		written++
		cd = append(cd, zipCentralEntry(name, st.ModTime(), sum, uint32(n), lhOff)...)
		if flusher != nil && written%3 == 0 {
			flusher.Flush()
		}
	}
	eocd := make([]byte, 22)
	binary.LittleEndian.PutUint32(eocd[0:], 0x06054b50)
	binary.LittleEndian.PutUint16(eocd[8:], uint16(written))
	binary.LittleEndian.PutUint16(eocd[10:], uint16(written))
	binary.LittleEndian.PutUint32(eocd[12:], uint32(len(cd)))
	binary.LittleEndian.PutUint32(eocd[16:], uint32(offset))
	w.Write(cd)
	w.Write(eocd)
}

func dosTime(t time.Time) (uint16, uint16) {
	if t.Year() < 1980 {
		t = time.Date(1980, 1, 1, 0, 0, 0, 0, t.Location())
	}
	d := uint16((t.Year()-1980)<<9 | int(t.Month())<<5 | t.Day())
	tm := uint16(t.Hour()<<11 | t.Minute()<<5 | t.Second()/2)
	return tm, d
}

func zipLocalHeader(name string, mod time.Time) []byte {
	n := []byte(name)
	tm, dt := dosTime(mod)
	b := make([]byte, 30+len(n))
	binary.LittleEndian.PutUint32(b[0:], 0x04034b50)
	binary.LittleEndian.PutUint16(b[4:], 20) // version needed
	// bit 3 = sizes and crc follow the data, bit 11 = UTF-8 names
	binary.LittleEndian.PutUint16(b[6:], 0x0808)
	binary.LittleEndian.PutUint16(b[8:], 0) // stored
	binary.LittleEndian.PutUint16(b[10:], tm)
	binary.LittleEndian.PutUint16(b[12:], dt)
	binary.LittleEndian.PutUint16(b[26:], uint16(len(n)))
	copy(b[30:], n)
	return b
}

func zipCentralEntry(name string, mod time.Time, crc, size uint32, off uint64) []byte {
	n := []byte(name)
	tm, dt := dosTime(mod)
	b := make([]byte, 46+len(n))
	binary.LittleEndian.PutUint32(b[0:], 0x02014b50)
	binary.LittleEndian.PutUint16(b[4:], 20)
	binary.LittleEndian.PutUint16(b[6:], 20)
	binary.LittleEndian.PutUint16(b[8:], 0x0808)
	binary.LittleEndian.PutUint16(b[10:], 0)
	binary.LittleEndian.PutUint16(b[12:], tm)
	binary.LittleEndian.PutUint16(b[14:], dt)
	binary.LittleEndian.PutUint32(b[16:], crc)
	binary.LittleEndian.PutUint32(b[20:], size)
	binary.LittleEndian.PutUint32(b[24:], size)
	binary.LittleEndian.PutUint16(b[28:], uint16(len(n)))
	binary.LittleEndian.PutUint32(b[42:], uint32(off))
	copy(b[46:], n)
	return b
}

// currentToken mirrors media's "s" query parameter so a download link can be
// handed to the browser's own downloader, which sends no custom headers.
func (s *server) currentToken(r *http.Request) string {
	if t := r.Header.Get("X-Session"); t != "" {
		return t
	}
	return r.URL.Query().Get("s")
}

func jsonDecode(w http.ResponseWriter, r *http.Request, v interface{}) error {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v)
}
