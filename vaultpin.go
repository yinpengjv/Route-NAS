package main

// Private-album PIN.
//
// The album used to be protected by role alone: whoever knew the admin
// password could open it. A separate 4-8 digit PIN adds a second lock that
// unlocks for 30 minutes per browser, so peeking over a shoulder or a shared
// session does not expose everything.
//
// The PIN is stored as sha256("vault-pin|" + pin) inside settings.json. The
// unlock token is an HMAC over its expiry, signed with the same secret that
// signs sessions, so it cannot be forged and needs no server-side table.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const vaultUnlockTTL = 30 * time.Minute

func hashVaultPin(pin string) string {
	sum := sha256.Sum256([]byte("vault-pin|" + pin))
	return hex.EncodeToString(sum[:])
}

func (s *server) vaultToken(exp int64) string {
	mac := hmac.New(sha256.New, s.secret)
	fmt.Fprintf(mac, "vault|%d", exp)
	return hex.EncodeToString(mac.Sum(nil)) + "." + strconv.FormatInt(exp, 10)
}

func (s *server) vaultTokenOK(tok string) bool {
	parts := strings.SplitN(tok, ".", 2)
	if len(parts) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	mac := hmac.New(sha256.New, s.secret)
	fmt.Fprintf(mac, "vault|%d", exp)
	return subtle.ConstantTimeCompare([]byte(parts[0]), []byte(hex.EncodeToString(mac.Sum(nil)))) == 1
}

// vaultTokenFrom reads the unlock token. Media is fetched by <img>/<video>,
// which cannot send headers, so "vt" in the query is the normal path.
func vaultTokenFrom(r *http.Request) string {
	if t := r.Header.Get("X-Vault-Token"); t != "" {
		return t
	}
	return r.URL.Query().Get("vt")
}

// vaultGuard writes the 403 that makes the browser ask for the PIN.
func (s *server) vaultGuard(w http.ResponseWriter, r *http.Request) bool {
	if s.getSettings().VaultPinHash == "" {
		return true
	}
	if s.vaultTokenOK(vaultTokenFrom(r)) {
		return true
	}
	writeJSON(w, http.StatusForbidden, map[string]interface{}{
		"error": "私密相册已设置 PIN，请先解锁", "code": "vault_locked",
	})
	return false
}

func clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Lockout state is per client address and lives in memory: a reboot clearing
// it is fine, brute force needs many hundreds of attempts.
func (s *server) pinLockRemaining(ip string) time.Duration {
	s.pinMu.Lock()
	defer s.pinMu.Unlock()
	if s.pinLocked == nil {
		return 0
	}
	until, ok := s.pinLocked[ip]
	if !ok {
		return 0
	}
	if d := time.Until(until); d > 0 {
		return d
	}
	delete(s.pinLocked, ip)
	delete(s.pinFails, ip)
	return 0
}

func (s *server) pinFailed(ip string) {
	s.pinMu.Lock()
	defer s.pinMu.Unlock()
	if s.pinFails == nil {
		s.pinFails = make(map[string]int)
	}
	if s.pinLocked == nil {
		s.pinLocked = make(map[string]time.Time)
	}
	s.pinFails[ip]++
	if s.pinFails[ip] >= 5 {
		s.pinLocked[ip] = time.Now().Add(10 * time.Minute)
		s.pinFails[ip] = 0
	}
}

func (s *server) pinOK(ip string) {
	s.pinMu.Lock()
	defer s.pinMu.Unlock()
	delete(s.pinFails, ip)
	delete(s.pinLocked, ip)
}

// POST /api/vault-unlock {pin} -> {token, expiresIn}
func (s *server) vaultUnlock(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "解锁私密相册") {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	ip := clientKey(r)
	if d := s.pinLockRemaining(ip); d > 0 {
		writeJSON(w, http.StatusTooManyRequests, map[string]interface{}{
			"error": fmt.Sprintf("尝试次数过多，请 %d 分钟后再试", int(d.Minutes())+1),
			"code":  "vault_locked",
		})
		return
	}
	var req struct {
		Pin string `json:"pin"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
		return
	}
	cfg := s.getSettings()
	if cfg.VaultPinHash == "" {
		writeJSON(w, 200, map[string]interface{}{"token": "", "expiresIn": 0})
		return
	}
	if subtle.ConstantTimeCompare([]byte(hashVaultPin(strings.TrimSpace(req.Pin))), []byte(cfg.VaultPinHash)) != 1 {
		s.pinFailed(ip)
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"error": "PIN 不正确", "code": "vault_locked",
		})
		return
	}
	s.pinOK(ip)
	exp := time.Now().Add(vaultUnlockTTL).Unix()
	writeJSON(w, 200, map[string]interface{}{
		"token": s.vaultToken(exp), "expiresIn": int(vaultUnlockTTL.Seconds()),
	})
}

// POST /api/vault-pin {pin, oldPin} - pin "" removes the lock. Changing or
// clearing a PIN requires the current one, so an unlocked session alone is
// not enough to take the lock off.
func (s *server) vaultPinSet(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r, "设置私密相册 PIN") {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Pin    string `json:"pin"`
		OldPin string `json:"oldPin"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "请求格式错误"})
		return
	}
	cfg := s.getSettings()
	if cfg.VaultPinHash != "" {
		if subtle.ConstantTimeCompare([]byte(hashVaultPin(strings.TrimSpace(req.OldPin))), []byte(cfg.VaultPinHash)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "当前 PIN 不正确"})
			return
		}
	}
	pin := strings.TrimSpace(req.Pin)
	if pin != "" {
		if len(pin) < 4 || len(pin) > 8 {
			writeJSON(w, 400, map[string]string{"error": "PIN 需为 4-8 位数字"})
			return
		}
		for _, c := range pin {
			if c < '0' || c > '9' {
				writeJSON(w, 400, map[string]string{"error": "PIN 只能包含数字"})
				return
			}
		}
		cfg.VaultPinHash = hashVaultPin(pin)
	} else {
		cfg.VaultPinHash = ""
	}
	if err := s.saveSettings(cfg); err != nil {
		writeJSON(w, 500, map[string]string{"error": "保存失败: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]interface{}{"ok": true, "vaultPinSet": cfg.VaultPinHash != ""})
}
