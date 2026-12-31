// Hima Security Relay — خادم وسيط بسيط للمشاهدة عبر الإنترنت.
//
// الكاميرا (هاتف) ترسل إطارات JPEG وصوت PCM إلى هذا الخادم،
// والمشاهد (هاتف آخر أو متصفح) يستلم البث منه، فلا يحتاج الطرفان
// أن يكونا على نفس شبكة الواي فاي.
//
// مكتبة Go القياسية فقط — بدون أي اعتماديات خارجية.
// كل شيء في الذاكرة: إعادة تشغيل الخادم تمسح الغرف، والكاميرا
// تعيد التسجيل تلقائياً عند أول إرسال بعدها (register من جديد).
//
// الأمان: رمز الغرفة 6 أرقام، وكلمة السر (المفتاح) تُرسل في ترويسة
// X-Hima-Key أو بارامتر key=، ولا يُحفظ منها إلا بصمة SHA-256،
// ولا تُكتب المفاتيح ولا روابط الاستعلام في السجلات أبداً.
// انشره خلف HTTPS (Render وOracle مع وكيل عكسي يوفران ذلك) لأن
// المفتاح يمر في الرابط عند بث المتصفح.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	maxFrameBytes  = 2 << 20 // 2 MiB — إطار JPEG أكبر من ذلك يُرفض
	maxAudioBytes  = 256 << 10
	maxStatusBytes = 16 << 10
	maxKeyBytes    = 256
	maxNameRunes   = 64
	maxCmdQueue    = 64
	maxSubsPerRoom = 16 // مشاهدون/مستمعون لكل نوع بث في الغرفة الواحدة
	onlineWindow   = 20 * time.Second
	audioRate      = 16000 // PCM16 أحادي
)

type cmd struct {
	Action string `json:"action"`
	V      string `json:"v"`
	TS     int64  `json:"ts"` // ميلي ثانية منذ epoch
}

type room struct {
	mu         sync.Mutex
	keyHash    [sha256.Size]byte
	name       string
	createdAt  time.Time
	lastCamera time.Time // آخر نشاط من الكاميرا (تسجيل/إطار/صوت/حالة/سحب أوامر/استماع كلام)
	lastFrame  []byte
	lastFrameT time.Time
	frameSeq   uint64
	status     json.RawMessage
	statusT    time.Time
	cmds       []cmd

	frameSubs map[chan []byte]struct{}
	audioSubs map[chan []byte]struct{}
	talkSubs  map[chan []byte]struct{}
	done      chan struct{} // يُغلق عند حذف الغرفة الخاملة
}

func newRoom(keyHash [sha256.Size]byte, name string) *room {
	now := time.Now()
	return &room{
		keyHash:    keyHash,
		name:       name,
		createdAt:  now,
		lastCamera: now,
		frameSubs:  make(map[chan []byte]struct{}),
		audioSubs:  make(map[chan []byte]struct{}),
		talkSubs:   make(map[chan []byte]struct{}),
		done:       make(chan struct{}),
	}
}

// broadcast يرسل دون حجب: المشاهد البطيء يفوّت هذه القطعة ويستلم التالية،
// فلا تتأخر الكاميرا أبداً بسبب مشاهد واحد.
func broadcast(subs map[chan []byte]struct{}, data []byte) int {
	n := 0
	for ch := range subs {
		select {
		case ch <- data:
			n++
		default:
		}
	}
	return n
}

func (rm *room) subscribe(kind string) (chan []byte, func(), bool) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	var subs map[chan []byte]struct{}
	buf := 32
	switch kind {
	case "frame":
		subs, buf = rm.frameSubs, 4
	case "audio":
		subs = rm.audioSubs
	case "talk":
		subs = rm.talkSubs
	}
	if len(subs) >= maxSubsPerRoom {
		return nil, nil, false
	}
	ch := make(chan []byte, buf)
	subs[ch] = struct{}{}
	return ch, func() {
		rm.mu.Lock()
		delete(subs, ch)
		rm.mu.Unlock()
	}, true
}

// alias is a permanent extra viewer code for a room: it never expires
// on its own; only the camera owner deletes it (DELETE /relay/alias),
// which closes done and cuts every stream opened through it at once.
type alias struct {
	target  *room
	keyHash [sha256.Size]byte
	done    chan struct{}
}

type server struct {
	mu       sync.Mutex
	rooms    map[string]*room
	aliases  map[string]*alias
	idle     time.Duration
	maxRooms int
}

func (s *server) cleanupLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.mu.Lock()
			for code, rm := range s.rooms {
				rm.mu.Lock()
				idle := now.Sub(rm.lastCamera) > s.idle
				rm.mu.Unlock()
				if idle {
					delete(s.rooms, code)
					close(rm.done) // ينهي بثوث المشاهدين المتصلين
					for ac, al := range s.aliases {
						if al.target == rm {
							delete(s.aliases, ac)
							close(al.done)
						}
					}
					log.Printf("room expired (idle)")
				}
			}
			s.mu.Unlock()
		}
	}
}

// ---------- أدوات مساعدة ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}

func validRoomCode(code string) bool {
	if len(code) != 6 {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// المفتاح من الترويسة أولاً، وإلا من بارامتر key=
// (المتصفح لا يستطيع وضع ترويسة على <img> و<audio>، لذا يلزم البارامتر للبث).
func requestKey(r *http.Request) string {
	if k := r.Header.Get("X-Hima-Key"); k != "" {
		return k
	}
	return r.URL.Query().Get("key")
}

func cleanName(s string) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > maxNameRunes {
		s = string([]rune(s)[:maxNameRunes])
	}
	return s
}

// auth يتحقق من رمز الغرفة والمفتاح. touchCamera=true لطلبات الكاميرا
// حتى تُحسب الغرفة نشطة ولا تُحذف وهي تعمل.
func (s *server) auth(w http.ResponseWriter, r *http.Request, touchCamera bool) (*room, <-chan struct{}, bool) {
	code := r.URL.Query().Get("room")
	if !validRoomCode(code) {
		writeErr(w, http.StatusBadRequest, "room must be 6 digits")
		return nil, nil, false
	}
	key := requestKey(r)
	if key == "" || len(key) > maxKeyBytes {
		writeErr(w, http.StatusUnauthorized, "wrong key")
		return nil, nil, false
	}
	s.mu.Lock()
	rm, ok := s.rooms[code]
	var al *alias
	if !ok {
		al, ok = s.aliases[code]
		if ok {
			rm = al.target
		}
	}
	s.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"ok": false, "error": "room not found", "online": false,
		})
		return nil, nil, false
	}
	h := sha256.Sum256([]byte(key))
	want := rm.keyHash
	if al != nil {
		want = al.keyHash
	}
	rm.mu.Lock()
	match := subtle.ConstantTimeCompare(h[:], want[:]) == 1
	if match && touchCamera && al == nil {
		rm.lastCamera = time.Now()
	}
	rm.mu.Unlock()
	if !match {
		writeErr(w, http.StatusUnauthorized, "wrong key")
		return nil, nil, false
	}
	if al != nil {
		return rm, al.done, true
	}
	return rm, nil, true
}

// aliasHandler: POST creates the owner's permanent viewer code for the
// room (same internet password), DELETE removes it and cuts its streams.
func (s *server) aliasHandler(w http.ResponseWriter, r *http.Request) {
	rm, _, ok := s.auth(w, r, true)
	if !ok {
		return
	}
	// Only the main room code may manage aliases, never an alias itself.
	if _, isRoom := func() (*room, bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		v, exists := s.rooms[r.URL.Query().Get("room")]
		return v, exists
	}(); !isRoom {
		writeErr(w, http.StatusForbidden, "main code only")
		return
	}
	ac := r.URL.Query().Get("alias")
	if !validRoomCode(ac) || ac == r.URL.Query().Get("room") {
		writeErr(w, http.StatusBadRequest, "alias must be another 6 digits")
		return
	}
	key := requestKey(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method == http.MethodDelete {
		if al, exists := s.aliases[ac]; exists && al.target == rm {
			delete(s.aliases, ac)
			close(al.done) // يقطع بث المشاهد المتصل بالكود الدائم فوراً
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "alias": ac, "cut": true})
		return
	}
	if _, exists := s.rooms[ac]; exists {
		writeErr(w, http.StatusConflict, "alias code already a room")
		return
	}
	if old, exists := s.aliases[ac]; exists {
		if old.target == rm {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "alias": ac, "created": false})
			return
		}
		writeErr(w, http.StatusConflict, "alias code in use")
		return
	}
	s.aliases[ac] = &alias{target: rm, keyHash: sha256.Sum256([]byte(key)), done: make(chan struct{})}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "alias": ac, "created": true})
}

func readLimited(w http.ResponseWriter, r *http.Request, max int64) ([]byte, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "cannot read body")
		return nil, false
	}
	if int64(len(body)) > max {
		writeErr(w, http.StatusRequestEntityTooLarge, "body too large")
		return nil, false
	}
	if len(body) == 0 {
		writeErr(w, http.StatusBadRequest, "empty body")
		return nil, false
	}
	return body, true
}

// ترويسة WAV لبث لا نهائي: الأحجام 0xFFFFFFFF تعني "حتى ينقطع الاتصال".
func wavHeader() []byte {
	h := make([]byte, 44)
	copy(h[0:4], "RIFF")
	binary.LittleEndian.PutUint32(h[4:8], 0xFFFFFFFF)
	copy(h[8:12], "WAVE")
	copy(h[12:16], "fmt ")
	binary.LittleEndian.PutUint32(h[16:20], 16)          // حجم fmt
	binary.LittleEndian.PutUint16(h[20:22], 1)           // PCM
	binary.LittleEndian.PutUint16(h[22:24], 1)           // أحادي
	binary.LittleEndian.PutUint32(h[24:28], audioRate)   // 16000
	binary.LittleEndian.PutUint32(h[28:32], audioRate*2) // بايت/ثانية
	binary.LittleEndian.PutUint16(h[32:34], 2)           // محاذاة الإطار
	binary.LittleEndian.PutUint16(h[34:36], 16)          // بت لكل عينة
	copy(h[36:40], "data")
	binary.LittleEndian.PutUint32(h[40:44], 0xFFFFFFFF)
	return h
}

// ---------- المعالجات ----------

func (s *server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *server) register(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("room")
	if !validRoomCode(code) {
		writeErr(w, http.StatusBadRequest, "room must be 6 digits")
		return
	}
	key := requestKey(r)
	if key == "" {
		writeErr(w, http.StatusBadRequest, "key required")
		return
	}
	if len(key) > maxKeyBytes {
		writeErr(w, http.StatusBadRequest, "key too long")
		return
	}
	name := cleanName(r.URL.Query().Get("name"))
	h := sha256.Sum256([]byte(key))

	s.mu.Lock()
	if _, isAlias := s.aliases[code]; isAlias {
		s.mu.Unlock()
		writeErr(w, http.StatusConflict, "code is a viewer alias")
		return
	}
	rm, exists := s.rooms[code]
	if !exists {
		if len(s.rooms) >= s.maxRooms {
			s.mu.Unlock()
			writeErr(w, http.StatusServiceUnavailable, "too many rooms")
			return
		}
		rm = newRoom(h, name)
		s.rooms[code] = rm
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "room": code, "name": name, "online": true, "created": true,
		})
		return
	}
	s.mu.Unlock()

	rm.mu.Lock()
	defer rm.mu.Unlock()
	if subtle.ConstantTimeCompare(h[:], rm.keyHash[:]) != 1 {
		writeErr(w, http.StatusUnauthorized, "wrong key")
		return
	}
	// إعادة تسجيل بنفس المفتاح = الكاميرا رجعت تتصل.
	rm.lastCamera = time.Now()
	if name != "" {
		rm.name = name
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "room": code, "name": rm.name, "online": true, "created": false,
	})
}

func (s *server) postFrame(w http.ResponseWriter, r *http.Request) {
	rm, _, ok := s.auth(w, r, true)
	if !ok {
		return
	}
	body, ok := readLimited(w, r, maxFrameBytes)
	if !ok {
		return
	}
	if len(body) < 4 || body[0] != 0xFF || body[1] != 0xD8 {
		writeErr(w, http.StatusBadRequest, "frame must be JPEG")
		return
	}
	rm.mu.Lock()
	rm.lastFrame = body
	rm.lastFrameT = time.Now()
	rm.frameSeq++
	seq := rm.frameSeq
	viewers := broadcast(rm.frameSubs, body)
	total := len(rm.frameSubs)
	rm.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "seq": seq, "bytes": len(body), "viewers": total, "delivered": viewers,
	})
}

func (s *server) stream(w http.ResponseWriter, r *http.Request) {
	rm, aliasDone, ok := s.auth(w, r, false)
	if !ok {
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	ch, unsub, ok := rm.subscribe("frame")
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "too many viewers")
		return
	}
	defer unsub()

	w.Header().Set("Content-Type", "multipart/x-mixed-replace; boundary=frame")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fl.Flush()

	send := func(jpeg []byte) bool {
		if _, err := io.WriteString(w, "--frame\r\nContent-Type: image/jpeg\r\nContent-Length: "+
			strconv.Itoa(len(jpeg))+"\r\n\r\n"); err != nil {
			return false
		}
		if _, err := w.Write(jpeg); err != nil {
			return false
		}
		if _, err := io.WriteString(w, "\r\n"); err != nil {
			return false
		}
		fl.Flush()
		return true
	}

	// آخر إطار فوراً حتى لا يرى المشاهد شاشة فارغة.
	rm.mu.Lock()
	last := rm.lastFrame
	rm.mu.Unlock()
	lastSent := time.Now()
	if last != nil {
		if !send(last) {
			return
		}
	}

	// نبضة: إعادة آخر إطار كل 10 ثوانٍ بلا إطار جديد، حتى لا تقطع
	// الاستضافة أو المتصفح الاتصال الصامت.
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-rm.done:
			return
		case <-aliasDone:
			return
		case jpeg := <-ch:
			if !send(jpeg) {
				return
			}
			last = jpeg
			lastSent = time.Now()
		case <-ticker.C:
			if last != nil && time.Since(lastSent) >= 10*time.Second {
				if !send(last) {
					return
				}
				lastSent = time.Now()
			}
		}
	}
}

// postPCM مشترك لصوت الكاميرا (audio) وكلام المشاهد (talk).
func (s *server) postPCM(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// صوت الكاميرا نشاط كاميرا، وكلام المشاهد ليس كذلك.
		rm, _, ok := s.auth(w, r, kind == "audio")
		if !ok {
			return
		}
		body, ok := readLimited(w, r, maxAudioBytes)
		if !ok {
			return
		}
		if len(body)%2 != 0 {
			writeErr(w, http.StatusBadRequest, "PCM16 chunk must have even length")
			return
		}
		rm.mu.Lock()
		var subs map[chan []byte]struct{}
		if kind == "audio" {
			subs = rm.audioSubs
		} else {
			subs = rm.talkSubs
		}
		delivered := broadcast(subs, body)
		total := len(subs)
		rm.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "bytes": len(body), "listeners": total, "delivered": delivered,
		})
	}
}

// wavStream مشترك لاستماع المشاهد لصوت الكاميرا واستماع الكاميرا لكلام المشاهد.
func (s *server) wavStream(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		isCamera := kind == "talk"
		rm, aliasDone, ok := s.auth(w, r, isCamera)
		if !ok {
			return
		}
		fl, ok := w.(http.Flusher)
		if !ok {
			writeErr(w, http.StatusInternalServerError, "streaming unsupported")
			return
		}
		ch, unsub, ok := rm.subscribe(kind)
		if !ok {
			writeErr(w, http.StatusServiceUnavailable, "too many listeners")
			return
		}
		defer unsub()

		w.Header().Set("Content-Type", "audio/wav")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(wavHeader()); err != nil {
			return
		}
		fl.Flush()

		silence := make([]byte, audioRate/50*2) // 20ms صمت كنبضة
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		lastSent := time.Now()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-rm.done:
				return
			case <-aliasDone:
				return
			case pcm := <-ch:
				if _, err := w.Write(pcm); err != nil {
					return
				}
				fl.Flush()
				lastSent = time.Now()
			case now := <-ticker.C:
				if isCamera {
					// الكاميرا مستمعة للكلام = ما زالت حية.
					rm.mu.Lock()
					rm.lastCamera = now
					rm.mu.Unlock()
				}
				if now.Sub(lastSent) >= 2*time.Second {
					if _, err := w.Write(silence); err != nil {
						return
					}
					fl.Flush()
					lastSent = now
				}
			}
		}
	}
}

func validAction(a string) bool {
	if a == "" || len(a) > 32 {
		return false
	}
	for _, c := range a {
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func (s *server) postCmd(w http.ResponseWriter, r *http.Request) {
	rm, _, ok := s.auth(w, r, false)
	if !ok {
		return
	}
	action := r.URL.Query().Get("action")
	v := r.URL.Query().Get("v")
	if !validAction(action) {
		writeErr(w, http.StatusBadRequest, "invalid action")
		return
	}
	if len(v) > 128 {
		writeErr(w, http.StatusBadRequest, "v too long")
		return
	}
	rm.mu.Lock()
	rm.cmds = append(rm.cmds, cmd{Action: action, V: v, TS: time.Now().UnixMilli()})
	if len(rm.cmds) > maxCmdQueue {
		rm.cmds = rm.cmds[len(rm.cmds)-maxCmdQueue:] // الأقدم يسقط
	}
	queued := len(rm.cmds)
	rm.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "queued": queued})
}

func (s *server) getCmds(w http.ResponseWriter, r *http.Request) {
	rm, _, ok := s.auth(w, r, true)
	if !ok {
		return
	}
	rm.mu.Lock()
	out := rm.cmds
	rm.cmds = nil
	rm.mu.Unlock()
	if out == nil {
		out = []cmd{}
	}
	writeJSON(w, http.StatusOK, out) // مصفوفة JSON مباشرة، وتُفرَّغ بعد السحب
}

func (s *server) postStatus(w http.ResponseWriter, r *http.Request) {
	rm, _, ok := s.auth(w, r, true)
	if !ok {
		return
	}
	body, ok := readLimited(w, r, maxStatusBytes)
	if !ok {
		return
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		writeErr(w, http.StatusBadRequest, "status must be a JSON object")
		return
	}
	canonical, _ := json.Marshal(obj)
	rm.mu.Lock()
	rm.status = canonical
	rm.statusT = time.Now()
	if name, isStr := obj["name"].(string); isStr && cleanName(name) != "" {
		rm.name = cleanName(name)
	}
	rm.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *server) getStatus(w http.ResponseWriter, r *http.Request) {
	rm, _, ok := s.auth(w, r, false)
	if !ok {
		return
	}
	now := time.Now()
	rm.mu.Lock()
	defer rm.mu.Unlock()
	lastFrameAge := int64(-1)
	if !rm.lastFrameT.IsZero() {
		lastFrameAge = now.Sub(rm.lastFrameT).Milliseconds()
	}
	var statusAge any
	if !rm.statusT.IsZero() {
		statusAge = now.Sub(rm.statusT).Milliseconds()
	}
	var status any
	if rm.status != nil {
		status = json.RawMessage(rm.status)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"online":         now.Sub(rm.lastCamera) <= onlineWindow,
		"room":           r.URL.Query().Get("room"),
		"name":           rm.name,
		"lastFrameAgeMs": lastFrameAge,
		"statusAgeMs":    statusAge,
		"status":         status,
		"viewers":        len(rm.frameSubs),
		"audioListeners": len(rm.audioSubs),
	})
}

// ---------- وسائط: CORS + سجل بلا مفاتيح ----------

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (rec *statusRecorder) WriteHeader(code int) {
	rec.status = code
	rec.ResponseWriter.WriteHeader(code)
}

func (rec *statusRecorder) Write(b []byte) (int, error) {
	if rec.status == 0 {
		rec.status = http.StatusOK
	}
	return rec.ResponseWriter.Write(b)
}

func (rec *statusRecorder) Flush() {
	if fl, ok := rec.ResponseWriter.(http.Flusher); ok {
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		fl.Flush()
	}
}

func middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "X-Hima-Key, Content-Type")
		w.Header().Set("Access-Control-Max-Age", "86400")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// المفتاح قد يكون في رابط البث، فلا نسرّبه في Referer لأي موقع آخر.
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		// المسار فقط — أبداً لا بارامترات الاستعلام (فيها المفتاح والرمز).
		log.Printf("%s %s %d %s", r.Method, r.URL.Path, rec.status,
			time.Since(start).Round(time.Millisecond))
	})
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	idleMin := 10
	if v := os.Getenv("ROOM_IDLE_MINUTES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 1440 {
			idleMin = n
		}
	}
	maxRooms := 1000
	if v := os.Getenv("MAX_ROOMS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 {
			maxRooms = n
		}
	}

	s := &server{
		rooms:    make(map[string]*room),
		aliases:  make(map[string]*alias),
		idle:     time.Duration(idleMin) * time.Minute,
		maxRooms: maxRooms,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("GET /{$}", homePage)
	mux.HandleFunc("POST /relay/register", s.register)
	mux.HandleFunc("POST /relay/frame", s.postFrame)
	mux.HandleFunc("GET /relay/stream", s.stream)
	mux.HandleFunc("POST /relay/audio", s.postPCM("audio"))
	mux.HandleFunc("GET /relay/audio.wav", s.wavStream("audio"))
	mux.HandleFunc("POST /relay/cmd", s.postCmd)
	mux.HandleFunc("GET /relay/cmds", s.getCmds)
	mux.HandleFunc("POST /relay/talk", s.postPCM("talk"))
	mux.HandleFunc("GET /relay/talk.wav", s.wavStream("talk"))
	mux.HandleFunc("POST /relay/status", s.postStatus)
	mux.HandleFunc("GET /relay/status", s.getStatus)
	mux.HandleFunc("POST /relay/alias", s.aliasHandler)
	mux.HandleFunc("DELETE /relay/alias", s.aliasHandler)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "not found")
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go s.cleanupLoop(ctx)

	srv := &http.Server{
		Addr:              "0.0.0.0:" + port,
		Handler:           middleware(mux),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		// لا WriteTimeout: البثوث طويلة العمر بطبيعتها.
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("Hima Security Relay listening on :%s (idle room timeout %dm)", port, idleMin)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server: %v", err)
	}
}

// ---------- الصفحة الرئيسية العربية ----------

func homePage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy",
		"default-src 'self'; img-src 'self' data:; media-src 'self'; "+
			"style-src 'unsafe-inline'; script-src 'unsafe-inline'")
	_, _ = io.WriteString(w, homeHTML)
}

const homeHTML = `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hima Security — خادم الوسيط</title>
<style>
  body{font-family:system-ui,"Segoe UI",Tahoma,sans-serif;background:#0b1220;color:#e8eef7;
       margin:0;padding:16px;line-height:1.8}
  .box{max-width:760px;margin:0 auto}
  h1{font-size:22px;margin:8px 0}
  .card{background:#131e33;border:1px solid #24365a;border-radius:14px;padding:16px;margin:14px 0}
  label{display:block;margin:10px 0 4px;font-weight:600}
  input{width:100%;box-sizing:border-box;padding:12px;border-radius:10px;border:1px solid #33497a;
        background:#0b1220;color:#e8eef7;font-size:18px;text-align:center;letter-spacing:2px}
  button{width:100%;padding:14px;margin-top:14px;border:0;border-radius:10px;background:#d4a017;
         color:#111;font-size:18px;font-weight:700;cursor:pointer}
  button.stop{background:#33497a;color:#e8eef7}
  img#view{width:100%;border-radius:12px;background:#000;display:none}
  audio{width:100%;margin-top:10px;display:none}
  #state{white-space:pre-line;color:#bcd0f0}
  .small{font-size:14px;color:#93a7c9}
  code{direction:ltr;unicode-bidi:embed;background:#0b1220;padding:1px 6px;border-radius:6px}
</style>
</head>
<body>
<div class="box">
  <h1>🛡️ Hima Security — خادم الوسيط</h1>
  <p>هذا خادم وسيط (Relay) لتطبيق <b>Hima Security</b>: هاتف الكاميرا يرسل الصورة
  والصوت إلى هنا، وأنت تشاهد من أي مكان عبر الإنترنت، حتى لو لم تكن على نفس
  شبكة الواي فاي مع الكاميرا.</p>

  <div class="card">
    <h2 style="margin-top:0">المشاهدة من المتصفح</h2>
    <p class="small">أدخل رمز الكاميرا (6 أرقام) وكلمة السر كما هي مضبوطة في
    تطبيق الكاميرا، ثم اضغط «شاهد». الصوت يبدأ بزر التشغيل في مشغّل الصوت
    أسفل الصورة (المتصفحات تمنع تشغيل الصوت تلقائياً).</p>
    <label for="room">رمز الكاميرا (6 أرقام)</label>
    <input id="room" inputmode="numeric" autocomplete="off" maxlength="6" placeholder="123456">
    <label for="key">كلمة السر</label>
    <input id="key" type="password" autocomplete="off" placeholder="كلمة سر الكاميرا">
    <button id="watch" type="button">▶ شاهد</button>
    <button id="stop" type="button" class="stop" style="display:none">⏹ إيقاف</button>
    <p id="state"></p>
    <img id="view" alt="بث الكاميرا">
    <audio id="sound" controls preload="none"></audio>
  </div>

  <div class="card">
    <h2 style="margin-top:0">كيف يعمل؟</h2>
    <p class="small">الكاميرا تسجّل غرفتها بـ <code>POST /relay/register</code> ثم ترسل
    إطارات JPEG إلى <code>/relay/frame</code> وصوتاً إلى <code>/relay/audio</code>.
    المشاهد يستلم الصورة من <code>/relay/stream</code> والصوت من
    <code>/relay/audio.wav</code>، ويرسل الأوامر بـ <code>/relay/cmd</code>
    والكلام بـ <code>/relay/talk</code>. كل طلب يحتاج كلمة السر في ترويسة
    <code>X-Hima-Key</code> أو بارامتر <code>key=</code>، والخادم لا يحفظ منها
    إلا بصمة SHA-256. الغرف الخاملة تُحذف تلقائياً.</p>
    <p class="small">⚠️ استعمل كلمة سر طويلة وقوية، وانشر الخادم خلف HTTPS فقط،
    لأن رمز الغرفة وحده (6 أرقام) ليس حماية — الحماية الحقيقية هي كلمة السر.</p>
  </div>
</div>
<script>
var timer = null;
function el(id){ return document.getElementById(id); }
function setState(t){ el("state").textContent = t; }

function poll(room, key){
  fetch("/relay/status?room=" + encodeURIComponent(room), {
    headers: { "X-Hima-Key": key }
  }).then(function(res){
    if (res.status === 401) { setState("❌ كلمة السر غلط."); stopWatch(); return null; }
    if (res.status === 404) { setState("⚠️ الكاميرا غير مسجّلة بعد — شغّل وضع الكاميرا في التطبيق أولاً."); return null; }
    return res.json();
  }).then(function(d){
    if (!d) return;
    var lines = [];
    lines.push(d.online ? "🟢 الكاميرا متصلة" : "🔴 الكاميرا غير متصلة الآن");
    if (d.name) lines.push("الاسم: " + d.name);
    if (d.status) {
      if (d.status.battery !== undefined) lines.push("البطارية: " + d.status.battery + "%");
      if (d.status.motion !== undefined) lines.push("الحركة: " + (d.status.motion ? "يوجد حركة ⚠️" : "لا حركة"));
    }
    if (d.lastFrameAgeMs >= 0) lines.push("آخر صورة قبل: " + Math.round(d.lastFrameAgeMs/1000) + " ثانية");
    setState(lines.join("\n"));
  }).catch(function(){ setState("⚠️ تعذّر الاتصال بالخادم."); });
}

function stopWatch(){
  if (timer) { clearInterval(timer); timer = null; }
  el("view").removeAttribute("src"); el("view").style.display = "none";
  var a = el("sound"); a.pause(); a.removeAttribute("src"); a.load(); a.style.display = "none";
  el("watch").style.display = ""; el("stop").style.display = "none";
}

el("watch").addEventListener("click", function(){
  var room = el("room").value.trim();
  var key = el("key").value;
  if (!/^[0-9]{6}$/.test(room)) { setState("❌ الرمز لازم يكون 6 أرقام."); return; }
  if (!key) { setState("❌ أدخل كلمة السر."); return; }
  var q = "?room=" + encodeURIComponent(room) + "&key=" + encodeURIComponent(key);
  var img = el("view");
  img.src = "/relay/stream" + q;
  img.style.display = "block";
  var a = el("sound");
  a.src = "/relay/audio.wav" + q;
  a.style.display = "block";
  el("watch").style.display = "none";
  el("stop").style.display = "";
  setState("⏳ جارٍ الاتصال…");
  poll(room, key);
  if (timer) clearInterval(timer);
  timer = setInterval(function(){ poll(room, key); }, 3000);
});
el("stop").addEventListener("click", function(){ stopWatch(); setState("تم الإيقاف."); });
</script>
</body>
</html>
`
