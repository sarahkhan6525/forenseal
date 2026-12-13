// Command signer is the Forenseal threshold signing service.
//
// It wraps the threshold ML-DSA-44 code in github.com/KarpelesLab/tss-lib/v2/mldsatss.
// One signer runs next to each attestor and holds its key share. The coordinator
// asks t signers to sign a message; they run the three rounds with each other over
// HTTP and each returns the same standard FIPS 204 signature.
//
//	signer dealer -t 3 -n 4 -period 1 -out keys/period-1
//	signer serve  -id 0 -key keys/period-1/share-0.json -listen 127.0.0.1:7100
//
// mldsatss is a research prototype, so this is for research use only.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KarpelesLab/mldsa"
	"github.com/KarpelesLab/tss-lib/v2/mldsatss"
	"github.com/KarpelesLab/tss-lib/v2/tss"
)

// ShareFile is the on-disk format of one attestor's key share.
type ShareFile struct {
	Period       int             `json:"period"`
	T            int             `json:"t"`
	N            int             `json:"n"`
	ID           int             `json:"id"`
	PublicKeyB64 string          `json:"public_key_b64"`
	Key          *mldsatss.Key44 `json:"key"`
}

// PublicFile is the public description of one key period.
type PublicFile struct {
	Period       int    `json:"period"`
	T            int    `json:"t"`
	N            int    `json:"n"`
	Algorithm    string `json:"algorithm"`
	PublicKeyB64 string `json:"public_key_b64"`
	CreatedAt    string `json:"created_at"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: signer dealer|serve [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "dealer":
		runDealer(os.Args[2:])
	case "serve":
		runServe(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "unknown subcommand", os.Args[1])
		os.Exit(2)
	}
}

func runDealer(args []string) {
	fs := flag.NewFlagSet("dealer", flag.ExitOnError)
	t := fs.Int("t", 3, "threshold")
	n := fs.Int("n", 4, "number of attestors (max 6)")
	period := fs.Int("period", 1, "key period number")
	out := fs.String("out", "keys/period-1", "output directory")
	_ = fs.Parse(args)

	params, err := mldsatss.GetThresholdParams44(*t, *n)
	if err != nil {
		log.Fatalf("unsupported (t, n) = (%d, %d): %v", *t, *n, err)
	}
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		log.Fatal(err)
	}
	pk, keys, err := mldsatss.TrustedDealerKeygen44(seed, params)
	// The dealer forgets the seed as soon as the shares exist.
	for i := range seed {
		seed[i] = 0
	}
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		log.Fatal(err)
	}
	pkB64 := base64.StdEncoding.EncodeToString(pk.Bytes())
	for i, k := range keys {
		sf := ShareFile{Period: *period, T: *t, N: *n, ID: i, PublicKeyB64: pkB64, Key: k}
		writeJSON(filepath.Join(*out, fmt.Sprintf("share-%d.json", i)), sf, 0o600)
	}
	// The parties share pointers to the same objects: wipe only after all files are written.
	for _, k := range keys {
		k.Destroy()
	}
	writeJSON(filepath.Join(*out, "public.json"), PublicFile{
		Period: *period, T: *t, N: *n, Algorithm: "ML-DSA-44 (threshold)",
		PublicKeyB64: pkB64, CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}, 0o644)
	fmt.Printf("key period %d: %d shares (t=%d) written to %s\n", *period, *n, *t, *out)
}

func writeJSON(path string, v any, mode os.FileMode) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(path, b, mode); err != nil {
		log.Fatal(err)
	}
}

type server struct {
	mu       sync.Mutex
	id       int
	share    *ShareFile
	keyPath  string
	pk       *mldsa.PublicKey44
	sessions map[string]*broker
	client   *http.Client
	token    string
	delay    time.Duration // benchmark only: emulated one-way network delay per message
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	id := fs.Int("id", 0, "attestor id (0-based)")
	keyPath := fs.String("key", "", "path to this attestor's share file (optional at start)")
	listen := fs.String("listen", "127.0.0.1:7100", "listen address")
	token := fs.String("token", os.Getenv("PQCOC_INTERNAL_TOKEN"), "shared committee token; required on every call except /health")
	delayMs := fs.Int("delay-ms", 0, "benchmarking only: add this one-way delay to every protocol message (emulates LAN/WAN)")
	_ = fs.Parse(args)

	s := &server{id: *id, sessions: map[string]*broker{}, client: &http.Client{Timeout: 10 * time.Second}, token: *token,
		delay: time.Duration(*delayMs) * time.Millisecond}
	if *keyPath != "" {
		if err := s.load(*keyPath); err != nil {
			log.Fatalf("load key: %v", err)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("POST /sign", s.handleSign)
	mux.HandleFunc("POST /msg", s.handleMsg)
	mux.HandleFunc("POST /load", s.handleLoad)
	mux.HandleFunc("POST /destroy", s.handleDestroy)
	log.Printf("signer %d listening on %s", *id, *listen)
	log.Fatal(http.ListenAndServe(*listen, s.guard(mux)))
}

// guard rejects calls without the committee token. Only /health is public.
func (s *server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" && r.URL.Path != "/health" &&
			subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Internal-Token")), []byte(s.token)) != 1 {
			writeErr(w, 401, "missing or wrong committee token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) load(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var sf ShareFile
	if err := json.Unmarshal(b, &sf); err != nil {
		return err
	}
	if sf.ID != s.id || sf.Key == nil || int(sf.Key.Id) != s.id {
		return fmt.Errorf("share file is for attestor %d, this signer is %d", sf.ID, s.id)
	}
	if err := sf.Key.Validate(); err != nil {
		return err
	}
	pkb, err := base64.StdEncoding.DecodeString(sf.PublicKeyB64)
	if err != nil {
		return err
	}
	pk, err := mldsa.NewPublicKey44(pkb)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.share != nil && s.share.Key != nil {
		s.share.Key.Destroy()
	}
	s.share, s.pk, s.keyPath = &sf, pk, path
	return nil
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writeOK(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	resp := map[string]any{"id": s.id, "loaded": s.share != nil}
	if s.share != nil {
		h := sha256.Sum256(s.pk.Bytes())
		resp["period"] = s.share.Period
		resp["t"] = s.share.T
		resp["n"] = s.share.N
		resp["public_key_sha256"] = hex.EncodeToString(h[:])
	}
	writeOK(w, resp)
}

type loadReq struct {
	KeyPath string `json:"key_path"`
}

func (s *server) handleLoad(w http.ResponseWriter, r *http.Request) {
	var req loadReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.load(req.KeyPath); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.handleHealth(w, r)
}

type destroyReq struct {
	DeleteFile bool `json:"delete_file"`
}

// handleDestroy wipes the share from memory and optionally deletes the file
// (used at key-period rotation).
func (s *server) handleDestroy(w http.ResponseWriter, r *http.Request) {
	var req destroyReq
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	defer s.mu.Unlock()
	deleted := false
	if s.share != nil && s.share.Key != nil {
		s.share.Key.Destroy()
	}
	if req.DeleteFile && s.keyPath != "" {
		if err := os.Remove(s.keyPath); err == nil {
			deleted = true
		}
	}
	s.share, s.pk, s.keyPath = nil, nil, ""
	writeOK(w, map[string]any{"destroyed": true, "file_deleted": deleted})
}

type signReq struct {
	SessionID  string            `json:"session_id"`
	Attempt    uint32            `json:"attempt"`
	SignerIDs  []int             `json:"signer_ids"`
	Peers      map[string]string `json:"peers"` // attestor id -> signer base URL
	MessageB64 string            `json:"message_b64"`
	ContextB64 string            `json:"context_b64"`
	TimeoutMs  int               `json:"timeout_ms"`
}

func sessKey(session string, attempt uint32) string {
	return session + "#" + strconv.FormatUint(uint64(attempt), 10)
}

func partyID(id int) *tss.PartyID {
	return tss.NewPartyID(strconv.Itoa(id), "attestor-"+strconv.Itoa(id), big.NewInt(int64(id+1)))
}

func (s *server) handleSign(w http.ResponseWriter, r *http.Request) {
	var req signReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.mu.Lock()
	share, pk := s.share, s.pk
	s.mu.Unlock()
	if share == nil {
		writeErr(w, 409, "no key share loaded")
		return
	}
	if len(req.SignerIDs) != share.T {
		writeErr(w, 400, fmt.Sprintf("need exactly t=%d signers, got %d", share.T, len(req.SignerIDs)))
		return
	}
	ids := append([]int(nil), req.SignerIDs...)
	sort.Ints(ids)
	msg, err1 := base64.StdEncoding.DecodeString(req.MessageB64)
	ctxb, err2 := base64.StdEncoding.DecodeString(req.ContextB64)
	if err1 != nil || err2 != nil {
		writeErr(w, 400, "bad base64")
		return
	}

	pids := make(tss.UnSortedPartyIDs, 0, len(ids))
	keyIds := make([]uint8, 0, len(ids))
	for _, id := range ids {
		pids = append(pids, partyID(id))
		keyIds = append(keyIds, uint8(id))
	}
	sorted := tss.SortPartyIDs(pids)
	var self *tss.PartyID
	for _, p := range sorted {
		if p.Id == strconv.Itoa(s.id) {
			self = p
		}
	}
	if self == nil {
		writeErr(w, 400, "this attestor is not in signer_ids")
		return
	}
	thParams, err := mldsatss.GetThresholdParams44(share.T, share.N)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	key := sessKey(req.SessionID, req.Attempt)
	b := s.getBroker(key)
	b.setPeers(s.id, req.Peers, req.SessionID, req.Attempt)
	defer s.dropBroker(key)

	params, err := mldsatss.NewParameters(self, tss.NewPeerContext(sorted), thParams, keyIds, b)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	params.SetAttemptID(req.Attempt)

	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	signing, err := mldsatss.NewSigning44(ctx, params, share.Key, msg, ctxb)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	select {
	case sd := <-signing.Done:
		if !pk.Verify(sd.Signature, msg, ctxb) {
			writeErr(w, 500, "combined signature failed self-verification")
			return
		}
		writeOK(w, map[string]any{
			"signature_b64": base64.StdEncoding.EncodeToString(sd.Signature),
			"period":        share.Period,
			"messages_sent": atomic.LoadInt64(&b.msgs),
			"bytes_sent":    atomic.LoadInt64(&b.bytes),
		})
	case err := <-signing.Err:
		if errors.Is(err, mldsatss.ErrAllTriesRejected) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(409)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "all_tries_rejected",
				"messages_sent": atomic.LoadInt64(&b.msgs), "bytes_sent": atomic.LoadInt64(&b.bytes)})
			return
		}
		writeErr(w, 500, err.Error())
	case <-ctx.Done():
		writeErr(w, 504, "signing timed out (a signer may be offline)")
	}
}

func (s *server) handleMsg(w http.ResponseWriter, r *http.Request) {
	session := r.URL.Query().Get("session")
	attempt, _ := strconv.ParseUint(r.URL.Query().Get("attempt"), 10, 32)
	var m tss.JsonMessage
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if m.To == nil || m.To.Id != strconv.Itoa(s.id) {
		writeErr(w, 400, "message not addressed to this signer")
		return
	}
	b := s.getBroker(sessKey(session, uint32(attempt)))
	if err := b.deliver(&m); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeOK(w, map[string]bool{"ok": true})
}

func (s *server) getBroker(key string) *broker {
	s.mu.Lock()
	defer s.mu.Unlock()
	// drop stale sessions, e.g. a peer that never finished
	for k, old := range s.sessions {
		if time.Since(old.created) > 2*time.Minute {
			delete(s.sessions, k)
		}
	}
	b, ok := s.sessions[key]
	if !ok {
		b = &broker{handlers: map[string]tss.MessageReceiver{}, pending: map[string][]*tss.JsonMessage{}, client: s.client, token: s.token, delay: s.delay, created: time.Now()}
		s.sessions[key] = b
	}
	return b
}

func (s *server) dropBroker(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, key)
}

// broker implements tss.MessageBroker over HTTP for one signing attempt.
type broker struct {
	mu       sync.Mutex
	selfID   string
	peers    map[string]string
	session  string
	attempt  uint32
	handlers map[string]tss.MessageReceiver
	pending  map[string][]*tss.JsonMessage
	client   *http.Client
	token    string
	delay    time.Duration
	msgs     int64 // messages sent by this party in this attempt
	bytes    int64 // payload bytes sent by this party in this attempt
	created  time.Time
}

func (b *broker) setPeers(self int, peers map[string]string, session string, attempt uint32) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.selfID, b.peers, b.session, b.attempt = strconv.Itoa(self), peers, session, attempt
}

func (b *broker) Connect(typ string, dest tss.MessageReceiver) {
	b.mu.Lock()
	b.handlers[typ] = dest
	queued := b.pending[typ]
	delete(b.pending, typ)
	b.mu.Unlock()
	for _, m := range queued {
		if err := dest.Receive(m); err != nil {
			log.Printf("queued delivery (%s): %v", typ, err)
		}
	}
}

// Receive is called by the protocol for outgoing messages (From == self).
func (b *broker) Receive(m *tss.JsonMessage) error {
	b.mu.Lock()
	self := b.selfID
	b.mu.Unlock()
	if m.From != nil && m.From.Id == self {
		return b.send(m)
	}
	return b.deliver(m)
}

// deliver routes an incoming message to its round handler, or queues it.
func (b *broker) deliver(m *tss.JsonMessage) error {
	b.mu.Lock()
	h, ok := b.handlers[m.Type]
	if !ok {
		b.pending[m.Type] = append(b.pending[m.Type], m)
		b.mu.Unlock()
		return nil
	}
	b.mu.Unlock()
	return h.Receive(m)
}

func (b *broker) send(m *tss.JsonMessage) error {
	if m.To == nil {
		return errors.New("broadcast without recipient is not supported")
	}
	b.mu.Lock()
	base, ok := b.peers[m.To.Id]
	session, attempt := b.session, b.attempt
	b.mu.Unlock()
	if !ok {
		return fmt.Errorf("no URL for peer %s", m.To.Id)
	}
	body, err := json.Marshal(m)
	if err != nil {
		return err
	}
	atomic.AddInt64(&b.msgs, 1)
	atomic.AddInt64(&b.bytes, int64(len(body)))
	delay := b.delay
	target := fmt.Sprintf("%s/msg?session=%s&attempt=%d", base, url.QueryEscape(session), attempt)
	// async so a slow peer can't block the protocol
	go func() {
		if delay > 0 {
			time.Sleep(delay)
		}
		for try := 0; try < 5; try++ {
			req, _ := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Internal-Token", b.token)
			resp, err := b.client.Do(req)
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode == 200 {
					return
				}
			}
			time.Sleep(time.Duration(100*(try+1)) * time.Millisecond)
		}
		log.Printf("could not deliver %s to peer %s", m.Type, m.To.Id)
	}()
	return nil
}
