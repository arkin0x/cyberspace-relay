package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0ceanslim/grain/config"
	cfgType "github.com/0ceanslim/grain/config/types"
	"github.com/0ceanslim/grain/server/db/nostrdb"
	nostr "github.com/0ceanslim/grain/server/types"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"golang.org/x/net/websocket"
)

// recordingClient is a ClientInterface that keeps its subscriptions and
// records every frame the relay sends, so a test can drive HandleReq the way
// a websocket connection does and read back the EVENT/NOTICE/EOSE frames.
type recordingClient struct {
	mu      sync.Mutex
	subs    map[string][]nostr.Filter
	notices map[string]bool
	frames  [][]interface{}
}

func newRecordingClient() *recordingClient {
	return &recordingClient{subs: map[string][]nostr.Filter{}, notices: map[string]bool{}}
}

func (c *recordingClient) record(msg interface{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if frame, ok := msg.([]interface{}); ok {
		c.frames = append(c.frames, frame)
	}
}

func (c *recordingClient) SendMessage(msg interface{})               { c.record(msg) }
func (c *recordingClient) SendMessageBlocking(msg interface{}) error { c.record(msg); return nil }
func (c *recordingClient) GetWS() *websocket.Conn                    { return nil }
func (c *recordingClient) GetSubscriptions() map[string][]nostr.Filter {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string][]nostr.Filter, len(c.subs))
	for k, v := range c.subs {
		out[k] = v
	}
	return out
}
func (c *recordingClient) SetSubscription(id string, f []nostr.Filter) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.subs[id] = f
}
func (c *recordingClient) DeleteSubscription(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.subs, id)
}
func (c *recordingClient) SubscriptionCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.subs)
}
func (c *recordingClient) OldestSubscription() (string, bool) { return "", false }
func (c *recordingClient) ForEachSubscription(func(string, []nostr.Filter)) {
}
func (c *recordingClient) NoticeOnce(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.notices[key] {
		return false
	}
	c.notices[key] = true
	return true
}
func (c *recordingClient) CloseClient()                          {}
func (c *recordingClient) IsConnected() bool                     { return true }
func (c *recordingClient) AllowReq() (bool, string)              { return true, "" }
func (c *recordingClient) AllowEvent(int, string) (bool, string) { return true, "" }

// reqResult is what one REQ sent back.
type reqResult struct {
	ids    []string // EVENT ids, in the order sent
	notice bool     // a NOTICE was sent
	eose   bool
	closed string // CLOSED reason, if any
}

// runReq sends one REQ on a fresh connection, as a client would.
func runReq(t *testing.T, filters ...map[string]interface{}) reqResult {
	t.Helper()
	c := newRecordingClient()
	msg := []interface{}{"REQ", "prefix-test"}
	for _, f := range filters {
		// round-trip through JSON so the filter has the wire types
		// (numbers as float64, arrays as []interface{})
		raw, _ := json.Marshal(f)
		var obj map[string]interface{}
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("filter json: %v", err)
		}
		msg = append(msg, obj)
	}
	HandleReq(c, msg)

	var r reqResult
	for _, fr := range c.frames {
		switch fr[0] {
		case "EVENT":
			r.ids = append(r.ids, fr[2].(nostr.Event).ID)
		case "NOTICE":
			r.notice = true
		case "EOSE":
			r.eose = true
		case "CLOSED":
			r.closed = fmt.Sprint(fr[2])
		}
	}
	if r.closed != "" {
		t.Fatalf("REQ %v was CLOSED: %s", filters, r.closed)
	}
	if !r.eose {
		t.Fatalf("REQ %v sent no EOSE", filters)
	}
	return r
}

// signedEvent builds and signs an event; mine > 0 grinds a nonce tag until
// the id starts with idPrefix, so several events can share a short prefix.
func signedEvent(t *testing.T, priv *btcec.PrivateKey, pub string, kind int, content string, ts int64, idPrefix string) nostr.Event {
	t.Helper()
	for nonce := 0; ; nonce++ {
		tags := [][]string{}
		if idPrefix != "" {
			tags = [][]string{{"nonce", fmt.Sprint(nonce)}}
		}
		raw, _ := json.Marshal([]interface{}{0, pub, ts, kind, tags, content})
		h := sha256.Sum256(raw)
		id := hex.EncodeToString(h[:])
		if idPrefix != "" && !strings.HasPrefix(id, idPrefix) {
			if nonce > 1<<24 {
				t.Fatalf("could not mine id prefix %s", idPrefix)
			}
			continue
		}
		sig, err := schnorr.Sign(priv, h[:])
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		return nostr.Event{ID: id, PubKey: pub, CreatedAt: ts, Kind: kind, Tags: tags,
			Content: content, Sig: hex.EncodeToString(sig.Serialize())}
	}
}

func newKey(t *testing.T) (*btcec.PrivateKey, string) {
	t.Helper()
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	return priv, hex.EncodeToString(schnorr.SerializePubKey(priv.PubKey()))
}

func sameSet(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	g := append([]string(nil), got...)
	w := append([]string(nil), want...)
	sort.Strings(g)
	sort.Strings(w)
	for i := range g {
		if g[i] != w[i] {
			return false
		}
	}
	return true
}

// NIP-01 (as it was) and grain let ids/authors be hex prefixes; glyphbyte
// cairns (kind 1738) are looked up by their first 6 or 8 id bytes. This
// drives the whole REQ path (parse, the NIP-17 filter rewrite, nostrdb's
// prefix range scan) with the ONOSENDAI deploy profile's kind whitelist, and
// again with no whitelist (the speakeasy shape, where a kindless filter goes
// through GatedQuery).
func TestReqPrefixLookups(t *testing.T) {
	db, err := nostrdb.Open(t.TempDir(), 32, 1)
	if err != nil {
		t.Fatalf("open nostrdb: %v", err)
	}
	t.Cleanup(db.Close)
	oldDB := nostrdb.GetDB()
	nostrdb.SetGlobalDB(db)
	t.Cleanup(func() { nostrdb.SetGlobalDB(oldDB) })

	oldCfg := config.GetConfig()
	cfg := &cfgType.ServerConfig{}
	cfg.Server.ImplicitReqLimit = 500
	cfg.Server.MaxSubscriptionsPerClient = 50
	config.SetConfigForTesting(cfg)
	t.Cleanup(func() { config.SetConfigForTesting(oldCfg) })

	privA, pubA := newKey(t)
	privB, pubB := newKey(t)
	for pubA[:8] == pubB[:8] {
		privB, pubB = newKey(t)
	}

	base := time.Now().Unix() - 100
	// three of A's events share a 4-hex id prefix: two cairns and a 3333
	shared := "c0de"
	cairn := signedEvent(t, privA, pubA, 1738, "https://example.com/cairn", base+1, "")
	near1 := signedEvent(t, privA, pubA, 1738, "https://example.com/near-1", base+2, shared)
	near2 := signedEvent(t, privA, pubA, 1738, "https://example.com/near-2", base+3, shared)
	near3 := signedEvent(t, privA, pubA, 3333, "hop", base+4, shared)
	other := signedEvent(t, privB, pubB, 1738, "https://example.com/other", base+5, "")
	all := []nostr.Event{cairn, near1, near2, near3, other}
	for _, e := range all {
		if err := db.StoreEvent(context.Background(), e); err != nil {
			t.Fatalf("store %s: %v", e.ID, err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := db.Query([]nostr.Filter{{}}, 100)
		if err != nil {
			t.Fatalf("query: %v", err)
		}
		if len(got) == len(all) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ingested %d of %d events", len(got), len(all))
		}
		time.Sleep(20 * time.Millisecond)
	}

	cases := []struct {
		name   string
		filter map[string]interface{}
		want   []string
		notice bool
	}{
		{"full id (NIP-01 strict client)", map[string]interface{}{"ids": []string{cairn.ID}}, []string{cairn.ID}, false},
		{"full id + kind", map[string]interface{}{"ids": []string{cairn.ID}, "kinds": []int{1738}}, []string{cairn.ID}, false},
		{"6-byte id prefix", map[string]interface{}{"ids": []string{cairn.ID[:12]}}, []string{cairn.ID}, true},
		{"8-byte id prefix", map[string]interface{}{"ids": []string{cairn.ID[:16]}}, []string{cairn.ID}, true},
		{"6-byte id prefix + kind", map[string]interface{}{"ids": []string{cairn.ID[:12]}, "kinds": []int{1738}}, []string{cairn.ID}, true},
		{"6-byte id prefix + wrong kind", map[string]interface{}{"ids": []string{cairn.ID[:12]}, "kinds": []int{3333}}, nil, true},
		{"odd-length id prefix", map[string]interface{}{"ids": []string{cairn.ID[:13]}}, []string{cairn.ID}, true},
		{"prefix with several matches", map[string]interface{}{"ids": []string{shared}}, []string{near1.ID, near2.ID, near3.ID}, true},
		{"prefix with several matches + kind", map[string]interface{}{"ids": []string{shared}, "kinds": []int{1738}}, []string{near1.ID, near2.ID}, true},
		{"full id and prefix in one list", map[string]interface{}{"ids": []string{other.ID, cairn.ID[:12]}}, []string{other.ID, cairn.ID}, true},
		{"author prefix", map[string]interface{}{"authors": []string{pubB[:8]}}, []string{other.ID}, true},
		{"author prefix + kind", map[string]interface{}{"authors": []string{pubA[:8]}, "kinds": []int{3333}}, []string{near3.ID}, true},
		{"no match", map[string]interface{}{"ids": []string{strings.Repeat("f", 15) + "e"}}, nil, true},
	}

	run := func(t *testing.T) {
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := runReq(t, tc.filter)
				if !sameSet(r.ids, tc.want) {
					t.Fatalf("got %v, want %v", r.ids, tc.want)
				}
				if r.notice != tc.notice {
					t.Fatalf("prefix NOTICE sent = %v, want %v", r.notice, tc.notice)
				}
			})
		}

		// limit inside a prefix range: exactly `limit` of the range's
		// events, newest first. Which ones is nostrdb's choice (it fills
		// from the low end of the id range, see FORK caveat in a59f342).
		t.Run("limit inside a prefix range", func(t *testing.T) {
			r := runReq(t, map[string]interface{}{"ids": []string{shared}, "limit": 2})
			if len(r.ids) != 2 {
				t.Fatalf("got %d events, want 2: %v", len(r.ids), r.ids)
			}
			in := map[string]int64{near1.ID: near1.CreatedAt, near2.ID: near2.CreatedAt, near3.ID: near3.CreatedAt}
			for _, id := range r.ids {
				if _, ok := in[id]; !ok {
					t.Fatalf("%s is not under prefix %s", id, shared)
				}
			}
			if in[r.ids[0]] < in[r.ids[1]] {
				t.Fatalf("not newest first: %v", r.ids)
			}
		})
	}

	t.Run("onosendai whitelist", func(t *testing.T) {
		config.ResetWhitelistConfig()
		t.Cleanup(config.ResetWhitelistConfig)
		wl, err := config.LoadWhitelistConfig("../../deploy/onosendai/whitelist.yml")
		if err != nil {
			t.Fatalf("load whitelist: %v", err)
		}
		if !wl.KindWhitelist.Enabled {
			t.Fatal("deploy profile whitelist should be enabled")
		}
		if RootOpenKinds() == nil {
			t.Fatal("expected open kinds from the whitelist")
		}
		run(t)
	})

	t.Run("no whitelist (gated kindless filters)", func(t *testing.T) {
		config.ResetWhitelistConfig()
		if RootOpenKinds() != nil {
			t.Fatal("expected no open kinds")
		}
		run(t)
	})
}
