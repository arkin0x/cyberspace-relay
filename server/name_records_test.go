package server

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0ceanslim/grain/server/regiongate"
	nostr "github.com/0ceanslim/grain/server/types"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// The onosendai profile takes the Region Marker's public name records, kind
// 33346 (DECK-0010 §8.19.12.9, §10), on the real profile files, real nostrdb
// and real websockets, and checks each as the spec asks: a record whose name
// proof pays the price is accepted (the relay never opens a sample, so its
// openings here are zeros); a record whose shape, proof form or price fails
// is refused; a picked-up record is taken only in place of a record of the
// same owner and d the relay holds; a record over the 36,864 B cap is refused.
// Each step fails if the rule it names is removed.
func TestOnosendaiNameRecords(t *testing.T) {
	r := startRelay(t, speakeasyRegionPath, "enabled: true\nmax_open_databases: 1\nmax_connections_per_path: 3\nmap_size_mb: 32\nplanes: [0, 1]\n")
	c := mustDial(t, r.wsRoot)

	// A fixed key, so that the nonce below pays the Lattice's price for it:
	// found by grinding mn from 0 (50,812 attempts) over this seal, title and
	// region, and checked again here.
	seed := sha256.Sum256([]byte("cyberspace-relay name record test key"))
	priv, _ := btcec.PrivKeyFromBytes(seed[:])
	owner := key{priv, hex.EncodeToString(schnorr.SerializePubKey(priv.PubKey()))}
	const (
		base   = "e00000000000000000000000000000000000000ae8084e53a000000000000000" // the spec's Lattice
		d      = "5a0f674bc04339d096433fe7395bbee90a54d70156f5a5c06922d2de001098d1" // its lookup
		seal   = "f194c59f17f7852032bc3bacb82f625261a8a7bc9568cc5226f4f48692973c89"
		paying = "000000000000c67c"
	)
	zeros := strings.Repeat("0", 18_432) // 16 openings at depth 16
	record := func(k key, at int64, placed int64, change func([][]string) [][]string) nostr.Event {
		tags := [][]string{{"d", d}, {"version", "1"}, {"tier", "20"}, {"base", base}, {"title", "Straylight"},
			{"placed", strconv.FormatInt(placed, 10)}, {"proof", seal}, {"mn", paying}, {"mp", zeros}, {"alt", "A Cyberspace region name"}}
		if change != nil {
			tags = change(tags)
		}
		return k.signAt(t, at, regiongate.KindNameRecord, "Where the long rides end.", tags...)
	}
	set := func(name, value string) func([][]string) [][]string {
		return func(tags [][]string) [][]string {
			for _, tag := range tags {
				if tag[0] == name {
					tag[1] = value
				}
			}
			return tags
		}
	}
	pickUp := func(tags [][]string) [][]string {
		var out [][]string
		for _, tag := range tags {
			if tag[0] != "proof" && tag[0] != "mn" && tag[0] != "mp" {
				out = append(out, tag)
			}
		}
		return append(out, []string{"status", "out"})
	}
	// holds waits until the relay serves want as k's only record of the
	// region: nostrdb indexes a stored event a moment after the OK.
	holds := func(k key, want nostr.Event) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			ids, closed := c.req("names", map[string]any{"kinds": []int{regiongate.KindNameRecord}, "authors": []string{k.pub}, "#d": []string{d}})
			if closed != "" {
				t.Fatalf("REQ closed: %s", closed)
			}
			if len(ids) == 1 && ids[0] == want.ID {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("held %v, want only %s", ids, want.ID)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	// publish sends each record on a connection of its own: the profile
	// lets one connection send few addressable events a second.
	publish := func(evt nostr.Event) (bool, string) {
		t.Helper()
		return mustDial(t, r.wsRoot).publish(evt)
	}
	refused := func(what string, evt nostr.Event, reason string) {
		t.Helper()
		ok, msg := publish(evt)
		if ok || !strings.Contains(msg, reason) {
			t.Errorf("%s: got %v %q, want refused for %q", what, ok, msg, reason)
		}
	}

	now := time.Now().Unix()
	placed := now - 60
	standing := record(owner, placed, placed, nil)
	if step := regiongate.NameProofPrice(standing); step != "" {
		t.Fatalf("the ground nonce does not pay the price: %s", step)
	}

	// A picked-up record before the relay holds anything of the owner's for
	// the region: there is nothing for it to pick up.
	refused("a pick-up of nothing", record(owner, placed+1, placed, pickUp), "invalid: name record (kind 33346): picks up nothing this relay holds")

	if ok, msg := publish(standing); !ok {
		t.Fatalf("a record that pays the price: refused: %s", msg)
	}
	holds(owner, standing)

	refused("a new title on the old proof", record(owner, placed+2, placed, set("title", "Straylight Point")), "proof price")
	refused("a nonce that misses the price", record(owner, placed+2, placed, set("mn", "0000000000000000")), "proof price")
	refused("mp one block short", record(owner, placed+2, placed, set("mp", zeros[128:])), "proof form")
	refused("mn uppercase hex", record(owner, placed+2, placed, set("mn", "000000000000C67C")), "proof form")
	refused("a sealed tier", record(owner, placed+2, placed, set("tier", "16")), "not a public tier")
	refused("d of another region", record(owner, placed+2, placed, set("d", strings.Repeat("ab", 32))), "d is not the lookup of tier and base")
	refused("placed after created_at", record(owner, placed+2, placed+3, nil), "placed after created_at")
	refused("a title of 33 characters", record(owner, placed+2, placed, set("title", strings.Repeat("x", 33))), "title too long")
	// The profile's created_at window (now+5m) refuses a record dated 301 s
	// ahead before the name check does; either way it is refused.
	refused("301 s ahead", record(owner, now+301, placed, nil), "invalid:")

	// Over the cap (36,864 B): a tag a reader ignores, made long.
	big := record(owner, placed+2, placed, func(tags [][]string) [][]string {
		return append(tags, []string{"x-later", strings.Repeat("a", 36_864)})
	})
	if ok, msg := publish(big); ok || msg != "Event size limit exceeded for kind" {
		t.Errorf("a record over 36,864 B: got %v %q, want refused by the kind's cap", ok, msg)
	}

	// Another owner's pick-up for the region picks up nothing of theirs.
	refused("another owner's pick-up", record(newKey(t), placed+3, placed, pickUp), "picks up nothing this relay holds")

	holds(owner, standing)

	// The owner's pick-up replaces the standing record.
	out := record(owner, placed+5, placed, pickUp)
	if ok, msg := publish(out); !ok {
		t.Fatalf("the owner's pick-up: refused: %s", msg)
	}
	holds(owner, out)
	// Placing again: a new placed and the same proof (the seed holds no
	// placed), in place of the pick-up.
	again := record(owner, placed+10, placed+10, nil)
	if ok, msg := publish(again); !ok {
		t.Fatalf("placing again: refused: %s", msg)
	}
	holds(owner, again)
}
