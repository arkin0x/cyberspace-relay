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

	owner := nameOwner()
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	d := nameLookupD
	zeros := nameZeros
	record := func(k key, at int64, placed int64, change func([][]string) [][]string) nostr.Event {
		return nameRecord(t, run, k, at, placed, change)
	}
	set := setNameTag
	pickUp := pickUpName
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
	// (30,000 digits would go over the cap; regiongate's test takes those.)
	refused("a placed of 10,000 digits", record(owner, placed+2, placed, set("placed", "9"+strings.Repeat("0", 9_999))), "placed after created_at")
	refused("a title of 33 characters", record(owner, placed+2, placed, set("title", strings.Repeat("x", 33))), "title too long")
	// The profile's created_at window (now+5m) refuses a record more than
	// 300 s ahead before the name check does; either way it is refused.
	// Dated from the clock now, not from the start of the test: on a loaded
	// machine the steps above can take seconds. 330 s ahead leaves that slack.
	refused("330 s ahead", record(owner, time.Now().Unix()+330, placed, nil), "invalid:")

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

// The name records these tests publish: the spec's Lattice, and a fixed key
// for which the nonce paying pays the Lattice's price over this seal and
// title, found by grinding mn from 0 (50,812 attempts) and checked again by
// each test. A relay never opens a sample, so the openings are zeros.
const (
	nameBase    = "e00000000000000000000000000000000000000ae8084e53a000000000000000" // the spec's Lattice
	nameLookupD = "5a0f674bc04339d096433fe7395bbee90a54d70156f5a5c06922d2de001098d1" // its lookup
	nameSeal    = "f194c59f17f7852032bc3bacb82f625261a8a7bc9568cc5226f4f48692973c89"
	namePaying  = "000000000000c67c"
)

var nameZeros = strings.Repeat("0", 18_432) // 16 openings at depth 16

func nameOwner() key {
	seed := sha256.Sum256([]byte("cyberspace-relay name record test key"))
	priv, _ := btcec.PrivKeyFromBytes(seed[:])
	return key{priv, hex.EncodeToString(schnorr.SerializePubKey(priv.PubKey()))}
}

// nameRecord is k's standing record of the Lattice, created at at, its tags
// then changed by change (nil changes nothing).
//
// The description carries run, one per test run: the relay's in-flight cache
// of event ids is shared by every relay a test binary starts, so a test run
// again in the same second (-count) must not sign the same events again. The
// description is not in the seed, so the proof still pays.
func nameRecord(t *testing.T, run string, k key, at int64, placed int64, change func([][]string) [][]string) nostr.Event {
	t.Helper()
	tags := [][]string{{"d", nameLookupD}, {"version", "1"}, {"tier", "20"}, {"base", nameBase}, {"title", "Straylight"},
		{"placed", strconv.FormatInt(placed, 10)}, {"proof", nameSeal}, {"mn", namePaying}, {"mp", nameZeros}, {"alt", "A Cyberspace region name"}}
	if change != nil {
		tags = change(tags)
	}
	return k.signAt(t, at, regiongate.KindNameRecord, "Where the long rides end. "+run, tags...)
}

// setNameTag sets the value of the tag named name.
func setNameTag(name, value string) func([][]string) [][]string {
	return func(tags [][]string) [][]string {
		for _, tag := range tags {
			if tag[0] == name {
				tag[1] = value
			}
		}
		return tags
	}
}

// pickUpName makes a record a picked-up one: status out, no proof.
func pickUpName(tags [][]string) [][]string {
	var out [][]string
	for _, tag := range tags {
		if tag[0] != "proof" && tag[0] != "mn" && tag[0] != "mp" {
			out = append(out, tag)
		}
	}
	return append(out, []string{"status", "out"})
}

// A speakeasy checks name records the same way, against its own store: junk
// is refused there too, and a pick-up of a record the root holds but the
// speakeasy does not is refused, until the speakeasy holds it.
func TestSpeakeasyNameRecords(t *testing.T) {
	owner := nameOwner()
	id := owner.pub[:1]
	r := startRelay(t, speakeasyRegionPath, "enabled: true\nmax_open_databases: 1\nmax_connections_per_path: 8\nmap_size_mb: 32\nplanes: [0, 1]\n")
	r.register(t, id)
	r.storeRoot(t, owner.spawn(t))
	url := r.wsRoot + "/C/" + id
	// publish sends each record on a connection of its own, AUTHed as the
	// owner where the speakeasy asks for it.
	publish := func(url string, evt nostr.Event) (bool, string) {
		t.Helper()
		c := mustDial(t, url)
		defer c.ws.Close()
		if c.challenge != "" && strings.Contains(url, "/C/") {
			if ok, msg := c.auth(owner, url, c.challenge); !ok {
				t.Fatalf("AUTH at %s: %s", url, msg)
			}
		}
		return c.publish(evt)
	}
	refused := func(what string, evt nostr.Event, reason string) {
		t.Helper()
		if ok, msg := publish(url, evt); ok || !strings.Contains(msg, reason) {
			t.Errorf("%s: got %v %q, want refused for %q", what, ok, msg, reason)
		}
	}

	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	placed := time.Now().Unix() - 60
	standing := nameRecord(t, run, owner, placed, placed, nil)
	if step := regiongate.NameProofPrice(standing); step != "" {
		t.Fatalf("the ground nonce does not pay the price: %s", step)
	}
	if ok, msg := publish(r.wsRoot, standing); !ok {
		t.Fatalf("the root refused the standing record: %s", msg)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, _ := r.db.Query([]nostr.Filter{{IDs: []string{standing.ID}}}, 1)
		if len(got) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the root never indexed the standing record")
		}
		time.Sleep(10 * time.Millisecond)
	}

	pickUp := nameRecord(t, run, owner, placed+5, placed, pickUpName)
	refused("a pick-up of a record only the root holds", pickUp, "picks up nothing this relay holds")
	refused("a new title on the old proof", nameRecord(t, run, owner, placed+1, placed, setNameTag("title", "Straylight Point")), "proof price")
	refused("mp one block short", nameRecord(t, run, owner, placed+1, placed, setNameTag("mp", nameZeros[128:])), "proof form")
	refused("a sealed tier", nameRecord(t, run, owner, placed+1, placed, setNameTag("tier", "16")), "not a public tier")

	if ok, msg := publish(url, standing); !ok {
		t.Fatalf("the speakeasy refused the standing record: %s", msg)
	}
	// Once the speakeasy has indexed it, the pick-up replaces it there.
	deadline = time.Now().Add(5 * time.Second)
	for {
		ok, msg := publish(url, pickUp)
		if ok {
			break
		}
		if !strings.Contains(msg, "picks up nothing this relay holds") || time.Now().After(deadline) {
			t.Fatalf("the pick-up after the speakeasy took the record: %s", msg)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
