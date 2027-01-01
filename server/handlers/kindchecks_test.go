package handlers

import (
	"context"
	"errors"
	"strings"
	"testing"

	nostr "github.com/0ceanslim/grain/server/types"
)

// A kind's own checks run in front of the admission gate: a name record
// (33346) that fails them never reaches the gate, one that passes does, and
// every other kind goes straight to the gate. A pick-up asks the store for
// the owner's record of its d; a store that cannot answer refuses it.
func TestKindChecksRunBeforeTheGate(t *testing.T) {
	const (
		owner = "04a9a6765143cb9fef24540b28a8fe3df87480806f478da1db8a7c1b262e6145"
		base  = "e00000000000000000000000000000000000000ae8084e53a000000000000000"
		d     = "5a0f674bc04339d096433fe7395bbee90a54d70156f5a5c06922d2de001098d1"
	)
	pickUp := nostr.Event{ID: "01", PubKey: owner, Kind: 33346, CreatedAt: 1767225600, Tags: [][]string{
		{"d", d}, {"version", "1"}, {"tier", "20"}, {"base", base}, {"title", "Straylight"}, {"placed", "1767225000"}, {"status", "out"}}}
	junk := nostr.Event{ID: "02", PubKey: owner, Kind: 33346, CreatedAt: 1767225600, Tags: [][]string{
		{"d", d}, {"version", "1"}, {"tier", "20"}, {"base", base}, {"title", "Straylight"}, {"placed", "1767225000"},
		{"proof", strings.Repeat("0", 64)}, {"mn", strings.Repeat("0", 16)}, {"mp", "00"}}}
	other := nostr.Event{ID: "03", PubKey: owner, Kind: 1738}

	var gated int
	gate := func(context.Context, nostr.Event) (bool, string) { gated++; return true, "" }
	var asked []nostr.Filter
	holding := func(n int, err error) func([]nostr.Filter, int) ([]nostr.Event, error) {
		return func(f []nostr.Filter, limit int) ([]nostr.Event, error) {
			asked = append(asked, f...)
			return make([]nostr.Event, n), err
		}
	}
	ctx := context.Background()

	if ok, msg := withKindChecks(holding(0, nil), gate)(ctx, junk); ok || msg != "invalid: name record (kind 33346): proof form (DECK-0010 8.19.12.9)" || gated != 0 {
		t.Fatalf("a record whose proof fails its form: got %v %q, gate asked %d times", ok, msg, gated)
	}
	if ok, msg := withKindChecks(holding(0, nil), gate)(ctx, pickUp); ok || !strings.Contains(msg, "picks up nothing this relay holds") || gated != 0 {
		t.Fatalf("a pick-up of nothing: got %v %q, gate asked %d times", ok, msg, gated)
	}
	if len(asked) != 1 || len(asked[0].Authors) != 1 || asked[0].Authors[0] != owner || len(asked[0].Kinds) != 1 || asked[0].Kinds[0] != 33346 ||
		len(asked[0].Tags["d"]) != 1 || asked[0].Tags["d"][0] != d {
		t.Fatalf("the store was asked %+v", asked)
	}
	if ok, msg := withKindChecks(holding(0, errors.New("closed")), gate)(ctx, pickUp); ok || !strings.HasPrefix(msg, "error:") || gated != 0 {
		t.Fatalf("a store that cannot answer: got %v %q", ok, msg)
	}
	if ok, _ := withKindChecks(holding(1, nil), gate)(ctx, pickUp); !ok || gated != 1 {
		t.Fatalf("a pick-up of a held record: got %v, gate asked %d times", ok, gated)
	}
	if ok, _ := withKindChecks(holding(0, nil), gate)(ctx, other); !ok || gated != 2 {
		t.Fatalf("another kind: got %v, gate asked %d times", ok, gated)
	}
	if ok, _ := withKindChecks(holding(1, nil), nil)(ctx, pickUp); !ok {
		t.Fatal("no gate: a pick-up of a held record is admitted")
	}
}
