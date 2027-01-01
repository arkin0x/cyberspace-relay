package regiongate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	nostr "github.com/0ceanslim/grain/server/types"
)

// The test vectors of public name records, kind 33346 (DECK-0010 §8.19.12),
// copied unchanged from the spec:
//
//	arkin0x/cyberspace 1ec2430 (#164), decks/marker-names-vectors.json
//	(written by marker-names-vectors.mjs from marker-names-reference.mjs)
const nameVectorsFile = "testdata/marker-names-vectors.json"

// nameVectorsNow is the reader's and the relay's clock the vectors were
// written with: NOW = T + 3600 in marker-names-vectors.mjs, T = 1798761600
// (2027-01-01T00:00:00Z). The file does not carry it.
const nameVectorsNow = 1798761600 + 3600

type nameVectors struct {
	Constants struct {
		RecordKind         int               `json:"record_kind"`
		PublicTiers        []string          `json:"public_tiers"`
		AltMaxBytes        int               `json:"alt_max_bytes"`
		ClockSlackSeconds  int64             `json:"clock_slack_seconds"`
		NameLookupDomain   string            `json:"name_lookup_domain"`
		NameSeedDomain     string            `json:"name_seed_domain"`
		NameResidueDomains map[string]string `json:"name_residue_domains"`
		Samples            int
		GrindHeight        int `json:"grind_height"`
		Tiers              []struct {
			Tier     string
			M        int64
			Depth    int
			A        string
			B        string
			MpLength int `json:"mp_length"`
		}
	}
	Lookups struct {
		Here []struct{ Tier, Base, D string }
		Near struct {
			Far []struct{ Tier, Base, D string }
		} `json:"near_faces"`
	}
	Seeds []struct {
		Name, Pubkey, Tier, Base, Title, Seed string
	}
	ProofH20 nameProofVector `json:"proof_h20"`
	Derived  []nameProofVector
	Verifier []struct {
		Name, Pubkey, Tier, Base, Title string
		Tags                            map[string]string
		Expected                        string
		FirstFailure                    *struct{ Step string } `json:"first_failure"`
	}
	Records []struct {
		Name     string
		Event    nostr.Event
		Valid    bool
		Standing bool
		Reason   string
	}
	Relay []struct {
		Name   string
		Event  string
		Holds  bool `json:"holds_a_record"`
		OK     bool
		Reason string
	}
	SizeBound struct {
		EscapedEventMessageBytes int `json:"escaped_event_message_bytes"`
		RelayCapBytes            int `json:"relay_cap_bytes"`
	} `json:"size_bound"`
}

type nameProofVector struct {
	Pubkey, Tier, Title, Base, D, Seed string
	M                                  int64
	Depth                              int
	A                                  string
	PrimesFirst8                       []string `json:"primes_first_8"`
	Attempt                            *struct {
		Nonce uint64
		G     string
	}
	AttemptNonce0 string `json:"attempt_nonce_0"`
	Tags          *struct{ Proof, Mn, Mp string }
}

func loadNameVectors(t *testing.T) nameVectors {
	t.Helper()
	data, err := os.ReadFile(nameVectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var nv nameVectors
	if err := json.Unmarshal(data, &nv); err != nil {
		t.Fatal(err)
	}
	return nv
}

// The constants are the spec's: the kind, the clock, the alt's bytes, the
// domains, and for each public tier m, depth, A and the width of mp.
func TestNameConstants(t *testing.T) {
	nv := loadNameVectors(t)
	c := nv.Constants
	if c.RecordKind != KindNameRecord || c.ClockSlackSeconds != NameClockSlack || c.AltMaxBytes != nameAltMaxBytes {
		t.Fatalf("kind %d, clock %d, alt %d", c.RecordKind, c.ClockSlackSeconds, c.AltMaxBytes)
	}
	if c.Samples != hopSamples || c.GrindHeight != hopGrindHeight {
		t.Fatalf("samples %d, grind height %d", c.Samples, c.GrindHeight)
	}
	if c.NameLookupDomain != string(nameLookupDomain) || c.NameSeedDomain != string(nameSeedDomain) ||
		c.NameResidueDomains["prime"] != string(namePrimeDomain) || c.NameResidueDomains["grind"] != string(nameGrindDomain) {
		t.Fatalf("domains differ: %+v", c)
	}
	for _, tier := range []string{"0", "5", "12", "16", "19", "21", "31", "020"} {
		if isPublicTier(tier) {
			t.Errorf("tier %q is not public", tier)
		}
	}
	if len(c.PublicTiers) != 3 || len(c.Tiers) != 3 {
		t.Fatalf("%d public tiers", len(c.Tiers))
	}
	for i, tv := range c.Tiers {
		if tv.Tier != c.PublicTiers[i] || !isPublicTier(tv.Tier) {
			t.Fatalf("tier %q", tv.Tier)
		}
		h, _ := strconv.Atoi(tv.Tier)
		m := residueCount(h)
		depth := merkleDepth(m)
		if m.Int64() != tv.M || depth != tv.Depth || mpLength(depth) != tv.MpLength ||
			rerollBudget(h).String() != tv.B || namePrice(h).String() != tv.A {
			t.Errorf("tier %s: m %s depth %d mp %d B %s A %s, want %d %d %d %s %s",
				tv.Tier, m, depth, mpLength(depth), rerollBudget(h), namePrice(h), tv.M, tv.Depth, tv.MpLength, tv.B, tv.A)
		}
	}
}

// The lookup and the seed: one hash each (§8.19.12.2, §8.19.12.5).
func TestNameLookupsAndSeeds(t *testing.T) {
	nv := loadNameVectors(t)
	lookups := append(nv.Lookups.Here, nv.Lookups.Near.Far...)
	if len(nv.Lookups.Here) != 3 || len(nv.Lookups.Near.Far) == 0 {
		t.Fatalf("%d lookups here, %d near faces", len(nv.Lookups.Here), len(nv.Lookups.Near.Far))
	}
	for _, l := range lookups {
		h, _ := strconv.Atoi(l.Tier)
		if got := nameLookup(h, mustHex(t, l.Base)); got != l.D {
			t.Errorf("lookup of tier %s base %s: %s, want %s", l.Tier, l.Base, got, l.D)
		}
	}
	if len(nv.Seeds) == 0 {
		t.Fatal("no seeds")
	}
	for _, s := range nv.Seeds {
		h, _ := strconv.Atoi(s.Tier)
		if got := hex.EncodeToString(nameSeed(mustHex(t, s.Pubkey), h, mustHex(t, s.Base), s.Title)); got != s.Seed {
			t.Errorf("seed %q: %s, want %s", s.Name, got, s.Seed)
		}
	}
}

// What a verifier derives for the Lattice proof and for a Nexus and a Sector
// region: the lookup, the seed, the first primes, m, depth and A; and for
// the Lattice proof, the attempt that pays the price and the one at nonce 0.
func TestNameProofDerivations(t *testing.T) {
	nv := loadNameVectors(t)
	all := append([]nameProofVector{nv.ProofH20}, nv.Derived...)
	if len(all) != 3 || nv.ProofH20.Attempt == nil || nv.ProofH20.Tags == nil {
		t.Fatalf("%d proof vectors", len(all))
	}
	for _, p := range all {
		h, _ := strconv.Atoi(p.Tier)
		base := mustHex(t, p.Base)
		if got := nameLookup(h, base); got != p.D {
			t.Errorf("tier %s: d %s, want %s", p.Tier, got, p.D)
		}
		seed := nameSeed(mustHex(t, p.Pubkey), h, base, p.Title)
		if got := hex.EncodeToString(seed); got != p.Seed {
			t.Errorf("tier %s: seed %s, want %s", p.Tier, got, p.Seed)
		}
		m := residueCount(h)
		if m.Int64() != p.M || merkleDepth(m) != p.Depth || namePrice(h).String() != p.A {
			t.Errorf("tier %s: m %s depth %d A %s", p.Tier, m, merkleDepth(m), namePrice(h))
		}
		if len(p.PrimesFirst8) != 8 {
			t.Fatalf("tier %s: %d primes", p.Tier, len(p.PrimesFirst8))
		}
		for j, want := range p.PrimesFirst8 {
			if got := strconv.FormatUint(residuePrime(namePrimeDomain, seed, uint64(j)), 10); got != want {
				t.Errorf("tier %s: p_%d %s, want %s", p.Tier, j, got, want)
			}
		}
	}
	p := nv.ProofH20
	seed := mustHex(t, p.Seed)
	seal := mustHex(t, p.Tags.Proof)
	if mn, _ := strconv.ParseUint(p.Tags.Mn, 16, 64); mn != p.Attempt.Nonce {
		t.Fatalf("mn %s is not the attempt's nonce %d", p.Tags.Mn, p.Attempt.Nonce)
	}
	G := residueAttempt(namePrimeDomain, nameGrindDomain, seed, seal, p.Attempt.Nonce)
	if hex.EncodeToString(G) != p.Attempt.G || !meetsPrice(G, namePrice(20)) {
		t.Errorf("the paying attempt: G %x, want %s", G, p.Attempt.G)
	}
	G0 := residueAttempt(namePrimeDomain, nameGrindDomain, seed, seal, 0)
	if hex.EncodeToString(G0) != p.AttemptNonce0 || meetsPrice(G0, namePrice(20)) {
		t.Errorf("the attempt at nonce 0: G %x, want %s, which misses the price", G0, p.AttemptNonce0)
	}
	// The hop domains give another G: a name proof never counts as a hop proof.
	if hex.EncodeToString(residueAttempt(hopPrimeDomain, hopGrindDomain, seed, seal, p.Attempt.Nonce)) == p.Attempt.G {
		t.Error("the hop domains give the name proof's G")
	}
}

// Level 1's form and price, the part a relay checks (steps 1 to 3 of §5.11),
// on every verifier vector: a vector whose first failure is the form or the
// price fails here at that step; one that passes, or first fails a sampled
// residue or a path (step 5, which a relay never reaches), passes here.
func TestNameProofPriceVectors(t *testing.T) {
	nv := loadNameVectors(t)
	if len(nv.Verifier) < 15 {
		t.Fatalf("%d verifier vectors", len(nv.Verifier))
	}
	counts := map[string]int{}
	for _, v := range nv.Verifier {
		evt := nostr.Event{PubKey: v.Pubkey, Kind: KindNameRecord, Tags: [][]string{{"tier", v.Tier}, {"base", v.Base}, {"title", v.Title}}}
		for _, name := range []string{"proof", "mn", "mp"} {
			if val, ok := v.Tags[name]; ok {
				evt.Tags = append(evt.Tags, []string{name, val})
			}
		}
		want := ""
		if v.Expected == "accept" {
			if v.FirstFailure != nil {
				t.Fatalf("%s: accepted with a failure", v.Name)
			}
		} else if v.FirstFailure.Step == "form" || v.FirstFailure.Step == "price" {
			want = v.FirstFailure.Step
		}
		got := NameProofPrice(evt)
		if got != want {
			t.Errorf("%s: got %q, want %q (expected %s, first failure %+v)", v.Name, got, want, v.Expected, v.FirstFailure)
		}
		counts[got]++
	}
	if counts["form"] == 0 || counts["price"] == 0 || counts[""] == 0 {
		t.Fatalf("the vectors do not reach every outcome: %v", counts)
	}
}

// Checks 3 and 4 of §8.19.12.6 on every record case: the six valid ones
// valid (and standing, or picked up), each of the 21 invalid ones refused
// for the reason the reference gives.
func TestNameRecordVectors(t *testing.T) {
	nv := loadNameVectors(t)
	valid, invalid := 0, 0
	for _, r := range nv.Records {
		standing, reason := CheckNameRecord(r.Event, nameVectorsNow)
		if r.Valid {
			valid++
			if reason != "" || standing != r.Standing {
				t.Errorf("%s: got standing %v reason %q, want valid, standing %v", r.Name, standing, reason, r.Standing)
			}
			continue
		}
		invalid++
		if reason != r.Reason {
			t.Errorf("%s: got reason %q, want %q", r.Name, reason, r.Reason)
		}
	}
	if valid != 6 || invalid != 21 {
		t.Fatalf("%d valid and %d invalid records, want 6 and 21", valid, invalid)
	}
}

// What a relay accepts (§8.19.12.9), on the spec's relay cases: the standing
// record; refused, a new title on the old proof (price), an mp one block
// short (form) and a record 301 s ahead; a pick-up refused when the relay
// holds nothing for its owner and d, and accepted when it does.
func TestNameRelayVectors(t *testing.T) {
	nv := loadNameVectors(t)
	byID := map[string]nostr.Event{}
	for _, r := range nv.Records {
		byID[r.Event.ID] = r.Event
	}
	if len(nv.Relay) != 6 {
		t.Fatalf("%d relay cases", len(nv.Relay))
	}
	for _, c := range nv.Relay {
		evt, ok := byID[c.Event]
		if !ok {
			// A relay case may name an event the record cases do not list:
			// the spec's "mp one block short" is built for the relay alone.
			evt, ok = relayOnlyEvent(t, nv, c.Name, c.Event)
			if !ok {
				t.Fatalf("%s: no event %s", c.Name, c.Event)
			}
		}
		asked := 0
		holds := func(pubkey, d string) (bool, error) {
			asked++
			if pubkey != evt.PubKey || d != mustTag(t, evt, "d") {
				t.Errorf("%s: asked about %s %s", c.Name, pubkey, d)
			}
			return c.Holds, nil
		}
		reason, err := AdmitNameRecord(evt, nameVectorsNow, holds)
		if err != nil {
			t.Fatal(err)
		}
		if (reason == "") != c.OK || reason != c.Reason {
			t.Errorf("%s: got %q, want ok %v reason %q", c.Name, reason, c.OK, c.Reason)
		}
		if _, picked := nameTag(evt, "status"); picked != (asked == 1) {
			t.Errorf("%s: the store was asked %d times", c.Name, asked)
		}
	}
}

// relayOnlyEvent rebuilds the relay case the record cases do not hold, as
// marker-names-vectors.mjs builds it: the standing record with its mp one
// block (one leaf of 8 residues, 128 hex characters) short. Its id must be
// the one the relay case names.
func relayOnlyEvent(t *testing.T, nv nameVectors, name, id string) (nostr.Event, bool) {
	t.Helper()
	if name != "mp one block short" {
		return nostr.Event{}, false
	}
	var standing nostr.Event
	for _, r := range nv.Records {
		if r.Name == "standing" {
			standing = r.Event
		}
	}
	evt := standing
	evt.Tags = make([][]string, len(standing.Tags))
	for i, tag := range standing.Tags {
		evt.Tags[i] = append([]string(nil), tag...)
		if tag[0] == "mp" {
			evt.Tags[i][1] = tag[1][:len(tag[1])-16*residueBlock]
		}
	}
	evt.ID = nip01ID(t, evt)
	return evt, evt.ID == id
}

func nip01ID(t *testing.T, evt nostr.Event) string {
	t.Helper()
	data, err := json.Marshal([]any{0, evt.PubKey, evt.CreatedAt, evt.Kind, evt.Tags, evt.Content})
	if err != nil {
		t.Fatal(err)
	}
	// json.Marshal escapes <, > and &, which NIP-01 does not; these records
	// hold none.
	if strings.ContainsAny(string(data), "<>&") {
		t.Fatal("the record holds a character json.Marshal escapes")
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func mustTag(t *testing.T, evt nostr.Event, name string) string {
	t.Helper()
	v, ok := nameTag(evt, name)
	if !ok {
		t.Fatalf("no %s tag", name)
	}
	return v
}

// A store that cannot answer gives no verdict on a pick-up: the error comes
// back, and no reason.
func TestNamePickUpStoreError(t *testing.T) {
	nv := loadNameVectors(t)
	for _, r := range nv.Records {
		if r.Name != "picked up" {
			continue
		}
		boom := errors.New("store closed")
		reason, err := AdmitNameRecord(r.Event, nameVectorsNow, func(string, string) (bool, error) { return false, boom })
		if !errors.Is(err, boom) || reason != "" {
			t.Fatalf("got %q %v", reason, err)
		}
		return
	}
	t.Fatal("no picked-up record")
}

// The text rules the vectors do not reach, as the reference applies them:
// code points, not bytes or UTF-16 units; JavaScript's white space (U+FEFF
// included, which Go's unicode.IsSpace leaves out); line feeds only in a
// description.
func TestNameTextRules(t *testing.T) {
	emoji := "\U0001F30C" // 4 bytes of UTF-8, 2 UTF-16 units
	for _, c := range []struct {
		title, want string
	}{
		{"Straylight", ""},
		{strings.Repeat(emoji, 32), ""},
		{strings.Repeat(emoji, 33), "title too long"},
		{"\ufeff", "title empty"},
		{"\u3000 \u00a0", "title empty"},
		{" a ", ""},
		{"two\nlines", "title has a control character"},
		{"tab\t", "title has a control character"},
		{"line\u2028sep", "title has a control character"},
		{"c1\u0085", "title has a control character"},
	} {
		if got := nameTitleProblem(c.title); got != c.want {
			t.Errorf("title %q: %q, want %q", c.title, got, c.want)
		}
	}
	for _, c := range []struct {
		desc, want string
	}{
		{"", ""},
		{"one\ntwo", ""},
		{strings.Repeat(emoji, 280), ""},
		{strings.Repeat(emoji, 281), "description too long"},
		{"cr\r\n", "description has a control character"},
		{"para\u2029", "description has a control character"},
	} {
		if got := nameDescriptionProblem(c.desc); got != c.want {
			t.Errorf("description %q: %q, want %q", c.desc, got, c.want)
		}
	}
	for _, c := range []struct {
		alt, want string
	}{
		{"A Cyberspace region name", ""},
		{strings.Repeat(emoji, 70), ""},
		{strings.Repeat(emoji, 70) + "x", "alt too long"},
		{"nul\x00", "alt holds a control character"},
	} {
		if got := nameAltProblem(c.alt); got != c.want {
			t.Errorf("alt %q: %q, want %q", c.alt, got, c.want)
		}
	}
	for _, c := range []struct {
		s  string
		ok bool
	}{{"0", true}, {"1798761600", true}, {"01", false}, {"", false}, {"-1", false}, {"+1", false}, {"1e3", false}} {
		if isCanonicalDecimal(c.s) != c.ok {
			t.Errorf("decimal %q: %v", c.s, !c.ok)
		}
	}
}

// A placed far too long to be a time is refused as later than created_at
// without being parsed: 30,000 digits cost no more than ten. So is one past
// int64, and one of 19 digits after created_at; one equal to it is valid.
func TestNamePlacedBounds(t *testing.T) {
	nv := loadNameVectors(t)
	var standing nostr.Event
	for _, r := range nv.Records {
		if r.Name == "standing" {
			standing = r.Event
		}
	}
	with := func(placed string) nostr.Event {
		e := standing
		e.Tags = make([][]string, len(standing.Tags))
		for i, tag := range standing.Tags {
			e.Tags[i] = append([]string(nil), tag...)
			if tag[0] == "placed" {
				e.Tags[i][1] = placed
			}
		}
		return e
	}
	for _, c := range []struct {
		placed, want string
	}{
		{"9" + strings.Repeat("0", 29_999), "placed after created_at"},
		{"9223372036854775808", "placed after created_at"}, // int64 + 1
		{"9223372036854775807", "placed after created_at"},
		{"10000000000000000000", "placed after created_at"}, // 20 digits
		{strconv.FormatInt(standing.CreatedAt+1, 10), "placed after created_at"},
		{strconv.FormatInt(standing.CreatedAt, 10), ""},
		{"0", ""},
	} {
		start := time.Now()
		_, reason := CheckNameRecord(with(c.placed), nameVectorsNow)
		if reason != c.want {
			t.Errorf("placed of %d digits: %q, want %q", len(c.placed), reason, c.want)
		}
		if d := time.Since(start); d > 100*time.Millisecond {
			t.Errorf("placed of %d digits took %v", len(c.placed), d)
		}
	}
}

// NameProofPrice does not trust its caller: a tier that is not public, or a
// base that is not 64 lowercase hex characters, fails the form, whatever
// the proof.
func TestNameProofPriceRefusesWhatCheckNameRecordWould(t *testing.T) {
	nv := loadNameVectors(t)
	accepted := nv.Verifier[0]
	if accepted.Expected != "accept" {
		t.Fatalf("the first verifier vector is %q", accepted.Name)
	}
	for _, c := range []struct{ tier, base string }{
		{"16", accepted.Base},
		{"12", accepted.Base},
		{"0", accepted.Base},
		{"020", accepted.Base},
		{"", accepted.Base},
		{"85", accepted.Base},
		{"20", strings.ToUpper(accepted.Base)},
		{"20", accepted.Base[:62]},
		{"20", ""},
	} {
		evt := nostr.Event{PubKey: accepted.Pubkey, Kind: KindNameRecord, Tags: [][]string{{"tier", c.tier}, {"base", c.base}, {"title", accepted.Title},
			{"proof", accepted.Tags["proof"]}, {"mn", accepted.Tags["mn"]}, {"mp", accepted.Tags["mp"]}}}
		if got := NameProofPrice(evt); got != "form" {
			t.Errorf("tier %q base %q: %q, want form", c.tier, c.base, got)
		}
	}
	evt := nostr.Event{PubKey: accepted.Pubkey, Kind: KindNameRecord, Tags: [][]string{{"tier", accepted.Tier}, {"base", accepted.Base}, {"title", accepted.Title},
		{"proof", accepted.Tags["proof"]}, {"mn", accepted.Tags["mn"]}, {"mp", accepted.Tags["mp"]}}}
	if got := NameProofPrice(evt); got != "" {
		t.Fatalf("the accepted vector: %q", got)
	}
}
