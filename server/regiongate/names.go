package regiongate

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strconv"
	"unicode/utf8"

	nostr "github.com/0ceanslim/grain/server/types"
)

// Public name records, kind 33346 (DECK-0010 §8.19.12): the Region Marker's
// Lattice (h20), Nexus (h24) and Sector (h30) names, published on their own
// and carrying a name proof, the residue openings of CYBERSPACE_V2 §5.9 to
// §5.11 under the NAME domains. What a relay checks (§8.19.12.9, §10): the
// record's shape (check 3 of §8.19.12.6), its clock (at most 300 s ahead) and
// the proof's form and price (steps 1 to 3 of §5.11, one attempt: one grind
// residue at height 12, microseconds; no sampled residue). A picked-up record
// carries no proof, so a relay takes one only in place of a record of the
// same owner and d it holds.
//
// A port of checkRecord, checkPrice and relayAccepts in the spec's
// marker-names-reference.mjs (arkin0x/cyberspace 1ec2430, DECK-0010 #164), and
// of titleProblem and descriptionProblem in marker-reference.mjs. The reasons
// are the reference's, word for word, so the tests compare them with
// marker-names-vectors.json.

// KindNameRecord is the public name record (DECK-0010 §8.19.12.3).
const KindNameRecord = 33346

// NameClockSlack is how far ahead of the relay's clock a record's created_at
// may be (§8.19.12.6 check 4, §8.19.12.9).
const NameClockSlack = 300

const (
	nameTitleMax       = 32  // code points (§8.19.4)
	nameDescriptionMax = 280 // code points (§8.19.4)
	nameAltMaxBytes    = 280 // bytes of UTF-8 (§8.19.12.3)
)

var (
	nameLookupDomain = []byte("CYBERSPACE_NAME_LOOKUP_V1") // 25 bytes
	nameSeedDomain   = []byte("CYBERSPACE_NAME_SEED_V1")   // 23 bytes
	namePrimeDomain  = []byte("CYBERSPACE_NAME_RESIDUE_PRIME_V1")
	nameGrindDomain  = []byte("CYBERSPACE_NAME_RESIDUE_GRIND_V1")
	// The leaf and sample domains, CYBERSPACE_NAME_RESIDUE_LEAF_V1 and
	// CYBERSPACE_NAME_RESIDUE_SAMPLE_V1, are a reader's: a relay never opens a
	// sample.
)

// isPublicTier reports whether a tier tag names one of the three public tiers.
func isPublicTier(t string) bool { return t == "20" || t == "24" || t == "30" }

// nameLookup is d = SHA256("CYBERSPACE_NAME_LOOKUP_V1" || u8(tier) || base)
// (§8.19.12.2), base as its 32 bytes.
func nameLookup(tier int, base []byte) string {
	h := sha256.New()
	h.Write(nameLookupDomain)
	h.Write([]byte{byte(tier)})
	h.Write(base)
	return hex.EncodeToString(h.Sum(nil))
}

// nameSeed is SHA256("CYBERSPACE_NAME_SEED_V1" || claimant || u8(tier) ||
// base || title) (§8.19.12.5): the context of the proof's primes and attempts.
func nameSeed(pubkey []byte, tier int, base []byte, title string) []byte {
	h := sha256.New()
	h.Write(nameSeedDomain)
	h.Write(pubkey)
	h.Write([]byte{byte(tier)})
	h.Write(base)
	h.Write([]byte(title))
	return h.Sum(nil)
}

// namePrice is A = max(1, 3 × B(tier)) (§8.19.12.5): the three axes' budgets,
// all at the tier's height.
func namePrice(tier int) *big.Int {
	a := new(big.Int).Mul(big.NewInt(3), rerollBudget(tier))
	if a.Sign() == 0 {
		a.SetInt64(1)
	}
	return a
}

// nameTag is the value of the first tag of that name, as the reference's
// val reads it.
func nameTag(evt nostr.Event, name string) (string, bool) {
	for _, t := range evt.Tags {
		if len(t) > 0 && t[0] == name {
			if len(t) < 2 {
				return "", false
			}
			return t[1], true
		}
	}
	return "", false
}

// tagsNamed is every tag of that name.
func tagsNamed(evt nostr.Event, name string) [][]string {
	var out [][]string
	for _, t := range evt.Tags {
		if len(t) > 0 && t[0] == name {
			out = append(out, t)
		}
	}
	return out
}

// isCanonicalDecimal is a decimal with no sign and no leading zeros except
// "0".
func isCanonicalDecimal(s string) bool {
	return isDecimal(s) && (len(s) == 1 || s[0] != '0')
}

// isTextControl is a C0 control, DEL, a C1 control, or U+2028 or U+2029
// (§8.19.4).
func isTextControl(r rune) bool {
	return r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == 0x2028 || r == 0x2029
}

// isJSWhite is JavaScript's \s outside the controls isTextControl already
// refuses: the space, U+00A0, U+1680, U+2000 to U+200A, U+202F, U+205F,
// U+3000 and U+FEFF. (Go's unicode.IsSpace differs: it leaves out U+FEFF.)
func isJSWhite(r rune) bool {
	switch {
	case r == ' ', r == 0x00a0, r == 0x1680, r >= 0x2000 && r <= 0x200a, r == 0x202f, r == 0x205f, r == 0x3000, r == 0xfeff:
		return true
	}
	return r == '\t' || r == '\n' || r == '\v' || r == '\f' || r == '\r' || r == 0x2028 || r == 0x2029
}

// nameTitleProblem is the reference's titleProblem: 1 to 32 code points, one
// line, no control character, not only white space.
func nameTitleProblem(t string) string {
	n, white := 0, true
	for _, r := range t {
		n++
		if !isJSWhite(r) {
			white = false
		}
	}
	if n == 0 {
		return "title empty"
	}
	if n > nameTitleMax {
		return "title too long"
	}
	for _, r := range t {
		if isTextControl(r) {
			return "title has a control character"
		}
	}
	if white {
		return "title empty"
	}
	return ""
}

// nameDescriptionProblem is the reference's descriptionProblem: 0 to 280 code
// points; line feeds kept, no other control character.
func nameDescriptionProblem(d string) string {
	if utf8.RuneCountInString(d) > nameDescriptionMax {
		return "description too long"
	}
	for _, r := range d {
		if r != '\n' && isTextControl(r) {
			return "description has a control character"
		}
	}
	return ""
}

// nameAltProblem is the reference's altProblem: at most 280 bytes of UTF-8 on
// one line, no control character, neither U+2028 nor U+2029 (§8.19.12.3).
func nameAltProblem(a string) string {
	if len(a) > nameAltMaxBytes {
		return "alt too long"
	}
	for _, r := range a {
		if isTextControl(r) {
			return "alt holds a control character"
		}
	}
	return ""
}

// CheckNameRecord is checks 3 and 4 of §8.19.12.6, the record's shape and its
// clock, in the reference's order (checkRecord). now is the relay's clock in
// Unix seconds. reason is "" when the record is valid, and then standing
// says whether it carries no status (a picked-up record carries
// ["status", "out"]). The signature (check 1) is the caller's.
func CheckNameRecord(evt nostr.Event, now int64) (standing bool, reason string) {
	if evt.Kind != KindNameRecord {
		return false, "kind"
	}
	once := func(name string) string {
		all := tagsNamed(evt, name)
		if len(all) != 1 {
			if len(all) == 0 {
				return name + " missing"
			}
			return name + " twice"
		}
		if len(all[0]) != 2 {
			return name + " malformed"
		}
		return ""
	}
	for _, name := range []string{"d", "version", "tier", "base", "title", "placed"} {
		if p := once(name); p != "" {
			return false, p
		}
	}
	status := tagsNamed(evt, "status")
	if len(status) > 1 {
		return false, "status twice"
	}
	if len(status) == 1 && (len(status[0]) != 2 || status[0][1] != "out") {
		return false, "status malformed"
	}
	alts := tagsNamed(evt, "alt")
	if len(alts) > 1 {
		return false, "alt twice"
	}
	if len(alts) == 1 {
		if len(alts[0]) != 2 {
			return false, "alt malformed"
		}
		if p := nameAltProblem(alts[0][1]); p != "" {
			return false, p
		}
	}
	standing = len(status) == 0
	if standing {
		for _, name := range []string{"proof", "mn", "mp"} {
			if p := once(name); p != "" {
				return false, p
			}
		}
	}
	if v, _ := nameTag(evt, "version"); v != "1" {
		return false, "unknown version"
	}
	tier, _ := nameTag(evt, "tier")
	if !isCanonicalDecimal(tier) {
		return false, "tier malformed"
	}
	if !isPublicTier(tier) {
		return false, "not a public tier"
	}
	h := int(tier[0]-'0')*10 + int(tier[1]-'0')
	baseHex, _ := nameTag(evt, "base")
	if !isLowerHex(baseHex, 64) {
		return false, "base malformed"
	}
	base, err := ParseCoord(baseHex)
	if err != nil {
		return false, "base malformed"
	}
	if base.Plane != 0 {
		return false, "base plane bit set"
	}
	for _, ax := range []*big.Int{base.X, base.Y, base.Z} {
		if ax.Cmp(aligned(ax, h)) != 0 {
			return false, "base not aligned to the tier"
		}
	}
	// The reference checks that the base round-trips; 64 lowercase hex
	// characters always do (plane bit and 3 × 85 axis bits are all 256).
	if base.Hex() != baseHex {
		return false, "base malformed"
	}
	baseBytes, _ := hex.DecodeString(baseHex)
	if d, _ := nameTag(evt, "d"); d != nameLookup(h, baseBytes) {
		return false, "d is not the lookup of tier and base"
	}
	title, _ := nameTag(evt, "title")
	if p := nameTitleProblem(title); p != "" {
		return false, p
	}
	if p := nameDescriptionProblem(evt.Content); p != "" {
		return false, p
	}
	placed, _ := nameTag(evt, "placed")
	if !isCanonicalDecimal(placed) {
		return false, "placed malformed"
	}
	// A canonical decimal of more than 19 digits, or one past int64, is
	// later than any created_at: refused without parsing it (a big integer
	// of tens of thousands of digits costs milliseconds to read).
	if len(placed) > 19 {
		return false, "placed after created_at"
	}
	if p, err := strconv.ParseInt(placed, 10, 64); err != nil || p > evt.CreatedAt {
		return false, "placed after created_at"
	}
	if evt.CreatedAt > now+NameClockSlack {
		return false, "created_at too far ahead"
	}
	return standing, ""
}

// NameProofPrice is Level 1's form and price for a standing record (steps 1
// to 3 of CYBERSPACE_V2 §5.11 with the replacements of DECK-0010
// §8.19.12.5): "" when both pass, else the step that fails, "form" or
// "price". One attempt, so one residue of a height 12 tree: microseconds. The
// record should already pass CheckNameRecord; a tier that is not public, or
// a base that is not 64 lowercase hex characters, fails the form here too.
func NameProofPrice(evt nostr.Event) string {
	tierTag, _ := nameTag(evt, "tier")
	baseHex, _ := nameTag(evt, "base")
	title, _ := nameTag(evt, "title")
	proof, _ := nameTag(evt, "proof")
	mn, _ := nameTag(evt, "mn")
	mp, _ := nameTag(evt, "mp")
	if !isPublicTier(tierTag) || !isLowerHex(baseHex, 64) {
		return "form"
	}
	tier, _ := strconv.Atoi(tierTag)
	depth := merkleDepth(residueCount(tier))
	if !isLowerHex(proof, 64) || !isLowerHex(mn, 16) || !isLowerHex(mp, mpLength(depth)) {
		return "form"
	}
	pubkey, err := hex.DecodeString(evt.PubKey)
	if err != nil || len(pubkey) != 32 {
		return "form" // never: the encoding check refuses such a pubkey first
	}
	base, _ := hex.DecodeString(baseHex)
	seal, _ := hex.DecodeString(proof)
	nonce, _ := hex.DecodeString(mn)
	ctx := nameSeed(pubkey, tier, base, title)
	G := residueAttempt(namePrimeDomain, nameGrindDomain, ctx, seal, binary.BigEndian.Uint64(nonce))
	if !meetsPrice(G, namePrice(tier)) {
		return "price"
	}
	return ""
}

// AdmitNameRecord is what a relay that accepts kind 33346 checks (DECK-0010
// §8.19.12.9; the reference's relayAccepts): a valid record not more than
// NameClockSlack ahead of now whose proof's form and price pass; a picked-up
// record only when it replaces a record of the same owner and d that the
// relay holds, which holds says. It returns "" to accept, or the reason to
// refuse; err is holds' failure, which is no verdict.
func AdmitNameRecord(evt nostr.Event, now int64, holds func(pubkey, d string) (bool, error)) (reason string, err error) {
	standing, reason := CheckNameRecord(evt, now)
	if reason != "" {
		return reason, nil
	}
	if !standing {
		d, _ := nameTag(evt, "d")
		held, err := holds(evt.PubKey, d)
		if err != nil {
			return "", err
		}
		if !held {
			return "picks up nothing this relay holds", nil
		}
		return "", nil
	}
	if step := NameProofPrice(evt); step != "" {
		return "proof " + step, nil
	}
	return "", nil
}
