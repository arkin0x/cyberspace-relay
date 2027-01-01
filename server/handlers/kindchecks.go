package handlers

import (
	"context"
	"time"

	"github.com/0ceanslim/grain/server/regiongate"
	nostr "github.com/0ceanslim/grain/server/types"
	"github.com/0ceanslim/grain/server/utils/log"
)

// withKindChecks puts the checks a kind's spec asks of every relay that
// takes it in front of the admission gate (gate may be nil): they run where
// the gate does, after the rate limits, the signature check and the
// duplicate check, so an event already stored never pays for them again.
// query reads the store the event would go to (the root's, or a speakeasy's).
//
// One kind has such checks so far: the Region Marker's public name record,
// kind 33346 (DECK-0010 §8.19.12.9, §10). A record is refused when its shape
// fails, when it is more than 300 s ahead of the relay's clock, or when its
// name proof fails the form or the price (one attempt: microseconds, no
// residue); a picked-up record, which carries no proof, is taken only in
// place of a record of the same owner and d this store holds.
func withKindChecks(query func([]nostr.Filter, int) ([]nostr.Event, error), gate func(context.Context, nostr.Event) (bool, string)) func(context.Context, nostr.Event) (bool, string) {
	return func(ctx context.Context, evt nostr.Event) (bool, string) {
		if evt.Kind == regiongate.KindNameRecord {
			if ok, msg := admitNameRecord(evt, time.Now().Unix(), query); !ok {
				return false, msg
			}
		}
		if gate == nil {
			return true, ""
		}
		return gate(ctx, evt)
	}
}

// admitNameRecord is the check of kind 33346: ok, or false and the NIP-01 OK
// message.
func admitNameRecord(evt nostr.Event, now int64, query func([]nostr.Filter, int) ([]nostr.Event, error)) (bool, string) {
	holds := func(pubkey, d string) (bool, error) {
		limit := 1
		held, err := query([]nostr.Filter{{
			Authors: []string{pubkey},
			Kinds:   []int{regiongate.KindNameRecord},
			Tags:    map[string][]string{"d": {d}},
			Limit:   &limit,
		}}, 1)
		return len(held) > 0, err
	}
	reason, err := regiongate.AdmitNameRecord(evt, now, holds)
	if err != nil {
		log.Event().Error("Name record: could not read the record a pick-up replaces",
			"event_id", evt.ID, "pubkey", evt.PubKey, "error", err)
		return false, "error: could not check the name record this pick-up replaces"
	}
	if reason != "" {
		log.Event().Info("EVENT rejected: name record (kind 33346)",
			"event_id", evt.ID, "pubkey", evt.PubKey, "reason", reason)
		return false, "invalid: name record (kind 33346): " + reason + " (DECK-0010 8.19.12.9)"
	}
	return true, ""
}
