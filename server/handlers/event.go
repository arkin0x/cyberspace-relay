package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/0ceanslim/grain/config"
	"github.com/0ceanslim/grain/server/db/nostrdb"
	"github.com/0ceanslim/grain/server/handlers/response"
	nostr "github.com/0ceanslim/grain/server/types"
	"github.com/0ceanslim/grain/server/utils"
	"github.com/0ceanslim/grain/server/utils/log"
	"github.com/0ceanslim/grain/server/validation"
)

// OnEventStored is called after an event is successfully stored.
// Set by the server package to broadcast events to active subscribers.
var OnEventStored func(evt nostr.Event)

// EventGate, when set, is an extra admission check run after the
// blacklist/whitelist: it returns false and a NIP-01 OK message to refuse
// an event. The server sets it when a gate such as the region gate is on.
var EventGate func(ctx context.Context, evt nostr.Event) (bool, string)

// backupRelaySem bounds the number of concurrent best-effort backup-relay
// forwards. Each forward holds a goroutine and a socket for up to the
// dial+write timeout; without a cap, a slow or unreachable backup relay
// accumulates unbounded goroutines and sockets under inbound event load —
// the leak in #95. When the cap is reached the forward is dropped: the event
// is already stored locally and backup forwarding is best-effort.
var backupRelaySem = make(chan struct{}, 32)

// HandleEvent processes an "EVENT" message
func HandleEvent(client nostr.ClientInterface, message []interface{}) {
	if len(message) != 2 {
		log.Event().Error("Invalid EVENT message format")
		response.SendNotice(client, "Invalid EVENT message format")
		return
	}

	eventData, ok := message[1].(map[string]interface{})
	if !ok {
		log.Event().Error("Invalid event data format")
		response.SendNotice(client, "Invalid event data format")
		return
	}

	eventBytes, err := json.Marshal(eventData)
	if err != nil {
		log.Event().Error("Error marshaling event data", "error", err)
		response.SendNotice(client, "Error marshaling event data")
		return
	}

	var evt nostr.Event
	err = json.Unmarshal(eventBytes, &evt)
	if err != nil {
		log.Event().Error("Error unmarshaling event data", "error", err)
		response.SendNotice(client, "Error unmarshaling event data")
		return
	}

	// Load config
	cfg := config.GetConfig()
	scope := ScopeOf(client)

	// A speakeasy needs AUTH for everything, whatever auth.required says.
	if scope != nil && !IsAuthenticated(client) {
		log.Event().Info("EVENT rejected: speakeasy needs authentication", "event_id", evt.ID, "path", scope.Path)
		response.SendOK(client, evt.ID, false, scopeAuthRequired)
		return
	}

	// Enforce NIP-42 authentication if required
	if cfg.Auth.Required {
		if !IsAuthenticated(client) {
			log.Event().Info("EVENT rejected: authentication required", "event_id", evt.ID)
			response.SendOK(client, evt.ID, false, "auth-required: authentication is required to use this relay")
			return
		}
	}

	// NIP-70: events with a `["-"]` tag are protected and may only be
	// accepted from an authenticated connection whose pubkey matches
	// the event author.
	if validation.IsProtectedEvent(evt) {
		authedPubkey := GetAuthedPubkey(client)
		if authedPubkey == "" {
			log.Event().Info("EVENT rejected: protected event requires authentication (NIP-70)",
				"event_id", evt.ID, "pubkey", evt.PubKey)
			response.SendOK(client, evt.ID, false, "auth-required: this event is protected and requires authentication")
			return
		}
		if authedPubkey != evt.PubKey {
			log.Event().Info("EVENT rejected: protected event author mismatch (NIP-70)",
				"event_id", evt.ID, "event_pubkey", evt.PubKey, "authed_pubkey", authedPubkey)
			response.SendOK(client, evt.ID, false, "restricted: protected events may only be published by their author")
			return
		}
	}

	if cfg == nil {
		log.Event().Error("Failed to get server configuration")
		response.SendOK(client, evt.ID, false, "error: internal server error")
		return
	}

	// Validate event timestamps
	if !validation.ValidateEventTimestamp(evt, cfg) {
		log.Event().Warn("Invalid timestamp for event", "event_id", evt.ID)
		response.SendOK(client, evt.ID, false, "invalid: event created_at timestamp is out of allowed range")
		return
	}

	// NIP-40: reject events whose expiration has already passed at ingest time.
	// Future expirations are stored normally and will be swept by the
	// expiration tracker (see server/db/nostrdb/expiration.go).
	if validation.IsExpired(evt, time.Now().Unix()) {
		log.Event().Info("EVENT rejected: expired (NIP-40)", "event_id", evt.ID)
		response.SendOK(client, evt.ID, false, "invalid: event is expired")
		return
	}

	// NIP-01 encoding: id, pubkey and sig in lower-case hex, so a key has
	// one spelling (CheckSignature refuses the others too; this says why).
	if ok, msg := validation.CheckEventEncoding(evt); !ok {
		log.Event().Info("EVENT rejected: bad encoding", "event_id", evt.ID, "pubkey", evt.PubKey, "reason", msg)
		response.SendOK(client, evt.ID, false, msg)
		return
	}

	// Signature check
	if !validation.CheckSignature(evt) {
		log.Event().Error("Signature verification failed", "event_id", evt.ID)
		response.SendOK(client, evt.ID, false, "invalid: signature verification failed")
		return
	}

	eventSize := len(eventBytes)

	// Blacklist/Whitelist check - uses validation methods that respect enabled state.
	// A speakeasy takes any kind (ruling D6): only the blacklist applies there.
	var result validation.Result
	if scope != nil {
		result = validation.CheckBlacklistOnlyCached(evt)
	} else {
		result = validation.CheckBlacklistAndWhitelistCached(evt)
	}
	if !result.Valid {
		log.Event().Info("Event rejected by cached blacklist/whitelist",
			"event_id", evt.ID,
			"pubkey", evt.PubKey,
			"reason", result.Message)
		response.SendOK(client, evt.ID, false, result.Message)
		return
	}

	// Per-client rate and size limit checks
	result = validation.CheckRateAndSizeLimits(client, evt, eventSize)
	if !result.Valid {
		log.Event().Info("Event rejected by rate/size limits",
			"event_id", evt.ID,
			"kind", evt.Kind,
			"size", eventSize,
			"reason", result.Message)
		response.SendOK(client, evt.ID, false, result.Message)
		return
	}

	// Check database availability: the scope's own, or the root's.
	db, release, err := acquireDB(scope)
	if err != nil {
		if scope != nil {
			log.Event().Warn("Speakeasy database not available", "event_id", evt.ID, "path", scope.Path, "error", err)
			response.SendOK(client, evt.ID, false, "error: "+err.Error())
			return
		}
		log.Event().Error("Database not available", "event_id", evt.ID)
		response.SendOK(client, evt.ID, false, "error: database not available")
		return
	}
	defer release()

	gate := EventGate
	if scope != nil {
		authed := GetAuthedPubkey(client)
		gate = func(ctx context.Context, evt nostr.Event) (bool, string) { return scope.Admit(ctx, authed, evt) }
	}
	// A kind's own checks (kindchecks.go) run first, against this store.
	gate = withKindChecks(db.Query, gate)

	// A copy of an event in flight, or stored a moment ago and not yet
	// indexed, is a duplicate the database cannot see yet (inflight.go).
	scopePath := ""
	if scope != nil {
		scopePath = scope.Path
	}
	claimed, dupMsg, done := recentEvents.claim(recentKey(scopePath, evt.ID))
	if !claimed {
		log.Event().Info("Duplicate event detected (in flight or just stored)", "event_id", evt.ID)
		response.SendOK(client, evt.ID, false, dupMsg)
		return
	}
	// kept: the event is now in the database. Kinds the store accepts but
	// does not keep (ephemeral, kind 2) release the claim like a refusal, so
	// a resend is broadcast again, unless the kind has a per-author limit,
	// whose budget a fan-out of copies must not spend.
	kept := false
	defer func() { done(kept) }()

	// Duplicate check, then the admission gate (admitNew says why in that order).
	if ok, msg, notice := admitNew(gateContext(context.Background(), client), evt, db.CheckDuplicateEvent, gate); !ok {
		response.SendOK(client, evt.ID, false, msg)
		if notice != "" {
			response.SendNotice(client, notice)
		}
		return
	}

	// Per-author limits (rate_limit.pubkey_kind_limits), across connections.
	// Here, not with the per-connection limits above: after the encoding and
	// signature checks, so a forged event cannot spend another key's budget
	// and a key has one spelling; after the in-flight claim, the duplicate
	// check and the gate, so a copy of an event already taken, or one the
	// gate refuses, costs nothing. When the store then refuses the event
	// (database full, or an error such as a replayed older version of a
	// replaceable event, "blocked:"), the token is given back (refund), so a
	// replay of a key's old events does not use up its budget. Speakeasy
	// events skip it: they never leave the speakeasy (no root broadcast, no
	// TV), and each speakeasy has its own database and duplicate check.
	allowed, limitMsg, refund := true, "", func() {}
	if scope == nil {
		allowed, limitMsg, refund = config.AllowPubkeyEvent(evt.PubKey, evt.Kind)
	}
	if !allowed {
		log.Event().Info("Event rejected by per-author rate limit",
			"event_id", evt.ID,
			"kind", evt.Kind,
			"pubkey", evt.PubKey)
		response.SendOK(client, evt.ID, false, limitMsg)
		return
	}

	// Reject new writes before the map fills. A full LMDB map makes nostrdb's
	// writer thread fail silently (MDB_MAP_FULL) while the event is still
	// acked OK — the RC's silent data loss. Deletes (kind 5) are allowed
	// through: they reduce data and are the way back under the ceiling.
	if evt.Kind != 5 {
		if frac := db.MapUsageFraction(); frac >= nostrdb.MapUsageRejectFraction {
			refund()
			log.Event().Error("Rejecting event: database near capacity",
				"event_id", evt.ID, "used_pct", int(frac*100))
			response.SendOK(client, evt.ID, false, "error: relay storage unavailable")
			response.SendNotice(client, fmt.Sprintf("event %s rejected: relay storage is full", evt.ID))
			return
		}
	}

	// Store event in nostrdb
	var storeErr error
	if evt.Kind == 5 {
		storeErr = db.ProcessDeletion(context.TODO(), evt)
	} else {
		storeErr = db.StoreEvent(context.TODO(), evt)
	}

	if storeErr != nil {
		refund()
		// Storage layer returns errors prefixed with NIP-01 OK reasons
		// (`blocked:`, `duplicate:`, `invalid:`) for normal client-facing
		// rejections. Pass those through verbatim and log at INFO — the
		// client is expected to handle them, not the operator. Anything
		// else is a real failure: log ERROR and wrap with `error:`.
		msg := storeErr.Error()
		if isClientFacingReject(msg) {
			log.Event().Info("Event rejected",
				"event_id", evt.ID,
				"kind", evt.Kind,
				"reason", msg)
			response.SendOK(client, evt.ID, false, msg)
			response.SendNotice(client, fmt.Sprintf("event %s was rejected: %s", evt.ID, msg))
			return
		}
		log.Event().Error("Failed to store event",
			"event_id", evt.ID,
			"kind", evt.Kind,
			"error", storeErr)
		response.SendOK(client, evt.ID, false, fmt.Sprintf("error: %v", storeErr))
		return
	}

	kept = storesKind(evt.Kind) || config.PubkeyKindLimited(evt.Kind)
	response.SendOK(client, evt.ID, true, "")
	log.Event().Info("Event stored successfully",
		"event_id", evt.ID,
		"kind", evt.Kind,
		"pubkey", evt.PubKey)

	// A speakeasy's event goes live to its own connections only, and never
	// to a backup relay: it must not leave the speakeasy.
	if scope != nil {
		release()
		if scope.Stored != nil {
			scope.Stored(evt)
		}
		log.Event().Info("Event processing completed",
			"event_id", evt.ID,
			"kind", evt.Kind,
			"pubkey", evt.PubKey,
			"path", scope.Path)
		return
	}

	// Broadcast to active subscribers
	if OnEventStored != nil {
		OnEventStored(evt)
	}

	// Send to backup relay(s). Fan out in parallel goroutines —
	// one slow upstream shouldn't block the others, and the
	// ingestion path has already completed (this is purely
	// best-effort forwarding).
	if cfg.BackupRelay.Enabled {
		for _, url := range cfg.BackupRelay.URLs {
			url := url // capture per-iteration for the goroutine
			select {
			case backupRelaySem <- struct{}{}:
				go func() {
					defer func() { <-backupRelaySem }()
					if err := utils.SendToBackupRelay(url, evt); err != nil {
						log.Event().Error("Failed to send event to backup relay",
							"event_id", evt.ID,
							"relay_url", url,
							"error", err)
					} else {
						log.Event().Info("Event sent to backup relay",
							"event_id", evt.ID,
							"relay_url", url)
					}
				}()
			default:
				// Concurrency cap reached — drop this forward (best-effort;
				// the event is already stored locally). Debug-level so a
				// sustained backup-relay stall doesn't spam the log (#95).
				log.Event().Debug("Backup relay forward dropped: concurrency cap reached",
					"event_id", evt.ID,
					"relay_url", url)
			}
		}
	}

	log.Event().Info("Event processing completed",
		"event_id", evt.ID,
		"kind", evt.Kind,
		"pubkey", evt.PubKey)
}

// isClientFacingReject reports whether a storage error message starts with a
// NIP-01 OK-machine-readable prefix that the client is expected to handle
// (`blocked:`, `duplicate:`, `invalid:`). These are normal client interactions
// — log at INFO, not ERROR.
func isClientFacingReject(msg string) bool {
	for _, p := range []string{"blocked:", "duplicate:", "invalid:"} {
		if strings.HasPrefix(msg, p) {
			return true
		}
	}
	return false
}

// admitNew decides whether an event the relay does not reject on policy may
// be stored: the duplicate check first, then the admission gate. The gate is
// last among the checks: it can cost network lookups and proof checks, so
// rate limits must bound how often a client reaches it, and an event already
// stored (and so already judged) must never reach it again. It returns false
// with the OK message, and a notice to send after it, when the event is
// refused.
func admitNew(ctx context.Context, evt nostr.Event, isDuplicate func(nostr.Event) (bool, error), gate func(context.Context, nostr.Event) (bool, string)) (ok bool, msg, notice string) {
	duplicate, err := isDuplicate(evt)
	if err != nil {
		log.Event().Error("Error checking for duplicate event",
			"event_id", evt.ID,
			"error", err)
		return false, "error: internal server error during duplicate check", ""
	}
	if duplicate {
		log.Event().Info("Duplicate event detected", "event_id", evt.ID)
		return false, "duplicate: already have this event", fmt.Sprintf("event %s was rejected because the relay already stores it", evt.ID)
	}
	if gate != nil {
		if ok, msg := gate(ctx, evt); !ok {
			log.Event().Info("Event rejected by event gate",
				"event_id", evt.ID, "pubkey", evt.PubKey, "reason", msg)
			return false, msg, ""
		}
	}
	return true, "", ""
}

// storesKind reports whether StoreEvent keeps an event of this kind
// (server/db/nostrdb/store.go drops kind 2 and ephemeral kinds).
func storesKind(kind int) bool {
	return kind != 2 && !(kind >= 20000 && kind < 30000)
}
