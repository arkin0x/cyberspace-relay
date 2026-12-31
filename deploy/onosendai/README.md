# ONOSENDAI default relay

`wss://relay.onosendai.tech`. arkinox, 2026-10-11: "ALL I need is a relay
that allows the anon kinds I specify and disallows everything else." Stock
grain does this with its kind whitelist; this profile is configuration only.
(One kind asks more of the relay program than the whitelist: the Region
Marker's name records, 33346, which it checks as DECK-0010 asks; see below.)
There is no `region.yml`, so the region gate is off. (The speakeasy relay is
the other profile, `deploy/cyberspace`, which accepts any kind and gates by
region.)

## Policy

| Kinds | What | Who |
|---|---|---|
| 3333, 33330, 33331, 33335, 11333 | movement chain, hidden bags, objects, sealed entries, avatars | anyone |
| 321 | block anchors, the hyperspace stops (DECK-0001), from the NTH publisher | anyone |
| 23330 | ephemeral chat envelope (relayed, never stored); its 23333 line rides inside it, never bare | anyone |
| 23334 | TV watching ping (ephemeral, never stored); without it every TV set reads 1 WATCHING | anyone |
| 23335 | live state (ONOSENDAI): how somebody moves between their movement events (ephemeral, never stored), sealed with their room's key; at most 4 KB, 3 a second per connection, 6 a second per key. The voucher (23336) rides sealed inside it and is refused alone | anyone |
| 33340, 3367 | item listings (the ITEM FEED, DECK-0004 §4), color palettes objects name by nevent (DECK-0003 §1.3b) | anyone |
| 13334 | beacon flares (ONOSENDAI): replaceable, one per pubkey; expire 10 min after created_at (NIP-40); clients check the NIP-13 work | anyone |
| 3350, 3352 | Seeds (DECK-0008): DNA and tends (a seed, 3351, rides inside bags and is refused alone) | anyone |
| 33338 | Cyberspace TV upgrade announcements (ONOSENDAI): one per version; TV plays only the announcer key's | anyone |
| 33339 | TERRAIN block layers (DECK-0009): one per builder key per chunk, replaced by `d`, sealed with the chunk's region key; at most 256 KB | anyone |
| 33343 | blueprint records (DECK-0010): one per creator per lookup, replaced by `d`, the prize sealed with the key the arrangement makes; at most 104 KB. The card (3343) rides inside bags and chests and is refused alone | anyone |
| 33346 | Region Marker name records (DECK-0010 §8.19.12): the public name of a Lattice, Nexus or Sector, one per owner per region, replaced by `d`, with a name proof the relay checks for its form and price; at most 36 KB. The Marker's entries and signs (3346) ride inside bags and are refused alone | anyone |
| 1738, 35129 | glyphbyte: cairns (one URL, found by event-id prefix) and the glyphbyte napplet | anyone |
| 0, 5, 7, 1111, 10000, 10002, 10050, 10063 | profiles, deletions, reactions, comments, mute lists, relay lists, DM inbox lists, Blossom lists | anyone |
| 30078 | NIP-78 app data: ONOSENDAI's private record of your own hides (`d` = `onosendai/hides/<i>`), sealed to your own key | anyone |
| 1059 | gift wraps (NIP-59), the envelope of every NIP-17 DM; only the AUTHed recipient can read or count one | anyone |
| 24133 | Nostr Connect (NIP-46) requests and responses between ONOSENDAI and a signer app (ephemeral, never stored) | anyone |
| everything else | refused: `not allowed: event kind is not whitelisted` | |

Refused on purpose: 1, 4 (legacy NIP-04 DMs), 9735 and 30023. NIP-17 DMs
(1059) are accepted since 2026-11-13; see below.
3351, a Seeds seed, is refused too: it is an item inside a bag (DECK-0008 §8.2).
So is 3343, a blueprint card: it rides inside a bag, room bag, chest or sealed
entry and is never published on its own (DECK-0010 §7.1, §10).
So is 3346, a Region Marker entry or sign: it is an entry in its owner's bag
(DECK-0010 §8.19.4); only the name record, 33346, is published.
RULED (arkinox, 2026-11-05): "ALL cyberspace and onosendai events must be
accepted by our relay. Add them. But, we never want to accept bare kind 1s."
A kind a Cyberspace or ONOSENDAI client starts publishing is added to
`whitelist.yml` and this table in the same change; kind 1 never is.
Reads are open, except gift wraps (1059): see below. NIP-70 protected events
need NIP-42 AUTH from their author.
NIP-09 deletions by the author are honored. To accept a new kind, add it to
`whitelist.yml` here and on the droplet's volume (see "Changing the config on
the droplet"). `config/deploy_onosendai_test.go` checks that this table,
`whitelist.yml` and the kinds clients publish agree.

24133 was added on 2026-11-19 (owner go: "allow bunker messages (kind 24133)
on relay.onosendai.tech and deploy it"). ONOSENDAI's "sign in with a signer
app" QR (Nostr Connect, NIP-46) lists this relay first and
bucket.coracle.social second; the app and the signer (nsec.app, Amber) pass
requests and responses as kind 24133 events through it. How the relay treats
them:

- Anyone may publish one, with no AUTH: signer apps do not AUTH.
- Reads are open, also without AUTH: each side subscribes to
  `{"kinds":[24133],"#p":[<its own key>]}`. The content is NIP-44 encrypted to
  the other side, so only the two ends can read it. The gift wrap rules
  (1059 only) do not touch it.
- It is ephemeral (20000-29999): grain sends it live to the matching
  subscriptions and never stores it, so a REQ made after it was sent does
  not return it.
- Size cap 512 KB, the relay's `max_event_size` (`kind_size_limits`). NIP-44
  now encrypts more than 65,535 bytes, so a `sign_event` request carries the
  whole event: a 96 KB cap refused the request to sign a large shard hidden by
  reference (109,742 bytes, 2026-11-19). The largest bag (240,000 bytes) is a
  349,620-byte request, padded and in base64; the largest object seen
  (277,795 bytes) about 437,000.
- No per-author limit, on purpose. Reads are open and the relay keeps no copy
  of an ephemeral event, so anyone could collect a key's old messages and
  replay them once the 30-second duplicate window has passed; under a
  per-author limit every replay would spend that key's budget and could lock a
  user's signer out. A flood stays bounded per connection (`event_limit`, 10
  a second), per IP and in all (`max_connections`).
- A signer's connection stays open while it is quiet (2026-11-23). A signer
  holds one subscription and may send nothing for minutes. Until then the
  relay closed any connection that sent nothing for `read_timeout` (60 s):
  98% of Amber's connections ended that way, a minute after they opened, and
  a request sent in the second or two before Amber reconnected was lost, since
  the relay keeps no copy. On 2026-11-22 ONOSENDAI's once-a-minute request
  fell on that second again and again. Now a connection that holds a
  subscription has no read deadline and is never closed as idle. The relay
  pings every connection every 30 s and every client answers on its own; a
  connection that answers nothing for 75 s (two pings and 15 s) is gone and is
  closed at the next ping, 75 to 90 s after it went quiet. Behind Caddy that answer is the only way to tell: a write to Caddy
  never fails. A connection that holds nothing is closed as before.

23335 was added on 2026-12-22 for live state (owner go): ONOSENDAI shows how
the people near you are moving between their movement events. How the relay
treats it:

- Anyone may publish one and anyone may read them, with no AUTH.
- It is ephemeral: it goes live to the matching subscriptions
  (`{"kinds":[23335],"#d":[<room ids>]}`) and is never stored, so a REQ made
  after it was sent does not return it.
- The content is sealed with the room's key, so the relay cannot read it. What
  it sees is a session key (a throwaway, new every day, not the player's
  npub), the room's id, the size, the time and the connection it came from,
  which is the one that also carries that player's movement events.
- Size cap 4 KB (`kind_size_limits`), 3 a second per connection
  (`kind_limits`), 6 a second per key over all connections
  (`pubkey_kind_limits`). config.yml says why, and what the last one costs.
- 23336, the voucher that ties a session key to a player, rides sealed inside
  a 23335. It stays refused alone: published bare it would name the player.

33346 was added on 2026-12-31 for the Region Marker's public names
(DECK-0010 §8.19.12, arkin0x/cyberspace #164; arkinox ruled public records for
the three top tiers that day). A Lattice (height 20), Nexus (24) or Sector (30)
is too large for a sealed name anyone could read, so its name is an
addressable record signed by its owner, found by `d`, the name lookup (one
SHA-256 of the tier and the region's base), and carrying a name proof: the
residue openings of CYBERSPACE_V2 §5.9 to §5.11 over the region's integer,
which cost the namer the region's Cantor work. Readers ask for it on crossing
into a region, with no AUTH. Unlike every other kind here, the relay program
checks each record before it stores it (`server/handlers/kindchecks.go`,
`server/regiongate/names.go`), as DECK-0010 §8.19.12.9 and §10 ask of the
canonical relay:

- It refuses a record whose shape fails (check 3 of §8.19.12.6: each tag once
  with two elements, version 1, a public tier, an aligned plane-0 base, `d` the
  lookup of tier and base, the title, description and alt rules, `placed` not
  after `created_at`), whose `created_at` is more than 300 s ahead of its
  clock, or whose proof fails its form or its price (steps 1 to 3 of §5.11:
  one attempt, microseconds). It never opens a sampled residue; readers do.
  The reason comes back in the OK message, `invalid: name record (kind
  33346): <reason>`.
- It takes a picked-up record (`["status", "out"]`, no proof) only in place of
  a record of the same owner and `d` it holds. A client whose pick-up arrives
  before the record it replaces sends it again once that record is taken.
- Size cap 36 KB (`kind_size_limits`), the floor §8.19.12.9 asks for: the
  longest record, a Sector's, is 31,165 B.
- **Rolling back the binary:** a relay built before this check takes any
  33346 record the whitelist lets in, junk included, and serves it for good.
  So take 33346 out of `whitelist.yml` on the volume (and wait for the reload
  in the log) BEFORE rolling back to an older binary; put it back only once a
  binary with the check runs again.

So every name record the relay serves cost its author the price, and a
reader's pages of strangers' records hold no free junk. Readers check the same
again themselves, and the full proof too.

30078 was added on 2026-11-15 for ONOSENDAI's hidden list sync (owner ruling,
option A): one private record of your hides, NIP-44 sealed to your own key,
so every device signed in as you lists your bags and can open them. It is
NIP-78 app data, not a Cyberspace kind. Anyone may publish 30078 with any `d`;
the size cap (64 KB, config.yml) bounds what one event can hold.

23334, 33340, 3367 and 10000 were added on 2026-11-05, from a kind audit of
every client before the cutover (ONOSENDAI #606): ONOSENDAI publishes all four
here, and the relay refused them.

1738 and 35129 were added on 2026-11-08 for glyphbyte (arkinox: "make sure
the onosendai relay accepts glyphbyte event kinds"). glyphbyte's notes
without a link are kind 1 and stay refused under the kind 1 ruling.

33335 was added on 2026-11-09 for sealed entries (spec §7.6 "Sealed entries",
cyberspace #89; ONOSENDAI #645). A bag that would pass the size cap moves its
largest entries out as kind 33335 events and names them by address, and the
writer must not publish the bag until a relay has taken each one. Without it,
every write to a full bag fails here. A sealed entry is at most one event, so
`max_event_size` (512 KB) already covers it; a lock change of a room with N
sealed entries sends about 2N addressable events (seal, emptied) plus N
kind 5 deletions, which ONOSENDAI paces under the relay's rate limits.

3350 and 3352 were added on 2026-11-10 for Seeds (DECK-0008 §8,
cyberspace #91): the DNA and the tend. ONOSENDAI publishes a DNA here before
it plants it, and the relay refused it (`event kind is not whitelisted`). The
seed, 3351, is deliberately left out: it is an item inside a bag or a chest,
and DECK-0008 §8.2 says it MUST NOT be published on its own, because its `C`
is the place the bag protects. ONOSENDAI never does, and the other bag items
(3330, 3340, 3341, 1063) are not whitelisted either; refusing it keeps a
client bug from publishing a hidden place here. Each kind has a size cap in
`config.yml` (`kind_size_limits`), well under `max_event_size`:

| Kind | Cap | Why |
|---|---|---|
| 3350 DNA | 64 KB | A written DNA's text is at most 8,192 bytes (DECK-0008 §3.1). grain measures the event as Go's `json.Marshal` writes it, which turns `<`, `>` and `&` into six bytes each, and every rule line holds `->`; comments may hold any character, and most control characters also take six. So the content takes at most 49,152 bytes, and the rest leaves room for long relay hints. A mixed DNA's content is empty: its child's text, which may pass 8,192 bytes (§6.6), is computed by readers and never sent. A copy of it published as a written DNA is held to 8,192 bytes again. |
| 3352 tend | 8 KB | A sealed payload of fixed length (about 400 bytes of base64, §8.3), the bag's address, a block and a placeholder: under 2 KB. |
| 33338 TV upgrade announcement | 8 KB | At most 900 characters of words in six pages (the segment shows no more; the announce script refuses more, and sends the whitespace-normalized text it counted, pages joined by one blank line), up to 5,400 bytes if every one is escaped; `d`, `t`, `published_at` and `alt` are short. |

1059 was added on 2026-11-13 (owner: "let's make relay.onosendai accept dms
and ill use that"), so the owner and his agents can list this relay in their
NIP-17 DM inbox (kind 10050). NIP-17 DMs travel as gift wraps (1059), signed
by a throwaway key and p-tagging the recipient; the seal (13) and the rumors
(14, 15) ride inside and are never published bare, so they stay refused, and
so do legacy NIP-04 DMs (4). Anyone may send a DM here; reading one is
private:

- A REQ or COUNT that names kind 1059 without NIP-42 AUTH is refused
  (`auth-required:`).
- After AUTH, a REQ or COUNT sees only the gift wraps that p-tag the AUTHed
  pubkey; a `#p` naming anyone else matches none of theirs.
- A filter without kinds (ids or authors, prefixes included, `#p`, a time
  range) is read as if it named every whitelisted kind, with 1059 narrowed to
  the AUTHed pubkey as above. The database never hands back someone else's
  gift wrap, so neither the number of events returned against a limit nor
  the slots of a prefix scan count them. (Events of a kind no longer
  whitelisted, stored before it was dropped, no longer match a kindless
  filter.)
- A tag filter must be `#` and one letter (NIP-01); anything else, such as
  `##p` or `#aa`, is refused as `invalid:`, because nostrdb's filter parser
  mishandled those and dropped the `#p` narrowing.
- A live subscription is sent a new gift wrap only on the connection AUTHed
  as its recipient.
- grain's HTTP event endpoints (`/api/v1/events/...`) never return one, and
  the public `/api/v1/relay/stats` leaves gift wraps out of its event counts.
  What stays visible: the storage fill and the byte size of the "other"
  bucket, which every Cyberspace kind shares, grow with each event stored,
  gift wraps included.

`server/handlers/dmPrivacy.go` holds these rules; there is no setting to turn
them off. The speakeasy paths keep refusing gift wraps in practice: a
speakeasy admits an event only from an author placed in its region, and a
gift wrap's author is a throwaway key. The same read rules apply there too;
a speakeasy takes any kind, so a kindless filter there pages past withheld
gift wraps instead, and a REQ may carry at most 32 such filters.
Each gift wrap is capped at 64 KB (`kind_size_limits`): a NIP-17 message or
file message (the file itself lives elsewhere) is a few KB even after two
layers of NIP-44, so this leaves wide room for long messages and many tags.
Retention: gift wraps are kept like every other event. `event_purge` in
`config.yml` is set up to delete only kind 1059, older than 90 days, but stays
off (`enabled: false`) until the owner rules on it, because it deletes his
messages. Never turn `purge_by_kind_enabled` off while purging is on: the
purge would then reach every regular kind, movement chains included.
`config/deploy_onosendai_test.go` checks this.

33338 was added on 2026-11-12 for Cyberspace TV's UPGRADE ANNOUNCEMENT (owner
rulings 2026-11-12, ONOSENDAI `src/lib/tv/announceFeed.ts`). After a deploy
batch is live, the coordinator publishes one addressable event per version
(`d` = the simple version, 2.1, 2.2, ...; `content` = the words; `t`
`onosendai-upgrade`, `published_at`, `alt`), signed by a dedicated announcer
key. TV subscribes for the last week, plays each version once within a day of
publishing, and counts the week for N UPDATES THIS WEEK. The relay takes the
kind from anyone, like every kind here; TV believes only the announcer key it
pins, so an event by any other key is never shown. Unused before (no NIP, no
events on the big public relays; 33336 and 33337 are taken by other apps).

`config/deploy_onosendai_test.go` builds an upper bound for each kind (every
tag the DECK allows at once, every bounded field at its longest, long relay
hints) and checks that it fits its cap. The DECK leaves a few fields unbounded
(`alt`, the tend's placeholder, relay hints, the `nonce` counter), so the caps
assume sane lengths: a tend placeholder over about 7 KB, for example, would be
refused.

## Rate limits

Per connection (grain builds one limiter per socket when it connects), from
one real page load each against this relay on 2026-11-05 (logged out, read
only, the #606 build):

| Load | REQs in 30 s | Most in 1 s | in 3 s | in 10 s | Frames in 1 s |
|---|---|---|---|---|---|
| `/` | 74 | 19 | 24 | 39 | 21 |
| `/tv` | 109 | 21 | 27 | 49 | 23 |
| chain walk (spectate, every chain read) | one 500-event page at a time | | | | 1.6 to 4.4 REQs a second |

| Setting | Was | Now | Why |
|---|---|---|---|
| `req_limit` | 10 | 20 | four times the busiest 10 s measured (4.9 a second) |
| `req_burst` | 30 | 80 | `/tv` left 11 of 30 tokens, so a signed-in load on top would be refused; now it leaves 62 of 80, and twice the measured load still passes |
| `ws_limit` | 50 | 60 | at least 2 x `req_limit` + `event_limit`: every REQ is followed by a CLOSE, and going over `ws_limit` drops the connection while going over `req_limit` only refuses that REQ |
| `ws_burst` | 100 | 200 | at least 2 x `req_burst` + `event_burst`, for the same reason |

Abuse is still blunted: a socket that keeps asking is refused
past 20 REQs a second and dropped past 60 frames a second, a host may open 30
connections a minute (`connection_rate_limit_per_ip`, answered with 429), and
the relay takes 1000 at once. This profile has no `blacklist:` section, so a
429 never turns into an IP ban.

Verified locally on 2026-10-11 with the relay acceptance harness (run 7):
every kind above accepted from a brand-new key, the listed refusals refused,
protected events refused without AUTH and accepted with it, deletions effective.

## Deploy

1. Create an Ubuntu 24.04 droplet (1 GB is plenty to start) and point the DNS
   A record for `relay.onosendai.tech` at it.
2. On the droplet, as root:
   ```sh
   curl -fsSL https://raw.githubusercontent.com/arkin0x/cyberspace-relay/main/deploy/onosendai/setup-droplet.sh | GRAIN_OWNER_PUBKEY=<operator npub> sh
   ```
   It installs Docker, opens only SSH, 80 and 443, builds this repo with the
   `onosendai` profile, and starts grain behind Caddy (TLS).
3. Run the acceptance check against `wss://relay.onosendai.tech` before any
   client points at it: `node migrate/acceptance.mjs --target wss://relay.onosendai.tech`.

The whole move, history copy included, is [RUNBOOK.md](RUNBOOK.md); the tools
are in [migrate/](migrate/) (`migrate.mjs` export, compact, publish, count;
`acceptance.mjs`).

`GRAIN_OWNER_PUBKEY` claims the relay at first boot, so nobody can claim
`/setup` before the operator.

## Trusted proxy (breaking change, cyberspace-relay #15)

From #15 the relay believes `X-Forwarded-For` only from loopback and the
addresses in `GRAIN_TRUSTED_PROXIES` (IPs or CIDRs), and then only the hop
the proxy itself wrote. Before, it believed the header from anyone, so any
client could claim any address.

- **Ship the code and `docker-compose.yml` together.** The compose file puts
  Caddy at a fixed address, `172.30.0.2` on its own network `edge`
  (`172.30.0.0/24`, with containers that have no fixed address drawn from
  `172.30.0.128/25` only, so none can take Caddy's), and sets
  `GRAIN_TRUSTED_PROXIES: 172.30.0.2` on the relay. New code without it makes
  every client look like Caddy: grain's per-IP limits (in this profile 30
  connection attempts per IP per minute, `connection_rate_limit_per_ip`)
  then apply to the whole relay at once.
- **Before the first deploy with it**, check on the droplet that nothing
  already uses that range: `docker network inspect $(docker network ls -q)
  | grep -i subnet`, and `ip route` for host routes. If `172.30.0.0/24`
  overlaps anything, pick another private /24 and change the subnet, the
  ip_range, Caddy's address and `GRAIN_TRUSTED_PROXIES` together.
- **It breaks every proxied deployment**, not only this one: any grain from
  this fork behind a reverse proxy must set `GRAIN_TRUSTED_PROXIES` to the
  address the proxy connects from, the speakeasy profile (`deploy/cyberspace`,
  `fly.cyberspace.toml`, behind Fly's proxy) included. Read the peer address
  the relay sees (its logs' `client_ip` before the change) and set it.

## Update

One sequence, in this order. Each step runs only if the one before it
succeeded; stop at the first failure.

```sh
C="docker compose -f deploy/onosendai/docker-compose.yml"
B=/root/relay-config-backup; mkdir -p $B; S=$(date +%Y%m%d-%H%M%S)

# 1. Preflight, on the first deploy with the trusted-proxy compose file (see
#    "Trusted proxy" above): nothing else may use 172.30.0.0/24. If anything
#    listed here overlaps it, stop and change the range first.
docker network inspect $(docker network ls -q) | grep -i subnet
ip route

# 2. Pull.
cd /opt/cyberspace-relay && git pull --ff-only

# 3. Submodules, then 4. the build, which runs only if step 3 succeeded.
sh deploy/onosendai/sync-submodules.sh \
  && GRAIN_OWNER_PUBKEY=<operator npub> $C up -d --build

# 5. Config, written in place on the volume (see "Changing the config" below).
#    a. Keep what is live now, and see how it differs from the repo.
for f in whitelist.yml config.yml; do $C exec -T relay cat /data/$f > $B/$f.$S; done
diff -u $B/whitelist.yml.$S deploy/onosendai/whitelist.yml
diff -u $B/config.yml.$S deploy/onosendai/config.yml
#    If a diff shows more than the change you are applying (a setting changed
#    through /admin or by hand lives only on the volume), stop and carry it
#    into the repo file first, or it is lost.
#    b. config.yml, then the whitelist, one at a time: a new kind's size cap and
#       limits are in place before the relay lets the kind in. Undoing it is the
#       other way round, the whitelist first.
$C exec -T relay sh -c 'cat > /data/config.yml' < deploy/onosendai/config.yml
sleep 8; $C logs --since 20s relay | grep -E 'triggering restart|Rate limiters configured|Server instance started|Failed'
$C exec -T relay sh -c 'cat > /data/whitelist.yml' < deploy/onosendai/whitelist.yml
sleep 8; $C logs --since 20s relay | grep -E 'triggering restart|Whitelist configuration loaded|Server instance started|Failed'

# 6. Log checks: the relay is up on the new build and the new config.
$C ps
$C logs --since 2m relay | grep -E 'Server instance started|Rate limiters configured|Failed|ERROR'
```

`sync-submodules.sh` syncs submodule URLs from `.gitmodules`, updates them, and
stops (so nothing is built) unless nostrdb is at the commit this checkout pins.

The profile's files seed the data volume only on first boot (the entrypoint
never overwrites a file already there), so step 4 does not change the config;
step 5 does. Each write in step 5 should log `Config file change debounced,
triggering restart`, then `Server instance started successfully`; the
config.yml write also logs `Rate limiters configured (per-client)` with
ws_limit 60 and req_limit 20. With no config change to apply, skip step 5.

## The container's log

`docker-compose.yml` keeps the last 1 GB of what the relay prints (`logging`,
five files of 200 MB). Docker reads that setting only when it makes a
container, so the relay's has to be made again for it to count: `$C up -d`
does so by itself, with no build, and step 4 above does it anyway. The relay is
down for a few seconds, clients reconnect, and the volume with its events and
config is untouched. The old container's log goes with it, so copy out what is
still wanted first: `$C logs --no-color relay | gzip > $B/relay-log.$S.gz`.

## Changing the config on the droplet

grain watches `config.yml` and `whitelist.yml` in `/data` and reloads when the
file it opened at start is written. It does not see a file that was replaced:
`docker cp`, `mv`, `sed -i`, an editor that saves by rename, and every save
through `/admin` put a new file in its place, and from then on that file is
not watched until the relay restarts. So write the files in place, with
`cat >`, one at a time, and check the log after each, as in step 5 above.
Step 4 recreates the container, so right after it the watchers are fresh.

- **No `triggering restart` line:** the watcher lost the file (it was
  replaced earlier, see above). The file on the volume is right, so
  `$C restart relay`: a few seconds down, every client reconnects, and the
  watchers start over on the new files.
- **What a reload does:** grain stops its HTTP server, waits 3 s, reopens the
  database and reads every file again. New connections fail for those few
  seconds; open sockets stay up. The whitelist and the size caps apply to every
  event at once. Rate limits apply to each socket opened after the reload
  (grain builds a socket's limiter when it connects); sockets already open
  keep the old limits until they reconnect, or until `$C restart relay`.
- **A broken file:** a `config.yml` that does not parse or validate leaves the
  relay serving nothing after the reload, until a good file is written (the
  write reloads again); a broken `whitelist.yml` refuses every event. grain has
  no config check of its own, so run `go test ./config/ -run Onosendai` (it
  decodes both files strictly) before applying, and read the log after each
  write. `Failed` in the log means put the backup back.
- **Rollback:** write the backup the same way, for example
  `$C exec -T relay sh -c 'cat > /data/whitelist.yml' < $B/whitelist.yml.$S`.
  Rolling the binary back to a build without the name record check (before
  cyberspace-relay #58): take 33346 out of the whitelist first, as above.
