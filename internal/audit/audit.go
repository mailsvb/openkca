// Package audit is OpenKCA's audit log: an append-only SQLite table whose
// entries form a hash chain. The same table is in every OpenKCA database
// (package db) and in the server's own log (Server).
//
// Every entry holds the SHA-256 hash of its fields and of the entry
// before it, so an entry cannot be changed, removed or slipped in without
// breaking the chain (Verify). A chain alone can be computed anew by
// whoever can write the file; an entry of a database is therefore also
// sealed with an HMAC under a key that only an unlocked database gives
// access to. Entries written while the database is locked (a failed login)
// are covered by the next sealed one. What neither can show is that the
// newest entries, or the whole file, were replaced by an older state: that
// takes a copy elsewhere (Syslog).
package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Outcomes of an event.
const (
	Success = "success"
	Failure = "failure"
)

// System is the actor of what OpenKCA does on its own.
const System = "system"

// Event is one entry of the log.
type Event struct {
	ID       int64 // consecutive from 1
	At       time.Time
	Action   string // e.g. "key.generate", "cert.revoke"
	Outcome  string // Success or Failure; "" when recording means Success
	Actor    string // who: `admin (password)`, `admin (passkey "MacBook")`, `connector "dev"`, System
	Client   string // the client's address, "" for System
	ItemID   int64  // 0 = the database itself
	ItemUUID string // "" = the database itself
	ItemName string
	Detail   string         // short, never secret
	Data     map[string]any // the same for programs, never secret
	Hash     []byte         // SHA-256 over the fields and the entry before
	MAC      []byte         // the hash sealed with the log's key, nil when written without it

	rawAt, rawData string // as stored, which is what the hash covers
}

// Failed reports whether the event is a failure.
func (e Event) Failed() bool { return e.Outcome == Failure }

// Pair is one value of an event's data, for display.
type Pair struct{ Key, Value string }

// Pairs returns the event's data in the order of its keys.
func (e Event) Pairs() []Pair {
	out := make([]Pair, 0, len(e.Data))
	for k, v := range e.Data {
		s, ok := v.(string)
		if !ok {
			b, _ := json.Marshal(v)
			s = string(b)
		}
		out = append(out, Pair{k, s})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

type clientKey struct{}
type actorKey struct{}

// WithClient records the client's address for the events of ctx.
func WithClient(ctx context.Context, client string) context.Context {
	return context.WithValue(ctx, clientKey{}, client)
}

// WithActor records who acts for the events of ctx.
func WithActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

// FromContext fills in the actor and client of ctx where e has none.
func (e *Event) FromContext(ctx context.Context) {
	if e.Client == "" {
		e.Client, _ = ctx.Value(clientKey{}).(string)
	}
	if e.Actor == "" {
		e.Actor, _ = ctx.Value(actorKey{}).(string)
	}
	if e.Actor == "" {
		e.Actor = System
	}
}

// DDL creates the log's table, indexes and triggers.
var DDL = []string{
	`CREATE TABLE audit (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		at        TEXT NOT NULL,
		action    TEXT NOT NULL,
		outcome   TEXT NOT NULL CHECK (outcome IN ('success', 'failure')),
		actor     TEXT NOT NULL,
		client    TEXT NOT NULL,
		item      INTEGER,
		item_uuid TEXT NOT NULL,
		item_name TEXT NOT NULL,
		detail    TEXT NOT NULL,
		data      TEXT NOT NULL,
		hash      BLOB NOT NULL CHECK (length(hash) = 32),
		mac       BLOB
	)`,
	`CREATE INDEX audit_item ON audit (item)`,
	`CREATE INDEX audit_item_uuid ON audit (item_uuid)`,
	noUpdateDDL,
	noDeleteDDL,
}

const (
	noUpdateDDL = `CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END`
	noDeleteDDL = `CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END`
)

const columns = "id, at, action, outcome, actor, client, item, item_uuid, item_name, detail, data, hash, mac"

// Querier is a database or a transaction.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// hash computes the entry's hash with the hash of the entry before it.
// Every field goes in with its length, so that no two entries share an
// encoding.
func (e *Event) hash(prev []byte) []byte {
	h := sha256.New()
	field := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	for _, s := range []string{"openkca audit v1", strconv.FormatInt(e.ID, 10), e.rawAt, e.Action, e.Outcome, e.Actor,
		e.Client, strconv.FormatInt(e.ItemID, 10), e.ItemUUID, e.ItemName, e.Detail, e.rawData} {
		field([]byte(s))
	}
	field(prev)
	return h.Sum(nil)
}

func seal(key, hash []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("openkca audit seal v1\x00"))
	m.Write(hash)
	return m.Sum(nil)
}

// Append writes e as the log's newest entry and sets its ID, time (unless
// it has one), hash and, with a key, its seal. It must run in a
// transaction that no other writer overlaps with.
func Append(ctx context.Context, q Querier, e *Event, key []byte) error {
	// The next ID follows the highest ever given out: if entries were cut
	// off the end, the gap stays visible.
	var last, seq sql.NullInt64
	var prev []byte
	err := q.QueryRowContext(ctx, "SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1").Scan(&last, &prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	err = q.QueryRowContext(ctx, "SELECT seq FROM sqlite_sequence WHERE name='audit'").Scan(&seq)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	e.ID = max(last.Int64, seq.Int64) + 1
	if e.At.IsZero() {
		e.At = time.Now()
	}
	e.At = e.At.UTC()
	e.rawAt = e.At.Format(time.RFC3339Nano)
	if e.Outcome == "" {
		e.Outcome = Success
	}
	e.Detail = strings.TrimSpace(e.Detail)
	e.rawData = ""
	if len(e.Data) > 0 {
		b, err := json.Marshal(e.Data)
		if err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		e.rawData = string(b)
	}
	return e.insert(ctx, q, prev, key)
}

func (e *Event) insert(ctx context.Context, q Querier, prev, key []byte) error {
	e.Hash, e.MAC = e.hash(prev), nil
	if key != nil {
		e.MAC = seal(key, e.Hash)
	}
	var item any
	if e.ItemID != 0 {
		item = e.ItemID
	}
	_, err := q.ExecContext(ctx, "INSERT INTO audit ("+columns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		e.ID, e.rawAt, e.Action, e.Outcome, e.Actor, e.Client, item, e.ItemUUID, e.ItemName, e.Detail, e.rawData, e.Hash, e.MAC)
	return err
}

// Adopt appends an entry of an older log as it was, with its ID and time
// as stored.
func Adopt(ctx context.Context, q Querier, e *Event, at string, prev []byte) error {
	e.rawAt = at
	return e.insert(ctx, q, prev, nil)
}

func scan(rows *sql.Rows) (Event, error) {
	var e Event
	var item sql.NullInt64
	err := rows.Scan(&e.ID, &e.rawAt, &e.Action, &e.Outcome, &e.Actor, &e.Client, &item, &e.ItemUUID, &e.ItemName,
		&e.Detail, &e.rawData, &e.Hash, &e.MAC)
	if err != nil {
		return e, err
	}
	e.At, _ = time.Parse(time.RFC3339Nano, e.rawAt)
	e.ItemID = item.Int64
	if e.rawData != "" {
		json.Unmarshal([]byte(e.rawData), &e.Data)
	}
	return e, nil
}

// Filter selects entries.
type Filter struct {
	Item     int64     // only this item's, 0 = all
	Before   int64     // older than this entry, 0 = from the newest
	From, To time.Time // To is exclusive; zero = open
	Category string    // one of Categories, "" = all
	Outcome  string    // Success or Failure, "" = both
	Text     string    // in any text field
	Limit    int       // 0 = no limit
}

// Active reports whether the filter leaves anything out.
func (f Filter) Active() bool {
	return !f.From.IsZero() || !f.To.IsZero() || f.Category != "" || f.Outcome != "" || f.Text != ""
}

var likeEscape = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func (f Filter) where() (string, []any) {
	w, args := "1=1", []any{}
	add := func(cond string, a ...any) { w += " AND " + cond; args = append(args, a...) }
	if f.Item != 0 {
		add("item=?", f.Item)
	}
	if f.Before > 0 {
		add("id<?", f.Before)
	}
	// Times are stored in UTC with a varying number of digits after the
	// second; without the zone, a whole second sorts before all of them.
	const sec = "2006-01-02T15:04:05"
	if !f.From.IsZero() {
		add("at>=?", f.From.UTC().Format(sec))
	}
	if !f.To.IsZero() {
		add("at<?", f.To.UTC().Format(sec))
	}
	if f.Category != "" {
		cond, a := categorySQL(f.Category)
		add(cond, a...)
	}
	if f.Outcome != "" {
		add("outcome=?", f.Outcome)
	}
	if t := strings.TrimSpace(f.Text); t != "" {
		p := "%" + likeEscape.Replace(t) + "%"
		var conds []string
		var a []any
		for _, c := range []string{"action", "actor", "client", "item_uuid", "item_name", "detail", "data"} {
			conds = append(conds, c+` LIKE ? ESCAPE '\'`)
			a = append(a, p)
		}
		add("("+strings.Join(conds, " OR ")+")", a...)
	}
	return w, args
}

func query(ctx context.Context, q Querier, tail string, args ...any) ([]Event, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+columns+" FROM audit WHERE "+tail, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		e, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// List returns the entries f selects, newest first.
func List(ctx context.Context, q Querier, f Filter) ([]Event, error) {
	w, args := f.where()
	w += " ORDER BY id DESC"
	if f.Limit > 0 {
		w += " LIMIT ?"
		args = append(args, f.Limit)
	}
	return query(ctx, q, w, args...)
}

// pageSize is how many entries Each reads at once: in between, others can
// use the database's only connection.
const pageSize = 1000

// Each calls fn for the entries f selects up to the entry last (0 = all),
// oldest first.
func Each(ctx context.Context, q Querier, f Filter, last int64, fn func(Event) error) error {
	w, args := f.where()
	if last > 0 {
		w += " AND id<=?"
		args = append(args, last)
	}
	w += " AND id>? ORDER BY id LIMIT ?"
	after := int64(0)
	for {
		es, err := query(ctx, q, w, append(slices.Clone(args), after, pageSize)...)
		if err != nil {
			return err
		}
		for _, e := range es {
			if err := fn(e); err != nil {
				return err
			}
			after = e.ID
		}
		if len(es) < pageSize {
			return nil
		}
	}
}

// Problems Verify finds.
const (
	ProblemGap      = "gap"      // an entry is missing before ProblemID
	ProblemHash     = "hash"     // the entry or the one before was changed
	ProblemSeal     = "seal"     // the seal does not fit: written without the key
	ProblemUnsealed = "unsealed" // an entry that must have a seal has none
	ProblemTail     = "tail"     // entries are missing at the end
)

// Report is the result of Verify.
type Report struct {
	Entries     int64
	Problem     string // "" = the log is intact, else one of the problems
	ProblemID   int64  // the entry it was found at
	Sealed      int64  // entries with a seal
	SealedFrom  int64  // the first entry with a seal; the ones before it have only the chain
	SealedSince time.Time
	SealedTo    int64 // everything from SealedFrom up to this entry is covered by a seal
}

// OK reports whether the log is intact.
func (r Report) OK() bool { return r.Problem == "" }

// whileLocked are the actions a database records before it is unlocked.
var whileLocked = map[string]bool{"database.unlock_failed": true, "method.clone_warning": true}

// Verify checks the whole log: that no entry is missing, that the chain
// holds and, with a key, the seals. It stops at the first problem.
func Verify(ctx context.Context, q Querier, key []byte) (Report, error) {
	var r Report
	var prev []byte
	var last int64
	errStop := errors.New("stop")
	bad := func(problem string, id int64) error {
		r.Problem, r.ProblemID = problem, id
		return errStop
	}
	err := Each(ctx, q, Filter{}, 0, func(e Event) error {
		r.Entries++
		if e.ID != last+1 {
			return bad(ProblemGap, e.ID)
		}
		if !hmac.Equal(e.hash(prev), e.Hash) {
			return bad(ProblemHash, e.ID)
		}
		prev, last = e.Hash, e.ID
		if key == nil {
			return nil
		}
		if e.MAC == nil {
			if r.SealedFrom != 0 && !whileLocked[e.Action] {
				return bad(ProblemUnsealed, e.ID)
			}
			return nil
		}
		if !hmac.Equal(seal(key, e.Hash), e.MAC) {
			return bad(ProblemSeal, e.ID)
		}
		if r.SealedFrom == 0 {
			r.SealedFrom, r.SealedSince = e.ID, e.At
		}
		r.Sealed++
		r.SealedTo = e.ID
		return nil
	})
	if errors.Is(err, errStop) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	var seq sql.NullInt64
	err = q.QueryRowContext(ctx, "SELECT seq FROM sqlite_sequence WHERE name='audit'").Scan(&seq)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return r, err
	}
	if seq.Int64 > last {
		r.Problem, r.ProblemID = ProblemTail, last+1
	}
	return r, nil
}

// Reseal replaces the seals made with old by seals made with key, when a
// database gets a new data key. A seal that does not fit old is left as it
// is, so that Verify still reports it. It runs in the caller's
// transaction.
func Reseal(ctx context.Context, q Querier, old, key []byte) error {
	if _, err := q.ExecContext(ctx, "DROP TRIGGER audit_no_update"); err != nil {
		return err
	}
	after := int64(0)
	for {
		es, err := query(ctx, q, "mac IS NOT NULL AND id>? ORDER BY id LIMIT ?", after, pageSize)
		if err != nil {
			return err
		}
		for _, e := range es {
			after = e.ID
			if !hmac.Equal(seal(old, e.Hash), e.MAC) {
				continue
			}
			if _, err := q.ExecContext(ctx, "UPDATE audit SET mac=? WHERE id=?", seal(key, e.Hash), e.ID); err != nil {
				return err
			}
		}
		if len(es) < pageSize {
			break
		}
	}
	_, err := q.ExecContext(ctx, noUpdateDDL)
	return err
}
