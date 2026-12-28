package audit

import (
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Export formats.
const (
	CSV   = "csv"
	JSONL = "jsonl" // one JSON object per line
)

// record is an event as programs get it: exported and sent to syslog.
type record struct {
	Log      string          `json:"log"` // the database's name, or ServerLog
	ID       int64           `json:"id"`
	At       string          `json:"at"`
	Action   string          `json:"action"`
	Category string          `json:"category"`
	Outcome  string          `json:"outcome"`
	Actor    string          `json:"actor"`
	Client   string          `json:"client,omitempty"`
	ItemID   int64           `json:"item,omitempty"`
	ItemUUID string          `json:"item_uuid,omitempty"`
	ItemName string          `json:"item_name,omitempty"`
	Detail   string          `json:"detail,omitempty"`
	Data     json.RawMessage `json:"data,omitempty"`
	Hash     string          `json:"hash"`
	Seal     string          `json:"seal,omitempty"`
}

func (e Event) record(log string) record {
	r := record{Log: log, ID: e.ID, At: e.rawAt, Action: e.Action, Category: e.Category(), Outcome: e.Outcome,
		Actor: e.Actor, Client: e.Client, ItemID: e.ItemID, ItemUUID: e.ItemUUID, ItemName: e.ItemName, Detail: e.Detail,
		Hash: hex.EncodeToString(e.Hash), Seal: hex.EncodeToString(e.MAC)}
	if json.Valid([]byte(e.rawData)) {
		r.Data = json.RawMessage(e.rawData)
	}
	return r
}

// JSON returns the event of the log named log as one JSON object.
func (e Event) JSON(log string) ([]byte, error) { return json.Marshal(e.record(log)) }

// Writer writes events in an export format.
type Writer struct {
	log string
	csv *csv.Writer
	w   io.Writer
}

// NewWriter starts an export of the log named log.
func NewWriter(w io.Writer, format, log string) (*Writer, error) {
	switch format {
	case JSONL:
		return &Writer{log: log, w: w}, nil
	case CSV:
		c := csv.NewWriter(w)
		return &Writer{log: log, csv: c}, c.Write([]string{"log", "id", "at", "action", "category", "outcome", "actor", "client",
			"item", "item_uuid", "item_name", "detail", "data", "hash", "seal"})
	}
	return nil, fmt.Errorf("audit: unknown export format %q", format)
}

// cell keeps a spreadsheet from running text that others chose (a name a
// client asked for) as a formula.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// Write adds one event.
func (w *Writer) Write(e Event) error {
	if w.csv == nil {
		b, err := e.JSON(w.log)
		if err != nil {
			return err
		}
		_, err = w.w.Write(append(b, '\n'))
		return err
	}
	r := e.record(w.log)
	item := ""
	if r.ItemID != 0 {
		item = strconv.FormatInt(r.ItemID, 10)
	}
	return w.csv.Write([]string{cell(r.Log), strconv.FormatInt(r.ID, 10), r.At, r.Action, r.Category, r.Outcome, cell(r.Actor),
		cell(r.Client), item, r.ItemUUID, cell(r.ItemName), cell(r.Detail), cell(string(r.Data)), r.Hash, r.Seal})
}

// Close writes what is still buffered.
func (w *Writer) Close() error {
	if w.csv == nil {
		return nil
	}
	w.csv.Flush()
	return w.csv.Error()
}
