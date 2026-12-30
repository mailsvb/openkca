package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/mailsvb/openkca/internal/codec"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/keyprovider"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/vault"
)

// Import actions.
const (
	ImportNew      = "new"      // stored as a new item
	ImportExists   = "exists"   // already in the database, skipped
	ImportComplete = "complete" // adds the private part to a stored public key
	ImportPGP      = "pgp"      // adds or replaces the OpenPGP certificate of a stored key
)

// ImportPlan is the review entry of one found object.
type ImportPlan struct {
	codec.Object
	Action   string
	Existing *db.Duplicate
}

// PlanImport checks found objects against the database and each other:
// certificates, requests and CRLs that exist are
// skipped, keys are skipped unless they add a private part to a stored
// public key or a new OpenPGP certificate.
func (h *Handle) PlanImport(ctx context.Context, objs []codec.Object) ([]ImportPlan, error) {
	plans := make([]ImportPlan, len(objs))
	seen := map[string]int{}
	err := h.DB.Read(ctx, func(tx *db.Tx) error {
		for i, o := range objs {
			p := ImportPlan{Object: o, Action: ImportNew}
			if o.Type != db.TypeTemplate {
				d, err := tx.FindDuplicate(ctx, o.Type, o.DER)
				if err != nil {
					return err
				}
				if d != nil {
					p.Existing = d
					p.Action = ImportExists
					if o.Type == db.TypeKey && !d.HasPrivate && o.Private != nil {
						p.Action = ImportComplete
					} else if o.PGP != nil {
						cur, err := tx.PGPCert(ctx, d.ID)
						if err != nil {
							return err
						}
						if !bytes.Equal(cur, o.PGP) {
							p.Action = ImportPGP
						}
					}
				}
				// the same object twice in this import: keep the better one
				k := string(rune(o.Type)) + string(o.DER)
				if j, ok := seen[k]; ok {
					if o.Type == db.TypeKey && o.Private != nil && plans[j].Private == nil {
						plans[j].Action = ImportExists
					} else {
						p.Action = ImportExists
					}
				}
				if p.Action != ImportExists {
					seen[k] = i
				}
			}
			plans[i] = p
		}
		return nil
	})
	return plans, err
}

// ImportResult reports one stored object.
type ImportResult struct {
	Index  int
	ID     int64
	Action string
	Err    error
}

var importOrder = map[int]int{db.TypeKey: 0, db.TypeCert: 1, db.TypeRequest: 2, db.TypeCRL: 3, db.TypeTemplate: 4}

// Import stores the selected plans (indexes into plans) in one
// transaction: keys first so that certificates and requests link to them,
// CRLs after the certificates so that revocations reach their CA. Names
// are taken from the plans, which the caller may have edited.
func (h *Handle) Import(ctx context.Context, plans []ImportPlan, selected []int, kr *vault.Keyring, t Translator) ([]ImportResult, error) {
	if t == nil {
		t = func(k string, a ...any) string { return k }
	}
	order := append([]int(nil), selected...)
	sort.SliceStable(order, func(a, b int) bool {
		return importOrder[plans[order[a]].Type] < importOrder[plans[order[b]].Type]
	})
	// Keys go to their provider before the transaction, which must not wait
	// for one outside of the database.
	keys := map[int]*keyprovider.Created{}
	for _, i := range order {
		if i < 0 || i >= len(plans) {
			return nil, errors.New("invalid selection")
		}
		p := plans[i]
		if p.Type != db.TypeKey || p.Private == nil || p.Action == ImportExists || p.Action == ImportPGP {
			continue
		}
		k, err := h.importKey(ctx, p.Private, p.DER, kr)
		if err != nil {
			return nil, err
		}
		keys[i] = k
	}
	var results []ImportResult
	err := h.DB.Write(ctx, func(tx *db.Tx) error {
		results = results[:0]
		items := []int64{}
		for _, i := range order {
			p := plans[i]
			r := ImportResult{Index: i, Action: p.Action}
			var err error
			switch p.Action {
			case ImportExists:
			case ImportPGP:
				r.ID = p.Existing.ID
			case ImportComplete:
				r.ID = p.Existing.ID
				err = completeKey(ctx, tx, p, keys[i], t)
			default:
				r.ID, err = insertObject(ctx, tx, p.Object, keys[i])
			}
			if err == nil && p.PGP != nil && r.ID != 0 {
				err = setPGPCert(ctx, tx, r.ID, p.PGP)
			}
			if err != nil {
				return err
			}
			results = append(results, r)
			items = append(items, r.ID)
		}
		return tx.Record(ctx, db.AuditEntry{Action: "items.import", Detail: fmt.Sprintf("%d items", len(results)),
			Data: map[string]any{"items": items}})
	})
	h.changed(ctx)
	return results, err
}

func completeKey(ctx context.Context, tx *db.Tx, p ImportPlan, key *keyprovider.Created, t Translator) error {
	comment, err := tx.Comment(ctx, p.Existing.ID)
	if err != nil {
		return err
	}
	date := p.Existing.Date.UTC().Format(time.DateTime)
	comment = db.AppendComment(comment, t("import.key_extended", date, p.Name))
	return tx.CompleteKey(ctx, p.Existing.ID, key.Material, key.Protection, comment)
}

const sourceImported = 1

// insertObject stores an object as a new item; key is the private part of a
// key that has one.
func insertObject(ctx context.Context, tx *db.Tx, o codec.Object, key *keyprovider.Created) (int64, error) {
	switch o.Type {
	case db.TypeKey:
		k := db.NewKey{Name: o.Name, Comment: o.Comment, Source: sourceImported, KeyType: pki.KeyTypeText(o.KeyType), Len: o.KeyBits, SPKI: o.DER}
		if key != nil {
			k.Private, k.Protection = key.Material, key.Protection
		}
		return tx.InsertKey(ctx, k)
	case db.TypeCert:
		return tx.InsertCert(ctx, db.NewCert{Name: o.Name, Comment: o.Comment, Source: sourceImported, DER: o.DER})
	case db.TypeRequest:
		return tx.InsertRequest(ctx, db.NewRequest{Name: o.Name, Comment: o.Comment, Source: sourceImported, DER: o.DER})
	case db.TypeCRL:
		id, _, err := tx.InsertImportedCRL(ctx, o.Name, o.Comment, o.DER)
		return id, err
	case db.TypeTemplate:
		return tx.InsertTemplate(ctx, o.Name, o.Comment, sourceImported, o.Template)
	}
	return 0, errors.New("unsupported item type")
}
