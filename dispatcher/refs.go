package dispatcher

import (
	"database/sql"
	"fmt"
	"regexp"
	"strings"

	"github.com/falahat/dispatch-service/internal/artifact"
	"github.com/falahat/dispatch-service/internal/wire"
)

var refURIRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,255}$`)

func validateRefURI(uri string) error {
	if !refURIRe.MatchString(uri) {
		return fmt.Errorf("ref: invalid uri %q", uri)
	}
	for _, seg := range strings.Split(uri, "/") {
		if seg == ".." {
			return fmt.Errorf("ref: traversal segment in uri %q", uri)
		}
	}
	return nil
}

// RefPut upserts a named ref pointing at a validated CAS digest.
func (d *Dispatcher) RefPut(req wire.RefPut) (wire.RefEntry, *wire.Error) {
	if err := validateRefURI(req.URI); err != nil {
		return wire.RefEntry{}, &wire.Error{Code: wire.CodeInvalid, Message: err.Error()}
	}
	if err := req.Digest.Validate(); err != nil {
		return wire.RefEntry{}, &wire.Error{Code: wire.CodeInvalid, Message: "ref: " + err.Error()}
	}
	if len(req.MediaType) > 128 {
		return wire.RefEntry{}, &wire.Error{Code: wire.CodeInvalid, Message: "ref: media_type exceeds 128 bytes"}
	}
	var entry wire.RefEntry
	err := d.store.writeTx(func(tx *sql.Tx) error {
		now := d.now()
		_, err := tx.Exec(
			`INSERT INTO refs(uri, digest, media_type, updated_ts) VALUES(?,?,?,?)
			 ON CONFLICT(uri) DO UPDATE SET
				digest=excluded.digest,
				media_type=excluded.media_type,
				updated_ts=excluded.updated_ts`,
			req.URI, string(req.Digest), req.MediaType, now)
		if err != nil {
			return err
		}
		entry = wire.RefEntry{
			URI:       req.URI,
			Digest:    req.Digest,
			MediaType: req.MediaType,
			UpdatedTS: now,
		}
		return nil
	})
	if err != nil {
		return wire.RefEntry{}, &wire.Error{Code: wire.CodeInternal, Message: "ref_put: " + err.Error()}
	}
	return entry, nil
}

// RefGet resolves one named ref by URI.
func (d *Dispatcher) RefGet(req wire.RefGet) (wire.RefEntry, *wire.Error) {
	if err := validateRefURI(req.URI); err != nil {
		return wire.RefEntry{}, &wire.Error{Code: wire.CodeInvalid, Message: err.Error()}
	}
	var entry wire.RefEntry
	var digest string
	err := d.store.db.QueryRow(
		`SELECT uri, digest, media_type, updated_ts FROM refs WHERE uri=?`,
		req.URI).Scan(&entry.URI, &digest, &entry.MediaType, &entry.UpdatedTS)
	if err == sql.ErrNoRows {
		return wire.RefEntry{}, &wire.Error{Code: wire.CodeGone, Message: "ref: not found"}
	}
	if err != nil {
		return wire.RefEntry{}, &wire.Error{Code: wire.CodeInternal, Message: "ref_get: " + err.Error()}
	}
	entry.Digest = artifact.Address(digest)
	return entry, nil
}

// RefLs lists refs matching an optional URI prefix, ordered by URI.
func (d *Dispatcher) RefLs(req wire.RefLs) (wire.RefsResult, *wire.Error) {
	if len(req.Prefix) > 256 {
		return wire.RefsResult{}, &wire.Error{Code: wire.CodeInvalid, Message: "ref_ls: prefix exceeds 256 bytes"}
	}
	var (
		rows *sql.Rows
		err  error
	)
	if req.Prefix == "" {
		rows, err = d.store.db.Query(`SELECT uri, digest, media_type, updated_ts FROM refs ORDER BY uri ASC`)
	} else {
		rows, err = d.store.db.Query(
			`SELECT uri, digest, media_type, updated_ts FROM refs WHERE uri LIKE ? ESCAPE '\' ORDER BY uri ASC`,
			escapeLike(req.Prefix)+"%")
	}
	if err != nil {
		return wire.RefsResult{}, &wire.Error{Code: wire.CodeInternal, Message: "ref_ls: " + err.Error()}
	}
	defer rows.Close()
	out := wire.RefsResult{Refs: []wire.RefEntry{}}
	for rows.Next() {
		var entry wire.RefEntry
		var digest string
		if err := rows.Scan(&entry.URI, &digest, &entry.MediaType, &entry.UpdatedTS); err != nil {
			return wire.RefsResult{}, &wire.Error{Code: wire.CodeInternal, Message: "ref_ls: " + err.Error()}
		}
		entry.Digest = artifact.Address(digest)
		out.Refs = append(out.Refs, entry)
	}
	if err := rows.Err(); err != nil {
		return wire.RefsResult{}, &wire.Error{Code: wire.CodeInternal, Message: "ref_ls: " + err.Error()}
	}
	return out, nil
}

// RefRm removes a named ref idempotently.
func (d *Dispatcher) RefRm(req wire.RefRm) *wire.Error {
	if err := validateRefURI(req.URI); err != nil {
		return &wire.Error{Code: wire.CodeInvalid, Message: err.Error()}
	}
	err := d.store.writeTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM refs WHERE uri=?`, req.URI)
		return err
	})
	if err != nil {
		return &wire.Error{Code: wire.CodeInternal, Message: "ref_rm: " + err.Error()}
	}
	return nil
}
