package api

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/database"
	"github.com/passtuck/backend-go/internal/security"
)

func totpContext(userID string) string { return "totp|" + userID }

func (s *Server) openTOTP(userID string, stored *string) (*string, error) {
	if stored == nil {
		return nil, nil
	}
	plain, err := s.TOTPBox.Open(*stored, totpContext(userID))
	if err != nil {
		return nil, err
	}
	return &plain, nil
}

func (s *Server) sealTOTP(userID, plain string) (string, error) {
	return s.TOTPBox.Seal(plain, totpContext(userID))
}

func SealTOTPSecrets(ctx context.Context, db *database.DB, box *security.SecretBox) (int, error) {
	if box == nil {
		return 0, nil
	}
	rows, err := db.Query(ctx, `
		SELECT id::text, totp_secret, totp_pending FROM users
		WHERE (totp_secret IS NOT NULL AND totp_secret NOT LIKE 'enc1:%')
		   OR (totp_pending IS NOT NULL AND totp_pending NOT LIKE 'enc1:%')`)
	if err != nil {
		return 0, err
	}
	type row struct {
		id              string
		secret, pending *string
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		var x row
		return x, r.Scan(&x.id, &x.secret, &x.pending)
	})
	if err != nil {
		return 0, err
	}
	sealed := 0
	for _, x := range list {
		next := [2]*string{x.secret, x.pending}
		for i, v := range next {
			if v != nil && !security.IsSealed(*v) {
				enc, err := box.Seal(*v, totpContext(x.id))
				if err != nil {
					return sealed, err
				}
				next[i] = &enc
			}
		}
		tag, err := db.Exec(ctx, `
			UPDATE users SET totp_secret = $2, totp_pending = $3
			WHERE id = $1 AND totp_secret IS NOT DISTINCT FROM $4 AND totp_pending IS NOT DISTINCT FROM $5`,
			x.id, next[0], next[1], x.secret, x.pending)
		if err != nil {
			return sealed, err
		}
		sealed += int(tag.RowsAffected())
	}
	return sealed, nil
}
