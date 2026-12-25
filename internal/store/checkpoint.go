package store

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/crypt0rr/tailstate/internal/notify"
	"github.com/crypt0rr/tailstate/internal/secret"
)

// Ledger checkpoints anchor the evidence-ledger head outside the database. The
// operator chooses one notification destination; TailState then sends a signed
// statement of the newest ledger entry (its sequence and hash) to that
// destination. The destination choice, the repeat setting, and the last
// checkpoint live in the meta table, so no schema migration is needed.
const (
	evidenceCheckpointDestinationMeta = "evidence_checkpoint_destination"
	evidenceCheckpointRepeatMeta      = "evidence_checkpoint_repeat_days"
	evidenceCheckpointStateMeta       = "evidence_checkpoint_state"
	evidenceCheckpointDomain          = "tailstate-ledger-checkpoint-v1\n"
)

// MaxEvidenceCheckpointRepeatDays is the longest repeat an operator can choose.
const MaxEvidenceCheckpointRepeatDays = 365

// ErrEvidenceCheckpointDestinationUnavailable reports that the destination
// chosen for checkpoints is disabled or removed. Nothing is enqueued and the
// schedule does not advance, so the pending checkpoint is sent once the
// operator enables or replaces that destination.
var ErrEvidenceCheckpointDestinationUnavailable = errors.New("evidence checkpoint destination is disabled or removed")

var (
	errCheckpointDestinationInvalid = errors.New("invalid evidence checkpoint destination")
	errCheckpointStateUnreadable    = errors.New("evidence checkpoint state is unreadable")
)

// checkpointAnchorError reports that the ledger no longer holds the entry that
// was last sent as a checkpoint.
type checkpointAnchorError string

func (e checkpointAnchorError) Error() string { return string(e) }

// LedgerCheckpoint is one signed statement of the evidence-ledger head: the
// sequence and hash of the newest entry when the checkpoint was recorded.
type LedgerCheckpoint struct {
	Sequence int64
	// Head is the lowercase hexadecimal entry hash at Sequence.
	Head string
	// RecordedAt is the checkpoint time in whole seconds, UTC. It is part of
	// the signed statement, so it is shown verbatim in the notification.
	RecordedAt time.Time
	KeyID      string
	// Signature is the raw standard base64 Ed25519 signature over the
	// checkpoint statement (see ledgerCheckpointStatement).
	Signature string
}

// EvidenceCheckpointState describes ledger checkpoints in one word. Pending,
// delivered, failed, and unknown are also the possible delivery outcomes of a
// single checkpoint.
type EvidenceCheckpointState string

const (
	// EvidenceCheckpointOff: no destination is chosen.
	EvidenceCheckpointOff EvidenceCheckpointState = "off"
	// EvidenceCheckpointNoneSent: no checkpoint has been sent to the chosen
	// destination yet.
	EvidenceCheckpointNoneSent EvidenceCheckpointState = "none_sent"
	// EvidenceCheckpointPending: the notification is queued or in flight, so
	// the checkpoint is not delivered yet.
	EvidenceCheckpointPending EvidenceCheckpointState = "pending"
	// EvidenceCheckpointDelivered: the destination accepted the notification.
	EvidenceCheckpointDelivered EvidenceCheckpointState = "delivered"
	// EvidenceCheckpointFailed: the notification was dead-lettered.
	EvidenceCheckpointFailed EvidenceCheckpointState = "failed"
	// EvidenceCheckpointUnknown: the outcome is not recorded, because
	// retention removed the notification or an earlier release sent it.
	EvidenceCheckpointUnknown EvidenceCheckpointState = "unknown"
	// EvidenceCheckpointDestinationUnavailable: the chosen destination is
	// disabled or removed, so nothing is sent.
	EvidenceCheckpointDestinationUnavailable EvidenceCheckpointState = "destination_unavailable"
	// EvidenceCheckpointIntegrityError: the ledger no longer holds the entry of
	// the last checkpoint, or the record of that checkpoint is unreadable, so
	// nothing is sent.
	EvidenceCheckpointIntegrityError EvidenceCheckpointState = "integrity_error"
)

// EvidenceCheckpointStates lists every state in a stable order.
var EvidenceCheckpointStates = []EvidenceCheckpointState{
	EvidenceCheckpointOff, EvidenceCheckpointNoneSent, EvidenceCheckpointPending, EvidenceCheckpointDelivered,
	EvidenceCheckpointFailed, EvidenceCheckpointDestinationUnavailable, EvidenceCheckpointIntegrityError, EvidenceCheckpointUnknown,
}

// ledgerCheckpointState is the most recent checkpoint enqueued by this
// instance. Sequence zero means none has been sent.
type ledgerCheckpointState struct {
	Sequence int64  `json:"sequence"`
	Head     string `json:"head"`
	SentAt   string `json:"sent_at"`
	// DestinationID and OutboxID name the notification that carried the
	// checkpoint. Both are zero in a state written by a release before
	// v0.21.0, whose outcome is therefore unknown. Older releases ignore them.
	DestinationID int64 `json:"destination_id,omitempty"`
	OutboxID      int64 `json:"outbox_id,omitempty"`
	// Delivered is the newest checkpoint known to have arrived. It is recorded
	// here because retention removes delivered notifications. A checkpoint that
	// arrives only after a newer one was enqueued is not recorded.
	Delivered ledgerCheckpointDelivery `json:"delivered,omitzero"`
}

// ledgerCheckpointDelivery is one delivered checkpoint: its sequence, the
// notification that carried it, and when the destination accepted it.
type ledgerCheckpointDelivery struct {
	Sequence int64  `json:"sequence"`
	OutboxID int64  `json:"outbox_id"`
	At       string `json:"at"`
}

// readDelivery reports what happened to the notification that carried the last
// checkpoint. A delivery that state does not hold yet is copied into
// state.Delivered, and recorded is then true so a writer can store it.
func (state *ledgerCheckpointState) readDelivery(ctx context.Context, db rowQueryer) (outcome EvidenceCheckpointState, recorded bool, err error) {
	if state.OutboxID == 0 {
		return EvidenceCheckpointUnknown, false, nil
	}
	if state.Delivered.OutboxID == state.OutboxID {
		return EvidenceCheckpointDelivered, false, nil
	}
	var status, deliveredAt string
	err = db.QueryRowContext(ctx, "SELECT status,COALESCE(delivered_at,'') FROM outbox WHERE id=?", state.OutboxID).Scan(&status, &deliveredAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return EvidenceCheckpointUnknown, false, nil
	case err != nil:
		return "", false, fmt.Errorf("read evidence checkpoint delivery: %w", err)
	case status == "delivered":
		if _, err := time.Parse(time.RFC3339Nano, deliveredAt); err != nil {
			return "", false, fmt.Errorf("parse evidence checkpoint delivery time: %w", err)
		}
		state.Delivered = ledgerCheckpointDelivery{Sequence: state.Sequence, OutboxID: state.OutboxID, At: deliveredAt}
		return EvidenceCheckpointDelivered, true, nil
	case status == "dead":
		return EvidenceCheckpointFailed, false, nil
	default:
		return EvidenceCheckpointPending, false, nil
	}
}

// checkAnchor verifies that the ledger still holds the entry of the last
// checkpoint. A missing or changed entry is a checkpointAnchorError.
func (state ledgerCheckpointState) checkAnchor(ctx context.Context, db rowQueryer) error {
	if state.Sequence == 0 {
		return nil
	}
	var anchored string
	err := db.QueryRowContext(ctx, "SELECT entry_hash FROM evidence_ledger WHERE sequence=?", state.Sequence).Scan(&anchored)
	if errors.Is(err, sql.ErrNoRows) {
		return checkpointAnchorError(fmt.Sprintf("evidence ledger no longer contains the last checkpoint sequence %d", state.Sequence))
	}
	if err != nil {
		return err
	}
	if anchored != state.Head {
		return checkpointAnchorError(fmt.Sprintf("evidence ledger head at checkpoint sequence %d changed since it was anchored", state.Sequence))
	}
	return nil
}

// movedTo reports whether the operator has chosen another destination since the
// last checkpoint. It is false for a state written before v0.21.0, which does
// not name its destination.
func (state ledgerCheckpointState) movedTo(destinationID int64) bool {
	return state.DestinationID != 0 && state.DestinationID != destinationID
}

// waited reports whether at least interval has passed since the last checkpoint
// was enqueued. A clock that moved backwards makes the elapsed time negative;
// the checkpoint is then due, and the new schedule time corrects it.
func (state ledgerCheckpointState) waited(now time.Time, interval time.Duration) (bool, error) {
	if state.SentAt == "" {
		return true, nil
	}
	sentAt, err := time.Parse(time.RFC3339Nano, state.SentAt)
	if err != nil {
		return false, fmt.Errorf("parse evidence checkpoint time: %w", err)
	}
	elapsed := now.Sub(sentAt)
	return elapsed < 0 || elapsed >= interval, nil
}

// EvidenceCheckpointHealth is the checkpoint state that metrics, doctor, and
// the web interface report.
type EvidenceCheckpointHealth struct {
	State EvidenceCheckpointState
	// DestinationID is the chosen destination, or zero when checkpoints are off.
	DestinationID int64
	// DeliveredSequence and DeliveredAt describe the newest checkpoint known to
	// have been delivered. Both are zero when there is none.
	DeliveredSequence int64
	DeliveredAt       time.Time
}

// EvidenceCheckpointStatus describes the checkpoint configuration for
// operators: the chosen destination, the last checkpoint sent, and the active
// destinations an operator can choose from.
type EvidenceCheckpointStatus struct {
	// DestinationID is zero when checkpoints are off.
	DestinationID int64
	// LastSequence and LastHead describe the last checkpoint; LastSequence is
	// zero when none has been sent.
	LastSequence int64
	LastHead     string
	LastSentAt   time.Time
	// LastDelivery is the delivery outcome of the last checkpoint. It is empty
	// when none has been sent.
	LastDelivery EvidenceCheckpointState
	// RepeatDays is the repeat interval of an idle ledger; zero means off.
	RepeatDays int
	Health     EvidenceCheckpointHealth
	// Destinations lists the active destinations, oldest first. Service URLs
	// are not included in the status output.
	Destinations []NotificationDestination
}

// ledgerCheckpointStatement is the exact text a checkpoint signature covers.
// It names the domain and version, then the sequence, head, recorded time, and
// key ID, one per line with no trailing newline, so an auditor can rebuild it
// from the notification and check the signature with the instance public key.
func ledgerCheckpointStatement(sequence int64, head string, recordedAt time.Time, keyID string) []byte {
	return []byte(evidenceCheckpointDomain + strconv.FormatInt(sequence, 10) + "\n" + head + "\n" + recordedAt.UTC().Format(time.RFC3339) + "\n" + keyID)
}

// VerifyLedgerCheckpoint checks a checkpoint's signature against a trusted
// Ed25519 public key, normally the one printed by `tailstate evidence
// public-key`.
func VerifyLedgerCheckpoint(checkpoint LedgerCheckpoint, trustedPublic []byte) error {
	if len(trustedPublic) != ed25519.PublicKeySize {
		return errors.New("trusted evidence public key must be 32 bytes")
	}
	if checkpoint.KeyID != evidenceKeyID(trustedPublic) {
		return errors.New("checkpoint key ID does not match the trusted public key")
	}
	signature, err := decodeKeyMaterial(checkpoint.Signature, ed25519.SignatureSize)
	if err != nil {
		return fmt.Errorf("decode checkpoint signature: %w", err)
	}
	statement := ledgerCheckpointStatement(checkpoint.Sequence, checkpoint.Head, checkpoint.RecordedAt, checkpoint.KeyID)
	if !ed25519.Verify(ed25519.PublicKey(trustedPublic), statement, signature) {
		return errors.New("checkpoint signature verification failed")
	}
	return nil
}

// NormalizeLedgerHead returns a ledger head in the canonical form the ledger
// stores: 64 lowercase hexadecimal characters.
func NormalizeLedgerHead(value string) (string, error) {
	head := strings.ToLower(strings.TrimSpace(value))
	if len(head) != sha256.Size*2 {
		return "", errors.New("ledger head must be 64 hexadecimal characters")
	}
	if _, err := hex.DecodeString(head); err != nil {
		return "", errors.New("ledger head must be 64 hexadecimal characters")
	}
	return head, nil
}

// SetEvidenceCheckpointDestination chooses the enabled notification destination
// that receives signed ledger checkpoints. The schedule is not reset, so the
// new destination receives the current head once the interval since the last
// checkpoint has passed. A change of destination is recorded in the
// administrative audit trail in the same transaction.
func (s *Store) SetEvidenceCheckpointDestination(ctx context.Context, destinationID int64) error {
	if destinationID <= 0 {
		return errors.New("notification destination ID must be positive")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var enabled int
	if err := tx.QueryRowContext(ctx, "SELECT enabled FROM notification_destinations WHERE id=? AND deleted_at IS NULL", destinationID).Scan(&enabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("notification destination not found")
		}
		return err
	}
	if enabled != 1 {
		return ErrDestinationDisabled
	}
	current, err := readCheckpointDestination(ctx, tx)
	if err != nil && !errors.Is(err, errCheckpointDestinationInvalid) {
		return err
	}
	if current == destinationID {
		return nil
	}
	if err := writeCheckpointMeta(ctx, tx, evidenceCheckpointDestinationMeta, strconv.FormatInt(destinationID, 10)); err != nil {
		return fmt.Errorf("store evidence checkpoint destination: %w", err)
	}
	return commitCheckpointAudit(ctx, tx, AuditCheckpointDestinationChosen, destinationID)
}

// ClearEvidenceCheckpointDestination turns ledger checkpoints off and records
// that in the administrative audit trail in the same transaction. The last
// checkpoint is kept, so re-enabling checkpoints does not resend it.
func (s *Store) ClearEvidenceCheckpointDestination(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := readCheckpointDestination(ctx, tx)
	if err != nil && !errors.Is(err, errCheckpointDestinationInvalid) {
		return err
	}
	if err == nil && current == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM meta WHERE key=?", evidenceCheckpointDestinationMeta); err != nil {
		return fmt.Errorf("clear evidence checkpoint destination: %w", err)
	}
	return commitCheckpointAudit(ctx, tx, AuditCheckpointsTurnedOff, current)
}

// commitCheckpointAudit records a change of the checkpoint destination in tx and
// commits both. Only the command line changes that setting, so the record names
// it as the actor.
func commitCheckpointAudit(ctx context.Context, tx *sql.Tx, event string, destinationID int64) error {
	entry := AdminAuditEntry{Event: event, SessionRef: AuditActorCommandLine}
	if destinationID > 0 {
		entry.Target = "destination:" + strconv.FormatInt(destinationID, 10)
	}
	entry, err := insertAdminAuditTx(ctx, tx, entry)
	if err != nil {
		return fmt.Errorf("record evidence checkpoint change: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	logAdminAudit(entry)
	return nil
}

// SetEvidenceCheckpointRepeat makes TailState send the last checkpoint again,
// with a new recorded time and signature, when none has been sent for days days
// because the ledger is idle. Zero turns the repeat off, which is the default.
func (s *Store) SetEvidenceCheckpointRepeat(ctx context.Context, days int) error {
	if days < 0 || days > MaxEvidenceCheckpointRepeatDays {
		return fmt.Errorf("evidence checkpoint repeat must be between 0 and %d days", MaxEvidenceCheckpointRepeatDays)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := writeCheckpointMeta(ctx, tx, evidenceCheckpointRepeatMeta, strconv.Itoa(days)); err != nil {
		return fmt.Errorf("store evidence checkpoint repeat: %w", err)
	}
	return tx.Commit()
}

// ChangeEvidenceCheckpoints applies one change to the checkpoint settings of
// the existing database at path. It takes the maintenance lock shared, as admin
// reset does: a setting written while admin compact is replacing the file would
// be discarded by the rename, so the change fails with ErrMaintenanceBusy
// instead. Like OpenExisting, it never creates, migrates, or repairs the
// database, and it works while the service holds its lock.
func ChangeEvidenceCheckpoints(path string, box *secret.Box, change func(*Store) error) error {
	// Check for the database before the lock: taking the lock creates its file,
	// and a missing database must leave the data directory untouched.
	if err := requireDatabase(path); err != nil {
		return err
	}
	lock, err := LockMaintenanceShared(path)
	if err != nil {
		return err
	}
	defer lock.Release()
	st, err := OpenExisting(path, box)
	if err != nil {
		return err
	}
	defer st.Close()
	return change(st)
}

// EvidenceCheckpointStatus reports the checkpoint configuration and the last
// checkpoint. It reads through the read-only pool when the store has one.
func (s *Store) EvidenceCheckpointStatus(ctx context.Context) (EvidenceCheckpointStatus, error) {
	var status EvidenceCheckpointStatus
	var err error
	if status.DestinationID, err = readCheckpointDestination(ctx, s.readDB()); err != nil {
		return EvidenceCheckpointStatus{}, err
	}
	if status.RepeatDays, err = readCheckpointRepeat(ctx, s.readDB()); err != nil {
		return EvidenceCheckpointStatus{}, err
	}
	if status.Health, err = s.EvidenceCheckpointHealth(ctx); err != nil {
		return EvidenceCheckpointStatus{}, err
	}
	state, err := readLedgerCheckpointState(ctx, s.readDB())
	if err != nil {
		return EvidenceCheckpointStatus{}, err
	}
	status.LastSequence, status.LastHead = state.Sequence, state.Head
	if state.SentAt != "" {
		status.LastSentAt, err = time.Parse(time.RFC3339Nano, state.SentAt)
		if err != nil {
			return EvidenceCheckpointStatus{}, err
		}
	}
	if state.Sequence > 0 {
		status.LastDelivery, _, err = state.readDelivery(ctx, s.readDB())
		if err != nil {
			return EvidenceCheckpointStatus{}, err
		}
	}
	status.Destinations, err = s.ListDestinations(ctx)
	if err != nil {
		return EvidenceCheckpointStatus{}, err
	}
	return status, nil
}

// EvidenceCheckpointHealth reports the state of ledger checkpoints and the
// newest delivered one, with a few indexed reads through the read-only pool. An
// unreadable setting or checkpoint record is reported as a state rather than an
// error, so it cannot take the metrics endpoint or doctor down with it.
func (s *Store) EvidenceCheckpointHealth(ctx context.Context) (EvidenceCheckpointHealth, error) {
	db := s.readDB()
	destinationID, err := readCheckpointDestination(ctx, db)
	if errors.Is(err, errCheckpointDestinationInvalid) {
		return EvidenceCheckpointHealth{State: EvidenceCheckpointDestinationUnavailable}, nil
	}
	if err != nil {
		return EvidenceCheckpointHealth{}, err
	}
	health := EvidenceCheckpointHealth{State: EvidenceCheckpointOff, DestinationID: destinationID}
	state, err := readLedgerCheckpointState(ctx, db)
	if errors.Is(err, errCheckpointStateUnreadable) {
		if destinationID > 0 {
			health.State = EvidenceCheckpointIntegrityError
		}
		return health, nil
	}
	if err != nil {
		return EvidenceCheckpointHealth{}, err
	}
	delivery, _, err := state.readDelivery(ctx, db)
	if err != nil {
		return EvidenceCheckpointHealth{}, err
	}
	if state.Delivered.Sequence > 0 {
		health.DeliveredSequence = state.Delivered.Sequence
		if health.DeliveredAt, err = time.Parse(time.RFC3339Nano, state.Delivered.At); err != nil {
			return EvidenceCheckpointHealth{}, err
		}
	}
	if destinationID == 0 {
		return health, nil
	}
	var anchorErr checkpointAnchorError
	if err := state.checkAnchor(ctx, db); errors.As(err, &anchorErr) {
		health.State = EvidenceCheckpointIntegrityError
		return health, nil
	} else if err != nil {
		return EvidenceCheckpointHealth{}, err
	}
	err = checkCheckpointDestination(ctx, db, destinationID)
	switch {
	case errors.Is(err, ErrEvidenceCheckpointDestinationUnavailable):
		health.State = EvidenceCheckpointDestinationUnavailable
	case err != nil:
		return EvidenceCheckpointHealth{}, err
	case state.Sequence == 0 || state.movedTo(destinationID):
		health.State = EvidenceCheckpointNoneSent
	default:
		health.State = delivery
	}
	return health, nil
}

// EnqueueLedgerCheckpointIfDue enqueues one signed checkpoint of the newest
// ledger entry to the chosen destination. It is due when at least interval has
// passed since the last checkpoint was enqueued and the ledger has advanced
// past it. On an idle ledger the same sequence is sent again only when its
// notification was dead-lettered, another destination was chosen since, or the
// optional repeat is due (see sendAgain). The checkpoint row and the updated
// schedule are written in one transaction, so a restart cannot send a
// checkpoint twice. The function reports whether it enqueued a checkpoint.
//
// Each call also records the delivery of the last checkpoint, because the
// notification itself is removed by retention.
//
// Before the schedule is compared, the entry at the last checkpoint's sequence
// must still carry the checkpointed head; a missing or changed entry is an
// integrity error, not a silent reset. The message callback runs inside the
// write transaction and must not call the store.
func (s *Store) EnqueueLedgerCheckpointIfDue(ctx context.Context, now time.Time, interval time.Duration, message func(LedgerCheckpoint) notify.Message) (bool, error) {
	if len(s.evidenceKey.private) != ed25519.PrivateKeySize {
		return false, errors.New("evidence signing key is unavailable")
	}
	now = now.UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	destinationID, err := readCheckpointDestination(ctx, tx)
	if err != nil || destinationID == 0 {
		return false, err
	}
	state, err := readLedgerCheckpointState(ctx, tx)
	if err != nil {
		return false, err
	}
	if err := state.checkAnchor(ctx, tx); err != nil {
		return false, err
	}
	delivery, recorded, err := state.readDelivery(ctx, tx)
	if err != nil {
		return false, err
	}
	if recorded {
		if err := writeLedgerCheckpointState(ctx, tx, state); err != nil {
			return false, err
		}
	}
	var sequence int64
	var head string
	err = tx.QueryRowContext(ctx, "SELECT sequence,entry_hash FROM evidence_ledger ORDER BY sequence DESC LIMIT 1").Scan(&sequence, &head)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	due, err := state.waited(now, interval)
	if err == nil && due && sequence <= state.Sequence {
		due, err = state.sendAgain(ctx, tx, delivery, destinationID, now)
	}
	if err != nil {
		return false, err
	}
	if !due {
		// The commit keeps the delivery recorded above.
		return false, tx.Commit()
	}
	if err := checkCheckpointDestination(ctx, tx, destinationID); err != nil {
		if recorded && errors.Is(err, ErrEvidenceCheckpointDestinationUnavailable) {
			// Nothing is sent for as long as the destination is unavailable, so
			// this may be the last call that still finds the notification.
			if commitErr := tx.Commit(); commitErr != nil {
				return false, commitErr
			}
		}
		return false, err
	}
	signature := base64.RawStdEncoding.EncodeToString(ed25519.Sign(s.evidenceKey.private, ledgerCheckpointStatement(sequence, head, now, s.evidenceKey.keyID)))
	checkpoint := LedgerCheckpoint{Sequence: sequence, Head: head, RecordedAt: now, KeyID: s.evidenceKey.keyID, Signature: signature}
	payloadFormat, payload, err := notify.EncodePayload(message(checkpoint))
	if err != nil {
		return false, err
	}
	stamp := formatTimestamp(now)
	// The row names one destination and carries no batch, so it is a system
	// notification: it bypasses routing and mute rules, and it is delivered
	// independently of every other destination.
	result, err := tx.ExecContext(ctx, "INSERT INTO outbox(batch_id,destination_id,payload,payload_format,status,next_attempt,first_attempt,created_at) VALUES(NULL,?,?,?,'pending',?,?,?)", destinationID, payload, payloadFormat, stamp, stamp, stamp)
	if err != nil {
		return false, fmt.Errorf("enqueue evidence checkpoint: %w", err)
	}
	outboxID, err := result.LastInsertId()
	if err != nil {
		return false, err
	}
	sent := ledgerCheckpointState{Sequence: sequence, Head: head, SentAt: stamp, DestinationID: destinationID, OutboxID: outboxID, Delivered: state.Delivered}
	if err := writeLedgerCheckpointState(ctx, tx, sent); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// sendAgain reports whether the last checkpoint must be sent again although the
// ledger has not advanced: its notification was dead-lettered, the operator has
// chosen another destination since, which it was not sent to, or the optional
// repeat is due. An unknown outcome alone is not a reason to resend, because
// the checkpoint may have arrived.
func (state ledgerCheckpointState) sendAgain(ctx context.Context, db rowQueryer, delivery EvidenceCheckpointState, destinationID int64, now time.Time) (bool, error) {
	if state.movedTo(destinationID) || delivery == EvidenceCheckpointFailed {
		return true, nil
	}
	if delivery == EvidenceCheckpointPending {
		return false, nil
	}
	days, err := readCheckpointRepeat(ctx, db)
	if err != nil || days == 0 {
		return false, err
	}
	return state.waited(now, time.Duration(days)*24*time.Hour)
}

// readCheckpointDestination returns the chosen destination, or zero when
// checkpoints are off.
func readCheckpointDestination(ctx context.Context, db rowQueryer) (int64, error) {
	var value string
	err := db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key=?", evidenceCheckpointDestinationMeta).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	id, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("%w %q", errCheckpointDestinationInvalid, value)
	}
	return id, nil
}

// checkCheckpointDestination returns ErrEvidenceCheckpointDestinationUnavailable
// when the chosen destination cannot receive a checkpoint.
func checkCheckpointDestination(ctx context.Context, db rowQueryer, destinationID int64) error {
	var enabled int
	err := db.QueryRowContext(ctx, "SELECT enabled FROM notification_destinations WHERE id=? AND deleted_at IS NULL", destinationID).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && enabled != 1) {
		return ErrEvidenceCheckpointDestinationUnavailable
	}
	return err
}

// readCheckpointRepeat returns the repeat interval in days, or zero when the
// repeat is off.
func readCheckpointRepeat(ctx context.Context, db rowQueryer) (int, error) {
	var value string
	err := db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key=?", evidenceCheckpointRepeatMeta).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	days, err := strconv.Atoi(value)
	if err != nil || days < 0 || days > MaxEvidenceCheckpointRepeatDays {
		return 0, fmt.Errorf("invalid evidence checkpoint repeat %q", value)
	}
	return days, nil
}

// readLedgerCheckpointState returns the stored schedule, or the zero state
// when no checkpoint has been sent. An unreadable value is an error: silently
// resetting it could resend a checkpoint.
func readLedgerCheckpointState(ctx context.Context, db rowQueryer) (ledgerCheckpointState, error) {
	var raw string
	err := db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key=?", evidenceCheckpointStateMeta).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ledgerCheckpointState{}, nil
	}
	if err != nil {
		return ledgerCheckpointState{}, err
	}
	var state ledgerCheckpointState
	if err := json.Unmarshal([]byte(raw), &state); err != nil || state.Sequence < 0 {
		return ledgerCheckpointState{}, errCheckpointStateUnreadable
	}
	if state.SentAt != "" {
		if _, err := time.Parse(time.RFC3339Nano, state.SentAt); err != nil {
			return ledgerCheckpointState{}, errCheckpointStateUnreadable
		}
	}
	if state.Delivered.Sequence > 0 {
		if _, err := time.Parse(time.RFC3339Nano, state.Delivered.At); err != nil {
			return ledgerCheckpointState{}, errCheckpointStateUnreadable
		}
	}
	return state, nil
}

// writeCheckpointMeta stores one checkpoint setting or record.
func writeCheckpointMeta(ctx context.Context, tx *sql.Tx, key, value string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func writeLedgerCheckpointState(ctx context.Context, tx *sql.Tx, state ledgerCheckpointState) error {
	encoded, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := writeCheckpointMeta(ctx, tx, evidenceCheckpointStateMeta, string(encoded)); err != nil {
		return fmt.Errorf("record evidence checkpoint: %w", err)
	}
	return nil
}
