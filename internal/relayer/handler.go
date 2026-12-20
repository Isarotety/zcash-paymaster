package relayer

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"zcash-paymaster/internal/mempool"
	"zcash-paymaster/internal/notepool"
	"zcash-paymaster/pkg/pczt"
)

const maxRequestBodyBytes int64 = 1 << 20 // 1 MiB

var (
	errEmptyBody    = errors.New("request body must not be empty")
	errNullBody     = errors.New("request body must not be null")
	errTrailingJSON = errors.New("request body must contain a single JSON value")
)

// SponsorRequest is the JSON request body for POST /api/v1/sponsor.
type SponsorRequest struct {
	QuoteID string     `json:"quote_id"`
	PCZT    *pczt.PCZT `json:"pczt"`
}

// SponsorResponse is the JSON response body for POST /api/v1/sponsor.
type SponsorResponse struct {
	PCZT *pczt.PCZT `json:"pczt"`
}

// SubmitRequest is the JSON request body for POST /api/v1/submit.
type SubmitRequest struct {
	PCZT *pczt.PCZT `json:"pczt"`
}

// SubmitResponse is the JSON response body for POST /api/v1/submit.
type SubmitResponse struct {
	TxID        string                 `json:"tx_id"`
	Transaction *pczt.FinalTransaction `json:"transaction"`
}

// ErrorResponse is the structured JSON error payload returned by all endpoints.
type ErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// NewHandler constructs a standard net/http Handler exposing the relayer API:
//   - GET  /api/v1/quote
//   - POST /api/v1/sponsor
//   - POST /api/v1/submit
//   - POST /api/v1/pczt/sponsor (optional librustzcash PCZT sidecar)
//   - POST /api/v1/pczt/submit  (optional librustzcash PCZT sidecar)
//   - GET  /health
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	h := &handler{svc: svc}

	mux.HandleFunc("GET /api/v1/quote", h.handleQuote)
	mux.HandleFunc("POST /api/v1/sponsor", h.handleSponsor)
	mux.HandleFunc("POST /api/v1/submit", h.handleSubmit)
	mux.HandleFunc("POST /api/v1/pczt/sponsor", h.handleRealPCZTSponsor)
	mux.HandleFunc("POST /api/v1/pczt/submit", h.handleRealPCZTSubmit)
	mux.HandleFunc("GET /health", h.handleHealth)

	return mux
}

type handler struct {
	svc *Service
}

func (h *handler) handleQuote(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeJSON(w, http.StatusServiceUnavailable, ErrorResponse{
			Error: "service unavailable",
			Code:  "service_unavailable",
		})
		return
	}

	query := r.URL.Query()
	asset := strings.TrimSpace(query.Get("asset"))
	if asset == "" {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{
			Error: "missing required query parameter: asset",
			Code:  "invalid_request",
		})
		return
	}

	actionsRaw := strings.TrimSpace(query.Get("actions"))
	if actionsRaw == "" {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{
			Error: "missing required query parameter: actions",
			Code:  "invalid_request",
		})
		return
	}

	actions, err := strconv.Atoi(actionsRaw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{
			Error: "invalid query parameter: actions must be an integer",
			Code:  "invalid_actions",
		})
		return
	}

	quote, err := h.svc.GetQuote(pczt.AssetID(asset), actions)
	if err != nil {
		writeError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, quote)
}

func (h *handler) handleSponsor(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeJSON(w, http.StatusServiceUnavailable, ErrorResponse{
			Error: "service unavailable",
			Code:  "service_unavailable",
		})
		return
	}

	var req SponsorRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}

	sponsored, err := h.svc.Sponsor(req.QuoteID, req.PCZT)
	if err != nil {
		writeError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, SponsorResponse{PCZT: sponsored})
}

func (h *handler) handleSubmit(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeJSON(w, http.StatusServiceUnavailable, ErrorResponse{
			Error: "service unavailable",
			Code:  "service_unavailable",
		})
		return
	}

	var req SubmitRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}

	finalTx, err := h.svc.Submit(req.PCZT)
	if err != nil {
		writeError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, SubmitResponse{
		TxID:        finalTx.TxID,
		Transaction: finalTx,
	})
}

func (h *handler) handleRealPCZTSponsor(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeJSON(w, http.StatusServiceUnavailable, ErrorResponse{
			Error: "service unavailable",
			Code:  "service_unavailable",
		})
		return
	}

	var req RealPCZTSponsorRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}

	resp, err := h.svc.SponsorRealPCZT(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *handler) handleRealPCZTSubmit(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeJSON(w, http.StatusServiceUnavailable, ErrorResponse{
			Error: "service unavailable",
			Code:  "service_unavailable",
		})
		return
	}

	var req RealPCZTSubmitRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}

	resp, err := h.svc.SubmitRealPCZT(r.Context(), req)
	if err != nil {
		writeError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeJSON(w, http.StatusServiceUnavailable, ErrorResponse{
			Error: "service unavailable",
			Code:  "service_unavailable",
		})
		return
	}

	writeJSON(w, http.StatusOK, h.svc.Health())
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return errEmptyBody
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)

	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errEmptyBody
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return errNullBody
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return errEmptyBody
		}
		return err
	}

	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errTrailingJSON
		}
		return err
	}

	return nil
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		writeJSON(w, http.StatusRequestEntityTooLarge, ErrorResponse{
			Error: "request body exceeds maximum allowed size",
			Code:  "payload_too_large",
		})
		return
	}

	writeJSON(w, http.StatusBadRequest, ErrorResponse{
		Error: "invalid JSON request body",
		Code:  "invalid_json",
	})
}

func writeError(w http.ResponseWriter, err error) {
	status, code, msg := mapError(err)
	writeJSON(w, status, ErrorResponse{
		Error: msg,
		Code:  code,
	})
}

func mapError(err error) (int, string, string) {
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		return http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds maximum allowed size"
	}

	switch {
	// 500 Internal Server Error — check internal failures FIRST so wrapped
	// relayer-side crypto/config errors are never misclassified as 4xx.
	case errors.Is(err, ErrInternal), errors.Is(err, ErrInvalidConfig):
		return http.StatusInternalServerError, "internal_error", "internal server error"

	// 404 Not Found
	case errors.Is(err, ErrQuoteNotFound):
		return http.StatusNotFound, "quote_not_found", "quote not found"
	case errors.Is(err, ErrSessionNotFound):
		return http.StatusNotFound, "session_not_found", "sponsorship session not found"

	// 409 Conflict
	case errors.Is(err, ErrQuoteUsed):
		return http.StatusConflict, "quote_used", "quote has already been used"
	case errors.Is(err, ErrSessionAlreadySubmitted):
		return http.StatusConflict, "session_already_submitted", "sponsorship session has already been submitted"
	case errors.Is(err, ErrSessionInFlight):
		return http.StatusConflict, "session_in_flight", "sponsorship session is already being processed"
	case errors.Is(err, ErrDuplicateSession):
		return http.StatusConflict, "duplicate_session", "duplicate sponsorship session"
	case errors.Is(err, mempool.ErrDoubleSpend):
		return http.StatusConflict, "double_spend", "double spend detected"
	case errors.Is(err, mempool.ErrDuplicateTx):
		return http.StatusConflict, "duplicate_tx", "duplicate transaction"

	// 410 Gone
	case errors.Is(err, ErrQuoteExpired):
		return http.StatusGone, "quote_expired", "quote has expired"
	case errors.Is(err, ErrSessionExpired):
		return http.StatusGone, "session_expired", "sponsorship session has expired"
	case errors.Is(err, notepool.ErrLeaseExpired):
		return http.StatusGone, "lease_expired", "sponsorship lease has expired"

	// 429 Too Many Requests
	case errors.Is(err, ErrTooManyQuotes):
		return http.StatusTooManyRequests, "too_many_quotes", "too many active quotes; please retry later"

	// 501 Not Implemented
	case errors.Is(err, ErrBridgeNotConfigured):
		return http.StatusNotImplemented, "bridge_not_configured", "rust PCZT bridge is not enabled on this relayer"

	// 503 Service Unavailable
	case errors.Is(err, notepool.ErrPoolExhausted):
		return http.StatusServiceUnavailable, "pool_exhausted", "relayer note pool temporarily exhausted"

	// 400 Bad Request (domain & protocol validation errors)
	case errors.Is(err, ErrUnsupportedAsset):
		return http.StatusBadRequest, "unsupported_asset", "unsupported payment asset"
	case errors.Is(err, ErrInvalidActions):
		return http.StatusBadRequest, "invalid_actions", "invalid client action count"
	case errors.Is(err, ErrQuoteMismatch):
		return http.StatusBadRequest, "quote_mismatch", "quote does not match request parameters"
	case errors.Is(err, ErrInvalidPCZT):
		return http.StatusBadRequest, "invalid_pczt", "invalid PCZT"
	case errors.Is(err, ErrInsufficientPayment):
		return http.StatusBadRequest, "insufficient_payment", "insufficient ZSA payment to relayer"
	case errors.Is(err, ErrTamperedPCZT):
		return http.StatusBadRequest, "tampered_pczt", "PCZT does not match sponsored snapshot"
	case errors.Is(err, ErrClientNotSigned):
		return http.StatusBadRequest, "client_not_signed", "client spends must be proved and signed"
	case errors.Is(err, ErrInvalidClientAuth):
		return http.StatusBadRequest, "invalid_client_auth", "invalid client proof or signature"
	case errors.Is(err, mempool.ErrInvalidTransaction):
		return http.StatusBadRequest, "invalid_transaction", "invalid transaction"
	case isPCZTValidationError(err):
		return http.StatusBadRequest, "invalid_pczt", "invalid PCZT"

	// 500 Internal Server Error — never leak raw internal error strings.
	default:
		return http.StatusInternalServerError, "internal_error", "internal server error"
	}
}

func isPCZTValidationError(err error) bool {
	return errors.Is(err, pczt.ErrEmptyID) ||
		errors.Is(err, pczt.ErrInvalidVersion) ||
		errors.Is(err, pczt.ErrInvalidAssetID) ||
		errors.Is(err, pczt.ErrInvalidAmount) ||
		errors.Is(err, pczt.ErrInvalidSpend) ||
		errors.Is(err, pczt.ErrInvalidOutput) ||
		errors.Is(err, pczt.ErrInvalidAction) ||
		errors.Is(err, pczt.ErrUnexpectedWitness) ||
		errors.Is(err, pczt.ErrInvalidState) ||
		errors.Is(err, pczt.ErrUnauthorizedRole) ||
		errors.Is(err, pczt.ErrInvalidStateTransition) ||
		errors.Is(err, pczt.ErrIOAlreadyFinalized) ||
		errors.Is(err, pczt.ErrNoActions) ||
		errors.Is(err, pczt.ErrNoSpends) ||
		errors.Is(err, pczt.ErrActionOutOfRange) ||
		errors.Is(err, pczt.ErrNoSpendInAction) ||
		errors.Is(err, pczt.ErrAlreadySigned) ||
		errors.Is(err, pczt.ErrIncompleteSignatures) ||
		errors.Is(err, pczt.ErrInvalidSighash) ||
		errors.Is(err, pczt.ErrInvalidProof) ||
		errors.Is(err, pczt.ErrInvalidSignature) ||
		errors.Is(err, pczt.ErrInvalidBindingSig) ||
		errors.Is(err, pczt.ErrInvalidKey) ||
		errors.Is(err, pczt.ErrInvalidTransaction) ||
		errors.Is(err, pczt.ErrBalanceMismatch) ||
		errors.Is(err, pczt.ErrInsufficientFee) ||
		errors.Is(err, pczt.ErrDuplicateNullifier) ||
		errors.Is(err, pczt.ErrAmountOverflow)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"internal server error","code":"internal_error"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
