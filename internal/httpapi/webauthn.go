package httpapi

import (
	"errors"
	"net/http"

	"github.com/RogerBergling/remote/internal/auth"
)

type bootstrapBeginRequest struct {
	Token       string `json:"token"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

type loginBeginRequest struct {
	Username string `json:"username"`
}

func (s *Server) handleBootstrapBegin(w http.ResponseWriter, r *http.Request) {
	if !s.checkOrigin(r, s.cfg.AdminOrigins) {
		writeError(w, http.StatusForbidden, "bad_origin", "Request origin is not allowed.")
		return
	}
	var req bootstrapBeginRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Expected a JSON body.")
		return
	}
	creation, challengeID, err := s.auth.BeginBootstrap(req.Token, req.Username, req.DisplayName, r)
	if err != nil {
		if errors.Is(err, auth.ErrBootstrapUnavailable) {
			writeError(w, http.StatusConflict, "bootstrap_unavailable", "Setup is already complete or the token is invalid.")
			return
		}
		s.logger.Warn("bootstrap begin", "error", err)
		writeError(w, http.StatusBadRequest, "invalid", "Could not start passkey registration.")
		return
	}
	s.setChallengeCookie(w, challengeID)
	writeJSON(w, http.StatusOK, creation)
}

func (s *Server) handleBootstrapFinish(w http.ResponseWriter, r *http.Request) {
	if !s.checkOrigin(r, s.cfg.AdminOrigins) {
		writeError(w, http.StatusForbidden, "bad_origin", "Request origin is not allowed.")
		return
	}
	challengeID := s.readCookie(r, "remote_chal")
	if challengeID == "" {
		writeError(w, http.StatusBadRequest, "missing_challenge", "No pending registration.")
		return
	}
	s.clearChallengeCookie(w)
	sess, err := s.auth.FinishBootstrap(challengeID, r, s.ipHash(r), s.uaHash(r))
	if err != nil {
		s.logger.Warn("bootstrap finish", "error", err)
		writeError(w, http.StatusBadRequest, "bootstrap_failed", "Could not complete passkey registration.")
		return
	}
	s.setSessionCookie(w, sess.RawToken)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.checkOrigin(r, s.cfg.AdminOrigins) {
		writeError(w, http.StatusForbidden, "bad_origin", "Request origin is not allowed.")
		return
	}
	var req loginBeginRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Expected a JSON body.")
		return
	}
	assertion, challengeID, err := s.auth.BeginLogin(req.Username, r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_login", "Username or passkey not recognized.")
		return
	}
	s.setChallengeCookie(w, challengeID)
	writeJSON(w, http.StatusOK, assertion)
}

func (s *Server) handleLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !s.checkOrigin(r, s.cfg.AdminOrigins) {
		writeError(w, http.StatusForbidden, "bad_origin", "Request origin is not allowed.")
		return
	}
	challengeID := s.readCookie(r, "remote_chal")
	if challengeID == "" {
		writeError(w, http.StatusBadRequest, "missing_challenge", "No pending login.")
		return
	}
	s.clearChallengeCookie(w)
	sess, err := s.auth.FinishLogin(challengeID, r, s.ipHash(r), s.uaHash(r))
	if err != nil {
		s.logger.Warn("login finish", "error", err)
		writeError(w, http.StatusUnauthorized, "invalid_login", "Passkey verification failed.")
		return
	}
	s.setSessionCookie(w, sess.RawToken)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleStepUpBegin(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	assertion, challengeID, err := s.auth.BeginStepUp(sess, r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Could not start verification.")
		return
	}
	s.setChallengeCookie(w, challengeID)
	writeJSON(w, http.StatusOK, assertion)
}

func (s *Server) handleStepUpFinish(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	challengeID := s.readCookie(r, "remote_chal")
	if challengeID == "" {
		writeError(w, http.StatusBadRequest, "missing_challenge", "No pending verification.")
		return
	}
	s.clearChallengeCookie(w)
	if err := s.auth.FinishStepUp(challengeID, r); err != nil {
		s.logger.Warn("step-up finish", "error", err)
		writeError(w, http.StatusUnauthorized, "step_up_failed", "Verification failed.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePasskeyBegin(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	creation, challengeID, err := s.auth.BeginAddPasskey(sess, r)
	if err != nil {
		if errors.Is(err, auth.ErrStepUpRequired) {
			writeError(w, http.StatusForbidden, "step_up_required", "Verify with a passkey before adding another.")
			return
		}
		writeError(w, http.StatusUnauthorized, "unauthorized", "Could not start passkey registration.")
		return
	}
	s.setChallengeCookie(w, challengeID)
	writeJSON(w, http.StatusOK, creation)
}

func (s *Server) handlePasskeyFinish(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	challengeID := s.readCookie(r, "remote_chal")
	if challengeID == "" {
		writeError(w, http.StatusBadRequest, "missing_challenge", "No pending registration.")
		return
	}
	s.clearChallengeCookie(w)
	if err := s.auth.FinishAddPasskey(challengeID, r); err != nil {
		s.logger.Warn("passkey finish", "error", err)
		writeError(w, http.StatusBadRequest, "passkey_failed", "Could not add the passkey.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
