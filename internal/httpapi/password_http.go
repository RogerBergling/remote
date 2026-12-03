package httpapi

import (
	"errors"
	"net/http"

	"github.com/RogerBergling/remote/internal/auth"
)

type bootstrapPasswordRequest struct {
	Token       string `json:"token"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Password    string `json:"password"`
}

type passwordLoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type passwordStepUpRequest struct {
	Password string `json:"password"`
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func (s *Server) handleBootstrapPassword(w http.ResponseWriter, r *http.Request) {
	if !s.checkOrigin(r, s.cfg.AdminOrigins) {
		writeError(w, http.StatusForbidden, "bad_origin", "Request origin is not allowed.")
		return
	}
	var req bootstrapPasswordRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Expected a JSON body.")
		return
	}
	sess, err := s.auth.BootstrapPassword(req.Token, req.Username, req.DisplayName, req.Password)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrBootstrapUnavailable):
			writeError(w, http.StatusConflict, "bootstrap_unavailable", "Setup is already complete or the token is invalid.")
		case errors.Is(err, auth.ErrPasswordPolicy):
			writeError(w, http.StatusBadRequest, "password_policy", err.Error())
		default:
			s.logger.Warn("password bootstrap", "error", err)
			writeError(w, http.StatusBadRequest, "invalid", "Could not complete setup.")
		}
		return
	}
	s.setSessionCookie(w, sess.RawToken)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePasswordLogin(w http.ResponseWriter, r *http.Request) {
	if !s.checkOrigin(r, s.cfg.AdminOrigins) {
		writeError(w, http.StatusForbidden, "bad_origin", "Request origin is not allowed.")
		return
	}
	var req passwordLoginRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Expected a JSON body.")
		return
	}
	sess, err := s.auth.PasswordLogin(req.Username, req.Password, s.ipHash(r), s.uaHash(r))
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many failed attempts. Wait and try again.")
		case errors.Is(err, auth.ErrInvalidLogin):
			writeError(w, http.StatusUnauthorized, "invalid_login", "Username or password is incorrect.")
		default:
			s.logger.Error("password login", "error", err)
			writeError(w, http.StatusInternalServerError, "internal", "Could not sign in.")
		}
		return
	}
	s.setSessionCookie(w, sess.RawToken)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePasswordStepUp(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	var req passwordStepUpRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Expected a JSON body.")
		return
	}
	err := s.auth.PasswordStepUp(sess, req.Password, s.ipHash(r))
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many failed attempts. Wait and try again.")
		case errors.Is(err, auth.ErrInvalidLogin):
			writeError(w, http.StatusUnauthorized, "invalid_login", "Password is incorrect.")
		default:
			s.logger.Error("password step-up", "error", err)
			writeError(w, http.StatusInternalServerError, "internal", "Could not verify.")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	var req changePasswordRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Expected a JSON body.")
		return
	}
	err := s.auth.ChangePassword(sess, req.CurrentPassword, req.NewPassword)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrPasswordPolicy):
			writeError(w, http.StatusBadRequest, "password_policy", err.Error())
		case errors.Is(err, auth.ErrInvalidLogin):
			writeError(w, http.StatusBadRequest, "invalid_password", "Current password is incorrect.")
		default:
			s.logger.Error("change password", "error", err)
			writeError(w, http.StatusInternalServerError, "internal", "Could not change the password.")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
