package middleware

import (
	"ass4/internal/auth"
	"ass4/pkg/logging"
	"context"
	"net/http"
	"time"

	"github.com/gorilla/csrf"
)

// AuthMiddleware проверяет аутентификацию
func AuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims := auth.GetUserFromRequest(r)
		if claims == nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			logging.LogSecurityEvent("auth_failure", "unknown", r.RemoteAddr, false)
			return
		}

		// Добавляем пользователя в контекст
		ctx := context.WithValue(r.Context(), "user", claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RBACMiddleware проверяет роли
func RBACMiddleware(roles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, ok := r.Context().Value("user").(*auth.Claims)
			if !ok {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}

			hasRole := false
			for _, role := range roles {
				if user.Role == role {
					hasRole = true
					break
				}
			}

			if !hasRole {
				http.Error(w, "Forbidden", http.StatusForbidden)
				logging.LogSecurityEvent("access_denied", user.Username, r.RemoteAddr, false)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// SecurityHeadersMiddleware добавляет security headers
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("X-XSS-Protection", "1; mode=block")

		next.ServeHTTP(w, r)
	})
}

// LoggingMiddleware логирует запросы
func LoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		rw := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(rw, r)

		duration := time.Since(start)
		userID := 0

		if user, ok := r.Context().Value("user").(*auth.Claims); ok {
			userID = user.UserID
		}

		logging.LogRequest(r.Method, r.URL.Path,
			http.StatusText(rw.statusCode), duration, userID)
	})
}

// CSRFMiddleware настраивает CSRF защиту
func CSRFMiddleware(key string) func(http.Handler) http.Handler {
	return csrf.Protect(
		[]byte(key),
		csrf.Secure(false), // false для разработки, true для production
		csrf.ErrorHandler(http.HandlerFunc(csrfErrorHandler)),
	)
}

func csrfErrorHandler(w http.ResponseWriter, r *http.Request) {
	logging.LogSecurityEvent("csrf_attack", "unknown", r.RemoteAddr, false)
	http.Error(w, "CSRF token validation failed", http.StatusForbidden)
}

type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}
