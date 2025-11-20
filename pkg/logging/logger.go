package logging

import (
	"os"
	"time"

	"github.com/sirupsen/logrus"
)

var Logger *logrus.Logger

func InitLogger() {
	Logger = logrus.New()

	// Настройка формата JSON для структурированного логирования
	Logger.SetFormatter(&logrus.JSONFormatter{
		TimestampFormat: time.RFC3339,
	})

	Logger.SetOutput(os.Stdout)
	Logger.SetLevel(logrus.InfoLevel)
}

// LogRequest логирует HTTP запросы
func LogRequest(method, path, status string, duration time.Duration, userID int) {
	Logger.WithFields(logrus.Fields{
		"method":   method,
		"path":     path,
		"status":   status,
		"duration": duration.Milliseconds(),
		"user_id":  userID,
		"type":     "http_request",
	}).Info("HTTP request processed")
}

// LogSecurityEvent логирует события безопасности
func LogSecurityEvent(eventType, username, ip string, success bool) {
	Logger.WithFields(logrus.Fields{
		"event_type": eventType,
		"username":   username,
		"ip":         ip,
		"success":    success,
		"type":       "security_event",
	}).Warn("Security event occurred")
}
