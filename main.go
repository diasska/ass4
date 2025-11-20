package main

import (
	"ass4/internal/auth"
	"ass4/internal/handlers"
	"ass4/internal/middleware"
	"ass4/internal/models"
	"ass4/internal/storage"
	"ass4/pkg/logging"
	"ass4/pkg/metrics"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gorilla/csrf"
	"github.com/gorilla/mux"
)

func main() {
	// Инициализация логирования
	logging.InitLogger()
	logging.Logger.Info("Starting Task Manager application...")

	// Генерация CSRF ключа
	csrfKey, err := auth.GenerateCSRFKey()
	if err != nil {
		logging.Logger.Fatal("Failed to generate CSRF key: ", err)
	}

	// Инициализация аутентификации
	auth.InitAuth("your-secret-key-here")

	// Инициализация хранилища
	storage := storage.NewMemoryStorage()

	// Создание тестового пользователя
	createTestUser(storage)

	// Инициализация обработчиков
	handlers := handlers.NewHandlers(storage)

	// Настройка маршрутизатора
	router := mux.NewRouter()

	// Middleware
	router.Use(metrics.MetricsMiddleware)
	router.Use(middleware.LoggingMiddleware)
	router.Use(middleware.SecurityHeadersMiddleware)
	// Для HTTP отключаем Secure флаг в CSRF
	router.Use(csrf.Protect([]byte(csrfKey), csrf.Secure(false)))

	// Публичные маршруты
	public := router.PathPrefix("/api/v1").Subrouter()
	public.HandleFunc("/register", handlers.RegisterUser).Methods("POST")
	public.HandleFunc("/login", handlers.Login).Methods("POST")

	// Защищенные маршруты
	protected := router.PathPrefix("/api/v1").Subrouter()
	protected.Use(middleware.AuthMiddleware)

	protected.HandleFunc("/tasks", handlers.GetTasks).Methods("GET")
	protected.HandleFunc("/tasks", handlers.CreateTask).Methods("POST")
	protected.HandleFunc("/tasks/{id}", handlers.UpdateTask).Methods("PUT")
	protected.HandleFunc("/tasks/{id}", handlers.DeleteTask).Methods("DELETE")

	// Админские маршруты
	admin := router.PathPrefix("/api/v1/admin").Subrouter()
	admin.Use(middleware.AuthMiddleware)
	admin.Use(middleware.RBACMiddleware("admin"))
	admin.HandleFunc("/tasks", handlers.GetAllTasks).Methods("GET")

	// Метрики Prometheus
	router.Handle("/metrics", metrics.MetricsHandler())

	// Health check
	router.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "healthy"})
	}).Methods("GET")

	// Настройка HTTP сервера (без TLS)
	server := &http.Server{
		Addr:         ":8080",
		Handler:      router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Graceful shutdown
	go func() {
		logging.Logger.Infof("Server starting on http://localhost%s", server.Addr)

		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logging.Logger.Fatal("Server failed to start: ", err)
		}
	}()

	// Ожидание сигнала для graceful shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	logging.Logger.Info("Shutting down server...")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		logging.Logger.Fatal("Server forced to shutdown: ", err)
	}

	logging.Logger.Info("Server exited properly")
}

func createTestUser(storage storage.Storage) {
	user := &models.User{
		Username: "admin",
		Email:    "admin@taskmanager.com",
		Password: "admin123",
		Role:     "admin",
	}

	user.HashPassword()
	storage.CreateUser(user)

	logging.Logger.Info("Test user created: admin/admin123")
}
