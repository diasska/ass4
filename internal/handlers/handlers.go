package handlers

import (
	"ass4/internal/auth"
	"ass4/internal/models"
	"ass4/internal/storage"
	"ass4/pkg/logging"
	"ass4/pkg/metrics"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/gorilla/mux"
	"github.com/sirupsen/logrus"
)

type Handlers struct {
	storage storage.Storage
}

func NewHandlers(storage storage.Storage) *Handlers {
	return &Handlers{storage: storage}
}

// RegisterUser регистрирует нового пользователя
func (h *Handlers) RegisterUser(w http.ResponseWriter, r *http.Request) {
	var user models.User
	if err := json.NewDecoder(r.Body).Decode(&user); err != nil {
		h.handleError(w, r, "Invalid request body", http.StatusBadRequest, err)
		return
	}

	// Валидация входных данных
	if err := models.Validate.Struct(user); err != nil {
		h.handleError(w, r, "Validation failed", http.StatusBadRequest, err)
		return
	}

	// Проверяем, не существует ли уже пользователь
	existingUser, err := h.storage.GetUserByUsername(user.Username)
	if err != nil {
		h.handleError(w, r, "Failed to check user existence", http.StatusInternalServerError, err)
		return
	}
	if existingUser != nil {
		h.handleError(w, r, "User already exists", http.StatusBadRequest, nil)
		return
	}

	// Хеширование пароля
	if err := user.HashPassword(); err != nil {
		h.handleError(w, r, "Failed to hash password", http.StatusInternalServerError, err)
		return
	}

	// Сохранение пользователя
	if err := h.storage.CreateUser(&user); err != nil {
		h.handleError(w, r, "Failed to create user", http.StatusInternalServerError, err)
		return
	}

	user.Password = "" // Не возвращаем пароль
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(user)

	logging.Logger.WithFields(logrus.Fields{
		"user_id":  user.ID,
		"username": user.Username,
		"type":     "user_registration",
	}).Info("User registered successfully")
}

// Login аутентифицирует пользователя
func (h *Handlers) Login(w http.ResponseWriter, r *http.Request) {
	var loginReq models.LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&loginReq); err != nil {
		h.handleError(w, r, "Invalid request body", http.StatusBadRequest, err)
		return
	}

	// Валидация
	if err := models.Validate.Struct(loginReq); err != nil {
		h.handleError(w, r, "Validation failed", http.StatusBadRequest, err)
		return
	}

	// Поиск пользователя
	user, err := h.storage.GetUserByUsername(loginReq.Username)
	if err != nil {
		metrics.UserLogins.WithLabelValues("false").Inc()
		logging.LogSecurityEvent("login_attempt", loginReq.Username, r.RemoteAddr, false)
		h.handleError(w, r, "Invalid credentials", http.StatusUnauthorized, err)
		return
	}

	if user == nil {
		metrics.UserLogins.WithLabelValues("false").Inc()
		logging.LogSecurityEvent("login_attempt", loginReq.Username, r.RemoteAddr, false)
		h.handleError(w, r, "Invalid credentials", http.StatusUnauthorized, nil)
		return
	}

	// Проверка пароля
	if !user.CheckPassword(loginReq.Password) {
		metrics.UserLogins.WithLabelValues("false").Inc()
		logging.LogSecurityEvent("login_attempt", loginReq.Username, r.RemoteAddr, false)
		h.handleError(w, r, "Invalid credentials", http.StatusUnauthorized, nil)
		return
	}

	// Генерация токена
	token, err := auth.GenerateToken(user)
	if err != nil {
		h.handleError(w, r, "Failed to generate token", http.StatusInternalServerError, err)
		return
	}

	response := map[string]interface{}{
		"token": token,
		"user": map[string]interface{}{
			"id":       user.ID,
			"username": user.Username,
			"role":     user.Role,
		},
	}

	metrics.UserLogins.WithLabelValues("true").Inc()
	logging.LogSecurityEvent("login_success", user.Username, r.RemoteAddr, true)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// CreateTask создает новую задачу
func (h *Handlers) CreateTask(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user").(*auth.Claims)

	var task models.Task
	if err := json.NewDecoder(r.Body).Decode(&task); err != nil {
		h.handleError(w, r, "Invalid request body", http.StatusBadRequest, err)
		return
	}

	// Валидация
	if err := models.Validate.Struct(task); err != nil {
		h.handleError(w, r, "Validation failed", http.StatusBadRequest, err)
		return
	}

	task.UserID = user.UserID

	if err := h.storage.CreateTask(&task); err != nil {
		h.handleError(w, r, "Failed to create task", http.StatusInternalServerError, err)
		return
	}

	metrics.TasksCreated.WithLabelValues(task.Priority).Inc()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(task)

	logging.Logger.WithFields(logrus.Fields{
		"task_id": task.ID,
		"user_id": user.UserID,
		"type":    "task_created",
	}).Info("Task created successfully")
}

// GetTasks возвращает задачи пользователя
func (h *Handlers) GetTasks(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user").(*auth.Claims)

	tasks, err := h.storage.GetUserTasks(user.UserID)
	if err != nil {
		h.handleError(w, r, "Failed to get tasks", http.StatusInternalServerError, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(tasks)
}

// GetAllTasks возвращает все задачи (только для админов)
func (h *Handlers) GetAllTasks(w http.ResponseWriter, r *http.Request) {
	tasks, err := h.storage.GetAllTasks()
	if err != nil {
		h.handleError(w, r, "Failed to get tasks", http.StatusInternalServerError, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(tasks)
}

// UpdateTask обновляет задачу
func (h *Handlers) UpdateTask(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user").(*auth.Claims)
	vars := mux.Vars(r)
	taskID, _ := strconv.Atoi(vars["id"])

	// Проверка существования задачи и прав доступа
	task, err := h.storage.GetTaskByID(taskID)
	if err != nil {
		h.handleError(w, r, "Failed to get task", http.StatusInternalServerError, err)
		return
	}

	if task == nil {
		h.handleError(w, r, "Task not found", http.StatusNotFound, nil)
		return
	}

	// Проверка что пользователь владеет задачей или является админом
	if task.UserID != user.UserID && user.Role != "admin" {
		h.handleError(w, r, "Access denied", http.StatusForbidden, nil)
		return
	}

	var updatedTask models.Task
	if err := json.NewDecoder(r.Body).Decode(&updatedTask); err != nil {
		h.handleError(w, r, "Invalid request body", http.StatusBadRequest, err)
		return
	}

	// Валидация
	if err := models.Validate.Struct(updatedTask); err != nil {
		h.handleError(w, r, "Validation failed", http.StatusBadRequest, err)
		return
	}

	updatedTask.ID = taskID
	updatedTask.UserID = task.UserID // Сохраняем оригинального владельца

	if err := h.storage.UpdateTask(&updatedTask); err != nil {
		h.handleError(w, r, "Failed to update task", http.StatusInternalServerError, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(updatedTask)

	logging.Logger.WithFields(logrus.Fields{
		"task_id": taskID,
		"user_id": user.UserID,
		"type":    "task_updated",
	}).Info("Task updated successfully")
}

// DeleteTask удаляет задачу
func (h *Handlers) DeleteTask(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user").(*auth.Claims)
	vars := mux.Vars(r)
	taskID, _ := strconv.Atoi(vars["id"])

	// Проверка существования задачи и прав доступа
	task, err := h.storage.GetTaskByID(taskID)
	if err != nil {
		h.handleError(w, r, "Failed to get task", http.StatusInternalServerError, err)
		return
	}

	if task == nil {
		h.handleError(w, r, "Task not found", http.StatusNotFound, nil)
		return
	}

	// Проверка что пользователь владеет задачей или является админом
	if task.UserID != user.UserID && user.Role != "admin" {
		h.handleError(w, r, "Access denied", http.StatusForbidden, nil)
		return
	}

	if err := h.storage.DeleteTask(taskID); err != nil {
		h.handleError(w, r, "Failed to delete task", http.StatusInternalServerError, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNoContent)

	logging.Logger.WithFields(logrus.Fields{
		"task_id": taskID,
		"user_id": user.UserID,
		"type":    "task_deleted",
	}).Info("Task deleted successfully")
}

// Обработчик ошибок
func (h *Handlers) handleError(w http.ResponseWriter, r *http.Request, message string, status int, err error) {
	logging.Logger.WithFields(logrus.Fields{
		"error":  err,
		"path":   r.URL.Path,
		"method": r.Method,
		"type":   "http_error",
	}).Error(message)

	// В продакшене не показываем детали ошибок
	errorResponse := map[string]string{
		"error": message,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(errorResponse)
}
