package storage

import (
	"ass4/internal/models"
	"sync"
	"time"
)

// Storage интерфейс определяет все методы хранилища
type Storage interface {
	// User methods
	CreateUser(user *models.User) error
	GetUserByUsername(username string) (*models.User, error)
	GetUserByID(id int) (*models.User, error)

	// Task methods
	CreateTask(task *models.Task) error
	GetTaskByID(id int) (*models.Task, error)
	GetUserTasks(userID int) ([]*models.Task, error)
	GetAllTasks() ([]*models.Task, error)
	UpdateTask(task *models.Task) error
	DeleteTask(id int) error
}

type MemoryStorage struct {
	mu     sync.RWMutex
	users  map[int]*models.User
	tasks  map[int]*models.Task
	userID int
	taskID int
}

func NewMemoryStorage() Storage {
	return &MemoryStorage{
		users:  make(map[int]*models.User),
		tasks:  make(map[int]*models.Task),
		userID: 1,
		taskID: 1,
	}
}

// User methods
func (s *MemoryStorage) CreateUser(user *models.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	user.ID = s.userID
	user.CreatedAt = time.Now()
	s.users[s.userID] = user
	s.userID++

	return nil
}

func (s *MemoryStorage) GetUserByUsername(username string) (*models.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, user := range s.users {
		if user.Username == username {
			return user, nil
		}
	}

	return nil, nil
}

func (s *MemoryStorage) GetUserByID(id int) (*models.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	user, exists := s.users[id]
	if !exists {
		return nil, nil
	}

	return user, nil
}

// Task methods
func (s *MemoryStorage) CreateTask(task *models.Task) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	task.ID = s.taskID
	task.CreatedAt = time.Now()
	task.UpdatedAt = time.Now()
	s.tasks[s.taskID] = task
	s.taskID++

	return nil
}

func (s *MemoryStorage) GetTaskByID(id int) (*models.Task, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	task, exists := s.tasks[id]
	if !exists {
		return nil, nil
	}

	return task, nil
}

func (s *MemoryStorage) GetUserTasks(userID int) ([]*models.Task, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var tasks []*models.Task
	for _, task := range s.tasks {
		if task.UserID == userID {
			tasks = append(tasks, task)
		}
	}

	return tasks, nil
}

func (s *MemoryStorage) GetAllTasks() ([]*models.Task, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var tasks []*models.Task
	for _, task := range s.tasks {
		tasks = append(tasks, task)
	}

	return tasks, nil
}

func (s *MemoryStorage) UpdateTask(task *models.Task) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, exists := s.tasks[task.ID]
	if !exists {
		return nil
	}

	existing.Title = task.Title
	existing.Description = task.Description
	existing.Status = task.Status
	existing.Priority = task.Priority
	existing.DueDate = task.DueDate
	existing.UpdatedAt = time.Now()

	return nil
}

func (s *MemoryStorage) DeleteTask(id int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.tasks, id)
	return nil
}
