package common

import (
	"fmt"
	"log"
	"os"
)

// Logger wraps file and console logging
type Logger struct {
	fileLogger    *log.Logger
	file          *os.File
	consoleOutput bool
}

// NewLogger creates a new logger that writes to both file and console
func NewLogger(filename string, enableConsole bool) (*Logger, error) {
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, fmt.Errorf("failed to open log file: %v", err)
	}

	fileLogger := log.New(file, "", log.LstdFlags)

	return &Logger{
		fileLogger:    fileLogger,
		file:          file,
		consoleOutput: enableConsole,
	}, nil
}

// Log writes a message to both file and optionally console
func (l *Logger) Log(message string) {
	l.fileLogger.Println(message)
	if l.consoleOutput {
		fmt.Println(message)
	}
}

// Logf writes a formatted message
func (l *Logger) Logf(format string, args ...interface{}) {
	message := fmt.Sprintf(format, args...)
	l.Log(message)
}

// Close closes the log file
func (l *Logger) Close() error {
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}
