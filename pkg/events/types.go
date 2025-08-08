package events

import "time"

// Common event interface
type Event interface {
	GetTimestamp() time.Time
	GetPID() uint32
	GetComm() string
	String() string
}

// Operation types
const (
	OperationAdd     = 0
	OperationDelete  = 1
	OperationReplace = 2
)

// Common event fields
type BaseEvent struct {
	PID       uint32
	Timestamp uint64
	Comm      [16]byte
}

func (e *BaseEvent) GetTimestamp() time.Time {
	return time.Unix(0, int64(e.Timestamp))
}

func (e *BaseEvent) GetPID() uint32 {
	return e.PID
}

func (e *BaseEvent) GetComm() string {
	// Convert null-terminated byte array to string
	for i, b := range e.Comm {
		if b == 0 {
			return string(e.Comm[:i])
		}
	}
	return string(e.Comm[:])
}
