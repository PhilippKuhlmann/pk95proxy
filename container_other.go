//go:build !linux

package main

import (
	"errors"
	"syscall"
)

// procAttr: Der Container-Betrieb gibt es nur unter Linux (Entwicklung auf anderen Systemen).
func procAttr(string, bool, bool) (*syscall.SysProcAttr, error) {
	return nil, errors.New("Container-Betrieb nur unter Linux")
}
