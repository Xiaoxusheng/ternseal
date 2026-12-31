//go:build !terncompare

package main

import (
	"errors"

	tern "github.com/Xiaoxusheng/ternseal"
)

func journalWriter(*tern.Journal, [32]byte, exchange) (submit, error) {
	return nil, errors.New("client journal benchmark requires go build -tags terncompare")
}
