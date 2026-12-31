//go:build terncompare

package main

import tern "github.com/Xiaoxusheng/ternseal"

func journalWriter(log *tern.Journal, scope [32]byte, call exchange) (submit, error) {
	return log.ComparisonWriter(scope, call), nil
}
