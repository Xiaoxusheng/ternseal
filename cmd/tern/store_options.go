package main

import (
	"errors"
	"flag"
	"path/filepath"
	"strings"

	"github.com/Xiaoxusheng/ternseal/store"
)

func registerStoreFlags(fs *flag.FlagSet, o *options) {
	fs.Int64Var(&o.maxDB, "max-db-mib", 0, "public server database high-water mark in MiB (default 1024)")
	fs.Uint64Var(&o.maxReceipts, "max-receipts", 0, "serve: ordinary receipts per tenant and principal (0 unlimited)")
	fs.Uint64Var(&o.maxSeals, "max-seals", 0, "serve: sealed receipts per tenant and principal (0 unlimited)")
	fs.Int64Var(&o.recoveryMiB, "recovery-mib", 0, "public serve: reserve part of the database limit for recovery in MiB (0 disabled)")
	fs.Func("mirror", "mirror file `path` for serve, mirror-init or mirror-restore (16 MiB database high-water mark)", func(path string) error {
		if strings.TrimSpace(path) == "" {
			return errors.New("expected a non-empty mirror path")
		}
		o.mirror = path
		return nil
	})
}

func validateStoreOptions(o options, cmd string, args []string) error {
	if cmd != "serve" && (o.maxReceipts != 0 || o.maxSeals != 0 || o.recoveryMiB != 0) {
		return errors.New("-max-receipts, -max-seals and -recovery-mib only support serve")
	}
	// 先按 MiB 比较，避免极大的输入换算成字节后溢出。
	limit := o.maxBytes()
	if o.mirror != "" {
		limit = min(limit, store.MirrorWatermark)
	}
	if o.recoveryMiB < 0 || (o.recoveryMiB > 0 && o.recoveryMiB >= limit>>20) {
		return errors.New("-recovery-mib requires public serve and must be smaller than the database limit")
	}
	switch cmd {
	case "mirror-init", "mirror-restore":
		if len(args) != 0 || o.mirror == "" || o.role == "client" {
			return errors.New("mirror maintenance requires a server directory, -mirror PATH and no arguments")
		}
	default:
		if cmd != "serve" && o.mirror != "" {
			return errors.New("-mirror only supports serve, mirror-init or mirror-restore")
		}
	}
	return nil
}

func maintainMirror(o options, cmd string) error {
	service, err := storeService(o.dir, o.role)
	if err != nil {
		return err
	}
	path := filepath.Join(o.dir, "server.db")
	if cmd == "mirror-init" {
		return store.EnableMirror(path, o.mirror, service)
	}
	return store.RestoreMirror(o.mirror, path, service)
}
