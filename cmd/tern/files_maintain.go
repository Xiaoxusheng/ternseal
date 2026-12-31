package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"github.com/Xiaoxusheng/ternseal/store"
)

func maintainFiles(o options, args []string) error {
	if o.role == "client" {
		return errors.New("file maintenance requires a server directory")
	}
	var opts store.FileMaintenance
	switch {
	case len(args) == 0:
	case len(args) == 1 && args[0] == "gc":
		opts.Collect = true
	case len(args) == 2 && args[0] == "quota":
		mib, err := strconv.ParseUint(args[1], 10, 32)
		if err != nil || mib > 1<<20 {
			return errors.New("files-maintain quota requires 0..1048576 MiB")
		}
		n := mib << 20
		opts.QuotaBytes = &n
	default:
		return errors.New("expected files-maintain [gc | quota MiB]")
	}
	service, err := storeService(o.dir, o.role)
	if err != nil {
		return err
	}
	tenant := "files-demo"
	if o.role == "server" {
		tenant = "files-paired"
	}
	report, err := store.MaintainFiles(filepath.Join(o.dir, "server.db"), service, tenant, opts)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(report)
}
