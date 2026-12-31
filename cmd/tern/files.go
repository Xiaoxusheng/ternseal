package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Xiaoxusheng/ternseal/filetransfer"
)

func transferFile(ctx context.Context, o options, cmd string, args []string) error {
	if (cmd == "upload" && len(args) != 1) || (cmd == "download" && len(args) != 2) {
		return errors.New("expected upload FILE or download ID DEST")
	}
	// RoundTrip 为每一块单独限制时间，整文件不受单个请求的 60 秒限制。
	c, err := dial(ctx, o)
	if err != nil {
		return err
	}
	defer c.Close()
	progress := func(done, total int) { fmt.Fprintf(os.Stderr, "%s %d/%d\n", cmd, done, total) }
	var result filetransfer.Result
	if cmd == "upload" {
		result, err = filetransfer.Upload(ctx, c, args[0], progress)
	} else {
		opts := filetransfer.DownloadOptions{Window: o.downloadWindow, ReuseFile: o.reuseFile}
		result, err = opts.Download(ctx, c, args[0], args[1], filepath.Join(o.dir, "downloads"), progress)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
