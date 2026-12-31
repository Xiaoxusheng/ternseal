//go:build terncompare

package tern

import (
	"context"

	"github.com/Xiaoxusheng/ternseal/wire"
)

// ComparisonWriter 仅用于回环基准。三种传输复用 Prepare、Send 的同步提交和回执校验。
// 每场使用独立临时日志，此适配器不负责跨端点重放或自动重连。
func (j *Journal) ComparisonWriter(scope [32]byte, call func(context.Context, wire.Message) (wire.Message, error)) func(context.Context, wire.Message) (string, wire.Message, error) {
	return func(ctx context.Context, req wire.Message) (string, wire.Message, error) {
		ticket, err := j.prepare(scope, req)
		if err != nil {
			return "", wire.Message{}, err
		}
		res, err := j.attemptVia(ctx, scope, call, ticket, 0, false)
		return ticket, res, err
	}
}
