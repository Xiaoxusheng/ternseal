module github.com/Xiaoxusheng/ternseal/benchmarks/compare

go 1.27.2

toolchain go1.27.5

require (
	github.com/Xiaoxusheng/ternseal v0.0.0
	google.golang.org/grpc v1.86.0
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/quic-go/quic-go v0.67.0 // indirect
	go.etcd.io/bbolt v1.5.1 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260921155816-b14227669459 // indirect
)

replace github.com/Xiaoxusheng/ternseal => ../..
