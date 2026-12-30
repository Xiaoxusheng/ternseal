package tern

import (
	"syscall"
	"time"
	"unsafe"
)

// Windows 上 time.Since 对短请求可能给出 0。测试用系统的高分辨率计数器，
// 仅换算相对差值，避免用绝对时间乘纳秒单位造成溢出。
func performanceClock() func() time.Duration {
	kernel := syscall.NewLazyDLL("kernel32.dll")
	freq := kernel.NewProc("QueryPerformanceFrequency")
	counter := kernel.NewProc("QueryPerformanceCounter")
	read := func(p *syscall.LazyProc) int64 {
		var value int64
		if ok, _, err := p.Call(uintptr(unsafe.Pointer(&value))); ok == 0 {
			panic(err)
		}
		return value
	}
	nsPerTick := float64(time.Second) / float64(read(freq))
	base := read(counter)
	return func() time.Duration {
		return time.Duration(float64(read(counter)-base) * nsPerTick)
	}
}
